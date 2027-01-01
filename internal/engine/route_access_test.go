package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"image/color"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"narthex/backend/internal/oauthas"
)

// The tests here call every route the console registers, so a route added
// later is checked without being named. docs/OPERATOR_DATA_ISOLATION.md says
// what to do when one of them fails.

// routeRecorder keeps the patterns registered on the real mux.
type routeRecorder struct {
	*http.ServeMux
	patterns []string
}

func (m *routeRecorder) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.ServeMux.HandleFunc(pattern, handler)
	m.patterns = append(m.patterns, pattern)
}

// openRoutes answer without a signed-in caller, on purpose.
var openRoutes = map[string]string{
	"/healthz":            "liveness probe",
	"/readyz":             "readiness probe",
	"/api/auth":           "says which sign-in is available",
	"/api/oauth/callback": "hands the provider's answer to the console; the state is the secret",
	"/a/{id}":             "one-time decision link; the approval's ID is the secret",
	"/a/{id}/approve":     "one-time decision link; the approval's ID is the secret",
	"/a/{id}/deny":        "one-time decision link; the approval's ID is the secret",
	"/api/public/artifacts/mcp/{artifact}/{grant}": "outside agent; the grant's bearer token is the secret",
	"/api/public/artifacts/collaborate":            "outside guest; the grant's token is the secret",
}

// serviceRoutes belong to Platform's own service actor: no member, whatever
// the role, may call them with their own assertion.
var serviceRoutes = []string{
	"/api/oauth/revoke-all", "GET /api/oauth/apps", "POST /api/oauth/apps/disconnect",
	"/api/activation", "/api/usage", "/api/usage/grant",
}

// memberRoutes answer any member of the workspace. Everything else must refuse
// or not find a member who has been given nothing. A route that takes the ID of
// a private record never belongs here.
var memberRoutes = map[string]string{
	"/api/gateway": "the address to connect an app to, no counts for members",

	// Lists: only the caller's own records.
	"/api/health": "own", "/api/uptime": "own", "/api/logs": "own", "/api/servers": "own", "/api/approvals": "own",
	"/api/activity/calls": "own", "/api/activity/summary": "own", "GET /api/tool-reviews": "own", "/api/member-credentials": "own",
	"/api/connection-namespaces": "own", "/api/connection-grants": "own", "/control/v1/connection-grants": "own",
	"/api/mcp-clients": "own", "/control/v1/mcp-clients": "own", "/api/approval-allowances": "own",
	"/api/linked-accounts": "own", "/control/v1/linked-accounts": "own",
	"/api/connection-model": "own", "/control/v1/connection-model": "own",

	"/control/v1/meta":            "version and capabilities",
	"/control/v1/work-inspection": "asks about one record in the body, which must be visible to the caller",
	"/api/oauth/complete":         "finishes the caller's own sign-in; the state is in the body",
	"/api/oauth/bundle-connect":   "starts a sign-in for connections named in the body",

	// Sign-ins the test Engine has no provider for: they answer "unavailable"
	// before they look. linked_accounts_*_test.go check their owner.
	"/api/account-oauth/{provider}/start": "own", "/api/account-oauth/{provider}/complete": "own",
	"/control/v1/account-oauth/{provider}/start": "own", "/control/v1/account-oauth/{provider}/complete": "own",
	"/api/browser-sign-ins": "own", "/api/browser-sign-ins/start": "own",
	"/control/v1/browser-sign-ins": "own", "/control/v1/browser-sign-ins/start": "own",
	"/api/browser-sign-ins/{flowId}/view": "own", "/api/browser-sign-ins/{flowId}/save": "own",
	"/api/browser-sign-ins/{flowId}/cancel": "own", "/api/browser-sign-ins/{flowId}/submit": "own",
	"/control/v1/browser-sign-ins/{flowId}/view": "own", "/control/v1/browser-sign-ins/{flowId}/save": "own",
	"/control/v1/browser-sign-ins/{flowId}/cancel": "own", "/control/v1/browser-sign-ins/{flowId}/submit": "own",
}

type routeWorld struct {
	api   *ConsoleAPI
	mux   *routeRecorder
	store *FileStore
	key   ed25519.PrivateKey
	now   time.Time
	path  string
	ids   map[string]string
	// called counts the workspace-wide controls that were really carried out.
	called int
}

type routeWorldApps struct{ world *routeWorld }

func (a routeWorldApps) ConnectedApps(context.Context) ([]oauthas.ConnectedApp, error) {
	a.world.called++
	return []oauthas.ConnectedApp{}, nil
}

func (a routeWorldApps) DisconnectApp(context.Context, string) (oauthas.ConnectedApp, error) {
	a.world.called++
	return oauthas.ConnectedApp{}, nil
}

// newRouteWorld fills one Engine with a private record of each kind, all of
// them Amara's. Every text in them starts with "amara-".
func newRouteWorld(t *testing.T) *routeWorld {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	w := &routeWorld{path: filepath.Join(t.TempDir(), "accounts.json"), ids: map[string]string{}}
	store, err := LoadFileStore(w.path)
	must(err)
	w.store = store

	folder, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		Label: "amara-folder", CreatedBy: "usr_owner", ManagerGrants: []ConnectionNamespaceManagerGrant{{Subject: "usr_amara"}},
	})
	must(err)
	personal, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "amara-personal", CreatedBy: "usr_amara", OwnerSubject: "usr_amara"})
	must(err)
	must(store.Create(ctx, Account{
		Name: "amara_shared", Label: "amara-shared", Group: folder.Label, URL: "http://127.0.0.1:1/amara-shared",
		AuthMode: "token", BearerToken: "amara-shared-token", ConnectionNamespaceID: folder.ID, ConnectionScope: ConnectionScopeShared,
	}))
	must(store.Create(ctx, Account{
		Name: "amara_own", Label: "amara-own", Group: personal.Label, URL: "http://127.0.0.1:1/amara-own",
		AuthMode: "token", BearerToken: "amara-own-token", ConnectionNamespaceID: personal.ID,
		ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_amara",
	}))
	shared, _ := store.Account("amara_shared")
	own, _ := store.Account("amara_own")

	linked, err := store.CreateLinkedAccount(ctx, LinkedAccountRecord{
		IntegrationID: integrationTokenAPI, OwnerSubject: "usr_amara", DisplayName: "amara-linked", BearerToken: "amara-linked-token",
	}, AccountPolicyPrecondition{})
	must(err)
	child, err := store.CreateLinkedAccount(ctx, LinkedAccountRecord{
		ConnectionID: own.Name, OwnerSubject: "usr_amara", DisplayName: "amara-child", BearerToken: "amara-child-token",
	}, accountPolicyPrecondition(own))
	must(err)

	agent := w.signedInAgent(t, "amara-agent", "usr_amara")
	grant, err := store.CreateConnectionGrant(ctx, ConnectionGrant{
		ID: "cg_amara", Name: "amara-grant", ConnectionID: own.Name, IncarnationID: own.IncarnationID, SourceRevision: own.Revision,
		OwnerSubject: "usr_amara", CreatedBy: "usr_amara", RecipientKind: "subject", RecipientRef: "usr_amara",
		RecipientSubjects: []string{"usr_amara"}, Tools: []string{"read"}, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, accountPolicyPrecondition(own))
	must(err)

	second := w.signedInAgent(t, "amara-second", "usr_amara")
	run, artifact, version, err := store.CreateLibraryMCPClientArtifactWithInitialVersion(ctx, agent, LibraryArtifact{
		Title: "amara-artifact", Summary: "amara-summary", Origin: LibraryArtifactOriginAgentDirect,
	}, LibraryArtifactVersion{Format: LibraryArtifactFormatMarkdown, Body: "amara-body"})
	must(err)
	artifactGrant, err := store.CreateLibraryArtifactGrant(ctx, LibraryArtifactGrant{
		ArtifactID: artifact.ID, ArtifactVersionID: version.ID, ArtifactVersionDigest: version.Digest, AgentSurfaceID: second.ID, CreatedBy: "usr_amara",
	})
	must(err)
	_, err = store.Collaborate(ctx, LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner", Subject: "usr_owner"}, LibraryCollaborationRequest{
		Operation: "grant", ArtifactID: artifact.ID, Kind: "client", Recipient: second.ID, Label: "amara-label", Role: "edit",
	})
	must(err)
	memory, memoryVersion := createActiveMemoryForTest(t, store, agent, "fact", "amara-memory", time.Time{})
	memoryGrant, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: memory.ID, MemoryVersionID: memoryVersion.ID, MemoryVersionDigest: memoryVersion.Digest, AgentSurfaceID: second.ID, CreatedBy: "usr_amara",
	})
	must(err)
	skill, skillVersion, err := store.CreateLibrarySkillWithInitialVersion(ctx, LibrarySkill{
		Slug: "amara-skill", Name: "amara-skill", Description: "amara-description", CreatedBy: "usr_amara",
	}, LibrarySkillVersion{Content: "amara-instructions", CreatedBy: "usr_amara"})
	must(err)
	binding, err := store.UpsertLibrarySkillBinding(ctx, LibrarySkillBinding{
		SkillID: skill.ID, ScopeKind: LibraryScopeAgentSurface, ScopeID: agent.ID, Mode: LibraryBindingModePin, PinnedVersionID: skillVersion.ID, CreatedBy: "usr_amara",
	})
	must(err)
	source, err := store.CreateSkillSource(ctx, SkillSource{ID: "src_amara", Slug: "amara-source", Repo: "amara-org/amara-repo", URL: "https://git.example/amara-repo", Token: "amara-git-token", Branch: "main"})
	must(err)
	oldSkill, err := store.UpsertSkill(ctx, Skill{ID: "skl_amara", SourceID: source.ID, Name: "amara-legacy", Path: "amara-legacy.md"})
	must(err)
	_, err = store.CreateConnector(ctx, VirtualConnector{Slug: "amara-connector", Label: "amara-connector", Tools: map[string][]string{shared.Name: {"read"}}})
	must(err)

	store.LogCall(CallRecord{
		Account: own.Name, AccountIncarnationID: own.IncarnationID, AccountOwnerSubject: "usr_amara", CallerSubject: "usr_amara",
		Tool: "amara-tool", Args: "amara-args", Result: "amara-result", Error: "amara-error",
	})
	for id, account := range map[string]Account{"appr-amara": own, "appr-amara-shared": shared} {
		must(store.LogPending(ctx, PendingCall{
			ID: id, Connector: agent.Slug, Account: account.Name, AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
			ConnectionNamespaceID: account.ConnectionNamespaceID, CallerSubject: "usr_amara", Tool: "write", Status: ApprovalPending,
			Args: map[string]any{"body": "amara-approval"},
		}))
	}
	allowance, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID: "alw_amara", Connector: agent.Slug, EndpointKind: endpointKindClient, EndpointGeneration: agent.Epoch, Account: own.Name,
		AccountIncarnationID: own.IncarnationID, ConnectionNamespaceID: own.ConnectionNamespaceID, Tool: "write",
		GrantedAt: time.Now().UTC(), GrantedBy: "usr_amara", GrantedVia: "console",
	})
	must(err)

	w.ids = map[string]string{
		"folder": folder.ID, "personal": personal.ID, "connection": own.Name, "linked": linked.ID, "child": child.ID, "agent": agent.ID, "second": second.ID,
		"grant": grant.ID, "run": run.ID, "artifact": artifact.ID, "version": version.ID, "artifactGrant": artifactGrant.ID,
		"memory": memory.ID, "memoryGrant": memoryGrant.ID, "memoryVersion": memoryVersion.ID, "skill": skill.ID, "skillVersion": skillVersion.ID, "skillDigest": skillVersion.Digest, "binding": binding.ID,
		"source": source.ID, "oldSkill": oldSkill.ID, "connector": "amara-connector", "approval": "appr-amara", "allowance": allowance.ID, "digest": version.Digest,
	}

	verifier, key, now := newActorVerifier(t)
	w.key, w.now = key, now
	gateway := NewGateway(store, nil)
	gateway.SetAudit(store)
	w.api = NewConsoleAPI(store, gateway, NewConnector(store, gateway), "local-password", "local-secret", "https://engine.example", "https://app.example", "",
		WithAdminToken("machine-token"), WithLocalAdminAuth(false), WithPlatformActorVerifier(verifier),
		WithOAuthApps(routeWorldApps{w}),
		WithOAuthRevoker(func(context.Context) error { w.called++; return nil }))
	w.mux = &routeRecorder{ServeMux: http.NewServeMux()}
	w.api.Routes(w.mux)
	return w
}

func (w *routeWorld) signedInAgent(t *testing.T, name, subject string) MCPClient {
	t.Helper()
	agent, err := w.store.CreateMCPClient(t.Context(), MCPClient{Name: name, Subject: subject, CreatedBy: subject})
	if err != nil {
		t.Fatal(err)
	}
	agent, err = w.store.BindMCPClientOAuthClient(t.Context(), agent.ID, "oauth-"+agent.ID, MCPClientPrecondition{ID: agent.ID, Revision: agent.Revision}, PlatformActor{UserID: subject, Role: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	return agent
}

var routeVariable = regexp.MustCompile(`\{([^}]+)\}`)

// value picks Amara's own record for one variable of one route.
func (w *routeWorld) value(t *testing.T, route, name string) string {
	t.Helper()
	for _, rule := range []struct{ route, name, id string }{
		{"/knowledge/", "source", ""}, {"/connection-namespaces/", "id", "folder"}, {"/managers/", "subject", ""},
		{"/subjects/", "subject", ""}, {"/connection-grants/", "id", "grant"},
		{"/approvals/{approval}", "approval", "approval"}, {"/mcp-clients/", "id", "agent"}, {"/workload-clients/", "id", "agent"},
		{"/connections/", "accountId", "child"}, {"-accounts/", "accountId", "linked"}, {"/connections/", "", "connection"},
		{"/servers/", "id", "connection"}, {"/member-credentials/", "id", "connection"}, {"/logs/", "id", ""},
		{"/approvals/", "id", "approval"}, {"/a/", "id", "approval"}, {"/approval-allowances/", "id", "allowance"},
		{"/skill-sources/", "id", "source"}, {"/library/skills/", "id", "skill"}, {"/library/skills/", "versionId", "skillVersion"},
		{"/library/skills/", "binding", "binding"}, {"/api/skills/", "id", "oldSkill"},
		{"/artifacts/", "id", "artifact"}, {"/artifacts/", "artifact", "artifact"}, {"/artifacts/", "version", "version"},
		{"/artifacts/", "versionId", "version"}, {"/artifacts/", "grant", "artifactGrant"},
		{"/memories/", "id", "memory"}, {"/memories/", "grant", "memoryGrant"}, {"/runs/", "id", "run"}, {"", "slug", "connector"}, {"/accounts/", "account", "connection"},
	} {
		if rule.id != "" && strings.Contains(route, rule.route) && (rule.name == "" || rule.name == name) {
			return w.ids[rule.id]
		}
	}
	switch name {
	case "id": // a log entry
		return "1"
	case "subject":
		return "usr_amara"
	case "source":
		return "ks_amara"
	case "provider":
		return "linkedin"
	case "flowId":
		return "flow_amara"
	case "tool":
		return "read"
	case "path...":
		return "SKILL.md"
	case "decision":
		return "approve"
	}
	t.Fatalf("no record for the path variable {%s} of %s: add one to newRouteWorld", name, route)
	return ""
}

// body gets a call past the checks of its fields that come before the check of
// the record: without it the answer would be 400 whoever asks.
func (w *routeWorld) body(method, route string) string {
	switch {
	case method == http.MethodGet:
		return ""
	case strings.Contains(route, "/connections/"): // not a standalone account
	case method == http.MethodPatch && strings.HasSuffix(route, "-accounts/{accountId}"):
		return `{"revision":1,"displayName":"taken"}`
	case method == http.MethodPut && strings.HasSuffix(route, "-accounts/{accountId}/token"):
		return `{"revision":1,"token":"taken"}`
	case strings.HasSuffix(route, "-accounts/{accountId}"), strings.HasSuffix(route, "-accounts/{accountId}/disconnect"), strings.HasSuffix(route, "-accounts/{accountId}/token"):
		return `{"revision":1}`
	}
	return "{}"
}

type routeCall struct{ pattern, method, path, body string }

// calls lists every method of every route, with Amara's IDs in the address.
func (w *routeWorld) calls(t *testing.T) []routeCall {
	t.Helper()
	var calls []routeCall
	for _, pattern := range w.mux.patterns {
		methods, route := []string{"GET", "POST", "PUT", "PATCH", "DELETE"}, pattern
		if method, rest, found := strings.Cut(pattern, " "); found {
			methods, route = []string{method}, rest
		}
		path := routeVariable.ReplaceAllStringFunc(route, func(variable string) string {
			return w.value(t, route, strings.Trim(variable, "{}"))
		})
		for _, method := range methods {
			calls = append(calls, routeCall{pattern, method, path, w.body(method, route)})
		}
	}
	if len(calls) < 700 {
		t.Fatalf("only %d calls: are all routes registered on the recorder?", len(calls))
	}
	return calls
}

func (w *routeWorld) as(t *testing.T, call routeCall, user, role string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(call.method, call.path, strings.NewReader(call.body))
	if user != "" {
		claims := actorClaimsForTest(w.now, call.method, call.path, []byte(call.body))
		claims.UserID, claims.Role = user, role
		request = actorRequest(call.method, call.path, []byte(call.body), signActorAssertionForTest(t, w.key, claims))
	}
	request.Header.Set("Authorization", "Bearer machine-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	w.mux.ServeHTTP(response, request)
	return response
}

// records is everything the Engine has stored.
func (w *routeWorld) records(t *testing.T) string {
	t.Helper()
	file, err := os.ReadFile(w.path)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := w.store.PendingCalls(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	calls, err := w.store.RecentCalls(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	rest, err := json.Marshal([]any{pending, calls, w.called})
	if err != nil {
		t.Fatal(err)
	}
	return string(file) + string(rest)
}

// shown returns what of Amara's the text holds, other than what the caller
// already sent in the address.
func (w *routeWorld) shown(call routeCall, text string) string {
	for name, id := range w.ids {
		if strings.Contains(text, id) && !strings.Contains(call.path, id) {
			return name + " " + id
		}
	}
	for _, segment := range strings.Split(call.path, "/") {
		if strings.Contains(segment, "amara") {
			text = strings.ReplaceAll(text, segment, "")
		}
	}
	if at := strings.Index(text, "amara"); at >= 0 {
		return text[at:min(at+40, len(text))]
	}
	return ""
}

func refused(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound || status == http.StatusMethodNotAllowed
}

func TestEveryEngineRouteNeedsAnActor(t *testing.T) {
	w := newRouteWorld(t)
	before := w.records(t)
	for _, call := range w.calls(t) {
		// The machine token alone is not enough on a hosted Engine.
		response := w.as(t, call, "", "")
		if _, open := openRoutes[call.pattern]; !open && response.Code != http.StatusUnauthorized && response.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s answers a stranger: %d %s", call.method, call.pattern, response.Code, response.Body)
		}
		if shown := w.shown(call, response.Body.String()); shown != "" {
			t.Errorf("%s %s: a stranger is shown %s", call.method, call.pattern, shown)
		}
	}
	if w.records(t) != before {
		t.Error("a stranger changed the stored records")
	}
}

func TestEveryEngineRouteKeepsMembersApart(t *testing.T) {
	for user, role := range map[string]string{"usr_bola": "operator", "usr_vera": "viewer"} {
		t.Run(role, func(t *testing.T) {
			w := newRouteWorld(t)
			before := w.records(t)
			for _, call := range w.calls(t) {
				response := w.as(t, call, user, role)
				_, open := openRoutes[call.pattern]
				_, member := memberRoutes[call.pattern]
				if !open && !member && !refused(response.Code) {
					t.Errorf("%s %s lets a member in: %d %s", call.method, call.pattern, response.Code, response.Body)
				}
				if shown := w.shown(call, response.Body.String()); shown != "" {
					t.Errorf("%s %s: a member is shown %s", call.method, call.pattern, shown)
				}
				if after := w.records(t); after != before {
					t.Errorf("%s %s: a member changes a colleague's records", call.method, call.pattern)
					before = after
				}
			}
		})
	}
}

// The two tests above mean little if nobody could see these records: Amara and
// an administrator together must find every one of them.
func TestEveryRouteWorldRecordCanBeFound(t *testing.T) {
	w := newRouteWorld(t)
	var seen strings.Builder
	for user, role := range map[string]string{"usr_amara": "operator", "usr_admin": "admin"} {
		for _, call := range w.calls(t) {
			if call.method == http.MethodGet {
				seen.WriteString(w.as(t, call, user, role).Body.String())
			}
		}
	}
	for name, id := range w.ids {
		if !strings.Contains(seen.String(), id) {
			t.Errorf("no route shows the %s (%s) to its owner or an administrator", name, id)
		}
	}
	for _, text := range []string{"amara-tool", "amara-args", "amara-result", "amara-approval", "amara-body", "amara-memory", "amara-instructions", "amara-linked"} {
		if !strings.Contains(seen.String(), text) {
			t.Errorf("no route shows %q to its owner or an administrator", text)
		}
	}
	for _, secret := range []string{"amara-shared-token", "amara-own-token", "amara-linked-token", "amara-child-token", "amara-git-token"} {
		if strings.Contains(seen.String(), secret) {
			t.Errorf("a stored credential is shown: %s", secret)
		}
	}
}

// The walk above puts a colleague's IDs in the address. Requests that name a
// record in their body are listed here: each is refused for Amara's record and
// answered otherwise for the caller's own.
func TestMembersCannotNameAColleaguesRecordInABody(t *testing.T) {
	w := newRouteWorld(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	folder, err := w.store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "bola-personal", CreatedBy: "usr_bola", OwnerSubject: "usr_bola"})
	must(err)
	team, err := w.store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "bola-team", CreatedBy: "usr_owner", ManagerGrants: []ConnectionNamespaceManagerGrant{{Subject: "usr_bola"}}})
	must(err)
	oauth := func(name, folderID, owner string) Account {
		t.Helper()
		must(w.store.Create(ctx, Account{
			Name: name, Label: name, URL: "https://gmailmcp.googleapis.com/mcp/v1", AuthMode: "oauth", Scope: "https://www.googleapis.com/auth/gmail.readonly",
			ClientID: name + "-client", ClientSecret: name + "-secret", ConnectionNamespaceID: folderID, ConnectionScope: ConnectionScopePersonal, OwnerSubject: owner,
		}))
		account, _ := w.store.Account(name)
		return account
	}
	oauth("bola_app", folder.ID, "usr_bola")
	oauth("amara_app", w.ids["personal"], "usr_amara")
	agent := w.signedInAgent(t, "bola-agent", "usr_bola")
	w.store.LogCall(CallRecord{Account: "bola_app", CallerSubject: "usr_bola", Tool: "bola-tool"})

	theirs := map[string]string{"folder": w.ids["personal"], "shared folder": w.ids["folder"], "connection": w.ids["connection"], "app": "amara_app", "subject": "usr_amara", "call": "1"}
	mine := map[string]string{"folder": folder.ID, "shared folder": team.ID, "connection": "bola_app", "app": "bola_app", "subject": "usr_bola", "call": "2"}
	newConnection := `{"name":"taken","url":"https://gmailmcp.googleapis.com/mcp/v1",`
	// asksProvider: with the caller's own record the Engine goes on to call the
	// provider, which a test must not do.
	const asksProvider = " asks the provider"
	for _, request := range []struct{ method, path, field, body string }{
		{"POST", "/api/servers", "folder", newConnection + `"connectionNamespaceId":"%s"}`},
		{"POST", "/api/servers", "shared folder", newConnection + `"connectionNamespaceId":"%s","connectionScope":"shared"}`},
		{"POST", "/api/servers", "subject", newConnection + `"ownerSubject":"%s"}`},
		{"POST", "/api/servers", "app", newConnection + `"oauthScope":"https://www.googleapis.com/auth/gmail.readonly","oauthClientSourceAccountId":"%s"}`},
		{"POST", "/api/oauth/bundle-connect", "app" + asksProvider, `{"accountIds":["%s"]}`},
		{"POST", "/api/oauth/bundle-connect", "app" + asksProvider, `{"accountIds":["bola_app"],"clientSourceAccountId":"%s"}`},
		{"PATCH", "/api/servers/bola_app", "folder", `{"connectionNamespaceId":"%s"}`},
		{"PATCH", "/api/servers/bola_app", "subject", `{"ownerSubject":"%s"}`},
		{"POST", "/api/servers/bola_app/connect", "app" + asksProvider, `{"clientSourceAccountId":"%s","scope":"https://www.googleapis.com/auth/gmail.readonly"}`},
		{"POST", "/api/connection-grants", "connection", `{"name":"taken","connectionId":"%s","recipientKind":"subject","recipientRef":"usr_bola","recipientSubjects":["usr_bola"],"tools":["read"]}`},
		{"POST", "/api/mcp-clients", "subject", `{"name":"taken","subject":"%s"}`},
		{"POST", "/api/mcp-clients", "folder", `{"name":"taken","connectionNamespaceIds":["%s"]}`},
		{"POST", "/api/mcp-clients", "shared folder", `{"name":"taken","connectionNamespaceIds":["%s"]}`},
		{"POST", "/api/mcp-clients", "connection", `{"name":"taken","connectionIds":["%s"]}`},
		{"PUT", "/api/mcp-clients/" + agent.ID + "/namespaces", "folder", `{"revision":2,"connectionNamespaceIds":["%s"]}`},
		{"PUT", "/api/mcp-clients/" + agent.ID + "/namespaces", "connection", `{"revision":2,"connectionNamespaceIds":[],"connectionIds":["%s"]}`},
		{"POST", "/control/v1/work-inspection", "call", `{"kind":"call","id":"%s"}`},
	} {
		send := func(value string) *httptest.ResponseRecorder {
			call := routeCall{method: request.method, path: request.path, body: strings.Replace(request.body, "%s", value, 1)}
			return w.as(t, call, "usr_bola", "operator")
		}
		field, stop := strings.CutSuffix(request.field, asksProvider)
		request.field = field
		before := w.records(t)
		response := send(theirs[request.field])
		if !refused(response.Code) {
			t.Errorf("%s %s accepts a colleague's %s: %d %s", request.method, request.path, request.field, response.Code, response.Body)
		}
		if w.records(t) != before {
			t.Errorf("%s %s with a colleague's %s changes the stored records", request.method, request.path, request.field)
		}
		if stop {
			continue
		}
		own := send(mine[request.field])
		if refused(own.Code) {
			t.Errorf("%s %s refuses the caller's own %s too, so this proves nothing: %d %s", request.method, request.path, request.field, own.Code, own.Body)
		}
	}
}

// Signing every outside app out, or reading the workspace's usage, is for
// Platform to ask after it has checked who wants it. The Engine must not take
// a member's own assertion for it, an owner's included.
func TestServiceRoutesRefuseEveryMember(t *testing.T) {
	w := newRouteWorld(t)
	found := map[string]bool{}
	for _, call := range w.calls(t) {
		if !slices.Contains(serviceRoutes, call.pattern) {
			continue
		}
		found[call.pattern] = true
		for _, role := range []string{"owner", "admin", "operator", "viewer"} {
			if response := w.as(t, call, "usr_member", role); response.Code != http.StatusForbidden {
				t.Errorf("%s %s answers the %s: %d %s", call.method, call.pattern, role, response.Code, response.Body)
			}
		}
	}
	if len(found) != len(serviceRoutes) {
		t.Fatalf("found %d of %d service routes", len(found), len(serviceRoutes))
	}
	if w.called != 0 {
		t.Fatalf("a member's call was carried out %d times", w.called)
	}
	for _, call := range []routeCall{
		{method: http.MethodPost, path: "/api/oauth/revoke-all", body: "{}"},
		{method: http.MethodGet, path: "/api/oauth/apps"},
		{method: http.MethodPost, path: "/api/oauth/apps/disconnect", body: `{"id":"app"}`},
		{method: http.MethodGet, path: "/api/usage"},
		{method: http.MethodGet, path: "/api/activation"},
	} {
		if response := w.as(t, call, platformServiceActorID, "service"); response.Code >= 300 {
			t.Errorf("%s %s refuses Platform: %d %s", call.method, call.path, response.Code, response.Body)
		}
	}
	if w.called != 3 {
		t.Errorf("Platform's three app calls were carried out %d times", w.called)
	}
}

// An agent's own MCP address offers Library tools. Every tool is called there
// with another person's records in every argument that takes an ID.
func TestEveryAgentToolKeepsOtherPeoplesRecordsApart(t *testing.T) {
	w := newRouteWorld(t)
	amara, found := w.store.MCPClient(t.Context(), w.ids["agent"])
	if !found {
		t.Fatal("no agent")
	}
	second, found := w.store.MCPClient(t.Context(), w.ids["second"])
	if !found {
		t.Fatal("no second agent")
	}
	bola := w.signedInAgent(t, "bola-agent", "usr_bola")
	for _, agent := range []MCPClient{amara, bola} { // both may write skills, so a refusal is about the record
		if _, err := w.store.GrantMCPClientSkillAuthoringLease(t.Context(), agent.ID, MCPClientPrecondition{ID: agent.ID, Revision: agent.Revision}, "usr_owner"); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.api.gw.RefreshMCPClients(t.Context()); err != nil {
		t.Fatal(err)
	}
	arguments := map[string]string{
		"artifactId": w.ids["artifact"], "artifactVersionId": w.ids["version"], "expectedArtifactVersionId": w.ids["version"], "expectedDigest": w.ids["digest"],
		"sourceArtifactId": w.ids["artifact"], "sourceArtifactVersionId": w.ids["version"], "sourceArtifactDigest": w.ids["digest"], "sourceDigest": w.ids["digest"], "sourceRunId": w.ids["run"],
		"memoryId": w.ids["memory"], "memoryVersionId": w.ids["memoryVersion"], "skillId": w.ids["skill"], "versionId": w.ids["skillVersion"], "bindingId": w.ids["binding"],
		"mimeType": "image/png", "dataBase64": testArtifactPNGPayload(t, color.RGBA{R: 1, A: 255}), "expectedVersionId": w.ids["skillVersion"], "expectedVersionDigest": w.ids["skillDigest"],
		"requestId": "request_0123456789", "executionId": "execution_0123456789", "title": "taken", "name": "taken", "body": "taken", "content": "taken", "format": "markdown", "kind": "fact", "path": "SKILL.md",
	}
	// callAll gives every tool of one agent these arguments.
	callAll := func(agent MCPClient, check func(tool, sent, answer string)) {
		t.Helper()
		endpoint := clientLibraryServer(t, w.api.gw, agent.Slug)
		tools := endpoint.ListTools()
		for _, name := range mcpClientLibraryToolNames {
			if tools[name] == nil {
				t.Fatalf("the agent's address does not offer %s", name)
			}
		}
		for name, tool := range tools {
			raw, err := json.Marshal(tool.Tool)
			if err != nil {
				t.Fatal(err)
			}
			var schema struct {
				InputSchema struct {
					Properties map[string]any `json:"properties"`
				} `json:"inputSchema"`
			}
			if err := json.Unmarshal(raw, &schema); err != nil {
				t.Fatal(err)
			}
			input, sent := map[string]any{}, ""
			for property := range schema.InputSchema.Properties {
				if value, known := arguments[property]; known {
					input[property] = value
					sent += "/" + value
				} else if strings.HasSuffix(property, "Id") && !slices.Contains([]string{"blobId", "grantId", "threadId"}, property) {
					t.Errorf("%s takes %s: give it one of Amara's records in this test", name, property)
				}
			}
			if name == "library_skill_create" || name == "library_skill_upload_blob" {
				continue // they make the agent's own skill and name no record
			}
			if name != "library_collaboration" {
				check(name, sent, callLibraryTool(t, endpoint, name, input))
				continue
			}
			input["versionId"] = w.ids["version"]
			for _, operation := range []string{"read", "comment", "reply", "resolve", "edit"} {
				input["operation"] = operation
				check(name+" "+operation, sent+"/"+w.ids["version"], callLibraryTool(t, endpoint, name, input))
			}
		}
	}

	before := w.libraryRecords(t)
	callAll(bola, func(tool, sent, answer string) {
		if shown := w.shown(routeCall{path: sent}, answer); shown != "" {
			t.Errorf("%s shows another person's agent %s: %s", tool, shown, answer)
		}
	})
	if w.libraryRecords(t) != before {
		t.Error("another person's agent wrote something that names Amara's records")
	}

	// The same calls work for the agent whose records they are.
	worked := map[string]bool{}
	for _, agent := range []MCPClient{amara, second} {
		callAll(agent, func(tool, _, answer string) {
			worked[tool] = worked[tool] || !strings.Contains(answer, `"isError":true`)
		})
	}
	for _, tool := range []string{
		"library_artifact_read", "library_artifact_list", "library_artifact_create", "library_artifact_version_create",
		"library_memory_read", "library_memory_recall", "library_memory_propose", "library_skill_list", "library_skill_read", "library_skill_file_read",
		"library_artifact_image_create", "library_collaboration_list", "library_collaboration read", "library_collaboration comment", "library_skill_authoring_list",
	} {
		if !worked[tool] {
			t.Errorf("%s refuses the owner's agent too, so its refusal above proves nothing", tool)
		}
	}
}

// libraryRecords is the stored file without the log of refused skill writes.
func (w *routeWorld) libraryRecords(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(w.path)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	delete(stored, "library_mcp_client_skill_authoring_audit_events")
	raw, err = json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

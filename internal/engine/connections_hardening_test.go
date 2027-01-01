package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func seedActiveConnectionRetry(t *testing.T, store *FileStore, gw *Gateway, id string, acct Account, connector, endpointKind, endpointGen, tool, actor string) PendingCall {
	t.Helper()
	ctx := context.Background()
	past := time.Now().UTC().Add(-time.Minute)
	exp := past.Add(10 * time.Second)
	p := PendingCall{
		ID:                    id,
		TS:                    past,
		ExpiresAt:             &exp,
		Connector:             connector,
		Account:               acct.Name,
		Tool:                  tool,
		CallerSubject:         "usr_owner",
		AccountIncarnationID:  acct.IncarnationID,
		AccountRevision:       acct.Revision,
		ConnectionNamespaceID: acct.ConnectionNamespaceID,
		EndpointKind:          endpointKind,
		EndpointGeneration:    endpointGen,
	}
	if err := store.LogPending(ctx, p); err != nil {
		t.Fatalf("LogPending(%s): %v", id, err)
	}
	if _, err := store.ExpirePending(ctx, id, exp); err != nil {
		t.Fatalf("ExpirePending(%s): %v", id, err)
	}
	if _, _, err := store.ApproveRetry(ctx, id, actor, time.Now().UTC()); err != nil {
		t.Fatalf("ApproveRetry(%s): %v", id, err)
	}
	got, found, err := store.ApprovalCall(ctx, id)
	if err != nil || !found || !got.Retry.active(time.Now().UTC()) {
		t.Fatalf("seeded retry %s not active: found=%v err=%v retry=%+v", id, found, err, got.Retry)
	}
	_ = gw
	return got
}

func TestOfflineReadOnlyPatchReprojectsCachedTools(t *testing.T) {
	gw, store, mux, token, _ := newConnectionLifecycleConsoleFixture(t)
	ctx := context.Background()

	// Confirm both read and write tools are initially registered.
	initialTools := gw.mcp.ListTools()
	if _, ok := initialTools["linear__get_issue"]; !ok {
		t.Fatalf("expected linear__get_issue before readOnly PATCH, got %v", initialTools)
	}
	if _, ok := initialTools["linear__save_issue"]; !ok {
		t.Fatalf("expected linear__save_issue before readOnly PATCH, got %v", initialTools)
	}

	// Simulate an unreachable upstream so ReplaceAccount fails.
	gw.listTools = func(context.Context, Account) ([]mcp.Tool, error) {
		return nil, errors.New("upstream unreachable secret=abc")
	}
	acct, _ := store.Account("linear")
	rec := doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear",
		fmt.Sprintf(`{"readOnly":true,"revision":%d}`, acct.Revision))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("offline readOnly PATCH = %d: %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("X-Synaxis-Policy-Saved") != "true" {
		t.Fatalf("X-Synaxis-Policy-Saved = %q, want true", rec.Header().Get("X-Synaxis-Policy-Saved"))
	}
	if !strings.Contains(rec.Body.String(), toolPolicySavedNotLive) {
		t.Fatalf("body = %q, want saved-not-live message", rec.Body.String())
	}

	// Even though ReplaceAccount failed, cached tools must be reprojected immediately.
	afterTools := gw.mcp.ListTools()
	if _, ok := afterTools["linear__save_issue"]; ok {
		t.Fatalf("write tool linear__save_issue remained exposed after offline readOnly PATCH")
	}
	if _, ok := afterTools["linear__get_issue"]; !ok {
		t.Fatalf("read tool linear__get_issue should remain registered after offline readOnly PATCH")
	}
	after, _ := store.Account("linear")
	if !after.ReadOnly {
		t.Fatalf("account ReadOnly = false after PATCH")
	}
	_ = ctx
}

func TestMemberCredentialsToggleAndNamespaceMoveWithdrawRetries(t *testing.T) {
	gw, store, mux, token, _ := newConnectionLifecycleConsoleFixture(t)
	ctx := context.Background()

	// Toggle memberCredentials false -> true withdraws active retries.
	acct, _ := store.Account("linear")
	r1 := seedActiveConnectionRetry(t, store, gw, "ap_retry_mc_on", acct, "work", "connector", "gen-1", "save_issue", "usr_owner")
	rec := doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear",
		fmt.Sprintf(`{"memberCredentials":true,"revision":%d}`, acct.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("memberCredentials=true PATCH = %d: %s", rec.Code, rec.Body)
	}
	got1, found, err := store.ApprovalCall(ctx, r1.ID)
	if err != nil || !found || got1.Retry.active(time.Now().UTC()) {
		t.Fatalf("retry survived memberCredentials false->true: found=%v err=%v retry=%+v", found, err, got1.Retry)
	}

	// Toggle memberCredentials true -> false withdraws active retries.
	acct, _ = store.Account("linear")
	r2 := seedActiveConnectionRetry(t, store, gw, "ap_retry_mc_off", acct, "work", "connector", "gen-1", "save_issue", "usr_owner")
	rec = doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear",
		fmt.Sprintf(`{"memberCredentials":false,"revision":%d}`, acct.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("memberCredentials=false PATCH = %d: %s", rec.Code, rec.Body)
	}
	got2, found, err := store.ApprovalCall(ctx, r2.ID)
	if err != nil || !found || got2.Retry.active(time.Now().UTC()) {
		t.Fatalf("retry survived memberCredentials true->false: found=%v err=%v retry=%+v", found, err, got2.Retry)
	}

	// MoveAccountToConnectionNamespace withdraws retries and revokes allowances.
	targetNS, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Finance"})
	if err != nil {
		t.Fatal(err)
	}
	alw := grantTestAllowanceForTool(t, gw, store, "save_issue")
	acct, _ = store.Account("linear")
	r3 := seedActiveConnectionRetry(t, store, gw, "ap_retry_move", acct, "work", "connector", "gen-1", "get_issue", "usr_owner")
	if _, err := gw.MoveAccountToConnectionNamespace(ctx, acct.Name, acct.IncarnationID, AccountConnectionAssignment{
		ConnectionNamespaceID: targetNS.ID,
		Scope:                 ConnectionScopeShared,
	}, acct.Revision); err != nil {
		t.Fatalf("MoveAccountToConnectionNamespace: %v", err)
	}
	got3, found, err := store.ApprovalCall(ctx, r3.ID)
	if err != nil || !found || got3.Retry.active(time.Now().UTC()) {
		t.Fatalf("retry survived namespace move: found=%v err=%v retry=%+v", found, err, got3.Retry)
	}
	gotAlw, found, err := store.ApprovalAllowance(ctx, alw.ID)
	if err != nil || !found || gotAlw.RevokedAt == nil {
		t.Fatalf("allowance survived namespace move: found=%v err=%v alw=%+v", found, err, gotAlw)
	}
}

func TestTokenSwitchFromOAuthCleansApprovalsAllowancesRetriesAndRejectsBadTokens(t *testing.T) {
	useLoopbackUpstreamTransport(t)
	ctx := context.Background()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	ns, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Engineering"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, Account{
		Name:                  "oauth_linear",
		Label:                 "Linear",
		Group:                 ns.Label,
		ConnectionNamespaceID: ns.ID,
		ConnectionScope:       ConnectionScopeShared,
		URL:                   "https://linear.example/mcp",
		AuthMode:              "oauth",
		MemberCredentials:     true,
	}); err != nil {
		t.Fatal(err)
	}
	gw := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	gw.SetAudit(store)
	gw.listTools = func(context.Context, Account) ([]mcp.Tool, error) {
		return []mcp.Tool{mcp.NewTool("get_issue")}, nil
	}
	connector := NewConnector(store, gw)
	if err := connector.putPending(ctx, "st_oauth_switch", &pendingConnect{
		name:          "oauth_linear",
		memberSubject: "usr_alice",
		created:       time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	const adminToken = "admin-token-oauth-switch"
	api := NewConsoleAPI(store, gw, connector, "pw", "sec", "https://engine.example", "https://app.example", "",
		WithAdminToken(adminToken), WithLocalAdminAuth(false))
	mux := http.NewServeMux()
	api.Routes(mux)

	acct, _ := store.Account("oauth_linear")
	client, err := store.CreateMCPClient(ctx, MCPClient{
		Name:                   "CLI",
		Subject:                "usr_owner",
		CreatedBy:              "usr_owner",
		ConnectionNamespaceIDs: []string{ns.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed pending approval, client allowance, and active retry.
	parked := PendingCall{
		ID:                    "ap_oauth_to_tok_pend",
		TS:                    time.Now().UTC(),
		Connector:             client.Slug,
		Account:               acct.Name,
		Tool:                  "get_issue",
		Status:                ApprovalPending,
		AccountIncarnationID:  acct.IncarnationID,
		AccountRevision:       acct.Revision,
		ConnectionNamespaceID: ns.ID,
		EndpointKind:          endpointKindClient,
		EndpointGeneration:    client.Epoch,
	}
	if err := store.LogPending(ctx, parked); err != nil {
		t.Fatal(err)
	}
	alw, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID:                    "alw_oauth_to_tok",
		Connector:             client.Slug,
		EndpointKind:          endpointKindClient,
		EndpointGeneration:    client.Epoch,
		Account:               acct.Name,
		AccountIncarnationID:  acct.IncarnationID,
		ConnectionNamespaceID: ns.ID,
		Tool:                  "get_issue",
		GrantedAt:             time.Now().UTC(),
		GrantedBy:             "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	retry := seedActiveConnectionRetry(t, store, gw, "ap_oauth_to_tok_retry", acct, client.Slug, endpointKindClient, client.Epoch, "save_issue", "usr_owner")

	// Reject blank token (preserving exact error), control/CRLF, oversized, and trailing JSON.
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"blank", `{"token":"   "}`, "token is required"},
		{"crlf", `{"token":"abc\r\ndef"}`, ""},
		{"control", `{"token":"abc\u0000def"}`, ""},
		{"oversized", fmt.Sprintf(`{"token":"%s"}`, strings.Repeat("a", maxBearerTokenBytes+1)), ""},
		{"trailing", `{"token":"good_tok"} {"extra":true}`, "invalid JSON body"},
	} {
		rec := doAdminReq(t, mux, adminToken, http.MethodPut, "/api/servers/oauth_linear/token", tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s PUT /token = %d: %s", tc.name, rec.Code, rec.Body)
		}
		if tc.want != "" && !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("%s body = %s, want %q", tc.name, rec.Body, tc.want)
		}
	}

	// Valid switch OAuth -> token cancels pending approvals, revokes client allowances, withdraws retries, cancels member connects.
	rec := doAdminReq(t, mux, adminToken, http.MethodPut, "/api/servers/oauth_linear/token",
		fmt.Sprintf(`{"token":"tok_new_valid","revision":%d}`, acct.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid PUT /token = %d: %s", rec.Code, rec.Body)
	}
	gotPending, found, _ := store.ApprovalCall(ctx, parked.ID)
	if !found || gotPending.Status != ApprovalCancelled || gotPending.DecisionNote != "connection switched to access token" {
		t.Fatalf("pending call after OAuth->token = %+v found=%v", gotPending, found)
	}
	gotAlw, found, _ := store.ApprovalAllowance(ctx, alw.ID)
	if !found || gotAlw.RevokedAt == nil {
		t.Fatalf("client allowance survived OAuth->token: %+v found=%v", gotAlw, found)
	}
	gotRetry, found, _ := store.ApprovalCall(ctx, retry.ID)
	if !found || gotRetry.Retry.active(time.Now().UTC()) {
		t.Fatalf("retry survived OAuth->token: %+v found=%v", gotRetry, found)
	}
	if _, found, err := store.TakePendingConnect(ctx, pendingConnectStateHash("st_oauth_switch")); err != nil || found {
		t.Fatalf("pending connect survived OAuth->token switch: found=%v err=%v", found, err)
	}
}

func TestServerCreateDeleteAndNamespaceValidationParity(t *testing.T) {
	_, store, mux, token, _ := newConnectionLifecycleConsoleFixture(t)
	ctx := context.Background()

	// POST /api/servers validation: blank keeps "name is required", control/bidi/>120 runes, bad token, trailing JSON.
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"blank name", `{"name":"  ","url":"https://ok.example/mcp"}`, "name is required"},
		{"control name", `{"name":"Bad\u0007Name","url":"https://ok.example/mcp"}`, controlCodeValidationFailed},
		{"bidi name", "{\"name\":\"Bad\\u202EName\",\"url\":\"https://ok.example/mcp\"}", controlCodeValidationFailed},
		{"long name", fmt.Sprintf(`{"name":"%s","url":"https://ok.example/mcp"}`, strings.Repeat("a", maxAccountDisplayNameRunes+1)), controlCodeValidationFailed},
		{"crlf token", `{"name":"Good","url":"https://ok.example/mcp","bearerToken":"bad\r\ntok"}`, controlCodeValidationFailed},
		{"oversized token", fmt.Sprintf(`{"name":"Good","url":"https://ok.example/mcp","bearerToken":"%s"}`, strings.Repeat("t", maxBearerTokenBytes+1)), controlCodeValidationFailed},
		{"trailing json", `{"name":"Good","url":"https://ok.example/mcp"} {}`, "invalid JSON body"},
	} {
		rec := doAdminReq(t, mux, token, http.MethodPost, "/api/servers", tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /servers %s = %d: %s", tc.name, rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("POST /servers %s body = %s, want %q", tc.name, rec.Body, tc.want)
		}
	}

	// Trailing JSON on connection namespace mutations.
	ns, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Ops"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/connection-namespaces", `{"label":"New"} {}`},
		{http.MethodPatch, "/api/connection-namespaces/" + ns.ID, `{"label":"Renamed"} {}`},
		{http.MethodDelete, "/api/connection-namespaces/" + ns.ID, `{"revision":1} {}`},
		{http.MethodPut, "/api/connection-namespaces/" + ns.ID + "/managers", `{"managers":[]} {}`},
		{http.MethodPut, "/api/connection-namespaces/" + ns.ID + "/managers/usr_1", `{"revision":1} {}`},
		{http.MethodDelete, "/api/connection-namespaces/" + ns.ID + "/managers/usr_1", `{"revision":1} {}`},
	} {
		rec := doAdminReq(t, mux, token, tc.method, tc.path, tc.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid JSON body") {
			t.Fatalf("%s %s trailing JSON = %d: %s", tc.method, tc.path, rec.Code, rec.Body)
		}
	}

	// Personal connection rejects MemberCredentials: true in FileStore.
	personalNS, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		Label:        "Alice Personal",
		OwnerSubject: "usr_alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, Account{
		Name:                  "alice_priv",
		Label:                 "Alice Private",
		Group:                 personalNS.Label,
		ConnectionNamespaceID: personalNS.ID,
		ConnectionScope:       ConnectionScopePersonal,
		OwnerSubject:          "usr_alice",
		URL:                   "https://priv.example/mcp",
		AuthMode:              "token",
		BearerToken:           "priv-tok",
	}); err != nil {
		t.Fatal(err)
	}
	priv, _ := store.Account("alice_priv")
	on := true
	if _, err := store.UpdateAccountPolicy(ctx, priv.Name, accountPolicyPrecondition(priv), AccountPolicyMutation{
		MemberCredentials: &on,
	}); !errors.Is(err, ErrInvalidConnectionScope) {
		t.Fatalf("FileStore UpdateAccountPolicy personal+memberCredentials = %v, want ErrInvalidConnectionScope", err)
	}

	// Combined PATCH moving shared -> personal while memberCredentials: true fails 400 with no partial mutation.
	shared, _ := store.Account("linear")
	rec := doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear",
		fmt.Sprintf(`{"memberCredentials":true,"revision":%d}`, shared.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("enable memberCredentials = %d: %s", rec.Code, rec.Body)
	}
	shared, _ = store.Account("linear")
	combined := doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear",
		fmt.Sprintf(`{"connectionScope":"personal","connectionNamespaceId":%q,"memberCredentials":false,"revision":%d}`, personalNS.ID, shared.Revision))
	if combined.Code != http.StatusBadRequest {
		t.Fatalf("combined personal+memberCredentials PATCH = %d: %s", combined.Code, combined.Body)
	}
	afterCombined, _ := store.Account("linear")
	if afterCombined.ConnectionScope != ConnectionScopeShared || !afterCombined.MemberCredentials || afterCombined.Revision != shared.Revision {
		t.Fatalf("combined rejected PATCH partially mutated account: before=%+v after=%+v", shared, afterCombined)
	}

	// DELETE /api/servers/{id} rejects trailing JSON and emits X-Synaxis-Connection-Scope.
	badDel := doAdminReq(t, mux, token, http.MethodDelete, "/api/servers/linear",
		fmt.Sprintf(`{"revision":%d} {}`, afterCombined.Revision))
	if badDel.Code != http.StatusBadRequest {
		t.Fatalf("DELETE trailing JSON = %d: %s", badDel.Code, badDel.Body)
	}
	delShared := doAdminReq(t, mux, token, http.MethodDelete, "/api/servers/linear",
		fmt.Sprintf(`{"revision":%d}`, afterCombined.Revision))
	if delShared.Code != http.StatusNoContent || delShared.Header().Get("X-Synaxis-Connection-Scope") != string(ConnectionScopeShared) {
		t.Fatalf("DELETE shared = %d scope=%q body=%s", delShared.Code, delShared.Header().Get("X-Synaxis-Connection-Scope"), delShared.Body)
	}
	priv, _ = store.Account("alice_priv")
	delPersonal := doAdminReq(t, mux, token, http.MethodDelete, "/api/servers/alice_priv",
		fmt.Sprintf(`{"revision":%d}`, priv.Revision))
	if delPersonal.Code != http.StatusNoContent || delPersonal.Header().Get("X-Synaxis-Connection-Scope") != string(ConnectionScopePersonal) {
		t.Fatalf("DELETE personal = %d scope=%q body=%s", delPersonal.Code, delPersonal.Header().Get("X-Synaxis-Connection-Scope"), delPersonal.Body)
	}
}

func TestMemberCredentialTokenValidationAndCancelsPendingConnects(t *testing.T) {
	ctx := context.Background()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	private, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		Label: "Private", CreatedBy: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier, key, now := newActorVerifier(t)
	gateway := NewGateway(store, nil)
	gateway.SetAudit(store)
	connector := NewConnector(store, gateway)
	api := NewConsoleAPI(
		store, gateway, connector,
		"local-password", "local-secret", "https://engine.example", "https://app.example", "",
		WithAdminToken("machine-token"),
		WithLocalAdminAuth(false),
		WithPlatformActorVerifier(verifier),
	)
	customMux := http.NewServeMux()
	api.Routes(customMux)

	if err := store.Create(ctx, Account{
		Name:                  "team_tok",
		Label:                 "Linear",
		ConnectionNamespaceID: private.ID,
		ConnectionScope:       ConnectionScopeShared,
		URL:                   "https://linear.example/mcp",
		AuthMode:              "token",
		BearerToken:           "owner-token",
		MemberCredentials:     true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateMCPClient(ctx, MCPClient{
		Name:                   "Alice CLI",
		Subject:                "usr_alice",
		CreatedBy:              "usr_owner",
		ConnectionNamespaceIDs: []string{private.ID},
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"blank", `{"token":"   "}`, "token is required"},
		{"crlf", `{"token":"abc\r\ndef"}`, controlCodeValidationFailed},
		{"control", `{"token":"abc\u0007def"}`, controlCodeValidationFailed},
		{"oversized", fmt.Sprintf(`{"token":"%s"}`, strings.Repeat("k", maxBearerTokenBytes+1)), controlCodeValidationFailed},
		{"trailing", `{"token":"valid_tok"} {}`, "invalid JSON body"},
	} {
		rec := hostedNamespaceRequest(t, customMux, key, now, "usr_alice", "operator", http.MethodPut, "/api/member-credentials/team_tok/token", tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("member token %s = %d: %s", tc.name, rec.Code, rec.Body)
		}
		var payload map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &payload)
		if tc.want == controlCodeValidationFailed && payload["code"] != controlCodeValidationFailed {
			t.Fatalf("member token %s code=%q body=%s, want %q", tc.name, payload["code"], rec.Body, tc.want)
		} else if tc.want != controlCodeValidationFailed && !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("member token %s body=%s, want %q", tc.name, rec.Body, tc.want)
		}
	}

	if err := connector.putPending(ctx, "st_alice_pend", &pendingConnect{
		name:          "team_tok",
		memberSubject: "usr_alice",
		created:       time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := connector.putPending(ctx, "st_bob_pend", &pendingConnect{
		name:          "team_tok",
		memberSubject: "usr_bob",
		created:       time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	rec := hostedNamespaceRequest(t, customMux, key, now, "usr_alice", "operator", http.MethodPut, "/api/member-credentials/team_tok/token", `{"token":"alice_valid_tok","expectedRevision":1}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid member token = %d: %s", rec.Code, rec.Body)
	}
	if _, found, err := store.TakePendingConnect(ctx, pendingConnectStateHash("st_alice_pend")); err != nil || found {
		t.Fatalf("alice pending connect survived member token save: found=%v err=%v", found, err)
	}
	if _, found, err := store.TakePendingConnect(ctx, pendingConnectStateHash("st_bob_pend")); err != nil || !found {
		t.Fatalf("bob pending connect was removed by alice token save: found=%v err=%v", found, err)
	}
}

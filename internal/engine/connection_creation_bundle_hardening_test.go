package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"

	"narthex/backend/internal/upstreamoauth"
)

func TestCreateAccountAtomicReadOnlyAndInitialVerificationHeaders(t *testing.T) {
	tools := map[string][]string{}
	mux, token, gateway := newConnectorConsole(t, tools)
	baseList := gateway.listTools
	gateway.listTools = func(ctx context.Context, a Account) ([]mcp.Tool, error) {
		if a.Name == "github_ro" {
			return []mcp.Tool{
				mcp.NewTool("list_issues", mcp.WithReadOnlyHintAnnotation(true)),
				mcp.NewTool("delete_repository", mcp.WithDestructiveHintAnnotation(true)),
			}, nil
		}
		return baseList(ctx, a)
	}
	rec, got := doJSON(t, mux, token, http.MethodPost, "/api/servers", `{
		"name":"GitHub RO",
		"toolPrefix":"github_ro",
		"url":"https://api.githubcopilot.com/mcp/",
		"bearerToken":"ghp_secret_atomic_token",
		"readOnly":true
	}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST readOnly token account = %d, body %s; want 201", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "ghp_secret_atomic_token") {
		t.Fatalf("create response leaked bearer token: %s", rec.Body.String())
	}
	if got["readOnly"] != true {
		t.Fatalf("readOnly = %v, want true", got["readOnly"])
	}
	if gotHeader := rec.Header().Get(headerConnectionScope); gotHeader != string(ConnectionScopeShared) {
		t.Fatalf("%s = %q, want %q", headerConnectionScope, gotHeader, ConnectionScopeShared)
	}
	if gotRev := rec.Header().Get(headerConnectionRevision); gotRev == "" {
		t.Fatalf("missing %s header", headerConnectionRevision)
	}
	if rec.Header().Get(headerTokenUnverified) != "" {
		t.Fatalf("unexpected %s header on verified create", headerTokenUnverified)
	}
	ver, _ := got["initialVerification"].(map[string]any)
	if ver["verified"] != true || ver["toolCount"] != float64(1) {
		t.Fatalf("initialVerification = %v, want verified=true toolCount=1", ver)
	}

	account, ok := gateway.store.Account("github_ro")
	if !ok || !account.ReadOnly {
		t.Fatalf("persisted account readOnly = %+v (found=%t), want true", account, ok)
	}
	gateway.mu.Lock()
	cached := append([]cachedTool(nil), gateway.cached["github_ro"]...)
	gateway.mu.Unlock()
	if len(cached) != 1 || cached[0].tool.Name != "github_ro__list_issues" {
		t.Fatalf("read-only create exposed unexpected tools: %+v", cached)
	}
}

func TestCreateAccountTokenVerificationFailureReturnsSanitized201(t *testing.T) {
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	gw := newConnectorTestGateway(t, nil)
	gw.store = store
	gw.listTools = func(_ context.Context, _ Account) ([]mcp.Tool, error) {
		return nil, &toolListingError{
			status: healthStatusAuthExpired,
			err:    errors.New("upstream rejected token ghp_never_leak_me raw-body"),
		}
	}
	conn := NewConnector(store, gw)
	api := NewConsoleAPI(store, gw, conn, "pw", "test-secret", "https://engine.example", "https://synaxis.tools", "https://synaxis.tools", WithAdminToken("machine-token"))
	mux := http.NewServeMux()
	api.Routes(mux)

	rec, got := doJSON(t, mux, "machine-token", http.MethodPost, "/api/servers", `{
		"name":"GitHub Broken",
		"toolPrefix":"github_broken",
		"url":"https://api.githubcopilot.com/mcp/",
		"bearerToken":"ghp_never_leak_me",
		"readOnly":true
	}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST unverified token account = %d, body %s; want 201", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "ghp_never_leak_me") || strings.Contains(rec.Body.String(), "raw-body") {
		t.Fatalf("unverified create leaked sensitive upstream detail: %s", rec.Body.String())
	}
	if gotHeader := rec.Header().Get(headerTokenUnverified); gotHeader != "true" {
		t.Fatalf("%s = %q, want true", headerTokenUnverified, gotHeader)
	}
	if rec.Header().Get(headerConnectionScope) != string(ConnectionScopeShared) || rec.Header().Get(headerConnectionRevision) == "" {
		t.Fatalf("missing scope/revision headers: %v", rec.Header())
	}
	ver, _ := got["initialVerification"].(map[string]any)
	if ver["verified"] != false || ver["code"] != healthStatusAuthExpired || ver["recovery"] != healthRecoveryReauthorize || ver["error"] == "" {
		t.Fatalf("initialVerification = %v, want sanitized auth_expired recovery", ver)
	}
	if _, ok := store.Account("github_broken"); !ok {
		t.Fatal("account was not persisted when initial verification failed")
	}
}

func TestBundleConnectScopeIsolationManagedValidationAndRevisionsCAS(t *testing.T) {
	managedJSON := `{"google-workspace":{"clientId":"managed-bundle-cid","clientSecret":"managed-bundle-secret"}}`
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	gw := newConnectorTestGateway(t, map[string][]string{
		"shared_gmail":     {"list_messages"},
		"shared_drive":     {"list_files"},
		"personal_gmail_a": {"list_messages"},
		"personal_drive_b": {"list_files"},
		"shared_slides":    {"read_slides"},
	})
	gw.store = store
	conn := NewConnector(store, gw)
	conn.discover = func(_ context.Context, upstreamURL string) (*upstreamoauth.Metadata, error) {
		return &upstreamoauth.Metadata{
			Resource:              upstreamURL,
			AuthorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
			TokenEndpoint:         "https://oauth2.googleapis.com/token",
		}, nil
	}
	managedSvc, err := NewManagedMCPOAuth(managedJSON, "https://synaxis.tools")
	if err != nil {
		t.Fatal(err)
	}
	gw.SetManagedMCPOAuth(managedSvc)
	conn.SetManagedMCPOAuth(managedSvc)

	verifier, priv, now := newActorVerifier(t)
	api := NewConsoleAPI(
		store, gw, conn, "pw", "test-secret",
		"https://engine.example", "https://synaxis.tools", "https://synaxis.tools",
		WithAdminToken("machine-token"),
		WithLocalAdminAuth(false),
		WithPlatformActorVerifier(verifier),
		WithManagedMCPOAuth(managedSvc),
	)
	mux := http.NewServeMux()
	api.Routes(mux)

	for _, tc := range []struct {
		user, role, body string
	}{
		{"usr_owner", "owner", `{"name":"Shared Gmail","toolPrefix":"shared_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"https://www.googleapis.com/auth/gmail.readonly"}`},
		{"usr_owner", "owner", `{"name":"Shared Drive","toolPrefix":"shared_drive","url":"https://drivemcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"https://www.googleapis.com/auth/drive.readonly"}`},
		{"usr_owner", "owner", `{"name":"Personal Gmail A","toolPrefix":"personal_gmail_a","connectionScope":"personal","ownerSubject":"usr_owner","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"https://www.googleapis.com/auth/gmail.readonly"}`},
		{"usr_owner", "owner", `{"name":"Personal Drive B","toolPrefix":"personal_drive_b","connectionScope":"personal","ownerSubject":"usr_other","url":"https://drivemcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"https://www.googleapis.com/auth/drive.readonly"}`},
		{"usr_owner", "owner", `{"name":"Shared Slides","toolPrefix":"shared_slides","url":"https://slidesmcp.googleapis.com/mcp/v1","oauthClientId":"byo-cid","oauthClientSecret":"byo-sec","oauthScope":"https://www.googleapis.com/auth/presentations.readonly"}`},
	} {
		res := hostedNamespaceRequest(t, mux, priv, now, tc.user, tc.role, http.MethodPost, "/api/servers", tc.body)
		if res.Code != http.StatusCreated {
			t.Fatalf("create %s failed: %d %s", tc.body, res.Code, res.Body.String())
		}
	}

	// Mixing shared + personal must return 400.
	mixedScope := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["shared_gmail","personal_gmail_a"],"managed":true}`)
	if mixedScope.Code != http.StatusBadRequest || !strings.Contains(mixedScope.Body.String(), ErrBundleScopeMismatch.Error()) {
		t.Fatalf("mixed scope bundle = %d %s, want 400 ErrBundleScopeMismatch", mixedScope.Code, mixedScope.Body.String())
	}

	// Mixing different personal owners must return 400.
	mixedOwners := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["personal_gmail_a","personal_drive_b"],"managed":true}`)
	if mixedOwners.Code != http.StatusBadRequest || !strings.Contains(mixedOwners.Body.String(), ErrBundleScopeMismatch.Error()) {
		t.Fatalf("mixed owner bundle = %d %s, want 400 ErrBundleScopeMismatch", mixedOwners.Code, mixedOwners.Body.String())
	}

	// Direct StartBundleConnect rejects mixed scope with ErrBundleScopeMismatch.
	if _, err := conn.StartBundleConnect(t.Context(), "usr_owner", []BundleTarget{
		{Name: "shared_gmail", URL: "https://gmailmcp.googleapis.com/mcp/v1", Scope: "https://www.googleapis.com/auth/gmail.readonly"},
		{Name: "personal_gmail_a", URL: "https://gmailmcp.googleapis.com/mcp/v1", Scope: "https://www.googleapis.com/auth/gmail.readonly"},
	}, "", true, nil); !errors.Is(err, ErrBundleScopeMismatch) {
		t.Fatalf("StartBundleConnect mixed scope err = %v, want ErrBundleScopeMismatch", err)
	}

	// Non-allowlisted Google host under managed bundle returns 400 (not 502).
	badManaged := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["shared_gmail","shared_slides"],"managed":true}`)
	if badManaged.Code != http.StatusBadRequest {
		t.Fatalf("unallowlisted managed bundle = %d %s, want 400", badManaged.Code, badManaged.Body.String())
	}

	// Empty managed scope rejected.
	if err := validateManagedMCPScope("https://gmailmcp.googleapis.com/mcp/v1", "   "); !errors.Is(err, errManagedMCPScope) {
		t.Fatalf("validateManagedMCPScope empty = %v, want errManagedMCPScope", err)
	}

	// Extra revision key rejected with 400.
	extraRev := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["shared_gmail","shared_drive"],"managed":true,"revisions":{"shared_gmail":1,"other":1}}`)
	if extraRev.Code != http.StatusBadRequest {
		t.Fatalf("extra revision key = %d %s, want 400", extraRev.Code, extraRev.Body.String())
	}

	// Non-positive revision rejected with 400.
	zeroRev := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["shared_gmail","shared_drive"],"managed":true,"revisions":{"shared_gmail":0}}`)
	if zeroRev.Code != http.StatusBadRequest {
		t.Fatalf("zero revision = %d %s, want 400", zeroRev.Code, zeroRev.Body.String())
	}

	// Mismatched revision rejected with 409.
	gmailAcct, _ := store.Account("shared_gmail")
	driveAcct, _ := store.Account("shared_drive")
	mismatchRev := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["shared_gmail","shared_drive"],"managed":true,"revisions":{"shared_gmail":99,"shared_drive":`+jsonInt64(driveAcct.Revision)+`}}`)
	if mismatchRev.Code != http.StatusConflict {
		t.Fatalf("mismatched revision = %d %s, want 409", mismatchRev.Code, mismatchRev.Body.String())
	}

	// Matching revisions succeed.
	okRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["shared_gmail","shared_drive"],"managed":true,"revisions":{"shared_gmail":`+jsonInt64(gmailAcct.Revision)+`,"shared_drive":`+jsonInt64(driveAcct.Revision)+`}}`)
	if okRes.Code != http.StatusOK {
		t.Fatalf("matching revisions bundle = %d %s, want 200", okRes.Code, okRes.Body.String())
	}
}

func jsonInt64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

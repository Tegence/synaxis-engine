package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"narthex/backend/internal/upstreamoauth"
)

func TestNewManagedMCPOAuthValidation(t *testing.T) {
	empty, err := NewManagedMCPOAuth("", "")
	if err != nil {
		t.Fatalf("empty config returned error: %v", err)
	}
	if ids := empty.ProviderIDs(); len(ids) != 0 {
		t.Fatalf("empty ProviderIDs() = %v, want empty", ids)
	}
	if got := empty.RedirectURI(); got != "" {
		t.Fatalf("empty RedirectURI() = %q, want empty", got)
	}

	validJSON := `{"google-workspace":{"clientId":"managed-client-id","clientSecret":"managed-client-secret"}}`
	svc, err := NewManagedMCPOAuth(validJSON, "https://synaxis.tools/")
	if err != nil {
		t.Fatalf("valid config failed: %v", err)
	}
	if got := svc.RedirectURI(); got != "https://synaxis.tools/oauth/mcp/callback" {
		t.Fatalf("RedirectURI() = %q", got)
	}
	if ids := svc.ProviderIDs(); len(ids) != 1 || ids[0] != ManagedMCPProviderGoogleWorkspace {
		t.Fatalf("ProviderIDs() = %v, want [google-workspace]", ids)
	}
	if _, err := NewManagedMCPOAuth(validJSON, "http://localhost:3000"); err != nil {
		t.Fatalf("localhost http should be allowed: %v", err)
	}

	badCases := []struct {
		name       string
		raw        string
		consoleURL string
	}{
		{"invalid_json", `{`, "https://synaxis.tools"},
		{"trailing_json", validJSON + `{}`, "https://synaxis.tools"},
		{"unknown_provider", `{"slack":{"clientId":"a","clientSecret":"b"}}`, "https://synaxis.tools"},
		{"unknown_field", `{"google-workspace":{"clientId":"a","clientSecret":"b","extra":"x"}}`, "https://synaxis.tools"},
		{"empty_client_id", `{"google-workspace":{"clientId":" ","clientSecret":"b"}}`, "https://synaxis.tools"},
		{"empty_secret", `{"google-workspace":{"clientId":"a","clientSecret":""}}`, "https://synaxis.tools"},
		{"non_localhost_http", validJSON, "http://synaxis.tools"},
		{"userinfo_url", validJSON, "https://user@synaxis.tools"},
		{"empty_console_url", validJSON, ""},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewManagedMCPOAuth(tc.raw, tc.consoleURL); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			} else if strings.Contains(err.Error(), "managed-client-secret") {
				t.Fatalf("error leaked secret material: %v", err)
			}
		})
	}
}

func newHostedManagedOAuthTestHarness(t *testing.T, managedJSON string) (*http.ServeMux, *FileStore, *Gateway, *Connector, ed25519.PrivateKey, time.Time) {
	t.Helper()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("LoadFileStore: %v", err)
	}
	gw := newConnectorTestGateway(t, map[string][]string{
		"team_gmail": {"search_threads", "send_message"},
		"team_drive": {"list_files"},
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
		t.Fatalf("NewManagedMCPOAuth: %v", err)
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
	return mux, store, gw, conn, priv, now
}

func TestManagedMCPOAuthEndToEndConnectCompleteRefreshAndSecurity(t *testing.T) {
	managedJSON := `{"google-workspace":{"clientId":"managed-google-cid","clientSecret":"managed-google-secret"}}`
	mux, store, gw, conn, priv, now := newHostedManagedOAuthTestHarness(t, managedJSON)

	// 1. Gateway metadata reports managedOAuthProviders.
	gwRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodGet, "/api/gateway", "")
	if gwRes.Code != http.StatusOK {
		t.Fatalf("GET /api/gateway = %d (%s)", gwRes.Code, gwRes.Body.String())
	}
	var gwBody struct {
		ManagedOAuthProviders []string `json:"managedOAuthProviders"`
	}
	if err := json.Unmarshal(gwRes.Body.Bytes(), &gwBody); err != nil {
		t.Fatal(err)
	}
	if len(gwBody.ManagedOAuthProviders) != 1 || gwBody.ManagedOAuthProviders[0] != ManagedMCPProviderGoogleWorkspace {
		t.Fatalf("ManagedOAuthProviders = %v, want [google-workspace]", gwBody.ManagedOAuthProviders)
	}

	// 2. Create managed Gmail server; verify DTO sets oauthApp.managed and omits clientId & secret.
	createRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers",
		`{"name":"Gmail · Work","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"https://www.googleapis.com/auth/gmail.readonly"}`,
	)
	if createRes.Code != http.StatusCreated {
		t.Fatalf("POST /api/servers = %d (%s)", createRes.Code, createRes.Body.String())
	}
	if body := createRes.Body.String(); strings.Contains(body, "managed-google-cid") || strings.Contains(body, "managed-google-secret") {
		t.Fatalf("DTO leaked managed client credentials: %s", body)
	}
	var dto struct {
		UUID     string `json:"uuid"`
		OAuthApp *struct {
			ClientID        string `json:"clientId"`
			Scope           string `json:"scope"`
			ClientSecretSet bool   `json:"clientSecretSet"`
			Managed         bool   `json:"managed"`
			ManagedProvider string `json:"managedProvider"`
		} `json:"oauthApp"`
	}
	if err := json.Unmarshal(createRes.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.OAuthApp == nil || !dto.OAuthApp.Managed || dto.OAuthApp.ManagedProvider != ManagedMCPProviderGoogleWorkspace || dto.OAuthApp.ClientSecretSet || dto.OAuthApp.ClientID != "" {
		t.Fatalf("unexpected oauthApp DTO: %+v", dto.OAuthApp)
	}

	// 3. Reusing a managed connection for another account must be rejected.
	reuseRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers",
		`{"name":"Drive","toolPrefix":"team_drive","url":"https://drivemcp.googleapis.com/mcp/v1","oauthClientSourceAccountId":"team_gmail","oauthScope":"https://www.googleapis.com/auth/drive.readonly"}`,
	)
	if reuseRes.Code != http.StatusBadRequest {
		t.Fatalf("reusing managed account returned %d (%s), want 400", reuseRes.Code, reuseRes.Body.String())
	}

	// 4. Start managed connect.
	connectRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect",
		`{"managed":true,"scope":"https://www.googleapis.com/auth/gmail.readonly"}`,
	)
	if connectRes.Code != http.StatusOK {
		t.Fatalf("POST /connect = %d (%s)", connectRes.Code, connectRes.Body.String())
	}
	if got := connectRes.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var startResp ConnectStartResult
	if err := json.Unmarshal(connectRes.Body.Bytes(), &startResp); err != nil {
		t.Fatal(err)
	}
	if startResp.CallbackMode != "console" || startResp.State == "" || startResp.BrowserProof == "" ||
		startResp.RedirectURI != "https://synaxis.tools/oauth/mcp/callback" {
		t.Fatalf("unexpected ConnectStartResult: %+v", startResp)
	}
	authParsed, err := url.Parse(startResp.AuthorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	q := authParsed.Query()
	if q.Get("redirect_uri") != "https://synaxis.tools/oauth/mcp/callback" ||
		q.Get("client_id") != "managed-google-cid" ||
		q.Get("access_type") != "offline" ||
		q.Get("prompt") != "consent" ||
		q.Has("include_granted_scopes") {
		t.Fatalf("authorizeUrl missing expected managed/offline params: %s", startResp.AuthorizeURL)
	}

	// 5. The public /api/oauth/callback finishes nothing; it only hands the result to the console.
	cbReq := httptest.NewRequest(http.MethodGet, "/api/oauth/callback?code=auth-code&state="+url.QueryEscape(startResp.State), nil)
	cbRec := httptest.NewRecorder()
	mux.ServeHTTP(cbRec, cbReq)
	if account, _ := store.Account("team_gmail"); cbRec.Code != http.StatusFound || account.AccessToken != "" ||
		cbRec.Header().Get("Location") != "https://synaxis.tools/oauth/mcp/callback?code=auth-code&state="+url.QueryEscape(startResp.State) {
		t.Fatalf("public callback = %d loc=%q, want a hand-off to the console", cbRec.Code, cbRec.Header().Get("Location"))
	}

	// 6. Start again and verify wrong actor and wrong browserProof are rejected, then complete cleanly.
	connectRes2 := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect", ``)
	if connectRes2.Code != http.StatusOK {
		t.Fatalf("empty-body reauth start = %d (%s)", connectRes2.Code, connectRes2.Body.String())
	}
	var start2 ConnectStartResult
	if err := json.Unmarshal(connectRes2.Body.Bytes(), &start2); err != nil {
		t.Fatal(err)
	}

	var exchangeCalls int
	conn.exchange = func(_ context.Context, _ *upstreamoauth.Metadata, code, redirectURI, clientID, clientSecret, _ string) (*upstreamoauth.Tokens, error) {
		exchangeCalls++
		if code != "code-123" || redirectURI != "https://synaxis.tools/oauth/mcp/callback" ||
			clientID != "managed-google-cid" || clientSecret != "managed-google-secret" {
			t.Fatalf("unexpected exchange args: code=%q redirect=%q cid=%q secret=%q", code, redirectURI, clientID, clientSecret)
		}
		return &upstreamoauth.Tokens{AccessToken: "access-1", RefreshToken: "refresh-1"}, nil
	}

	// Wrong actor consumes state and fails (state is single-use).
	wrongActorRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_other", "admin", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+start2.State+`","browserProof":"`+start2.BrowserProof+`","code":"code-123"}`,
	)
	if wrongActorRes.Code != http.StatusConflict || exchangeCalls != 0 {
		t.Fatalf("wrong actor = %d (%s) exchangeCalls=%d", wrongActorRes.Code, wrongActorRes.Body.String(), exchangeCalls)
	}

	// Fresh start -> complete by initiating actor succeeds.
	connectRes3 := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect", ``)
	var start3 ConnectStartResult
	if err := json.Unmarshal(connectRes3.Body.Bytes(), &start3); err != nil {
		t.Fatal(err)
	}
	completeRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+start3.State+`","browserProof":"`+start3.BrowserProof+`","code":"code-123"}`,
	)
	if completeRes.Code != http.StatusOK {
		t.Fatalf("complete = %d (%s)", completeRes.Code, completeRes.Body.String())
	}
	if exchangeCalls != 1 {
		t.Fatalf("exchangeCalls = %d, want 1", exchangeCalls)
	}
	saved, ok := store.Account("team_gmail")
	if !ok {
		t.Fatal("team_gmail disappeared")
	}
	if saved.ClientID != "managed-google-cid" || saved.ClientSecret != "" || saved.RefreshToken != "refresh-1" {
		t.Fatalf("persisted managed account wrong (ClientSecret must remain empty): %+v", saved)
	}

	// Replay is rejected with expired 409.
	replayRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+start3.State+`","browserProof":"`+start3.BrowserProof+`","code":"code-123"}`,
	)
	if replayRes.Code != http.StatusConflict {
		t.Fatalf("replay = %d (%s), want 409", replayRes.Code, replayRes.Body.String())
	}

	// 7. Denied completion returns cancelled and preserves existing refresh token.
	connectRes4 := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect", ``)
	var start4 ConnectStartResult
	if err := json.Unmarshal(connectRes4.Body.Bytes(), &start4); err != nil {
		t.Fatal(err)
	}
	cancelRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+start4.State+`","browserProof":"`+start4.BrowserProof+`","denied":true}`,
	)
	if cancelRes.Code != http.StatusOK || !strings.Contains(cancelRes.Body.String(), `"cancelled"`) {
		t.Fatalf("cancelled = %d (%s)", cancelRes.Code, cancelRes.Body.String())
	}
	if afterCancel, _ := store.Account("team_gmail"); afterCancel.RefreshToken != "refresh-1" {
		t.Fatalf("cancelled flow disturbed tokens: %+v", afterCancel)
	}

	// 8. Refresh picks up rotated secret immediately with same clientId; fails if clientId rotates away.
	rotatedSecretSvc, err := NewManagedMCPOAuth(`{"google-workspace":{"clientId":"managed-google-cid","clientSecret":"rotated-secret"}}`, "https://synaxis.tools")
	if err != nil {
		t.Fatal(err)
	}
	gw.SetManagedMCPOAuth(rotatedSecretSvc)
	gw.refreshTokens = func(_ context.Context, _ *upstreamoauth.Metadata, rt, cid, csec string) (*upstreamoauth.Tokens, error) {
		if rt != "refresh-1" || cid != "managed-google-cid" || csec != "rotated-secret" {
			t.Fatalf("unexpected refresh args: rt=%q cid=%q csec=%q", rt, cid, csec)
		}
		return &upstreamoauth.Tokens{AccessToken: "access-2", RefreshToken: "refresh-2"}, nil
	}
	if err := gw.refreshAccount(context.Background(), "team_gmail", saved.IncarnationID, ""); err != nil {
		t.Fatalf("refresh with rotated secret failed: %v", err)
	}

	rotatedIDSvc, err := NewManagedMCPOAuth(`{"google-workspace":{"clientId":"new-cid","clientSecret":"new-secret"}}`, "https://synaxis.tools")
	if err != nil {
		t.Fatal(err)
	}
	gw.SetManagedMCPOAuth(rotatedIDSvc)
	if err := gw.refreshAccount(context.Background(), "team_gmail", saved.IncarnationID, ""); err == nil {
		t.Fatal("expected refresh failure when managed clientId rotated")
	}
	// Reconnecting seamlessly migrates persisted ClientID to new-cid.
	conn.SetManagedMCPOAuth(rotatedIDSvc)
	conn.exchange = func(_ context.Context, _ *upstreamoauth.Metadata, _, _, clientID, clientSecret, _ string) (*upstreamoauth.Tokens, error) {
		if clientID != "new-cid" || clientSecret != "new-secret" {
			t.Fatalf("reconnect used stale credentials: %q / %q", clientID, clientSecret)
		}
		return &upstreamoauth.Tokens{AccessToken: "access-3", RefreshToken: "refresh-3"}, nil
	}
	reconnRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect", ``)
	if reconnRes.Code != http.StatusOK {
		t.Fatalf("reconnect start = %d (%s)", reconnRes.Code, reconnRes.Body.String())
	}
	var startReconn ConnectStartResult
	if err := json.Unmarshal(reconnRes.Body.Bytes(), &startReconn); err != nil {
		t.Fatal(err)
	}
	reconnDone := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+startReconn.State+`","browserProof":"`+startReconn.BrowserProof+`","code":"code-reconn"}`,
	)
	if reconnDone.Code != http.StatusOK {
		t.Fatalf("reconnect complete = %d (%s)", reconnDone.Code, reconnDone.Body.String())
	}
	if migrated, _ := store.Account("team_gmail"); migrated.ClientID != "new-cid" || migrated.ClientSecret != "" {
		t.Fatalf("reconnect did not migrate managed ClientID cleanly: %+v", migrated)
	}
}

func TestManagedMCPOAuthMemberCredentialsFlow(t *testing.T) {
	managedJSON := `{"google-workspace":{"clientId":"managed-cid","clientSecret":"managed-secret"}}`
	mux, store, _, conn, priv, now := newHostedManagedOAuthTestHarness(t, managedJSON)

	createRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers",
		`{"name":"Drive · Shared","toolPrefix":"team_drive","url":"https://drivemcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"https://www.googleapis.com/auth/drive.readonly"}`,
	)
	if createRes.Code != http.StatusCreated {
		t.Fatalf("POST /api/servers = %d (%s)", createRes.Code, createRes.Body.String())
	}
	var created struct {
		ConnectionNamespaceID string `json:"connectionNamespaceId"`
	}
	if err := json.Unmarshal(createRes.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateMCPClient(context.Background(), MCPClient{
		Name:                   "Member Client",
		Subject:                "usr_member",
		Kind:                   MCPClientKindInteractive,
		ConnectionNamespaceIDs: []string{created.ConnectionNamespaceID},
	}); err != nil {
		t.Fatalf("CreateMCPClient: %v", err)
	}
	// Enable memberCredentials on the account so members connect their own Google account.
	patchRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPatch, "/api/servers/team_drive",
		`{"memberCredentials":true}`,
	)
	if patchRes.Code != http.StatusOK {
		t.Fatalf("PATCH memberCredentials = %d (%s)", patchRes.Code, patchRes.Body.String())
	}

	memStartRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_member", "operator", http.MethodPost, "/api/member-credentials/team_drive/connect", "",
	)
	if memStartRes.Code != http.StatusOK {
		t.Fatalf("member connect = %d (%s)", memStartRes.Code, memStartRes.Body.String())
	}
	var start ConnectStartResult
	if err := json.Unmarshal(memStartRes.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	if start.CallbackMode != "console" || start.RedirectURI != "https://synaxis.tools/oauth/mcp/callback" {
		t.Fatalf("unexpected member start result: %+v", start)
	}

	conn.exchange = func(_ context.Context, _ *upstreamoauth.Metadata, code, redirectURI, clientID, clientSecret, _ string) (*upstreamoauth.Tokens, error) {
		if code != "mem-code" || redirectURI != "https://synaxis.tools/oauth/mcp/callback" || clientID != "managed-cid" || clientSecret != "managed-secret" {
			t.Fatalf("unexpected member exchange args")
		}
		return &upstreamoauth.Tokens{AccessToken: "mem-access", RefreshToken: "mem-refresh"}, nil
	}
	memDoneRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_member", "operator", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+start.State+`","browserProof":"`+start.BrowserProof+`","code":"mem-code"}`,
	)
	if memDoneRes.Code != http.StatusOK {
		t.Fatalf("member complete = %d (%s)", memDoneRes.Code, memDoneRes.Body.String())
	}
	cred, found, err := store.MemberCredential(context.Background(), "team_drive", "usr_member")
	if err != nil || !found || cred.AccessToken != "mem-access" || cred.RefreshToken != "mem-refresh" {
		t.Fatalf("MemberCredential = %+v found=%v err=%v", cred, found, err)
	}
}

func TestGatewayOmitsManagedOAuthWhenUnconfigured(t *testing.T) {
	mux, _, _, _, priv, now := newHostedManagedOAuthTestHarness(t, "")
	gwRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodGet, "/api/gateway", "")
	if gwRes.Code != http.StatusOK {
		t.Fatalf("GET /api/gateway = %d", gwRes.Code)
	}
	if strings.Contains(gwRes.Body.String(), "managedOAuthProviders") {
		t.Fatalf("unconfigured gateway should omit managedOAuthProviders: %s", gwRes.Body.String())
	}
}

func TestManagedMCPScopeAllowlist(t *testing.T) {
	const auth = "https://www.googleapis.com/auth/"
	for _, tc := range []struct {
		host, scope string
		ok          bool
	}{
		{"gmailmcp", auth + "gmail.readonly " + auth + "gmail.compose", true},
		{"docsmcp", auth + "documents " + auth + "drive.readonly", true},
		{"gmailmcp", auth + "gmail.readonly " + auth + "cloud-platform", false},
		{"gmailmcp", auth + "drive", false},
		{"gmailmcp", "gmail.readonly", false},
		{"chatmcp", auth + "chat.messages", false},
	} {
		err := validateManagedMCPScope("https://"+tc.host+".googleapis.com/mcp/v1", tc.scope)
		if (err == nil) != tc.ok {
			t.Errorf("%s %q: err = %v, want ok %v", tc.host, tc.scope, err, tc.ok)
		}
	}

	managedJSON := `{"google-workspace":{"clientId":"managed-google-cid","clientSecret":"managed-google-secret"}}`
	mux, store, _, conn, priv, now := newHostedManagedOAuthTestHarness(t, managedJSON)
	post := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		return hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, path, body)
	}
	server := func(scope string) string {
		return `{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"` + scope + `"}`
	}
	if res := post("/api/servers", server(auth+"cloud-platform")); res.Code != http.StatusBadRequest {
		t.Fatalf("create = %d (%s)", res.Code, res.Body.String())
	}
	if _, found := store.Account("team_gmail"); found {
		t.Fatal("rejected scope still created the account")
	}
	if res := post("/api/servers", server(auth+"gmail.readonly")); res.Code != http.StatusCreated {
		t.Fatalf("create = %d (%s)", res.Code, res.Body.String())
	}
	if res := post("/api/servers/team_gmail/connect", `{"managed":true,"scope":"`+auth+`cloud-platform"}`); res.Code != http.StatusBadRequest {
		t.Fatalf("connect = %d (%s)", res.Code, res.Body.String())
	}
	// A scope saved before the allowlist cannot start a sign-in either.
	account, _ := store.Account("team_gmail")
	account.Scope = auth + "cloud-platform"
	if _, err := conn.StartManagedMemberConnect(t.Context(), account, "usr_owner"); !errors.Is(err, errManagedMCPScope) {
		t.Fatalf("member connect err = %v", err)
	}
	if _, err := conn.StartBundleConnect(t.Context(), "usr_owner", []BundleTarget{{Name: account.Name, URL: account.URL, Scope: account.Scope}}, "", true, nil); !errors.Is(err, errManagedMCPScope) {
		t.Fatalf("bundle connect err = %v", err)
	}
}

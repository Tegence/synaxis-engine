package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"narthex/backend/internal/upstreamoauth"
)

func TestManagedGoogleWorkspaceBundleConnectAndPartialScopes(t *testing.T) {
	managedJSON := `{"google-workspace":{"clientId":"managed-bundle-cid","clientSecret":"managed-bundle-secret"}}`
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("LoadFileStore: %v", err)
	}
	gw := newConnectorTestGateway(t, map[string][]string{
		"team_gmail":  {"list_messages", "send_message"},
		"team_drive":  {"list_files"},
		"team_sheets": {"read_sheet"},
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

	for _, body := range []string{
		`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"https://www.googleapis.com/auth/gmail.readonly"}`,
		`{"name":"Google Drive","toolPrefix":"team_drive","url":"https://drivemcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"https://www.googleapis.com/auth/drive.readonly"}`,
		`{"name":"Google Sheets","toolPrefix":"team_sheets","url":"https://sheetsmcp.googleapis.com/mcp/v1","oauthManaged":true,"oauthScope":"https://www.googleapis.com/auth/spreadsheets https://www.googleapis.com/auth/drive.readonly"}`,
	} {
		res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers", body)
		if res.Code != http.StatusCreated {
			t.Fatalf("create failed: %d %s", res.Code, res.Body.String())
		}
	}

	bundleRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["team_gmail","team_drive","team_sheets"],"managed":true}`,
	)
	if bundleRes.Code != http.StatusOK {
		t.Fatalf("POST /api/oauth/bundle-connect = %d (%s)", bundleRes.Code, bundleRes.Body.String())
	}
	var start ConnectStartResult
	if err := json.Unmarshal(bundleRes.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	if start.CallbackMode != "console" || start.RedirectURI != "https://synaxis.tools/oauth/mcp/callback" {
		t.Fatalf("unexpected bundle start: %+v", start)
	}
	authURL, err := url.Parse(start.AuthorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	q := authURL.Query()
	if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" || q.Has("include_granted_scopes") {
		t.Fatalf("missing offline consent params: %s", start.AuthorizeURL)
	}
	scopes := strings.Fields(q.Get("scope"))
	wantScopes := []string{
		"https://www.googleapis.com/auth/gmail.readonly",
		"https://www.googleapis.com/auth/drive.readonly",
		"https://www.googleapis.com/auth/spreadsheets",
	}
	if !slices.Equal(scopes, wantScopes) {
		t.Fatalf("deduplicated scopes = %v, want %v", scopes, wantScopes)
	}

	// Simulate Google granting Drive & Sheets, while user unchecked Gmail on consent screen.
	conn.exchange = func(_ context.Context, _ *upstreamoauth.Metadata, code, redirectURI, clientID, clientSecret, _ string) (*upstreamoauth.Tokens, error) {
		if code != "bundle-code" || redirectURI != "https://synaxis.tools/oauth/mcp/callback" || clientID != "managed-bundle-cid" || clientSecret != "managed-bundle-secret" {
			t.Fatalf("unexpected exchange args")
		}
		return &upstreamoauth.Tokens{
			AccessToken:  "bundle-access",
			RefreshToken: "bundle-refresh",
			Scope:        "https://www.googleapis.com/auth/drive.readonly https://www.googleapis.com/auth/spreadsheets",
		}, nil
	}
	completeRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+start.State+`","browserProof":"`+start.BrowserProof+`","code":"bundle-code"}`,
	)
	if completeRes.Code != http.StatusOK {
		t.Fatalf("POST /api/oauth/complete = %d (%s)", completeRes.Code, completeRes.Body.String())
	}
	var done ConnectCompleteResult
	if err := json.Unmarshal(completeRes.Body.Bytes(), &done); err != nil {
		t.Fatal(err)
	}
	if done.Account != "team_gmail" || len(done.Accounts) != 3 || done.ToolCount != 4 {
		t.Fatalf("unexpected completion result: %+v", done)
	}
	if len(done.MissingScopes) != 1 || done.MissingScopes[0] != "https://www.googleapis.com/auth/gmail.readonly" {
		t.Fatalf("MissingScopes = %v, want [gmail.readonly]", done.MissingScopes)
	}
	for _, id := range []string{"team_gmail", "team_drive", "team_sheets"} {
		acct, ok := store.Account(id)
		if !ok || acct.RefreshToken != "bundle-refresh" || acct.ClientSecret != "" {
			t.Fatalf("persisted bundle account %s invalid: %+v", id, acct)
		}
	}
}

func TestBYOGoogleWorkspaceBundleConnectAndCallbackAndIncrementalUpgrade(t *testing.T) {
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	gw := newConnectorTestGateway(t, map[string][]string{
		"team_gmail": {"list_messages"},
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

	verifier, priv, now := newActorVerifier(t)
	api := NewConsoleAPI(
		store, gw, conn, "pw", "test-secret",
		"https://engine.example", "https://synaxis.tools", "https://synaxis.tools",
		WithAdminToken("machine-token"),
		WithLocalAdminAuth(false),
		WithPlatformActorVerifier(verifier),
	)
	mux := http.NewServeMux()
	api.Routes(mux)

	for _, body := range []string{
		`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthClientId":"byo-cid","oauthClientSecret":"byo-secret","oauthScope":"https://www.googleapis.com/auth/gmail.readonly"}`,
		`{"name":"Drive","toolPrefix":"team_drive","url":"https://drivemcp.googleapis.com/mcp/v1","oauthClientSourceAccountId":"team_gmail","oauthScope":"https://www.googleapis.com/auth/drive.readonly"}`,
		`{"name":"Notion","toolPrefix":"team_notion","url":"https://mcp.notion.com/mcp"}`,
	} {
		res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers", body)
		if res.Code != http.StatusCreated {
			t.Fatalf("create failed: %d %s", res.Code, res.Body.String())
		}
	}

	// Non-Google account rejected.
	badRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["team_gmail","team_notion"]}`,
	)
	if badRes.Code != http.StatusBadRequest {
		t.Fatalf("non-Google bundle = %d, want 400", badRes.Code)
	}

	// Unauthorized operator rejected before discovery/exchange.
	unauthRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_operator", "operator", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["team_gmail","team_drive"]}`,
	)
	if unauthRes.Code != http.StatusNotFound {
		t.Fatalf("unauthorized bundle = %d, want 404", unauthRes.Code)
	}

	// Valid BYO bundle connect using saved identical ClientID + ClientSecret -> /api/oauth/callback.
	byoRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
		`{"accountIds":["team_gmail","team_drive"]}`,
	)
	if byoRes.Code != http.StatusOK {
		t.Fatalf("BYO bundle start = %d (%s)", byoRes.Code, byoRes.Body.String())
	}
	var start ConnectStartResult
	if err := json.Unmarshal(byoRes.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(start.AuthorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	state := u.Query().Get("state")
	if u.Query().Get("redirect_uri") != "https://engine.example/api/oauth/callback" {
		t.Fatalf("BYO redirect_uri = %q", u.Query().Get("redirect_uri"))
	}

	conn.exchange = func(_ context.Context, _ *upstreamoauth.Metadata, _, _, clientID, clientSecret, _ string) (*upstreamoauth.Tokens, error) {
		if clientID != "byo-cid" || clientSecret != "byo-secret" {
			t.Fatalf("unexpected BYO creds: %q / %q", clientID, clientSecret)
		}
		return &upstreamoauth.Tokens{
			AccessToken:  "byo-access",
			RefreshToken: "byo-refresh",
			Scope:        "https://www.googleapis.com/auth/gmail.readonly",
		}, nil
	}
	if start.CallbackMode != "engine" || start.State != state || start.BrowserProof == "" {
		t.Fatalf("BYO bundle start is not bound to its browser: %+v", start)
	}
	done := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+state+`","browserProof":"`+start.BrowserProof+`","code":"byo-code"}`)
	if done.Code != http.StatusOK || !strings.Contains(done.Body.String(), `"missingScopes"`) {
		t.Fatalf("partial BYO completion = %d %s, want missingScopes", done.Code, done.Body)
	}

	// Incremental scope upgrade via clientSourceAccountId pointing at the same BYO account.
	upgradeRes := hostedNamespaceRequest(
		t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect",
		`{"clientSourceAccountId":"team_gmail","scope":"https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.send"}`,
	)
	if upgradeRes.Code != http.StatusOK {
		t.Fatalf("incremental self-reuse connect = %d (%s)", upgradeRes.Code, upgradeRes.Body.String())
	}
	var upgradeStart ConnectStartResult
	if err := json.Unmarshal(upgradeRes.Body.Bytes(), &upgradeStart); err != nil {
		t.Fatal(err)
	}
	upgradeParsed, _ := url.Parse(upgradeStart.AuthorizeURL)
	if !strings.Contains(upgradeParsed.Query().Get("scope"), "gmail.send") {
		t.Fatalf("upgrade authorize URL missing new scope: %s", upgradeStart.AuthorizeURL)
	}
}

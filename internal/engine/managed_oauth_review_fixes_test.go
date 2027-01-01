package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"narthex/backend/internal/upstreamoauth"
)

func newReviewFixesHarness(t *testing.T, managedJSON string, tools map[string][]string) (*http.ServeMux, *FileStore, *Connector, ed25519.PrivateKey, time.Time) {
	t.Helper()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	gw := newConnectorTestGateway(t, tools)
	gw.store = store
	conn := NewConnector(store, gw)
	conn.discover = func(_ context.Context, upstreamURL string) (*upstreamoauth.Metadata, error) {
		return &upstreamoauth.Metadata{
			Resource:              upstreamURL,
			AuthorizationEndpoint: "https://accounts.example/authorize",
			TokenEndpoint:         "https://accounts.example/token",
		}, nil
	}
	verifier, priv, now := newActorVerifier(t)
	opts := []ConsoleOption{
		WithAdminToken("machine-token"),
		WithLocalAdminAuth(false),
		WithPlatformActorVerifier(verifier),
	}
	if managedJSON != "" {
		managedSvc, err := NewManagedMCPOAuth(managedJSON, "https://synaxis.tools")
		if err != nil {
			t.Fatal(err)
		}
		gw.SetManagedMCPOAuth(managedSvc)
		conn.SetManagedMCPOAuth(managedSvc)
		opts = append(opts, WithManagedMCPOAuth(managedSvc))
	}
	api := NewConsoleAPI(
		store, gw, conn, "pw", "test-secret",
		"https://engine.example", "https://synaxis.tools", "https://synaxis.tools",
		opts...,
	)
	mux := http.NewServeMux()
	api.Routes(mux)
	return mux, store, conn, priv, now
}

// Starting a managed flow must not touch a working bring-your-own app: the
// managed client and scope are written only with the tokens on completion.
func TestManagedConnectKeepsBYOConfigUntilCompletion(t *testing.T) {
	mux, store, conn, priv, now := newReviewFixesHarness(t,
		`{"google-workspace":{"clientId":"managed-cid","clientSecret":"managed-secret"}}`,
		map[string][]string{"team_gmail": {"list_messages"}, "team_drive": {"list_files"}},
	)
	const gmailScope = "https://www.googleapis.com/auth/gmail.readonly"
	for _, body := range []string{
		`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthClientId":"byo-cid","oauthClientSecret":"byo-secret","oauthScope":"` + gmailScope + `"}`,
		`{"name":"Drive","toolPrefix":"team_drive","url":"https://drivemcp.googleapis.com/mcp/v1","oauthClientSourceAccountId":"team_gmail","oauthScope":"https://www.googleapis.com/auth/drive.readonly"}`,
	} {
		if res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers", body); res.Code != http.StatusCreated {
			t.Fatalf("create failed: %d %s", res.Code, res.Body.String())
		}
	}
	assertBYO := func(stage string) {
		t.Helper()
		for id, scope := range map[string]string{"team_gmail": gmailScope, "team_drive": "https://www.googleapis.com/auth/drive.readonly"} {
			a, ok := store.Account(id)
			if !ok || a.ClientID != "byo-cid" || a.ClientSecret != "byo-secret" || a.Scope != scope || a.AccessToken != "" {
				t.Fatalf("%s: %s client config changed: client=%q secretSet=%v scope=%q", stage, id, a.ClientID, a.ClientSecret != "", a.Scope)
			}
		}
	}

	res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost,
		"/api/servers/team_gmail/connect", `{"managed":true,"scope":"`+gmailScope+` https://www.googleapis.com/auth/gmail.send"}`)
	if res.Code != http.StatusOK {
		t.Fatalf("managed connect = %d %s", res.Code, res.Body.String())
	}
	var start ConnectStartResult
	if err := json.Unmarshal(res.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(start.AuthorizeURL); u.Query().Has("include_granted_scopes") || u.Query().Get("client_id") != "managed-cid" {
		t.Fatalf("managed authorize URL must use the managed client without incremental consent: %s", start.AuthorizeURL)
	}
	assertBYO("after managed start")

	cancel := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+start.State+`","browserProof":"`+start.BrowserProof+`","denied":true}`)
	if cancel.Code != http.StatusOK {
		t.Fatalf("cancel = %d %s", cancel.Code, cancel.Body.String())
	}
	assertBYO("after cancel")

	bundle := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost,
		"/api/oauth/bundle-connect", `{"accountIds":["team_gmail","team_drive"],"managed":true}`)
	if bundle.Code != http.StatusOK {
		t.Fatalf("managed bundle = %d %s", bundle.Code, bundle.Body.String())
	}
	assertBYO("after managed bundle start that never completes")

	// A completed managed flow does switch the account to the managed client.
	res = hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost,
		"/api/servers/team_gmail/connect", `{"managed":true,"scope":"`+gmailScope+`"}`)
	if err := json.Unmarshal(res.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	conn.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
		return &upstreamoauth.Tokens{AccessToken: "managed-access", RefreshToken: "managed-refresh", Scope: gmailScope}, nil
	}
	done := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+start.State+`","browserProof":"`+start.BrowserProof+`","code":"ok"}`)
	if done.Code != http.StatusOK {
		t.Fatalf("complete = %d %s", done.Code, done.Body.String())
	}
	if a, _ := store.Account("team_gmail"); a.ClientID != "managed-cid" || a.ClientSecret != "" || a.Scope != gmailScope || a.RefreshToken != "managed-refresh" {
		t.Fatalf("completed managed account: client=%q secretSet=%v scope=%q", a.ClientID, a.ClientSecret != "", a.Scope)
	}
}

func TestComputeScopeOutcomeSplitsCommaDelimitedScopes(t *testing.T) {
	granted, missing := computeScopeOutcome([]string{"channels:history chat:write"}, "channels:history,chat:write")
	if !slices.Equal(granted, []string{"channels:history", "chat:write"}) || len(missing) != 0 {
		t.Fatalf("granted=%v missing=%v", granted, missing)
	}
}

// Slack reports granted scopes comma-delimited; a full grant must not be
// reported as partial, and scope visibility is not applied outside Google.
func TestSlackStaticConnectWithCommaScopesIsNotPartial(t *testing.T) {
	mux, _, conn, priv, now := newReviewFixesHarness(t, "", map[string][]string{"team_slack": {"post"}})
	create := `{"name":"Slack","toolPrefix":"team_slack","url":"https://mcp.slack.com/mcp","oauthClientId":"slack-cid","oauthClientSecret":"slack-secret","oauthScope":"channels:history chat:write"}`
	if res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers", create); res.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", res.Code, res.Body.String())
	}
	res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_slack/connect", "")
	if res.Code != http.StatusOK {
		t.Fatalf("connect = %d %s", res.Code, res.Body.String())
	}
	var start map[string]string
	_ = json.Unmarshal(res.Body.Bytes(), &start)
	u, _ := url.Parse(start["authorizeUrl"])
	conn.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
		return &upstreamoauth.Tokens{AccessToken: "a", RefreshToken: "r", Scope: "channels:history,chat:write"}, nil
	}
	done := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+u.Query().Get("state")+`","browserProof":"`+start["browserProof"]+`","code":"c"}`)
	if done.Code != http.StatusOK || strings.Contains(done.Body.String(), "missingScopes") {
		t.Fatalf("completion = %d %s, want connected without missing scopes", done.Code, done.Body)
	}
}

// A bundle whose second account was replaced during consent writes nothing,
// so the "changed: no credentials were saved" outcome is true.
func TestBundleCompletionRejectsBeforeWritingAnyTarget(t *testing.T) {
	mux, store, conn, priv, now := newReviewFixesHarness(t, "",
		map[string][]string{"team_gmail": {"list_messages"}, "team_drive": {"list_files"}})
	driveBody := `{"name":"Drive","toolPrefix":"team_drive","url":"https://drivemcp.googleapis.com/mcp/v1","oauthClientSourceAccountId":"team_gmail","oauthScope":"https://www.googleapis.com/auth/drive.readonly"}`
	for _, body := range []string{
		`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthClientId":"byo-cid","oauthClientSecret":"byo-secret","oauthScope":"https://www.googleapis.com/auth/gmail.readonly"}`,
		driveBody,
	} {
		if res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers", body); res.Code != http.StatusCreated {
			t.Fatalf("create failed: %d %s", res.Code, res.Body.String())
		}
	}
	res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost,
		"/api/oauth/bundle-connect", `{"accountIds":["team_gmail","team_drive"]}`)
	if res.Code != http.StatusOK {
		t.Fatalf("bundle = %d %s", res.Code, res.Body.String())
	}
	var start ConnectStartResult
	_ = json.Unmarshal(res.Body.Bytes(), &start)
	u, _ := url.Parse(start.AuthorizeURL)
	if u.Query().Get("include_granted_scopes") != "true" {
		t.Fatalf("BYO bundle keeps incremental consent: %s", start.AuthorizeURL)
	}

	drive, _ := store.Account("team_drive")
	if err := store.Delete(context.Background(), drive.Name, drive.IncarnationID, drive.Revision); err != nil {
		t.Fatal(err)
	}
	if res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers", driveBody); res.Code != http.StatusCreated {
		t.Fatalf("recreate drive = %d %s", res.Code, res.Body.String())
	}

	conn.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
		return &upstreamoauth.Tokens{AccessToken: "new-access", RefreshToken: "new-refresh"}, nil
	}
	done := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+start.State+`","browserProof":"`+start.BrowserProof+`","code":"c"}`)
	if done.Code != http.StatusConflict || !strings.Contains(done.Body.String(), `"changed"`) {
		t.Fatalf("completion = %d %s, want changed", done.Code, done.Body)
	}
	if gmail, _ := store.Account("team_gmail"); gmail.AccessToken != "" || gmail.RefreshToken != "" {
		t.Fatal("first bundle target was written although the bundle was rejected")
	}
}

// A person who opens someone else's authorize link signs in with their own
// provider account. Only the member and browser that started the flow may
// finish it, so that account is never stored for the link's sender.
func TestOwnAppConnectFinishesOnlyInTheBrowserThatStartedIt(t *testing.T) {
	mux, store, conn, priv, now := newReviewFixesHarness(t, "", map[string][]string{"team_slack": {"post"}})
	create := `{"name":"Slack","toolPrefix":"team_slack","url":"https://mcp.slack.com/mcp","oauthClientId":"slack-cid","oauthClientSecret":"slack-secret","oauthScope":"chat:write"}`
	if res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers", create); res.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", res.Code, res.Body)
	}
	exchanges := 0
	conn.exchange = func(_ context.Context, _ *upstreamoauth.Metadata, _, _, clientID, clientSecret, _ string) (*upstreamoauth.Tokens, error) {
		exchanges++
		if clientID != "slack-cid" || clientSecret != "slack-secret" {
			t.Fatalf("exchange used %q / %q", clientID, clientSecret)
		}
		return &upstreamoauth.Tokens{AccessToken: "a", RefreshToken: "r"}, nil
	}
	begin := func() (start ConnectStartResult) {
		t.Helper()
		res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_slack/connect", "")
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &start) != nil || start.CallbackMode != "engine" || start.BrowserProof == "" {
			t.Fatalf("connect = %d %s", res.Code, res.Body)
		}
		return start
	}
	complete := func(user, state, proof string) int {
		return hostedNamespaceRequest(t, mux, priv, now, user, "admin", http.MethodPost, "/api/oauth/complete",
			`{"state":"`+state+`","browserProof":"`+proof+`","code":"c"}`).Code
	}

	start := begin()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/oauth/callback?code=c&state="+url.QueryEscape(start.State), nil))
	if rec.Code != http.StatusFound || exchanges != 0 {
		t.Fatalf("public callback finished the sign-in: %d, %d exchanges", rec.Code, exchanges)
	}
	if _, _, err := conn.FinishConnect(t.Context(), begin().State, "c"); err == nil {
		t.Fatal("a bound flow finished without its browser proof")
	}
	if code := complete("usr_owner", begin().State, "wrong-proof"); code != http.StatusConflict {
		t.Fatalf("another browser = %d, want 409", code)
	}
	other := begin()
	if code := complete("usr_other", other.State, other.BrowserProof); code != http.StatusConflict {
		t.Fatalf("another member = %d, want 409", code)
	}
	if account, _ := store.Account("team_slack"); exchanges != 0 || account.AccessToken != "" {
		t.Fatalf("refused sign-in stored a credential (%d exchanges)", exchanges)
	}
	if code := complete("usr_owner", start.State, start.BrowserProof); code != http.StatusOK {
		t.Fatalf("starting browser = %d, want 200", code)
	}
	if account, _ := store.Account("team_slack"); account.AccessToken != "a" || account.ClientSecret != "slack-secret" {
		t.Fatal("completed sign-in lost the credential or the workspace's own app secret")
	}
}

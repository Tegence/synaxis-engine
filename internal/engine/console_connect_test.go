package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// fakeConnector records the last StartConnect call so tests can assert exactly
// what path (DCR vs static) and creds handleConnect selected — WITHOUT the real
// Connector's network Discovery step (SSRF-blocked against loopback). It
// satisfies the console's `connector` seam interface.
type fakeConnector struct {
	gotSC       *StaticCreds
	sawStatic   bool // true if the last StartConnect got a non-nil *StaticCreds
	startCalled bool
	authURL     string
	startErr    error
	store       *FileStore
	// memberAccount and memberSubject record the last StartMemberConnect.
	memberAccount, memberSubject string
}

func (f *fakeConnector) StartConnect(_ context.Context, _, _, _, _, _, _ string, sc *StaticCreds) (ConnectStartResult, error) {
	f.startCalled = true
	f.gotSC = sc
	f.sawStatic = sc != nil
	if f.authURL == "" {
		f.authURL = "https://auth.example.com/authorize?client_id=x&state=y"
	}
	return ConnectStartResult{AuthorizeURL: f.authURL}, f.startErr
}

func (f *fakeConnector) StartMemberConnect(_ context.Context, account Account, subject, _ string) (ConnectStartResult, error) {
	f.startCalled = true
	f.memberAccount, f.memberSubject = account.Name, subject
	if f.authURL == "" {
		f.authURL = "https://auth.example.com/authorize?client_id=x&state=member"
	}
	return ConnectStartResult{AuthorizeURL: f.authURL}, f.startErr
}

// newConnectConsole builds a ConsoleAPI with a fakeConnector injected via the
// unexported conn seam, an account pre-seeded, a bearer minted like handleLogin.
func newConnectConsole(t *testing.T) (*http.ServeMux, string, *fakeConnector) {
	return newConnectConsoleForURL(t, "https://acme.example/mcp")
}

func newConnectConsoleForURL(t *testing.T, upstreamURL string) (*http.ServeMux, string, *fakeConnector) {
	t.Helper()
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("file store: %v", err)
	}
	if err := fs.Upsert(context.Background(), Account{Name: "acme", Label: "Acme", URL: upstreamURL, AuthMode: "oauth"}); err != nil {
		t.Fatalf("upsert account: %v", err)
	}
	g := NewGateway(fs, nil)
	fake := &fakeConnector{store: fs}
	api := NewConsoleAPI(fs, g, nil, "pw", "test-secret", "https://engine.example", "http://localhost:3000", "")
	api.conn = fake // inject the seam
	mux := http.NewServeMux()
	api.Routes(mux)
	return mux, api.signToken(), fake
}

func doConnect(t *testing.T, mux *http.ServeMux, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/servers/acme/connect", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// TestConnectDCRPathNoBody: no body → DCR path (nil *StaticCreds), unchanged.
func TestConnectDCRPathNoBody(t *testing.T) {
	mux, tok, fake := newConnectConsole(t)
	rec := doConnect(t, mux, tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if !fake.startCalled {
		t.Fatal("StartConnect was not called")
	}
	if fake.sawStatic {
		t.Errorf("expected DCR path (nil *StaticCreds); got static creds %+v", fake.gotSC)
	}
	if !strings.Contains(rec.Body.String(), "authorizeUrl") {
		t.Errorf("response missing authorizeUrl: %s", rec.Body.String())
	}
}

// TestConnectDCRPathEmptyFields: a body with all-empty static fields is still
// the DCR path — backward compatible with any client that posts {}.
func TestConnectDCRPathEmptyFields(t *testing.T) {
	mux, tok, fake := newConnectConsole(t)
	rec := doConnect(t, mux, tok, `{"clientId":"","clientSecret":"","scope":"","authorizationExtras":{}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if fake.sawStatic {
		t.Errorf("expected DCR path for all-empty static fields; got %+v", fake.gotSC)
	}
}

func TestConnectStaticAuthorizationExtras(t *testing.T) {
	mux, tok, fake := newConnectConsole(t)
	rec := doConnect(t, mux, tok, `{
		"clientId":"gmail-client-id",
		"clientSecret":"gmail-client-secret",
		"scope":"https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.compose",
		"authorizationExtras":{
			"access_type":"offline",
			"prompt":"consent",
			"include_granted_scopes":"true"
		}
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if !fake.sawStatic || fake.gotSC == nil {
		t.Fatal("expected static OAuth credentials")
	}
	for key, want := range map[string]string{
		"access_type":            "offline",
		"prompt":                 "consent",
		"include_granted_scopes": "true",
	} {
		if got := fake.gotSC.AuthorizationExtras[key]; got != want {
			t.Errorf("AuthorizationExtras[%q] = %q, want %q", key, got, want)
		}
	}
}

func TestConnectRejectsUnknownAuthorizationExtrasWithoutLeakingSecret(t *testing.T) {
	const secret = "TOPSECRET-do-not-echo"
	mux, tok, fake := newConnectConsole(t)
	rec := doConnect(t, mux, tok, `{
		"clientId":"gmail-client-id",
		"clientSecret":"`+secret+`",
		"scope":"https://www.googleapis.com/auth/gmail.readonly",
		"authorizationExtras":{"client_secret":"`+secret+`"}
	}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d; want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if fake.startCalled {
		t.Fatal("StartConnect must not be called for an unknown authorization extra")
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Errorf("response leaked a credential: %s", rec.Body.String())
	}
}

func TestConnectRejectsGmailStaticClientWithoutSecret(t *testing.T) {
	mux, tok, fake := newConnectConsoleForURL(t, gmailMCPURL+"/")
	rec := doConnect(t, mux, tok, `{
		"clientId":"gmail-client-id",
		"scope":"https://www.googleapis.com/auth/gmail.readonly",
		"authorizationExtras":{
			"access_type":"offline",
			"prompt":"consent",
			"include_granted_scopes":"true"
		}
	}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d; want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "clientSecret") {
		t.Errorf("response should explain the Gmail client-secret requirement: %s", rec.Body.String())
	}
	if fake.startCalled {
		t.Fatal("StartConnect must not be called without Gmail's required client secret")
	}
}

// TestConnectStaticPath: clientId + secret + scope → non-nil *StaticCreds with
// exactly those values reaches StartConnect.
func TestConnectStaticPath(t *testing.T) {
	mux, tok, fake := newConnectConsole(t)
	rec := doConnect(t, mux, tok, `{"clientId":"pre-registered-id","clientSecret":"shhh","scope":"mcp:connect read"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if !fake.sawStatic {
		t.Fatal("expected static path (non-nil *StaticCreds); got nil")
	}
	if fake.gotSC.ClientID != "pre-registered-id" {
		t.Errorf("ClientID = %q; want %q", fake.gotSC.ClientID, "pre-registered-id")
	}
	if fake.gotSC.ClientSecret != "shhh" {
		t.Errorf("ClientSecret = %q; want %q", fake.gotSC.ClientSecret, "shhh")
	}
	if fake.gotSC.Scope != "mcp:connect read" {
		t.Errorf("Scope = %q; want %q", fake.gotSC.Scope, "mcp:connect read")
	}
}

func TestConnectStagesStaticOAuthConfigurationBeforeBrowserAuthorization(t *testing.T) {
	const secret = "gmail-secret-must-not-leak"
	mux, tok, fake := newConnectConsoleForURL(t, gmailMCPURL)
	// Simulate the point at which an initial authorization cannot start (for
	// example discovery or a provider outage). The static app configuration
	// must already be durable so the user can retry later without DCR.
	fake.startErr = errors.New("upstream authorization discovery unavailable")
	rec := doConnect(t, mux, tok, `{
		"clientId":"gmail-client-id",
		"clientSecret":"`+secret+`",
		"scope":"https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.compose"
	}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d; want 502 (body=%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("connect response leaked OAuth client secret: %s", rec.Body.String())
	}
	account, found := fake.store.Account("acme")
	if !found {
		t.Fatal("account disappeared while staging static OAuth configuration")
	}
	if account.ClientID != "gmail-client-id" || account.ClientSecret != secret || account.Scope == "" {
		t.Fatalf("static OAuth configuration was not staged before redirect: %+v", account)
	}
	// A cancellation never calls FinishConnect. A fresh no-body retry must
	// still select this saved Gmail client rather than DCR.
	retry := effectiveStaticCreds(nil, account, true, account.URL)
	if retry == nil || retry.ClientID != account.ClientID || retry.ClientSecret != secret || retry.Scope != account.Scope {
		t.Fatalf("cancellation retry selected %+v; want saved static client", retry)
	}
	if err := validateStaticCredsForUpstream(retry, account.URL); err != nil {
		t.Fatalf("saved Gmail retry should be valid: %v", err)
	}
}

// TestConnectStaticPublicClient: clientId + scope, EMPTY secret → still static
// (public client). clientSecret may be empty.
func TestConnectStaticPublicClient(t *testing.T) {
	mux, tok, fake := newConnectConsole(t)
	rec := doConnect(t, mux, tok, `{"clientId":"public-id","scope":"read"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if !fake.sawStatic {
		t.Fatal("expected static path for public client (empty secret); got nil *StaticCreds")
	}
	if fake.gotSC.ClientID != "public-id" || fake.gotSC.ClientSecret != "" || fake.gotSC.Scope != "read" {
		t.Errorf("unexpected StaticCreds %+v", fake.gotSC)
	}
}

// TestConnectStaticMissingScope: clientId present but scope empty → 400, and
// StartConnect is NEVER reached.
func TestConnectStaticMissingScope(t *testing.T) {
	mux, tok, fake := newConnectConsole(t)
	rec := doConnect(t, mux, tok, `{"clientId":"pre-registered-id","clientSecret":"shhh"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d; want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "scope") {
		t.Errorf("400 body should mention scope: %s", rec.Body.String())
	}
	if fake.startCalled {
		t.Error("StartConnect must not be called when static validation fails")
	}
}

// TestConnectStaticMissingClientID: scope present but clientId empty → 400,
// StartConnect never reached.
func TestConnectStaticMissingClientID(t *testing.T) {
	mux, tok, fake := newConnectConsole(t)
	rec := doConnect(t, mux, tok, `{"scope":"read","clientSecret":"shhh"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d; want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "clientId") {
		t.Errorf("400 body should mention clientId: %s", rec.Body.String())
	}
	if fake.startCalled {
		t.Error("StartConnect must not be called when static validation fails")
	}
}

// TestConnectSecretNeverInResponse: the client_secret must never appear in the
// response body — not on success, not on error.
func TestConnectSecretNeverInResponse(t *testing.T) {
	const secret = "TOPSECRET-do-not-echo"

	// Success path.
	mux, tok, _ := newConnectConsole(t)
	rec := doConnect(t, mux, tok, `{"clientId":"id","clientSecret":"`+secret+`","scope":"read"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Errorf("client_secret leaked into success response: %s", rec.Body.String())
	}

	// Error path: make StartConnect fail; the error response also must not leak.
	mux2, tok2, fake2 := newConnectConsole(t)
	fake2.startErr = errors.New("token exchange failed (check client_secret_post vs client_secret_basic)")
	rec2 := doConnect(t, mux2, tok2, `{"clientId":"id","clientSecret":"`+secret+`","scope":"read"}`)
	if rec2.Code != http.StatusBadGateway {
		t.Fatalf("status = %d; want 502 (body=%s)", rec2.Code, rec2.Body.String())
	}
	if strings.Contains(rec2.Body.String(), secret) {
		t.Errorf("client_secret leaked into error response: %s", rec2.Body.String())
	}
}

// A provider without a sign-in is not an Engine fault, and says so.
func TestConnectNamesAProviderWithoutSignIn(t *testing.T) {
	mux, tok, fake := newConnectConsole(t)
	for want, startErr := range map[string]error{
		`"code":"provider_sign_in_unavailable"`: fmt.Errorf("discover: %w: connection refused", errProviderSignIn),
		`{"error":"record pending connect"}`:    errors.New("record pending connect"),
	} {
		fake.startErr = startErr
		if rec := doConnect(t, mux, tok, `{}`); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("connect = %d %s, want %s", rec.Code, rec.Body.String(), want)
		}
	}
}

// TestConnectUnknownAccount: connecting an account that does not exist → 404.
func TestConnectUnknownAccount(t *testing.T) {
	mux, tok, fake := newConnectConsole(t)
	req := httptest.NewRequest(http.MethodPost, "/api/servers/nope/connect", strings.NewReader(`{"clientId":"id","scope":"read"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d; want 404", rec.Code)
	}
	if fake.startCalled {
		t.Error("StartConnect must not be called for an unknown account")
	}
}

func TestConnectReusesSourceAccountStaticOAuthApp(t *testing.T) {
	mux, tok, fake := newConnectConsoleForURL(t, "https://drivemcp.googleapis.com/mcp/v1")
	const secret = "google-secret-must-not-leak"
	if err := fake.store.Upsert(context.Background(), Account{
		Name:         "gmail_source",
		Label:        "Gmail",
		URL:          gmailMCPURL,
		AuthMode:     "oauth",
		ClientID:     "google-client-id",
		ClientSecret: secret,
		Scope:        "https://www.googleapis.com/auth/gmail.readonly",
	}); err != nil {
		t.Fatalf("seed source account: %v", err)
	}

	const driveScope = "https://www.googleapis.com/auth/drive.readonly"
	rec := doConnect(t, mux, tok, `{"clientSourceAccountId":"gmail_source","scope":"`+driveScope+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("response leaked secret: %s", rec.Body.String())
	}
	if !fake.sawStatic || fake.gotSC == nil || fake.gotSC.ClientID != "google-client-id" || fake.gotSC.ClientSecret != secret || fake.gotSC.Scope != driveScope {
		t.Fatalf("StartConnect got static creds = %+v, want reused Gmail credentials with Drive scope", fake.gotSC)
	}
	persisted, ok := fake.store.Account("acme")
	if !ok || persisted.ClientID != "google-client-id" || persisted.ClientSecret != secret || persisted.Scope != driveScope {
		t.Fatalf("persisted account static OAuth = %+v", persisted)
	}
}

// The provider's redirect lands in whichever browser opened the authorize link,
// so the public callback only hands state and code to the console.
func TestOAuthCallbackHandsTheResultToTheConsole(t *testing.T) {
	mux, _, _ := newConnectConsole(t)
	for query, want := range map[string]string{
		"?state=s&code=a%26b":                       "http://localhost:3000/oauth/mcp/callback?code=a%26b&state=s",
		"?state=s&error=secret_reason&code=ignored": "http://localhost:3000/oauth/mcp/callback?error=access_denied&state=s",
		"?state=s":             "http://localhost:3000/?connect=error",
		"?code=c":              "http://localhost:3000/?connect=error",
		"?error=access_denied": "http://localhost:3000/?connect=error",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/oauth/callback"+query, nil))
		if got := rec.Header().Get("Location"); rec.Code != http.StatusFound || got != want {
			t.Errorf("%s = %d %q; want %q", query, rec.Code, got, want)
		}
	}
}

// A hosted Engine's CONSOLE_URL is its workspace's address. The callback page is
// at the root of the origin; a failed start returns to the workspace itself.
func TestOAuthCallbackLeavesTheWorkspacePathOfAHostedConsole(t *testing.T) {
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("file store: %v", err)
	}
	api := NewConsoleAPI(fs, NewGateway(fs, nil), nil, "pw", "test-secret", "https://engine.example", "https://synaxis.example/app/acme", "https://synaxis.example")
	mux := http.NewServeMux()
	api.Routes(mux)
	for query, want := range map[string]string{
		"?state=s&code=c":              "https://synaxis.example/oauth/mcp/callback?code=c&state=s",
		"?state=s&error=access_denied": "https://synaxis.example/oauth/mcp/callback?error=access_denied&state=s",
		"?state=s":                     "https://synaxis.example/app/acme/?connect=error",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/oauth/callback"+query, nil))
		if got := rec.Header().Get("Location"); rec.Code != http.StatusFound || got != want {
			t.Errorf("%s = %d %q; want %q", query, rec.Code, got, want)
		}
	}
}

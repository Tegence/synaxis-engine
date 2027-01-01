package oauthas_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"narthex/backend/internal/engine"
	"narthex/backend/internal/oauthas"
)

// appHarness is a self-hosted Engine's authorization server over a real store.
// open starts another one over the same file, as a restart does.
type appHarness struct {
	t      *testing.T
	path   string
	store  *engine.FileStore
	server *oauthas.Server
	mux    *http.ServeMux
	epochs map[string]string
}

func newAppHarness(t *testing.T) *appHarness {
	h := &appHarness{t: t, path: filepath.Join(t.TempDir(), "accounts.json"), epochs: map[string]string{"/mcp": "root", "/mcp/team": "team-1"}}
	h.restart()
	return h
}

func (h *appHarness) restart() {
	h.t.Helper()
	store, err := engine.LoadFileStore(h.path)
	if err != nil {
		h.t.Fatal(err)
	}
	h.store = store
	h.server = h.serve(store)
	h.mux = http.NewServeMux()
	h.server.Routes(h.mux)
}

func (h *appHarness) serve(store oauthas.TokenGenerationStore) *oauthas.Server {
	h.t.Helper()
	server := oauthas.New("https://engine.example", "pw", "stable-engine-secret")
	server.SetEpochLookup(func(path string) (string, bool) { epoch, ok := h.epochs[path]; return epoch, ok })
	if err := server.ConfigureTokenGeneration(context.Background(), store); err != nil {
		h.t.Fatal(err)
	}
	return server
}

const appVerifier = "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"

func (h *appHarness) register(redirect string) string {
	h.t.Helper()
	recorder := httptest.NewRecorder()
	h.mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"redirect_uris":["`+redirect+`"]}`)))
	var client struct {
		ID string `json:"client_id"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&client); err != nil || client.ID == "" {
		h.t.Fatalf("register = %d, %v", recorder.Code, err)
	}
	return client.ID
}

func (h *appHarness) approve(client, redirect, resource string) string {
	h.t.Helper()
	sum := sha256.Sum256([]byte(appVerifier))
	form := url.Values{
		"client_id": {client}, "redirect_uri": {redirect}, "response_type": {"code"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "resource": {"https://engine.example" + resource}, "password": {"pw"},
	}
	recorder := h.post("/authorize", form)
	location, _ := url.Parse(recorder.Header().Get("Location"))
	if recorder.Code != http.StatusFound || location.Query().Get("code") == "" {
		h.t.Fatalf("approve = %d %s %s", recorder.Code, location, recorder.Body)
	}
	return location.Query().Get("code")
}

func (h *appHarness) post(path string, form url.Values) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	h.mux.ServeHTTP(recorder, request)
	return recorder
}

func (h *appHarness) redeem(code, client, redirect string) (int, string, string) {
	return tokens(h.post("/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client}, "redirect_uri": {redirect}, "code_verifier": {appVerifier}}))
}

func (h *appHarness) refresh(token, client string) (int, string, string) {
	return tokens(h.post("/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {client}}))
}

func tokens(recorder *httptest.ResponseRecorder) (int, string, string) {
	var body struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	_ = json.NewDecoder(recorder.Body).Decode(&body)
	return recorder.Code, body.Access, body.Refresh
}

func (h *appHarness) use(server *oauthas.Server, access, path string) int {
	request := httptest.NewRequest(http.MethodPost, path, nil)
	request.Header.Set("Authorization", "Bearer "+access)
	recorder := httptest.NewRecorder()
	server.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(recorder, request)
	return recorder.Code
}

func (h *appHarness) apps() []oauthas.ConnectedApp {
	h.t.Helper()
	apps, err := h.server.ConnectedApps(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return apps
}

func TestConnectedAppsListAndDisconnectOne(t *testing.T) {
	h := newAppHarness(t)
	const cursorReturn, webReturn = "cursor://anysphere.cursor-mcp/oauth/callback", "https://web.example/callback"
	cursor, web := h.register(cursorReturn), h.register(webReturn)
	if got := h.apps(); len(got) != 0 {
		t.Fatalf("apps before any approval = %+v", got)
	}
	_, cursorAccess, cursorRefresh := h.redeem(h.approve(cursor, cursorReturn, "/mcp"), cursor, cursorReturn)
	_, webAccess, webRefresh := h.redeem(h.approve(web, webReturn, "/mcp"), web, webReturn)
	_, teamAccess, _ := h.redeem(h.approve(cursor, cursorReturn, "/mcp/team"), cursor, cursorReturn)
	if status := h.use(h.server, cursorAccess, "/mcp"); status != http.StatusNoContent {
		t.Fatalf("cursor use = %d", status)
	}

	var target string
	for _, app := range h.apps() {
		if app.ConnectedBy != "local-admin" || app.ConnectedAt.IsZero() {
			t.Errorf("app without who and when: %+v", app)
		}
		if app.ReturnsTo == "cursor:" && app.ResourcePath == "/mcp" {
			target = app.ID
			if app.LastUsedAt == nil {
				t.Error("a used app has no last use")
			}
		} else if app.LastUsedAt != nil {
			t.Errorf("an unused app has a last use: %+v", app)
		}
	}
	if len(h.apps()) != 3 || target == "" {
		t.Fatalf("apps = %+v", h.apps())
	}

	// A code that was approved but not redeemed must not survive either.
	pending := h.approve(cursor, cursorReturn, "/mcp")
	// Another instance that already trusts the token honors the disconnect too.
	other := h.serve(h.store)
	gone, err := h.server.DisconnectApp(context.Background(), target)
	if err != nil || gone.ReturnsTo != "cursor:" {
		t.Fatalf("disconnect = %+v, %v", gone, err)
	}
	check := func(when string) {
		t.Helper()
		if status := h.use(h.server, cursorAccess, "/mcp"); status != http.StatusUnauthorized {
			t.Errorf("%s: disconnected access token = %d, want 401", when, status)
		}
		if status, _, _ := h.refresh(cursorRefresh, cursor); status != http.StatusBadRequest {
			t.Errorf("%s: disconnected refresh = %d, want 400", when, status)
		}
		if status := h.use(h.server, webAccess, "/mcp"); status != http.StatusNoContent {
			t.Errorf("%s: another app = %d, want 204", when, status)
		}
		if status := h.use(h.server, teamAccess, "/mcp/team"); status != http.StatusNoContent {
			t.Errorf("%s: the same app at another endpoint = %d, want 204", when, status)
		}
		if got := h.apps(); len(got) != 2 {
			t.Errorf("%s: apps = %+v, want the other two", when, got)
		}
	}
	check("at once")
	if status := h.use(other, cursorAccess, "/mcp"); status != http.StatusUnauthorized {
		t.Errorf("another instance = %d, want 401", status)
	}
	if status, _, _ := h.redeem(pending, cursor, cursorReturn); status != http.StatusBadRequest {
		t.Errorf("a code from before the disconnect = %d, want 400", status)
	}
	if _, err := h.server.DisconnectApp(context.Background(), target); !errors.Is(err, oauthas.ErrAppNotFound) {
		t.Errorf("second disconnect = %v", err)
	}
	h.restart()
	check("after a restart")
	if status, _, _ := h.refresh(webRefresh, web); status != http.StatusOK {
		t.Errorf("another app's refresh = %d", status)
	}

	if err := h.server.RevokeAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := h.apps(); len(got) != 0 {
		t.Errorf("apps after disconnecting all = %+v", got)
	}
}

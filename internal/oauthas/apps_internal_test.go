package oauthas

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// appMemoryStore adds connected apps to the in-memory grant store. afterRead
// runs once after a grant was read, where a disconnect can slip in.
type appMemoryStore struct {
	*memoryDurableOAuthStore
	apps      map[string]DurableOAuthApp
	afterRead func()
}

func (s *appMemoryStore) SaveOAuthApp(_ context.Context, app DurableOAuthApp) error {
	app.LastUsedAt, app.RevokedAt = s.apps[app.ID].LastUsedAt, s.apps[app.ID].RevokedAt
	s.apps[app.ID] = app
	return nil
}

func (s *appMemoryStore) TouchOAuthApp(_ context.Context, app DurableOAuthApp) error {
	if stored, ok := s.apps[app.ID]; ok {
		stored.LastUsedAt = app.LastUsedAt
		app = stored
	}
	s.apps[app.ID] = app
	return nil
}

func (s *appMemoryStore) ListOAuthApps(_ context.Context, now time.Time) ([]DurableOAuthApp, []DurableRefreshGrant, error) {
	var apps []DurableOAuthApp
	for _, app := range s.apps {
		apps = append(apps, app)
	}
	var grants []DurableRefreshGrant
	for _, grant := range s.refresh {
		if now.Before(grant.ExpiresAt) {
			grants = append(grants, grant)
		}
	}
	return apps, grants, nil
}

func (s *appMemoryStore) RevokeOAuthApp(_ context.Context, app DurableOAuthApp) error {
	s.apps[app.ID] = app
	for hash, grant := range s.refresh {
		if grant.ClientID == app.ClientID && grant.Resource == app.Resource {
			delete(s.refresh, hash)
		}
	}
	return nil
}

func (s *appMemoryStore) OAuthAppRevokedAt(_ context.Context, id string) (time.Time, error) {
	return s.apps[id].RevokedAt, nil
}

func (s *appMemoryStore) OAuthAppRevocations(_ context.Context, since time.Time) (map[string]time.Time, error) {
	fences := map[string]time.Time{}
	for id, app := range s.apps {
		if app.RevokedAt.After(since) {
			fences[id] = app.RevokedAt
		}
	}
	return fences, nil
}

func (s *appMemoryStore) ran() {
	if hook := s.afterRead; hook != nil {
		s.afterRead = nil
		hook()
	}
}

func (s *appMemoryStore) ConsumeAuthorizationCode(ctx context.Context, hash string, now time.Time) (DurableAuthorizationCode, bool, error) {
	defer s.ran()
	return s.memoryDurableOAuthStore.ConsumeAuthorizationCode(ctx, hash, now)
}

func (s *appMemoryStore) LoadRefreshGrant(ctx context.Context, hash string, now time.Time) (DurableRefreshGrant, bool, error) {
	defer s.ran()
	return s.memoryDurableOAuthStore.LoadRefreshGrant(ctx, hash, now)
}

const memoryAppClient, memoryAppRedirect = "mcp_memory_client", "https://apps.example/callback"

func newAppMemoryServer(t *testing.T, now *time.Time) (*Server, *appMemoryStore) {
	t.Helper()
	store := &appMemoryStore{memoryDurableOAuthStore: newMemoryDurableOAuthStore(), apps: map[string]DurableOAuthApp{}}
	server := New("https://engine.example", "pw", "stable-engine-secret")
	server.SetEpochLookup(func(path string) (string, bool) { return "root-v1", path == "/mcp" })
	server.now = func() time.Time { return *now }
	configureGeneration(t, server, store)
	return server, store
}

func redeemMemoryApp(t *testing.T, server *Server) (int, string, string) {
	t.Helper()
	verifier := strings.Repeat("v", 64)
	code := createDurableCode(t, server, memoryAppClient, memoryAppRedirect, verifier, "/mcp")
	response := tokenExchange(server, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {memoryAppClient},
		"redirect_uri": {memoryAppRedirect}, "code_verifier": {verifier},
	})
	if response.Code != http.StatusOK {
		return response.Code, "", ""
	}
	access, refresh := decodeTokenResponse(t, response)
	return response.Code, access, refresh
}

// An app connected before apps were recorded has only its refresh grant.
func TestAnEarlierConnectionIsListedAndCanBeDisconnected(t *testing.T) {
	now := time.Date(2026, time.December, 28, 12, 0, 0, 0, time.UTC)
	connected := now
	server, store := newAppMemoryServer(t, &now)
	_, access, _ := redeemMemoryApp(t, server) // no approval was recorded
	now = now.Add(20 * 24 * time.Hour)
	apps, err := server.ConnectedApps(context.Background())
	if err != nil || len(apps) != 1 || apps[0].ConnectedBy != "" ||
		!apps[0].ConnectedAt.Equal(connected) || apps[0].LastUsedAt != nil {
		t.Fatalf("apps = %+v, %v", apps, err)
	}
	now = connected.Add(time.Hour)
	if status, _ := requireAuthStatus(server, access, "/mcp"); status != http.StatusNoContent {
		t.Fatalf("use = %d", status)
	}
	if apps, _ = server.ConnectedApps(context.Background()); len(apps) != 1 || apps[0].LastUsedAt == nil || !apps[0].ConnectedAt.Equal(connected) {
		t.Fatalf("apps after a use = %+v", apps)
	}
	now = now.Add(time.Minute)
	if _, err := server.DisconnectApp(context.Background(), apps[0].ID); err != nil {
		t.Fatal(err)
	}
	if status, _ := requireAuthStatus(server, access, "/mcp"); status != http.StatusUnauthorized {
		t.Fatalf("use after the disconnect = %d", status)
	}
	if apps, _ = server.ConnectedApps(context.Background()); len(apps) != 0 || len(store.refresh) != 0 {
		t.Fatalf("still connected: %+v", apps)
	}
	// Signing in again is allowed, and the new token is not held back.
	now = now.Add(time.Minute)
	if _, access, _ = redeemMemoryApp(t, server); access == "" {
		t.Fatal("could not connect again")
	}
	if status, _ := requireAuthStatus(server, access, "/mcp"); status != http.StatusNoContent {
		t.Fatalf("use after connecting again = %d", status)
	}
}

// The grant was read, then the app was disconnected, then a token was signed.
func TestADisconnectDuringATokenExchangeWins(t *testing.T) {
	now := time.Date(2026, time.December, 28, 12, 0, 0, 0, time.UTC)
	server, store := newAppMemoryServer(t, &now)
	_, _, refresh := redeemMemoryApp(t, server)
	disconnect := func() {
		now = now.Add(5 * time.Second)
		if _, err := server.DisconnectApp(context.Background(), oauthAppID(memoryAppClient, "/mcp")); err != nil {
			t.Error(err)
		}
		now = now.Add(5 * time.Second)
	}
	store.afterRead = disconnect
	response := tokenExchange(server, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {memoryAppClient}})
	if response.Code != http.StatusBadRequest {
		t.Fatalf("refresh during a disconnect = %d %s", response.Code, response.Body)
	}
	if status, _, _ := redeemMemoryApp(t, server); status != http.StatusOK {
		t.Fatalf("connect again = %d", status)
	}
	store.afterRead = disconnect
	if status, _, _ := redeemMemoryApp(t, server); status != http.StatusBadRequest {
		t.Fatalf("code during a disconnect = %d", status)
	}
}

func TestAnAppLeavesTheListWhenNothingItWasGivenStillWorks(t *testing.T) {
	now := time.Date(2026, time.December, 28, 12, 0, 0, 0, time.UTC)
	server, _ := newAppMemoryServer(t, &now)
	request := authorizationRequest{clientID: "https://apps.example/client.json", redirectURI: memoryAppRedirect, resourcePath: "/mcp", generation: serverGeneration(server)}
	if err := server.recordApproval(context.Background(), request, "usr_owner"); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		after time.Duration
		want  int
	}{{0, 1}, {accessTTL, 1}, {accessTTL + codeTTL, 0}} {
		started := now
		now = now.Add(step.after)
		if apps, err := server.ConnectedApps(context.Background()); err != nil || len(apps) != step.want || step.want == 1 && (apps[0].Host != "apps.example" || apps[0].ConnectedBy != "usr_owner") {
			t.Errorf("after %s: %+v, %v", step.after, apps, err)
		}
		now = started
	}
}

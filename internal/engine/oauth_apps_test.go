package engine

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"narthex/backend/internal/oauthas"
)

func TestFileStoreOAuthApps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	store, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	assertOAuthAppContract(t, store, func() oauthas.OAuthAppStore {
		reopened, err := LoadFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		return reopened
	}, "file")
}

func TestPgStoreOAuthApps(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres integration test")
	}
	ctx := context.Background()
	store, err := NewPgStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	suffix := newPgFixtureSuffix()
	defer func() {
		for _, table := range []string{"narthex_oauth_apps", "narthex_oauth_refresh_grants", "narthex_oauth_authorization_codes"} {
			_, _ = store.pool.Exec(ctx, "DELETE FROM "+table+" WHERE client_id LIKE $1", "%"+suffix)
		}
	}()
	assertOAuthAppContract(t, store, func() oauthas.OAuthAppStore {
		reopened, err := NewPgStore(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(reopened.Close)
		return reopened
	}, suffix)
}

func assertOAuthAppContract(t *testing.T, store oauthas.OAuthAppStore, reopen func() oauthas.OAuthAppStore, suffix string) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, time.December, 28, 12, 0, 0, 0, time.UTC)
	app := oauthas.DurableOAuthApp{
		ID: "app-identifier-that-is-long-enough-1-" + suffix, ClientID: "client-1-" + suffix, Resource: "/mcp",
		ResourceEpoch: "root", Generation: "g1", ReturnsTo: "cursor:", ConnectedBy: "usr_owner", ConnectedAt: now,
	}
	other := app
	other.ID, other.ClientID = "app-identifier-that-is-long-enough-2-"+suffix, "client-2-"+suffix
	find := func(id string) (oauthas.DurableOAuthApp, bool) {
		t.Helper()
		apps, _, err := store.ListOAuthApps(ctx, now)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range apps {
			if row.ID == id {
				return row, true
			}
		}
		return oauthas.DurableOAuthApp{}, false
	}
	grants := func() (clients []string) {
		t.Helper()
		_, all, err := store.ListOAuthApps(ctx, now)
		if err != nil {
			t.Fatal(err)
		}
		for _, grant := range all {
			if strings.HasSuffix(grant.ClientID, suffix) {
				clients = append(clients, grant.ClientID)
			}
		}
		return clients
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	must(store.SaveOAuthApp(ctx, app))
	// The first use of a connection nobody recorded adds it.
	other.LastUsedAt = now
	must(store.TouchOAuthApp(ctx, other))
	if row, ok := find(other.ID); !ok || row.ConnectedBy != "" || row.ReturnsTo != "" || !row.LastUsedAt.Equal(now) {
		t.Fatalf("app seen in use = %+v", row)
	}
	used := app
	used.ConnectedAt, used.LastUsedAt = now.Add(-time.Hour), now.Add(time.Hour)
	must(store.TouchOAuthApp(ctx, used))
	if row, _ := find(app.ID); row.ConnectedBy != "usr_owner" || !row.ConnectedAt.Equal(now) || !row.LastUsedAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("used app = %+v", row)
	}

	for i, client := range []string{app.ClientID, app.ClientID, other.ClientID} {
		must(store.StoreRefreshGrant(ctx, oauthas.DurableRefreshGrant{
			TokenHash: "refresh-hash-that-is-long-enough-" + string(rune('a'+i)) + "-" + suffix, ClientID: client, Resource: "/mcp",
			ResourceEpoch: "root", Generation: "g1", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		}))
	}
	must(store.StoreRefreshGrant(ctx, oauthas.DurableRefreshGrant{
		TokenHash: "refresh-hash-that-is-long-enough-bound-" + suffix, ClientID: "bound-" + suffix, Resource: "/mcp/clients/laptop",
		ResourceEpoch: "c1", Generation: "g1", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	code := oauthas.DurableAuthorizationCode{
		TokenHash: "code-hash-that-is-long-enough-to-pass-" + suffix, ClientID: app.ClientID, RedirectURI: "cursor://x", Challenge: "c",
		Resource: "/mcp", ResourceEpoch: "root", Generation: "g1", ExpiresAt: now.Add(time.Minute),
	}
	must(store.StoreAuthorizationCode(ctx, code))
	for _, client := range grants() {
		if strings.HasPrefix(client, "bound-") {
			t.Fatal("a personal app's grant is listed as a shared one")
		}
	}

	app.RevokedAt = now.Add(2 * time.Hour)
	must(store.RevokeOAuthApp(ctx, app))
	earlier := app
	earlier.RevokedAt = now
	must(store.RevokeOAuthApp(ctx, earlier)) // a fence never moves back
	if left := grants(); len(left) != 1 || left[0] != other.ClientID {
		t.Fatalf("grants after the disconnect = %v", left)
	}
	if _, found, err := store.ConsumeAuthorizationCode(ctx, code.TokenHash, now); found || err != nil {
		t.Fatalf("code after the disconnect: %v, %v", found, err)
	}

	store = reopen()
	if at, err := store.OAuthAppRevokedAt(ctx, app.ID); err != nil || !at.Equal(app.RevokedAt) {
		t.Fatalf("fence = %v, %v", at, err)
	}
	for _, id := range []string{other.ID, "unknown"} {
		if at, err := store.OAuthAppRevokedAt(ctx, id); err != nil || !at.IsZero() {
			t.Fatalf("fence of %s = %v, %v", id, at, err)
		}
	}
	fences, err := store.OAuthAppRevocations(ctx, now)
	if _, unexpected := fences[other.ID]; err != nil || unexpected || !fences[app.ID].Equal(app.RevokedAt) {
		t.Fatalf("fences = %v, %v", fences, err)
	}
	if fences, err = store.OAuthAppRevocations(ctx, app.RevokedAt.Add(time.Second)); err != nil || !fences[app.ID].IsZero() {
		t.Fatalf("old fences = %v, %v", fences, err)
	}

	// Connecting again keeps the fence, which still refuses the old tokens.
	again := app
	again.Generation, again.ConnectedAt = "g2", now.Add(3*time.Hour)
	must(store.SaveOAuthApp(ctx, again))
	if row, _ := find(app.ID); row.Generation != "g2" || !row.ConnectedAt.Equal(again.ConnectedAt) || !row.RevokedAt.Equal(app.RevokedAt) {
		t.Fatalf("connected again = %+v", row)
	}
	// A use under a newer generation starts the row over.
	later := other
	later.Generation, later.ConnectedAt, later.LastUsedAt = "g2", now.Add(4*time.Hour), now.Add(5*time.Hour)
	must(store.TouchOAuthApp(ctx, later))
	if row, _ := find(other.ID); row.Generation != "g2" || !row.ConnectedAt.Equal(later.ConnectedAt) {
		t.Fatalf("restarted row = %+v", row)
	}
	// Rows nothing can depend on any more are dropped at the next approval.
	again.ConnectedAt = now.Add(oauthAppRetention + 6*time.Hour)
	must(store.SaveOAuthApp(ctx, again))
	if _, ok := find(other.ID); ok {
		t.Fatal("an old row is kept forever")
	}
}

type fakeOAuthApps struct {
	apps []oauthas.ConnectedApp
	err  error
}

func (f *fakeOAuthApps) ConnectedApps(context.Context) ([]oauthas.ConnectedApp, error) {
	return f.apps, f.err
}

func (f *fakeOAuthApps) DisconnectApp(_ context.Context, id string) (oauthas.ConnectedApp, error) {
	for _, app := range f.apps {
		if app.ID == id {
			return app, f.err
		}
	}
	return oauthas.ConnectedApp{}, oauthas.ErrAppNotFound
}

func TestConsoleOAuthApps(t *testing.T) {
	const token = "platform-machine-secret"
	apps := &fakeOAuthApps{apps: []oauthas.ConnectedApp{{ID: "app-1", ReturnsTo: "cursor:", ResourcePath: "/mcp"}}}
	mux := newAuthTestConsole(WithAdminToken(token), WithOAuthApps(apps))
	const list, disconnect = "/api/oauth/apps", "/api/oauth/apps/disconnect"
	for _, step := range []struct {
		name, method, path, token, body string
		err                             error
		want                            int
	}{
		{"list without credentials", http.MethodGet, list, "", "", nil, http.StatusUnauthorized},
		{"disconnect without credentials", http.MethodPost, disconnect, "", `{"id":"app-1"}`, nil, http.StatusUnauthorized},
		{"list", http.MethodGet, list, token, "", nil, http.StatusOK},
		{"disconnect", http.MethodPost, disconnect, token, `{"id":"app-1"}`, nil, http.StatusOK},
		{"unknown app", http.MethodPost, disconnect, token, `{"id":"app-2"}`, nil, http.StatusGone},
		{"no app", http.MethodPost, disconnect, token, `{}`, nil, http.StatusBadRequest},
		{"store down", http.MethodGet, list, token, "", errors.New("dial tcp 10.0.0.1"), http.StatusServiceUnavailable},
	} {
		apps.err = step.err
		rec := requestStatus(mux, step.method, step.path, step.token, step.body)
		if rec.Code != step.want || strings.Contains(rec.Body.String(), "10.0.0.1") {
			t.Errorf("%s = %d %s, want %d", step.name, rec.Code, rec.Body, step.want)
		}
	}
	// Platform asks as its service actor; nothing near these routes is open to it.
	for path, want := range map[string]bool{"GET " + list: true, "POST " + disconnect: true, "POST " + list: false, "GET " + disconnect: false} {
		method, route, _ := strings.Cut(path, " ")
		if platformServiceControlRoute(method, route) != want {
			t.Errorf("service actor on %s: want %v", path, want)
		}
	}
}

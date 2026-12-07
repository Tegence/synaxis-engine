package engine

// Two Engine instances on ONE Postgres. Each instance is its own PgStore
// (own pool, own boot ID) and its own Gateway, exactly like two Cloud Run
// replicas of one workspace Engine. Database-gated by TEST_DATABASE_URL.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"narthex/backend/internal/upstreamoauth"
)

type pgInstance struct {
	store *PgStore
	gw    *Gateway
	mcp   *server.MCPServer
}

// newPgInstancePair opens two independent Engine instances against one
// database. Both use the same encryption key, as replicas of one Engine do.
func newPgInstancePair(t *testing.T) (a, b *pgInstance) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres multi-instance tests")
	}
	open := func(name string) *pgInstance {
		store, err := NewPgStore(context.Background(), dsn)
		if err != nil {
			t.Fatalf("NewPgStore %s: %v", name, err)
		}
		t.Cleanup(store.Close)
		store.SetCipher(testCipher(t, 0x6d))
		m := server.NewMCPServer(name, "0.0.0", server.WithToolCapabilities(true))
		gw := NewGateway(store, m)
		gw.listTools = func(context.Context, Account) ([]mcp.Tool, error) {
			return []mcp.Tool{mcp.NewTool("search", mcp.WithDescription("Search"))}, nil
		}
		return &pgInstance{store: store, gw: gw, mcp: m}
	}
	return open("instance-a"), open("instance-b")
}

func newPgMultiAccount(t *testing.T, store *PgStore, refreshToken string) Account {
	t.Helper()
	name := "mi" + newPgFixtureSuffix()[:12]
	ctx := context.Background()
	if err := store.Create(ctx, Account{
		Name: name, Label: "Multi " + name, URL: "https://mcp.example.test/" + name, AuthMode: "oauth",
		ClientID: "client-" + name, AccessToken: "access-0", RefreshToken: refreshToken,
		TokenEndpoint: "https://auth.example.test/token",
	}); err != nil {
		t.Fatalf("Create account: %v", err)
	}
	t.Cleanup(func() { deletePgMultiAccount(store, name) })
	a, ok := store.Account(name)
	if !ok {
		t.Fatal("created account is not readable")
	}
	return a
}

// rotatingProvider is an OAuth token endpoint that rotates refresh tokens
// and revokes the whole family when a spent token is presented again — the
// provider behaviour that makes a double refresh fatal.
func deletePgMultiAccount(store *PgStore, name string) {
	if a, ok := store.Account(name); ok {
		_ = store.Delete(context.Background(), name, a.IncarnationID, a.Revision)
	}
}

type rotatingProvider struct {
	mu      sync.Mutex
	current string
	issued  int
	reused  []string
	// inFlight detects overlap: a second refresh while one is running is the
	// cross-instance race the credential lease must prevent.
	inFlight atomic.Int32
	overlap  atomic.Bool
}

func (p *rotatingProvider) refresh(_ context.Context, _ *upstreamoauth.Metadata, refreshToken, _, _ string) (*upstreamoauth.Tokens, error) {
	if p.inFlight.Add(1) > 1 {
		p.overlap.Store(true)
	}
	defer p.inFlight.Add(-1)
	time.Sleep(15 * time.Millisecond) // the provider round trip
	p.mu.Lock()
	defer p.mu.Unlock()
	if refreshToken != p.current {
		p.reused = append(p.reused, refreshToken)
		return nil, errors.New("invalid_grant: refresh token already used")
	}
	p.issued++
	p.current = fmt.Sprintf("refresh-%d", p.issued)
	return &upstreamoauth.Tokens{AccessToken: fmt.Sprintf("access-%d", p.issued), RefreshToken: p.current}, nil
}

func TestPgMultiInstanceRefreshNeverSpendsATokenTwice(t *testing.T) {
	a, b := newPgInstancePair(t)
	account := newPgMultiAccount(t, a.store, "refresh-0")
	provider := &rotatingProvider{current: "refresh-0"}
	a.gw.refreshTokens = provider.refresh
	b.gw.refreshTokens = provider.refresh

	const perInstance = 6
	var wg sync.WaitGroup
	errs := make(chan error, 2*perInstance)
	for _, inst := range []*pgInstance{a, b} {
		for range perInstance {
			wg.Add(1)
			go func(g *Gateway) {
				defer wg.Done()
				errs <- g.refreshAccount(context.Background(), account.Name, account.IncarnationID, "")
			}(inst.gw)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("refresh failed: %v", err)
		}
	}
	if provider.overlap.Load() {
		t.Fatal("two instances refreshed the same credential concurrently")
	}
	if len(provider.reused) > 0 {
		t.Fatalf("spent refresh tokens were presented again: %v", provider.reused)
	}
	stored, _ := b.store.Account(account.Name)
	want := fmt.Sprintf("refresh-%d", 2*perInstance)
	if stored.RefreshToken != want {
		t.Fatalf("stored refresh token = %q, want %q (a refresh was lost)", stored.RefreshToken, want)
	}
}

func TestPgMultiInstanceCredentialLeaseWaitsForHolder(t *testing.T) {
	a, b := newPgInstancePair(t)
	key := "mi-lease-" + newPgFixtureSuffix()
	lockA, err := a.gw.lockCredential(context.Background(), key)
	if err != nil {
		t.Fatalf("instance A lock: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := b.gw.lockCredential(ctx, key); err == nil {
		t.Fatal("instance B took a credential lease instance A holds")
	}
	lockA.unlock()
	lockB, err := b.gw.lockCredential(context.Background(), key)
	if err != nil {
		t.Fatalf("instance B lock after release: %v", err)
	}
	// A's lease is gone: it can no longer confirm, so it could never spend a
	// token B is about to spend.
	if err := lockA.confirm(context.Background()); err == nil {
		t.Fatal("a released holder confirmed a lease another instance holds")
	}
	if err := lockB.confirm(context.Background()); err != nil {
		t.Fatalf("holder could not confirm its lease: %v", err)
	}
	lockB.unlock()
}

func TestPgMultiInstanceConnectFinishesOnTheOtherInstance(t *testing.T) {
	a, b := newPgInstancePair(t)
	connA, connB := NewConnector(a.store, a.gw), NewConnector(b.store, b.gw)
	var exchanged atomic.Int32
	connB.exchange = func(_ context.Context, meta *upstreamoauth.Metadata, code, redirectURI, clientID, clientSecret, verifier string) (*upstreamoauth.Tokens, error) {
		exchanged.Add(1)
		if code != "code-1" || verifier != "verifier-1" || clientSecret != "secret-1" || meta.TokenEndpoint != "https://auth.example.test/token" {
			return nil, fmt.Errorf("pending flow did not survive the hop: code=%q verifier=%q secret=%q meta=%+v", code, verifier, clientSecret, meta)
		}
		return &upstreamoauth.Tokens{AccessToken: "access-1", RefreshToken: "refresh-1"}, nil
	}
	connA.exchange = connB.exchange
	name := "mi" + newPgFixtureSuffix()[:12]
	t.Cleanup(func() { deletePgMultiAccount(a.store, name) })
	state := "state-" + newPgFixtureSuffix()
	// StartConnect's network discovery is not under test; its pending flow is.
	if err := connA.putPending(context.Background(), state, &pendingConnect{
		name: name, label: "Hop", url: "https://mcp.example.test/" + name,
		clientID: "client-1", clientSecret: "secret-1", verifier: "verifier-1",
		meta:        &upstreamoauth.Metadata{TokenEndpoint: "https://auth.example.test/token", AuthorizationEndpoint: "https://auth.example.test/authorize"},
		redirectURI: "https://engine.example.test/api/oauth/callback", created: time.Now(),
	}); err != nil {
		t.Fatalf("start on A: %v", err)
	}
	var raw string
	if err := a.store.pool.QueryRow(context.Background(), `SELECT payload FROM narthex_upstream_oauth_connects WHERE state_hash=$1`, pendingConnectStateHash(state)).Scan(&raw); err != nil {
		t.Fatalf("pending flow not durable: %v", err)
	}
	if !strings.HasPrefix(raw, encPrefix) || strings.Contains(raw, "secret-1") || strings.Contains(raw, "verifier-1") {
		t.Fatal("pending flow is not sealed at rest")
	}

	got, tools, err := connB.FinishConnect(context.Background(), state, "code-1")
	if err != nil || got != name || tools != 1 {
		t.Fatalf("finish on B = %q, %d, %v", got, tools, err)
	}
	stored, ok := a.store.Account(name)
	if !ok || stored.RefreshToken != "refresh-1" {
		t.Fatalf("account not persisted by the finishing instance: %+v", stored)
	}
	if _, _, err := connA.FinishConnect(context.Background(), state, "code-1"); err == nil {
		t.Fatal("a consumed connect state was accepted again on the other instance")
	}
	if exchanged.Load() != 1 {
		t.Fatalf("code exchanged %d times, want 1", exchanged.Load())
	}
}

func TestPgMultiInstanceExpiredConnectIsRejected(t *testing.T) {
	a, b := newPgInstancePair(t)
	state := "state-" + newPgFixtureSuffix()
	if err := NewConnector(a.store, a.gw).putPending(context.Background(), state, &pendingConnect{
		name: "expired", url: "https://mcp.example.test/x", clientID: "c", verifier: "v",
		meta: &upstreamoauth.Metadata{}, created: time.Now().Add(-pendingConnectTTL - time.Minute),
	}); err != nil {
		t.Fatalf("put: %v", err)
	}
	if _, _, err := NewConnector(b.store, b.gw).FinishConnect(context.Background(), state, "code"); err == nil {
		t.Fatal("expired connect state accepted")
	}
}

func TestPgMultiInstanceProjectionFollowsOtherInstance(t *testing.T) {
	a, b := newPgInstancePair(t)
	ctx := context.Background()
	b.gw.SyncProjection(ctx) // B starts current

	// An account connected through A appears on B's aggregate /mcp.
	account := newPgMultiAccount(t, a.store, "refresh-0")
	if _, err := a.gw.AddAccount(ctx, account.Name); err != nil {
		t.Fatalf("A AddAccount: %v", err)
	}
	toolName := account.Name + "__search"
	if b.mcp.GetTool(toolName) != nil {
		t.Fatal("B already had the tool before syncing")
	}
	syncUntil(t, b.gw, func() bool { return b.mcp.GetTool(toolName) != nil })

	// A connector created through A is routable and authorizable on B,
	// with the same token epoch.
	slug := "mi" + newPgFixtureSuffix()[:12]
	t.Cleanup(func() {
		_, _ = a.store.pool.Exec(context.Background(), `DELETE FROM narthex_connectors WHERE slug=$1`, slug)
	})
	if err := a.gw.UpsertConnector(ctx, VirtualConnector{Slug: slug, Label: "Hop", Tools: map[string][]string{account.Name: {"search"}}}); err != nil {
		t.Fatalf("A UpsertConnector: %v", err)
	}
	if _, ok := b.gw.ConnectorHandler(slug); ok {
		t.Fatal("B served the connector before syncing")
	}
	syncUntil(t, b.gw, func() bool { _, ok := b.gw.ConnectorHandler(slug); return ok })
	epochA, _ := a.gw.ConnectorEpoch(slug)
	epochB, ok := b.gw.ConnectorEpoch(slug)
	if !ok || epochA == "" || epochA != epochB {
		t.Fatalf("connector epochs differ across instances: A=%q B=%q", epochA, epochB)
	}

	// Deleting it through A retires it on B, so B stops honouring its epoch.
	if err := a.gw.DeleteConnector(ctx, slug); err != nil {
		t.Fatalf("A DeleteConnector: %v", err)
	}
	syncUntil(t, b.gw, func() bool { _, ok := b.gw.ConnectorEpoch(slug); return !ok })

	// Deleting the account through A removes its tools from B.
	current, _ := a.store.Account(account.Name)
	if err := a.store.Delete(ctx, account.Name, current.IncarnationID, current.Revision); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	a.gw.RemoveAccount(account.Name, account.IncarnationID)
	syncUntil(t, b.gw, func() bool { return b.mcp.GetTool(toolName) == nil })
}

// syncUntil forces B's next projection check and waits for cond, giving the
// background re-list time to land.
func syncUntil(t *testing.T, g *Gateway, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.coord.projection.checkedAt.Store(0)
		g.SyncProjection(context.Background())
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("instance did not converge on the other instance's change")
}

func TestPgMultiInstanceMCPSessionContinuesOnOtherInstance(t *testing.T) {
	a, b := newPgInstancePair(t)
	echo := mcp.NewTool("echo", mcp.WithString("text"))
	for _, inst := range []*pgInstance{a, b} {
		name := inst.mcp
		inst.mcp.AddTool(echo, func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			_ = name
			return mcp.NewToolResultText("echo:" + req.GetString("text", "")), nil
		})
	}
	srvA := httptest.NewServer(a.gw.WithFreshProjection(NewStreamableMCPHandler(a.mcp, "/mcp")))
	defer srvA.Close()
	srvB := httptest.NewServer(b.gw.WithFreshProjection(NewStreamableMCPHandler(b.mcp, "/mcp")))
	defer srvB.Close()

	post := func(base, session string, body map[string]any) (*http.Response, string) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, base+"/mcp", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
			req.Header.Set("MCP-Protocol-Version", "2025-06-18")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp, string(data)
	}
	resp, _ := post(srvA.URL, "", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}},
	})
	session := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || session == "" {
		t.Fatalf("initialize on A: status=%d session=%q", resp.StatusCode, session)
	}
	// The client's next requests land on B, which never saw initialize.
	if resp, _ := post(srvB.URL, session, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("initialized notification on B: status=%d", resp.StatusCode)
	}
	resp, body := post(srvB.URL, session, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "echo", "arguments": map[string]any{"text": "hop"}},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "echo:hop") {
		t.Fatalf("tools/call on B with A's session: status=%d body=%s", resp.StatusCode, body)
	}
}

func TestPgMultiInstanceApprovalDecidedOnOtherInstance(t *testing.T) {
	a, b := newPgInstancePair(t)
	id := newApprovalID()
	t.Cleanup(func() { _, _ = a.store.pool.Exec(context.Background(), `DELETE FROM pending_calls WHERE id=$1`, id) })
	if err := a.store.LogPending(context.Background(), lifecyclePending(id, time.Now().Add(time.Minute))); err != nil {
		t.Fatalf("LogPending: %v", err)
	}
	done := make(chan bool, 1)
	go func() {
		approved, _ := a.gw.WaitDecision(context.Background(), id, 10*time.Second)
		done <- approved
	}()
	time.Sleep(50 * time.Millisecond)
	if err := b.gw.Decide(context.Background(), id, ApprovalApproved); err != nil {
		t.Fatalf("decide on B: %v", err)
	}
	select {
	case approved := <-done:
		if !approved {
			t.Fatal("waiter on A did not see B's approval")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter on A never observed B's decision")
	}
}

func TestPgMultiInstanceWatchLeaseHasOneLeader(t *testing.T) {
	a, b := newPgInstancePair(t)
	ctx := context.Background()
	name := "engine:test-watch-" + newPgFixtureSuffix()
	a.gw.coord.watchName, b.gw.coord.watchName = name, name
	t.Cleanup(func() {
		_, _ = a.store.pool.Exec(context.Background(), `DELETE FROM narthex_engine_leases WHERE name=$1`, name)
	})
	if !a.gw.holdWatchLease(ctx) {
		t.Fatal("A did not take a free watch lease")
	}
	if b.gw.holdWatchLease(ctx) {
		t.Fatal("B took the watch lease A holds")
	}
	if !a.gw.holdWatchLease(ctx) {
		t.Fatal("A could not renew its own watch lease")
	}
	b.gw.alertState = map[string]string{"stale": "down"}
	a.gw.releaseWatchLease()
	if !b.gw.holdWatchLease(ctx) {
		t.Fatal("B did not take over a released watch lease")
	}
	if b.gw.alertState != nil {
		t.Fatal("a new watch leader kept alert state it did not load")
	}
}

func TestPgMultiInstanceLeaseWindowRunsOnce(t *testing.T) {
	a, b := newPgInstancePair(t)
	name := "engine:test-window-" + newPgFixtureSuffix()
	t.Cleanup(func() {
		_, _ = a.store.pool.Exec(context.Background(), `DELETE FROM narthex_engine_leases WHERE name=$1`, name)
	})
	ran := 0
	for _, inst := range []*pgInstance{a, b, a, b} {
		if claimLeaseWindow(context.Background(), inst.store, name, time.Minute) {
			ran++
		}
	}
	if ran != 1 {
		t.Fatalf("window claimed %d times, want 1", ran)
	}
}

func TestPgEncryptExistingSealsInPlaceWithoutRewritingSealedRows(t *testing.T) {
	a, _ := newPgInstancePair(t)
	ctx := context.Background()
	account := newPgMultiAccount(t, a.store, "refresh-0")
	// A plaintext legacy value is sealed...
	if _, err := a.store.pool.Exec(ctx, `UPDATE narthex_accounts SET refresh_token='legacy-plain' WHERE name=$1`, account.Name); err != nil {
		t.Fatal(err)
	}
	if err := a.store.encryptAccountSecretsInPlace(ctx); err != nil {
		t.Fatalf("encrypt in place: %v", err)
	}
	var sealed string
	_ = a.store.pool.QueryRow(ctx, `SELECT refresh_token FROM narthex_accounts WHERE name=$1`, account.Name).Scan(&sealed)
	if !strings.HasPrefix(sealed, encPrefix) {
		t.Fatalf("legacy plaintext not sealed: %q", sealed)
	}
	if got, _ := a.store.Account(account.Name); got.RefreshToken != "legacy-plain" {
		t.Fatalf("sealed value reads back %q", got.RefreshToken)
	}
	// ...and an already-sealed row is left byte-for-byte alone, so a booting
	// replica can never write back an older token than a serving one stored.
	if err := a.store.encryptAccountSecretsInPlace(ctx); err != nil {
		t.Fatal(err)
	}
	var again string
	_ = a.store.pool.QueryRow(ctx, `SELECT refresh_token FROM narthex_accounts WHERE name=$1`, account.Name).Scan(&again)
	if again != sealed {
		t.Fatal("an already-sealed secret was rewritten")
	}
}

func TestPgMultiInstanceBlockersNoneOnPgStore(t *testing.T) {
	a, _ := newPgInstancePair(t)
	if got := MultiInstanceBlockers(a.store, false); got != nil {
		t.Fatalf("PgStore blockers = %v, want none", got)
	}
	if got := MultiInstanceBlockers(a.store, true); len(got) != 1 || got[0] != "generated_engine_secret" {
		t.Fatalf("generated secret blockers = %v", got)
	}
}

// projectionBumps runs write in one REPEATABLE READ transaction, fires its
// deferred triggers, and reports how far that transaction alone advanced the
// projection version: the snapshot hides every other session's commits.
func projectionBumps(t *testing.T, store *PgStore, write func(pgx.Tx) error) int64 {
	t.Helper()
	ctx := context.Background()
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var before, after int64
	if err := tx.QueryRow(ctx, `SELECT version FROM narthex_projection_version WHERE id=1`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := write(tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT version FROM narthex_projection_version WHERE id=1`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	return after - before
}

func TestPgProjectionVersionIgnoresTokenAndNoOpWrites(t *testing.T) {
	a, _ := newPgInstancePair(t)
	account := newPgMultiAccount(t, a.store, "refresh-0")
	exec := func(sql string, args ...any) func(pgx.Tx) error {
		return func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), sql, args...); return err }
	}
	if n := projectionBumps(t, a.store, exec(`UPDATE narthex_accounts SET access_token='a2', refresh_token='r2' WHERE name=$1`, account.Name)); n != 0 {
		t.Fatalf("a token refresh advanced the projection version by %d", n)
	}
	if n := projectionBumps(t, a.store, exec(`UPDATE narthex_accounts SET label=label, revision=revision WHERE name=$1`, account.Name)); n != 0 {
		t.Fatalf("an identical account write advanced the projection version by %d", n)
	}
	if n := projectionBumps(t, a.store, exec(`UPDATE narthex_accounts SET disabled_tools=ARRAY['search'], revision=revision+1 WHERE name=$1`, account.Name)); n != 1 {
		t.Fatalf("a tool policy edit advanced the projection version by %d, want 1", n)
	}
	if n := projectionBumps(t, a.store, exec(`UPDATE narthex_accounts SET access_token='', refresh_token='' WHERE name=$1`, account.Name)); n != 1 {
		t.Fatalf("losing the credential advanced the projection version by %d, want 1", n)
	}
	slug := "mi" + newPgFixtureSuffix()[:12]
	t.Cleanup(func() {
		_, _ = a.store.pool.Exec(context.Background(), `DELETE FROM narthex_connectors WHERE slug=$1`, slug)
	})
	if err := a.store.UpsertConnector(context.Background(), VirtualConnector{Slug: slug, Label: "L", Tools: map[string][]string{}, Epoch: "e1"}); err != nil {
		t.Fatal(err)
	}
	if n := projectionBumps(t, a.store, exec(`UPDATE narthex_connectors SET label=label WHERE slug=$1`, slug)); n != 0 {
		t.Fatalf("an identical connector write advanced the projection version by %d", n)
	}
	if n := projectionBumps(t, a.store, exec(`UPDATE narthex_connectors SET label='M' WHERE slug=$1`, slug)); n != 1 {
		t.Fatalf("a connector edit advanced the projection version by %d, want 1", n)
	}
}

func TestPgMultiInstanceRelistRetriesAFailedListing(t *testing.T) {
	previous := aggregationRetryDelays
	aggregationRetryDelays = []time.Duration{50 * time.Millisecond, 50 * time.Millisecond}
	t.Cleanup(func() { aggregationRetryDelays = previous })
	a, b := newPgInstancePair(t)
	ctx := context.Background()
	b.gw.SyncProjection(ctx)
	var listings atomic.Int32
	b.gw.listTools = func(context.Context, Account) ([]mcp.Tool, error) {
		if listings.Add(1) == 1 {
			return nil, errors.New("503 provider briefly unavailable")
		}
		return []mcp.Tool{mcp.NewTool("search")}, nil
	}
	account := newPgMultiAccount(t, a.store, "refresh-0")
	if _, err := a.gw.AddAccount(ctx, account.Name); err != nil {
		t.Fatal(err)
	}
	toolName := account.Name + "__search"
	b.gw.coord.projection.checkedAt.Store(0)
	b.gw.SyncProjection(ctx) // one sync only: the retry must come from B itself
	deadline := time.Now().Add(5 * time.Second)
	for b.mcp.GetTool(toolName) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("a failed re-list on B was never retried (listings=%d)", listings.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A leader that dies without releasing (crash, OOM kill: no SIGTERM) is
// replaced within the watch lease TTL, and a leader whose renewal is refused
// stops its in-flight watch work.
func TestPgMultiInstanceWatchLeaderCrashIsTakenOverWithinTTL(t *testing.T) {
	a, b := newPgInstancePair(t)
	name := "engine:test-watch-" + newPgFixtureSuffix()
	const ttl = 1500 * time.Millisecond
	for _, inst := range []*pgInstance{a, b} {
		inst.gw.coord.watchName = name
		inst.gw.coord.watchTTLOverride = ttl
		inst.gw.coord.watchRenewOverride = 100 * time.Millisecond
	}
	t.Cleanup(func() {
		_, _ = a.store.pool.Exec(context.Background(), `DELETE FROM narthex_engine_leases WHERE name=$1`, name)
	})

	// A leads and heartbeats: B cannot take over even well past one TTL.
	aCtx, killA := context.WithCancel(context.Background())
	aRenewing := make(chan struct{})
	go func() {
		defer close(aRenewing)
		for aCtx.Err() == nil { // renewWatchLease without the release on exit
			a.gw.holdWatchLease(aCtx)
			select {
			case <-aCtx.Done():
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	waitWithin(t, 2*time.Second, func() bool { _, _, ok := a.gw.watchLeaderContext(context.Background()); return ok })
	leaderWork, stopWork, _ := a.gw.watchLeaderContext(context.Background())
	defer stopWork()
	deadline := time.Now().Add(2 * ttl)
	for time.Now().Before(deadline) {
		if b.gw.holdWatchLease(context.Background()) {
			t.Fatal("B took the watch lease while A was heartbeating it")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// A dies: no release, no more renewals.
	killA()
	<-aRenewing
	died := time.Now()
	waitWithin(t, 2*ttl, func() bool { return b.gw.holdWatchLease(context.Background()) })
	if took := time.Since(died); took > ttl+ttl/2 {
		t.Fatalf("B took over %s after A died, want within the %s TTL", took, ttl)
	}

	// B's watch loop is woken to run the tick it skipped as a follower,
	// rather than waiting for its next interval.
	b.gw.coord.tickMissed.Store(true)
	select {
	case <-b.gw.coord.leaderGainedChan():
	default:
		t.Fatal("taking over did not wake B's watch loop")
	}

	// Were A only paused, its next renewal is refused and its watch work stops.
	if a.gw.holdWatchLease(context.Background()) {
		t.Fatal("A renewed a lease B now holds")
	}
	// The work context follows the leader context through context.AfterFunc,
	// which cancels on its own goroutine: allow it a moment to run.
	select {
	case <-leaderWork.Done():
	case <-time.After(time.Second):
		t.Fatal("A kept doing watch work after losing the lease")
	}
}

func waitWithin(t *testing.T, limit time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

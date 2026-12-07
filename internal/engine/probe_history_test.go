package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
)

func TestProbeDayRank(t *testing.T) {
	cases := []struct {
		name    string
		row     AccountHealth
		stalled bool
		streak  int
		alerted bool
		want    int
	}{
		{"ok", AccountHealth{Status: healthStatusOK, LatencyMs: 120}, false, 0, false, probeRankUp},
		{"slow ok", AccountHealth{Status: healthStatusOK, LatencyMs: 2000}, false, 0, false, probeRankDegraded},
		{"first timeout", AccountHealth{Status: healthStatusTimeout}, false, 1, false, probeRankDegraded},
		{"repeated timeout", AccountHealth{Status: healthStatusTimeout}, false, 2, false, probeRankDown},
		{"first unreachable", AccountHealth{Status: healthStatusUnreachable}, false, 1, false, probeRankDegraded},
		{"repeated unreachable", AccountHealth{Status: healthStatusUnreachable}, false, 3, false, probeRankDown},
		{"stalled timeout", AccountHealth{Status: healthStatusTimeout}, true, 5, false, 0},
		{"stalled unreachable still counts", AccountHealth{Status: healthStatusUnreachable}, true, 2, false, probeRankDown},
		{"auth expired", AccountHealth{Status: healthStatusAuthExpired}, false, 1, false, probeRankDown},
		{"unknown status is unreachable", AccountHealth{Status: "error"}, false, 1, false, probeRankDegraded},
		{"never authorized", AccountHealth{Status: healthStatusNeedsAuth}, false, 1, false, 0},
		{"probe in flight", AccountHealth{Status: healthStatusTimeout, internalErr: errHealthProbeInFlight}, false, 9, false, 0},
		{"timeout on an already-alerted account after a restart", AccountHealth{Status: healthStatusTimeout}, false, 1, true, probeRankDown},
		{"caller abandoned", AccountHealth{Status: healthStatusTimeout, internalErr: errHealthProbeCallerAbandoned}, false, 9, false, 0},
	}
	for _, tc := range cases {
		if got := probeDayRank(tc.row, tc.stalled, tc.streak, tc.alerted); got != tc.want {
			t.Errorf("%s: rank = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// writeCountingStore counts the probe-history writes that reach the store.
type writeCountingStore struct {
	*FileStore
	writes int
}

func (s *writeCountingStore) RecordProbeDay(ctx context.Context, account, day string, rank int) error {
	s.writes++
	return s.FileStore.RecordProbeDay(ctx, account, day, rank)
}

func probeHistoryGateway(t *testing.T, path string, now *time.Time) (*Gateway, *writeCountingStore) {
	t.Helper()
	fs, err := LoadFileStore(path)
	if err != nil {
		t.Fatalf("file store: %v", err)
	}
	store := &writeCountingStore{FileStore: fs}
	g := NewGateway(store, server.NewMCPServer("test", "0.0.0"))
	g.probeHistory.now = func() time.Time { return *now }
	return g, store
}

func TestProbeHistoryKeepsWorstOfDayAndWritesOnlyWhenWorse(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 16, 8, 0, 0, 0, time.UTC)
	g, store := probeHistoryGateway(t, filepath.Join(t.TempDir(), "accounts.json"), &now)
	sweep := func(rows ...AccountHealth) { g.evalAlerts(ctx, rows) }
	ok := AccountHealth{UUID: "linear", Status: healthStatusOK}

	for i := 0; i < 5; i++ {
		sweep(ok)
	}
	if store.writes != 1 {
		t.Fatalf("five healthy sweeps wrote %d time(s), want 1", store.writes)
	}
	sweep(AccountHealth{UUID: "linear", Status: healthStatusTimeout}) // first transient: degraded
	sweep(ok)
	sweep(AccountHealth{UUID: "linear", Status: healthStatusTimeout})
	sweep(AccountHealth{UUID: "linear", Status: healthStatusUnreachable}) // second in a row: down
	for i := 0; i < 5; i++ {
		sweep(ok)
	}
	if store.writes != 3 {
		t.Fatalf("up -> degraded -> down wrote %d time(s), want 3", store.writes)
	}
	history, _ := store.ProbeHistory(ctx, "2026-11-01")
	if got := history["linear"]["2026-11-16"]; got != probeRankDown {
		t.Fatalf("today's rank = %d, want down after a recovery", got)
	}

	// The next UTC day starts clean and is written again.
	now = now.Add(20 * time.Hour)
	sweep(ok)
	history, _ = store.ProbeHistory(ctx, "2026-11-01")
	if history["linear"]["2026-11-17"] != probeRankUp || history["linear"]["2026-11-16"] != probeRankDown {
		t.Fatalf("history across midnight = %v", history["linear"])
	}
}

func TestProbeHistorySkipsUninformativeRows(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 16, 8, 0, 0, 0, time.UTC)
	g, store := probeHistoryGateway(t, filepath.Join(t.TempDir(), "accounts.json"), &now)
	for i := 0; i < 3; i++ { // an Engine stall: every probe timed out
		g.evalAlerts(ctx, []AccountHealth{
			{UUID: "linear", Status: healthStatusTimeout},
			{UUID: "notion", Status: healthStatusTimeout},
			{UUID: "figma", Status: healthStatusNeedsAuth},
		})
	}
	if store.writes != 0 {
		t.Fatalf("stalled sweeps and never-authorized accounts wrote %d row(s), want none", store.writes)
	}
}

func TestProbeHistoryPrunesOldDaysAndDeletedAccounts(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "accounts.json")
	now := time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)
	g, _ := probeHistoryGateway(t, path, &now)
	for day := 0; day < 40; day++ {
		g.evalAlerts(ctx, []AccountHealth{{UUID: "linear", Status: healthStatusOK}, {UUID: "gone", Status: healthStatusOK}})
		now = now.AddDate(0, 0, 1)
	}
	// "gone" was deleted; the first sweep of a new day prunes it.
	g.evalAlerts(ctx, []AccountHealth{{UUID: "linear", Status: healthStatusOK}})

	// Prune results survive a restart.
	reloaded, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	history, _ := reloaded.ProbeHistory(ctx, "2000-01-01")
	if _, ok := history["gone"]; ok {
		t.Fatalf("deleted account kept history: %v", history["gone"])
	}
	if n := len(history["linear"]); n != probeHistoryDays {
		t.Fatalf("linear kept %d day(s), want %d", n, probeHistoryDays)
	}
	oldest := now.AddDate(0, 0, -(probeHistoryDays - 1)).Format(probeDayLayout)
	for day := range history["linear"] {
		if day < oldest {
			t.Fatalf("day %s survived the %d-day window (oldest %s)", day, probeHistoryDays, oldest)
		}
	}
}

func TestFileStoreProbeHistoryNeverLowersADay(t *testing.T) {
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	probeHistoryStoreContract(t, fs)
}

// probeHistoryStoreContract is shared by FileStore and PgStore. account must
// be unique to the test so a shared Postgres database stays isolated.
func probeHistoryStoreContract(t *testing.T, s ProbeHistoryStore) {
	t.Helper()
	ctx := context.Background()
	account := "probe-history-" + newPgFixtureSuffix()
	for _, rank := range []int{probeRankDegraded, probeRankUp, probeRankDown, probeRankDegraded} {
		if err := s.RecordProbeDay(ctx, account, "2026-11-15", rank); err != nil {
			t.Fatalf("RecordProbeDay: %v", err)
		}
	}
	if err := s.RecordProbeDay(ctx, account, "2026-10-01", probeRankUp); err != nil {
		t.Fatal(err)
	}
	history, err := s.ProbeHistory(ctx, "2026-11-01")
	if err != nil {
		t.Fatal(err)
	}
	if got := history[account]; len(got) != 1 || got["2026-11-15"] != probeRankDown {
		t.Fatalf("history since 2026-11-01 = %v, want only 2026-11-15 = down", got)
	}
	if err := s.PruneProbeHistory(ctx, "2026-11-01", []string{account}); err != nil {
		t.Fatal(err)
	}
	if history, _ = s.ProbeHistory(ctx, "2000-01-01"); len(history[account]) != 1 {
		t.Fatalf("prune by day kept %v", history[account])
	}
	if err := s.PruneProbeHistory(ctx, "2000-01-01", nil); err != nil {
		t.Fatal(err)
	}
	if history, _ = s.ProbeHistory(ctx, "2000-01-01"); len(history[account]) != 0 {
		t.Fatalf("prune of a deleted account kept %v", history[account])
	}
}

func TestPgStoreProbeHistory(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres integration test")
	}
	store, err := NewPgStore(context.Background(), dsn)
	if err != nil {
		t.Fatalf("NewPgStore: %v", err)
	}
	defer store.Close()
	// The contract's final prune keeps no account, so it would wipe every
	// other test's rows in a shared database; run the per-account half only.
	probeHistoryStoreContractPg(t, store)
}

func probeHistoryStoreContractPg(t *testing.T, s *PgStore) {
	t.Helper()
	ctx := context.Background()
	account := "probe-history-" + newPgFixtureSuffix()
	t.Cleanup(func() { _, _ = s.pool.Exec(ctx, `DELETE FROM narthex_probe_history WHERE account=$1`, account) })
	for _, rank := range []int{probeRankDegraded, probeRankUp, probeRankDown, probeRankDegraded} {
		if err := s.RecordProbeDay(ctx, account, "2026-11-15", rank); err != nil {
			t.Fatalf("RecordProbeDay: %v", err)
		}
	}
	if err := s.RecordProbeDay(ctx, account, "2026-10-01", probeRankUp); err != nil {
		t.Fatal(err)
	}
	history, err := s.ProbeHistory(ctx, "2026-11-01")
	if err != nil {
		t.Fatal(err)
	}
	if got := history[account]; len(got) != 1 || got["2026-11-15"] != probeRankDown {
		t.Fatalf("history since 2026-11-01 = %v, want only 2026-11-15 = down", got)
	}
	var days int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM narthex_probe_history WHERE account=$1`, account).Scan(&days); err != nil || days != 2 {
		t.Fatalf("stored days = %d (%v), want 2", days, err)
	}
}

func TestConsoleUptimeServesRecordedDays(t *testing.T) {
	mux, token, g := newConnectorConsole(t, map[string][]string{"linear": nil, "notion": nil})
	store := g.store.(ProbeHistoryStore)
	ctx := context.Background()
	today := time.Now().UTC()
	old := today.AddDate(0, 0, -probeHistoryDays).Format(probeDayLayout)
	yesterday := today.AddDate(0, 0, -1).Format(probeDayLayout)
	for _, row := range []struct {
		account, day string
		rank         int
	}{
		{"linear", old, probeRankDown}, // outside the window: not served
		{"linear", yesterday, probeRankDegraded},
		{"linear", today.Format(probeDayLayout), probeRankUp},
		{"deleted", yesterday, probeRankDown}, // no such account: not served
	} {
		if err := store.RecordProbeDay(ctx, row.account, row.day, row.rank); err != nil {
			t.Fatal(err)
		}
	}

	if rec := requestStatus(mux, http.MethodGet, "/api/uptime", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/uptime without auth = %d, want 401", rec.Code)
	}
	if rec, _ := doJSON(t, mux, token, http.MethodPost, "/api/uptime", "{}"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/uptime = %d, want 405", rec.Code)
	}
	rec, _ := doJSON(t, mux, token, http.MethodGet, "/api/uptime", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/uptime = %d: %s", rec.Code, rec.Body)
	}
	var rows []AccountUptime
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	byAccount := map[string][]ProbeDay{}
	for _, row := range rows {
		byAccount[row.UUID] = row.Days
	}
	if len(rows) != 2 || byAccount["notion"] == nil || len(byAccount["notion"]) != 0 {
		t.Fatalf("rows = %s, want linear and an empty (not null) notion", rec.Body)
	}
	want := []ProbeDay{{Day: yesterday, Status: "degraded"}, {Day: today.Format(probeDayLayout), Status: "up"}}
	if got := byAccount["linear"]; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("linear days = %v, want %v", got, want)
	}
}

func TestOperatorUptimeListsOnlyAccountsItCanSee(t *testing.T) {
	mux, store, key, now, _ := countingNamespaceConsole(t)
	day := time.Now().UTC().Format(probeDayLayout)
	for _, account := range []string{"team_notion", "team_linear", "private_notion"} {
		if err := store.RecordProbeDay(context.Background(), account, day, probeRankUp); err != nil {
			t.Fatal(err)
		}
	}
	response := hostedNamespaceRequest(t, mux, key, now, "usr_operator", "operator", http.MethodGet, "/api/uptime", "")
	if response.Code != http.StatusOK {
		t.Fatalf("operator GET /api/uptime = %d: %s", response.Code, response.Body)
	}
	var rows []AccountUptime
	if err := json.Unmarshal(response.Body.Bytes(), &rows); err != nil || len(rows) != 2 {
		t.Fatalf("operator uptime = %s (err %v), want the two Team accounts", response.Body, err)
	}
	for _, row := range rows {
		if row.UUID == "private_notion" {
			t.Fatalf("operator saw a private account's history: %s", response.Body)
		}
	}
}

func TestProbeHistoryKeepsKnownDownAccountDownAfterRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "accounts.json")
	now := time.Date(2026, 11, 16, 8, 0, 0, 0, time.UTC)
	down := AccountHealth{UUID: "linear", Status: healthStatusUnreachable}
	g, _ := probeHistoryGateway(t, path, &now)
	g.evalAlerts(ctx, []AccountHealth{down})
	g.evalAlerts(ctx, []AccountHealth{down}) // second failure: alerted, down

	// A fresh Engine over the same store: failStreak restarts at zero, but the
	// persisted alert says the account is still down.
	now = now.Add(24 * time.Hour)
	restarted, store := probeHistoryGateway(t, path, &now)
	restarted.evalAlerts(ctx, []AccountHealth{down})
	history, _ := store.ProbeHistory(ctx, "2026-11-01")
	if got := history["linear"]["2026-11-17"]; got != probeRankDown {
		t.Fatalf("known-down account after restart ranked %d, want down", got)
	}
}

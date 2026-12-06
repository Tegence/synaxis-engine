package engine

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sort"
	"time"
)

// Probe history: the worst status each account reached on each UTC day, kept
// for probeHistoryDays and fed only by the watch loop's health sweep (see
// evalAlerts). Console polls and "probe now" never write it, so one sweep per
// interval is the only source and a day's row changes at most three times
// (nothing -> up -> degraded -> down).

const (
	probeHistoryDays = 30
	// probeDegradedLatency marks a successful but slow probe as degraded. It
	// matches the console's own "slow" threshold.
	probeDegradedLatency = 1500 // ms
	probeDayLayout       = "2006-01-02"
)

// Day ranks, ordered so a larger rank is a worse day. 0 means "no record".
const (
	probeRankUp       = 1
	probeRankDegraded = 2
	probeRankDown     = 3
)

var probeRankStatus = map[int]string{probeRankUp: "up", probeRankDegraded: "degraded", probeRankDown: "down"}

// ProbeHistoryStore persists the per-account worst-of-day ranks.
type ProbeHistoryStore interface {
	// RecordProbeDay stores rank for account on day unless the stored rank is
	// already as bad or worse.
	RecordProbeDay(ctx context.Context, account, day string, rank int) error
	// ProbeHistory returns account -> day -> rank for every day >= since.
	ProbeHistory(ctx context.Context, since string) (map[string]map[string]int, error)
	// PruneProbeHistory deletes days before `before` and every account not
	// in keep.
	PruneProbeHistory(ctx context.Context, before string, keep []string) error
}

// probeHistoryRecorder is the watch loop's write-side cache, guarded by
// Gateway.alertMu: it remembers what it already stored for today so a sweep
// only reaches the store when a day gets worse.
type probeHistoryRecorder struct {
	now       func() time.Time // nil = time.Now; tests pin the clock
	stored    map[string]probeDayMark
	prunedDay string
}

type probeDayMark struct {
	day  string
	rank int
}

func (r *probeHistoryRecorder) clock() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

// probeDayRank maps one sweep row to a day rank, or 0 when the row says
// nothing about the provider: never-authorized accounts, unanswered probes,
// and timeouts in a sweep where every probe timed out (an Engine stall). A
// transient failure is degraded until it repeats; failStreak is the alert
// loop's consecutive-failure count, already updated for this row. alerted
// means an outstanding down alert, which persists across restarts while
// failStreak does not: a known-down account stays down after a restart.
func probeDayRank(h AccountHealth, stalled bool, failStreak int, alerted bool) int {
	if errors.Is(h.internalErr, errHealthProbeInFlight) || errors.Is(h.internalErr, errHealthProbeCallerAbandoned) || errors.Is(h.internalErr, context.Canceled) {
		return 0
	}
	status, _, _ := healthPresentation(h.Status)
	switch status {
	case healthStatusNeedsAuth:
		return 0
	case healthStatusOK:
		if h.LatencyMs > probeDegradedLatency {
			return probeRankDegraded
		}
		return probeRankUp
	case healthStatusTimeout, healthStatusUnreachable:
		if stalled && status == healthStatusTimeout {
			return 0
		}
		if failStreak < 2 && !alerted {
			return probeRankDegraded
		}
		return probeRankDown
	}
	return probeRankDown
}

// recordProbeHistoryLocked writes this sweep's day ranks. Caller holds
// g.alertMu. Store errors are logged and retried by the next sweep.
func (g *Gateway) recordProbeHistoryLocked(ctx context.Context, rows []AccountHealth, stalled bool) {
	s, ok := g.store.(ProbeHistoryStore)
	if !ok {
		return
	}
	r := &g.probeHistory
	now := r.clock()
	today := now.Format(probeDayLayout)
	if r.stored == nil {
		r.stored = map[string]probeDayMark{}
	}
	accounts := make([]string, 0, len(rows))
	for _, h := range rows {
		accounts = append(accounts, h.UUID)
		rank := probeDayRank(h, stalled, g.failStreak[h.UUID], g.alertState[h.UUID] != "")
		if rank == 0 {
			continue
		}
		if mark := r.stored[h.UUID]; mark.day == today && mark.rank >= rank {
			continue
		}
		if err := s.RecordProbeDay(ctx, h.UUID, today, rank); err != nil {
			log.Printf("engine: record probe history %q: %v", h.UUID, err)
			continue
		}
		r.stored[h.UUID] = probeDayMark{day: today, rank: rank}
	}
	if r.prunedDay == today {
		return
	}
	before := now.AddDate(0, 0, -(probeHistoryDays - 1)).Format(probeDayLayout)
	if err := s.PruneProbeHistory(ctx, before, accounts); err != nil {
		log.Printf("engine: prune probe history: %v", err)
		return
	}
	r.prunedDay = today
	for account, mark := range r.stored {
		if mark.day != today {
			delete(r.stored, account)
		}
	}
}

// AccountUptime is one account's /api/uptime row. Days lists only the days
// with a record, oldest first; a missing day means no data.
type AccountUptime struct {
	UUID string     `json:"uuid"`
	Days []ProbeDay `json:"days"`
}

type ProbeDay struct {
	Day    string `json:"day"`    // UTC, YYYY-MM-DD
	Status string `json:"status"` // up | degraded | down
}

// uptimeFor reads the last probeHistoryDays days for the given accounts.
func uptimeFor(ctx context.Context, store AccountStore, accounts []Account, now time.Time) ([]AccountUptime, error) {
	history := map[string]map[string]int{}
	if s, ok := store.(ProbeHistoryStore); ok {
		since := now.UTC().AddDate(0, 0, -(probeHistoryDays - 1)).Format(probeDayLayout)
		loaded, err := s.ProbeHistory(ctx, since)
		if err != nil {
			return nil, err
		}
		history = loaded
	}
	out := make([]AccountUptime, 0, len(accounts))
	for _, a := range accounts {
		row := AccountUptime{UUID: a.Name, Days: []ProbeDay{}}
		for day, rank := range history[a.Name] {
			if status, ok := probeRankStatus[rank]; ok {
				row.Days = append(row.Days, ProbeDay{Day: day, Status: status})
			}
		}
		sort.Slice(row.Days, func(i, j int) bool { return row.Days[i].Day < row.Days[j].Day })
		out = append(out, row)
	}
	return out, nil
}

// handleUptime serves GET /api/uptime: the readable accounts' 30-day
// worst-of-day history. It takes no query (hosted actor assertions bind a
// bare path) and never probes.
func (c *ConsoleAPI) handleUptime(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	accounts := c.readableAccounts(r.Context(), actor, c.store.Accounts())
	out, err := uptimeFor(r.Context(), c.store, accounts, time.Now())
	if err != nil {
		log.Printf("engine: read probe history: %v", err)
		http.Error(w, "probe history unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

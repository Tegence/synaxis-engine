package engine

import (
	"context"
	"fmt"
	"maps"
	"sync"
	"time"
	"unicode/utf8"
)

// CallRecord is one tool invocation through the gateway — the unit of "see what
// Claude actually did end to end". Args/Result are the (optional, size-capped)
// recorded payloads: list reads return them EMPTY; only CallDetail carries them.
type CallRecord struct {
	CallerSubject        string    `json:"-"`
	AccountIncarnationID string    `json:"-"`
	AccountOwnerSubject  string    `json:"-"`
	ID                   int64     `json:"id"`
	TS                   time.Time `json:"ts"`
	Account              string    `json:"account"`
	Tool                 string    `json:"tool"`
	OK                   bool      `json:"ok"`
	Ms                   int64     `json:"ms"`
	Error                string    `json:"error,omitempty"`
	Connector            string    `json:"connector,omitempty"` // "" = default /mcp endpoint
	// EndpointKind and EndpointGeneration bind a connector-attributed audit
	// row to the exact endpoint incarnation that accepted the call. Replay
	// rejects legacy/mismatched identity rather than following a reused slug.
	EndpointKind       string `json:"endpointKind,omitempty"`
	EndpointGeneration string `json:"endpointGeneration,omitempty"`
	Decision           string `json:"decision,omitempty"` // ""|approved|denied|expired|replay
	Args               string `json:"args,omitempty"`     // detail-only (never in list reads)
	Result             string `json:"result,omitempty"`   // detail-only (never in list reads)

	// Guard is the comma-joined response-guardrail markers applied to this
	// call's result ("truncated", "redacted:N", "flagged:injection"). Tiny,
	// so unlike Args/Result it IS included in list reads — the Activity UI
	// chips on it. Empty = no guardrail fired (or raw /mcp endpoint).
	Guard string `json:"guard,omitempty"`

	// RedactedPatterns maps each matched connector redaction pattern string to
	// the number of replacements performed on this call's result. Empty when no
	// redaction rule fired or for legacy rows recorded before per-rule tracking.
	RedactedPatterns map[string]int `json:"redactedPatterns,omitempty"`

	// FlaggedSpans lists matched prompt-injection trigger substrings extracted on
	// CallDetail reads so incident triage can highlight them inline.
	FlaggedSpans []string `json:"flaggedSpans,omitempty"`

	// Triage records the operator's durable disposition for a flagged result:
	// "blocked", "approval_required", or "false_positive". Empty means the
	// finding still needs attention.
	Triage string `json:"triage,omitempty"`
}

// AuditSink records and reads back tool-call activity. PgStore persists it;
// FileStore keeps an in-memory ring for local dev. LogCall stamps TS when it
// is zero. RecentCalls is summary-only (Args/Result always empty); CallDetail
// returns the full record including payloads.
type AuditSink interface {
	LogCall(rec CallRecord)
	RecentCalls(ctx context.Context, limit int) ([]CallRecord, error)
	// RecentCallsBefore pages backward from a keyset cursor: rows with
	// (ts, id) strictly before (beforeTS, beforeID), newest-first, capped at
	// limit. This is how the Activity "Load older" control reaches history
	// past what RecentCalls' hard cap exposes.
	RecentCallsBefore(ctx context.Context, beforeTS time.Time, beforeID int64, limit int) ([]CallRecord, error)
	CallDetail(ctx context.Context, id int64) (CallRecord, bool, error)
}

// AuditTriage is the optional mutation facet for durable flagged-result
// decisions. Both built-in stores implement it.
type AuditTriage interface {
	SetCallTriage(ctx context.Context, id int64, triage string) error
}

// AuditPurger is the retention facet — implemented by stores that can delete
// audit rows older than a cutoff. Discovered by type assertion, same as
// AuditSink (FileStore's ring self-bounds, so its purge is a no-op).
type AuditPurger interface {
	PurgeCalls(ctx context.Context, olderThan time.Duration) (int64, error)
}

func clampErr(s string) string {
	if len(s) > 500 {
		return s[:runeBoundary(s, 500)]
	}
	return s
}

// runeBoundary backs max up (at most 3 bytes) so s[:max] never splits a
// multi-byte UTF-8 rune — Postgres rejects invalid UTF-8 TEXT outright, which
// would silently drop the whole audit row on the fire-and-forget insert path.
func runeBoundary(s string, max int) int {
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return max
}

// maxPayloadBytes caps each recorded payload side (args, result) at 32KB.
const maxPayloadBytes = 32 * 1024

const truncatedSuffix = "...[truncated]"

// clampPayload truncates s to at most max bytes (on a rune boundary),
// appending a marker so the inspector shows the cut honestly (same spirit as
// clampErr, but visible).
func clampPayload(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:runeBoundary(s, max)] + truncatedSuffix
}

// ---- FileStore: in-memory ring (local dev) ----

type ring struct {
	mu     sync.Mutex
	buf    []CallRecord
	cap    int
	nextID int64 // synthetic incrementing ID for CallDetail lookups
}

func cloneRedactedPatterns(m map[string]int) map[string]int {
	if len(m) == 0 {
		return nil
	}
	return maps.Clone(m)
}

func (r *ring) LogCall(rec CallRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cap == 0 {
		r.cap = 500
	}
	if rec.TS.IsZero() {
		rec.TS = time.Now()
	}
	r.nextID++
	rec.ID = r.nextID
	rec.Error = clampErr(rec.Error)
	rec.Args = clampPayload(rec.Args, maxPayloadBytes)
	rec.Result = clampPayload(rec.Result, maxPayloadBytes)
	rec.RedactedPatterns = cloneRedactedPatterns(rec.RedactedPatterns)
	r.buf = append(r.buf, rec)
	if len(r.buf) > r.cap {
		r.buf = r.buf[len(r.buf)-r.cap:]
	}
}

func (r *ring) RecentCalls(_ context.Context, limit int) ([]CallRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]CallRecord, 0, limit)
	for i := len(r.buf) - 1; i >= 0 && len(out) < limit; i-- {
		c := r.buf[i]
		c.Args, c.Result = "", "" // summary only — payloads live behind CallDetail
		c.RedactedPatterns = cloneRedactedPatterns(c.RedactedPatterns)
		out = append(out, c)
	}
	return out, nil
}

// keysetBefore reports whether (ts,id) sorts strictly before (beforeTS,
// beforeID) in the newest-first (ts DESC, id DESC) traversal order used by
// RecentCalls/RecentCallsBefore — i.e. whether the row belongs on an OLDER
// page than the cursor. Mirrors the SQL row-comparison predicate
// `WHERE (ts, id) < ($beforeTS, $beforeID)` used by PgStore.
func keysetBefore(ts time.Time, id int64, beforeTS time.Time, beforeID int64) bool {
	if ts.Equal(beforeTS) {
		return id < beforeID
	}
	return ts.Before(beforeTS)
}

func (r *ring) RecentCallsBefore(_ context.Context, beforeTS time.Time, beforeID int64, limit int) ([]CallRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]CallRecord, 0, limit)
	for i := len(r.buf) - 1; i >= 0 && len(out) < limit; i-- {
		c := r.buf[i]
		if !keysetBefore(c.TS, c.ID, beforeTS, beforeID) {
			continue
		}
		c.Args, c.Result = "", "" // summary only — payloads live behind CallDetail
		c.RedactedPatterns = cloneRedactedPatterns(c.RedactedPatterns)
		out = append(out, c)
	}
	return out, nil
}

func (r *ring) CallDetail(_ context.Context, id int64) (CallRecord, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.buf) - 1; i >= 0; i-- {
		if r.buf[i].ID == id {
			c := r.buf[i]
			c.RedactedPatterns = cloneRedactedPatterns(c.RedactedPatterns)
			return c, true, nil
		}
	}
	return CallRecord{}, false, nil
}

func (r *ring) SetCallTriage(_ context.Context, id int64, triage string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.buf) - 1; i >= 0; i-- {
		if r.buf[i].ID == id {
			r.buf[i].Triage = triage
			return nil
		}
	}
	return fmt.Errorf("call %d not found", id)
}

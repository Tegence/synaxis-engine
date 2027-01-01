package engine

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Activity history: search over every retained call, and totals for the last
// day. /api/logs returns the newest page only, so a filter applied to it misses
// older matches, and an unreviewed flagged response drops out of sight once
// enough newer calls arrive.

const (
	// activityQueryHeader carries the search as one URL-encoded query. It is a
	// header for the reason given at logsBeforeTSHeader: the signed hosted
	// actor accepts only a bare path.
	activityQueryHeader = "X-Synaxis-Activity-Query"

	activityMaxPageSize = 500
	activityMaxText     = 200
	activityHours       = 24

	// activityReadTimeout bounds one search, which reads the whole retained
	// history when nothing matches.
	activityReadTimeout = 10 * time.Second

	flaggedGuardToken = "flagged:injection"
)

// CallStatus is one value of the Activity status filter.
type CallStatus string

const (
	CallStatusAll      CallStatus = ""
	CallStatusErrors   CallStatus = "errors"
	CallStatusApproved CallStatus = "approved"
	CallStatusDenied   CallStatus = "denied"
	// CallStatusOpenFlags is a flagged response nobody has decided on yet.
	CallStatusOpenFlags CallStatus = "open_flags"
)

func (s CallStatus) valid() bool {
	switch s {
	case CallStatusAll, CallStatusErrors, CallStatusApproved, CallStatusDenied, CallStatusOpenFlags:
		return true
	}
	return false
}

// CallScope is whose calls a read may cover. The zero value covers none, so a
// caller that forgets to set it reads nothing. A call with no recorded caller
// belongs to nobody and is covered only by Everyone.
type CallScope struct {
	Everyone bool
	Subjects []string
}

func (s CallScope) covers(subject string) bool {
	if s.Everyone {
		return true
	}
	if subject == "" {
		return false
	}
	for _, own := range s.Subjects {
		if own == subject {
			return true
		}
	}
	return false
}

// activityScope is visibleCallPreloaded's rule as a scope a store can apply.
func activityScope(actor PlatformActor) CallScope {
	if connectionNamespaceAdministrator(actor) {
		return CallScope{Everyone: true}
	}
	if actor.Role != "operator" {
		return CallScope{}
	}
	subjects := []string{}
	for _, subject := range append([]string{actor.UserID}, strings.Split(actor.WorkSubjects, ",")...) {
		if subject != "" {
			subjects = append(subjects, subject)
		}
	}
	return CallScope{Subjects: subjects}
}

// CallQuery selects calls, newest first. Text matches the tool (also as
// account__tool, the name an agent sees), connector, decision and guard. It
// never matches the error, which is encrypted at rest and may be hidden from
// this reader.
type CallQuery struct {
	Scope    CallScope
	Status   CallStatus
	Text     string
	Since    time.Time // inclusive; zero = no bound
	Until    time.Time // exclusive; zero = no bound
	BeforeTS time.Time // with BeforeID, the keyset cursor; zero = newest
	BeforeID int64
	Limit    int
}

func (q CallQuery) matches(c CallRecord) bool {
	if !q.Scope.covers(c.CallerSubject) ||
		(!q.Since.IsZero() && c.TS.Before(q.Since)) ||
		(!q.Until.IsZero() && !c.TS.Before(q.Until)) ||
		(!q.BeforeTS.IsZero() && !keysetBefore(c.TS, c.ID, q.BeforeTS, q.BeforeID)) {
		return false
	}
	switch q.Status {
	case CallStatusErrors:
		if c.OK {
			return false
		}
	case CallStatusApproved, CallStatusDenied:
		if c.Decision != string(q.Status) {
			return false
		}
	case CallStatusOpenFlags:
		if !openFlag(c) {
			return false
		}
	}
	if q.Text == "" {
		return true
	}
	needle := strings.ToLower(q.Text)
	for _, field := range []string{c.Account + "__" + c.Tool, c.Connector, c.Decision, c.Guard} {
		if strings.Contains(strings.ToLower(field), needle) {
			return true
		}
	}
	return false
}

func openFlag(c CallRecord) bool {
	return c.Triage == "" && hasGuardToken(c.Guard, flaggedGuardToken)
}

// CallHour totals the calls that started in one clock hour.
type CallHour struct {
	Start   time.Time `json:"start"`
	Calls   int64     `json:"calls"`
	Errors  int64     `json:"errors"`
	Flagged int64     `json:"flagged"`
}

// CallSummary is the last activityHours clock hours, oldest first and the
// current one last, and every flagged response still waiting for a decision,
// however old.
type CallSummary struct {
	Hours     []CallHour `json:"hours"`
	OpenFlags int64      `json:"openFlags"`
}

func emptyCallSummary(now time.Time) CallSummary {
	first := now.UTC().Truncate(time.Hour).Add(-(activityHours - 1) * time.Hour)
	hours := make([]CallHour, activityHours)
	for i := range hours {
		hours[i].Start = first.Add(time.Duration(i) * time.Hour)
	}
	return CallSummary{Hours: hours}
}

// AuditHistory is the optional whole-history facet. Both built-in stores
// implement it; the console answers 501 for a store that does not.
type AuditHistory interface {
	SearchCalls(ctx context.Context, query CallQuery) ([]CallRecord, error)
	SummarizeCalls(ctx context.Context, scope CallScope, now time.Time) (CallSummary, error)
}

func (r *ring) SearchCalls(_ context.Context, query CallQuery) ([]CallRecord, error) {
	if query.Limit <= 0 {
		return []CallRecord{}, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []CallRecord{}
	for i := len(r.buf) - 1; i >= 0 && len(out) < query.Limit; i-- {
		if !query.matches(r.buf[i]) {
			continue
		}
		c := r.buf[i]
		c.Args, c.Result = "", ""
		c.RedactedPatterns = cloneRedactedPatterns(c.RedactedPatterns)
		out = append(out, c)
	}
	return out, nil
}

func (r *ring) SummarizeCalls(_ context.Context, scope CallScope, now time.Time) (CallSummary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	summary := emptyCallSummary(now)
	first := summary.Hours[0].Start
	for _, c := range r.buf {
		if !scope.covers(c.CallerSubject) {
			continue
		}
		if openFlag(c) {
			summary.OpenFlags++
		}
		if c.TS.Before(first) {
			continue
		}
		index := int(c.TS.Sub(first) / time.Hour)
		if index >= activityHours {
			continue
		}
		hour := &summary.Hours[index]
		hour.Calls++
		if !c.OK {
			hour.Errors++
		}
		if hasGuardToken(c.Guard, flaggedGuardToken) {
			hour.Flagged++
		}
	}
	return summary, nil
}

func (s *FileStore) SearchCalls(ctx context.Context, query CallQuery) ([]CallRecord, error) {
	return s.log.SearchCalls(ctx, query)
}

func (s *FileStore) SummarizeCalls(ctx context.Context, scope CallScope, now time.Time) (CallSummary, error) {
	return s.log.SummarizeCalls(ctx, scope, now)
}

func hasUnsafeActivityText(value string) bool {
	if !utf8.ValidString(value) {
		return true
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// parseActivityQuery reads activityQueryHeader. An unknown or repeated key is
// an error: ignoring a filter would answer a wider question than was asked.
func parseActivityQuery(raw string) (CallQuery, error) {
	query := CallQuery{Limit: logsPageSize}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return query, errors.New("the activity search is not a valid query")
	}
	for key, all := range values {
		if len(all) != 1 {
			return query, errors.New("the activity search repeats " + strconv.Quote(key))
		}
		value := all[0]
		var fieldErr error
		switch key {
		case "status":
			query.Status = CallStatus(value)
			if !query.Status.valid() {
				fieldErr = errors.New("unknown status")
			}
		case "text":
			query.Text = strings.TrimSpace(value)
			if hasUnsafeActivityText(value) || utf8.RuneCountInString(query.Text) > activityMaxText {
				fieldErr = errors.New("too long or not text")
			}
		case "since":
			query.Since, fieldErr = time.Parse(time.RFC3339, value)
		case "until":
			query.Until, fieldErr = time.Parse(time.RFC3339, value)
		case "before_ts":
			query.BeforeTS, fieldErr = time.Parse(time.RFC3339, value)
		case "before_id":
			query.BeforeID, fieldErr = strconv.ParseInt(value, 10, 64)
			if fieldErr == nil && query.BeforeID < 1 {
				fieldErr = errors.New("must be positive")
			}
		case "limit":
			query.Limit, fieldErr = strconv.Atoi(value)
			if fieldErr == nil && (query.Limit < 1 || query.Limit > activityMaxPageSize) {
				fieldErr = errors.New("out of range")
			}
		default:
			fieldErr = errors.New("unknown field")
		}
		if fieldErr != nil {
			return query, errors.New("the activity search has an invalid " + strconv.Quote(key))
		}
	}
	if values.Has("before_ts") != values.Has("before_id") {
		return query, errors.New("before_ts and before_id must be provided together")
	}
	return query, nil
}

// activityHistory returns the store facet and the reader's scope, or writes
// the refusal.
func (c *ConsoleAPI) activityHistory(w http.ResponseWriter, r *http.Request) (AuditHistory, PlatformActor, bool) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return nil, PlatformActor{}, false
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return nil, PlatformActor{}, false
	}
	history, ok := c.audit.(AuditHistory)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "activity search is not supported by this store"})
		return nil, PlatformActor{}, false
	}
	return history, actor, true
}

func writeActivityError(w http.ResponseWriter, cause error) {
	if errors.Is(cause, context.DeadlineExceeded) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
			"error": "This search took too long. Choose a shorter period and try again.",
			"code":  "activity_search_timeout",
		})
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]string{"error": "activity records unavailable"})
}

// handleActivityCalls: GET /api/activity/calls returns one page of matching
// summaries, newest first, and whether older matches remain.
func (c *ConsoleAPI) handleActivityCalls(w http.ResponseWriter, r *http.Request) {
	history, actor, ok := c.activityHistory(w, r)
	if !ok {
		return
	}
	query, err := parseActivityQuery(r.Header.Get(activityQueryHeader))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	query.Scope = activityScope(actor)
	limit := query.Limit
	query.Limit++ // one more row says whether older matches remain
	ctx, cancel := context.WithTimeout(r.Context(), activityReadTimeout)
	defer cancel()
	calls, err := history.SearchCalls(ctx, query)
	if err != nil {
		writeActivityError(w, ctx.Err())
		return
	}
	hasMore := len(calls) > limit
	if hasMore {
		calls = calls[:limit]
	}
	c.hideForeignCallErrors(actor, calls)
	writeJSON(w, http.StatusOK, map[string]any{"calls": calls, "hasMore": hasMore})
}

// handleActivitySummary: GET /api/activity/summary returns CallSummary for the
// calls this reader may see.
func (c *ConsoleAPI) handleActivitySummary(w http.ResponseWriter, r *http.Request) {
	history, actor, ok := c.activityHistory(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), activityReadTimeout)
	defer cancel()
	summary, err := history.SummarizeCalls(ctx, activityScope(actor), time.Now())
	if err != nil {
		writeActivityError(w, ctx.Err())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

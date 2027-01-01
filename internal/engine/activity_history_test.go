package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type activityHistoryStore interface {
	AuditHistory
	AuditRecorder
	AuditTriage
}

// testActivityHistory is the contract both built-in stores meet. Every row
// belongs to subjects made from prefix, so it can share a database.
func testActivityHistory(t *testing.T, store activityHistoryStore, prefix string) {
	t.Helper()
	ctx := context.Background()
	own, agent, other := prefix+"_own", prefix+"_agent", prefix+"_other"
	now := time.Date(2026, 6, 10, 12, 30, 0, 0, time.UTC)
	record := func(subject, tool string, ago time.Duration, change func(*CallRecord)) CallRecord {
		t.Helper()
		rec := CallRecord{CallerSubject: subject, Account: "crm", Tool: tool, OK: true, Ms: 5, TS: now.Add(-ago), Args: "SECRET-ARGS", Result: "SECRET-RESULT"}
		if change != nil {
			change(&rec)
		}
		saved, err := store.RecordCall(ctx, rec)
		if err != nil {
			t.Fatal(err)
		}
		return saved
	}
	// Oldest first, as a real history is written.
	oldFlag := record(own, "read_page", 20*24*time.Hour, func(c *CallRecord) { c.Guard = "truncated,flagged:injection" })
	record(own, "tie_a", 19*24*time.Hour, nil)
	record(own, "tie_b", 19*24*time.Hour, nil)
	record(other, "save_100%_x", 3*time.Hour, func(c *CallRecord) { c.Guard = "flagged:injection" })
	record(own, "save_100%_x", 2*time.Hour, func(c *CallRecord) { c.OK, c.Error = false, "needle in the error" })
	record(agent, "save_100ab", 90*time.Minute, func(c *CallRecord) { c.Decision, c.Connector = "approved", "Sales" })
	record(own, "send", 20*time.Minute, func(c *CallRecord) { c.OK, c.Decision = false, "denied" })
	record("", prefix+"_nobody", 10*time.Minute, nil)

	mine := CallScope{Subjects: []string{own, agent}}
	tools := func(query CallQuery) []string {
		t.Helper()
		if query.Limit == 0 {
			query.Limit = 50
		}
		calls, err := store.SearchCalls(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, call := range calls {
			if call.Args != "" || call.Result != "" {
				t.Fatalf("search returned a payload: %+v", call)
			}
			names = append(names, call.Tool)
		}
		return names
	}
	cases := []struct {
		name  string
		query CallQuery
		want  []string
	}{
		{"own and agents' calls, newest first", CallQuery{Scope: mine}, []string{"send", "save_100ab", "save_100%_x", "tie_b", "tie_a", "read_page"}},
		{"no scope reads nothing", CallQuery{}, []string{}},
		{"an empty subject is not everyone's unattributed calls", CallQuery{Scope: CallScope{Subjects: []string{""}}}, []string{}},
		{"everyone includes a call with no caller", CallQuery{Scope: CallScope{Everyone: true}, Text: prefix + "_nobody"}, []string{prefix + "_nobody"}},
		{"errors", CallQuery{Scope: mine, Status: CallStatusErrors}, []string{"send", "save_100%_x"}},
		{"approved", CallQuery{Scope: mine, Status: CallStatusApproved}, []string{"save_100ab"}},
		{"denied", CallQuery{Scope: mine, Status: CallStatusDenied}, []string{"send"}},
		{"an old flag is still open", CallQuery{Scope: mine, Status: CallStatusOpenFlags}, []string{"read_page"}},
		{"text is literal, not a pattern", CallQuery{Scope: mine, Text: "100%_"}, []string{"save_100%_x"}},
		{"text ignores case and matches the connector", CallQuery{Scope: mine, Text: "sALES"}, []string{"save_100ab"}},
		{"text matches the name an agent sees", CallQuery{Scope: mine, Text: "crm__read"}, []string{"read_page"}},
		{"text does not reach the error", CallQuery{Scope: mine, Text: "needle"}, []string{}},
		{"since is inclusive and until exclusive", CallQuery{Scope: mine, Since: now.Add(-2 * time.Hour), Until: now.Add(-20 * time.Minute)}, []string{"save_100ab", "save_100%_x"}},
	}
	for _, test := range cases {
		if got := tools(test.query); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s = %v, want %v", test.name, got, test.want)
		}
	}

	// Paging one at a time visits every row once, across a shared timestamp.
	paged := []string{}
	query := CallQuery{Scope: mine, Limit: 1}
	for range 10 {
		page, err := store.SearchCalls(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		paged = append(paged, page[0].Tool)
		query.BeforeTS, query.BeforeID = page[0].TS, page[0].ID
	}
	if want := cases[0].want; !reflect.DeepEqual(paged, want) {
		t.Errorf("paged = %v, want %v", paged, want)
	}

	summary, err := store.SummarizeCalls(ctx, mine, now)
	if err != nil {
		t.Fatal(err)
	}
	hours := map[string]string{}
	for _, hour := range summary.Hours {
		if hour.Calls > 0 {
			hours[hour.Start.UTC().Format("15:04")] = fmt.Sprint(hour.Calls, hour.Errors, hour.Flagged)
		}
	}
	// 10:30 and 11:00, then 12:10 in the current hour.
	if want := map[string]string{"10:00": "1 1 0", "11:00": "1 0 0", "12:00": "1 1 0"}; !reflect.DeepEqual(hours, want) {
		t.Errorf("hours = %v, want %v", hours, want)
	}
	if len(summary.Hours) != 24 || !summary.Hours[23].Start.Equal(now.Truncate(time.Hour)) {
		t.Errorf("hours span = %d ending %v", len(summary.Hours), summary.Hours[len(summary.Hours)-1].Start)
	}
	if summary.OpenFlags != 1 {
		t.Errorf("open flags = %d, want the 20-day-old one", summary.OpenFlags)
	}
	if err := store.SetCallTriage(ctx, oldFlag.ID, "false_positive"); err != nil {
		t.Fatal(err)
	}
	if summary, err = store.SummarizeCalls(ctx, mine, now); err != nil || summary.OpenFlags != 0 {
		t.Errorf("open flags after a decision = %d (%v)", summary.OpenFlags, err)
	}
	if summary, err = store.SummarizeCalls(ctx, CallScope{}, now); err != nil || summary.OpenFlags != 0 || summary.Hours[23].Calls != 0 {
		t.Errorf("no scope summary = %+v (%v)", summary, err)
	}
	if got := tools(CallQuery{Scope: mine, Status: CallStatusOpenFlags}); len(got) != 0 {
		t.Errorf("open flags after a decision = %v", got)
	}
}

func TestFileStoreActivityHistory(t *testing.T) {
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	testActivityHistory(t, store, "usr_file")
}

func TestParseActivityQuery(t *testing.T) {
	query, err := parseActivityQuery("")
	if err != nil || query.Limit != logsPageSize || query.Status != CallStatusAll {
		t.Fatalf("empty = %+v (%v)", query, err)
	}
	for _, raw := range []string{
		"status=flagged", "limit=0", "limit=501", "limit=x", "since=yesterday", "until=1", "unknown=1",
		"before_id=4", "before_ts=2026-01-01T00:00:00Z", "before_ts=2026-01-01T00:00:00Z&before_id=0",
		"before_ts=2026-01-01T00:00:00Z&before_id=-5", "status=errors&status=denied", "text=%00",
		"text=%0a", "text=%09", "text=%7f", "text=%e2%80%ae", "text=%e2%80%8b", "text=%e2%80%a8",
		"text=%ff", "%zz",
		"text=" + strings.Repeat("a", activityMaxText+1),
	} {
		if _, err := parseActivityQuery(raw); err == nil {
			t.Errorf("%.40q was accepted", raw)
		}
	}
}

// The signed subjects decide what an operator sees, on both routes. Another
// person's error text stays hidden from an administrator, as in /api/logs.
func TestActivityHistoryIsScopedToTheSignedReader(t *testing.T) {
	mux, store, _, key, now, _, _ := hostedNamespaceConsole(t)
	for _, call := range []CallRecord{
		{Account: "team_notion", CallerSubject: "usr_operator", Tool: "own-human", Error: "own error"},
		{Account: "team_notion", CallerSubject: "agt_owned", Tool: "own-agent", OK: true, Guard: "flagged:injection"},
		{Account: "team_notion", CallerSubject: "usr_other", Tool: "other-human", Error: "PRIVATE-ERROR", Guard: "flagged:injection"},
		{Account: "team_notion", Tool: "unknown-caller", OK: true},
	} {
		store.LogCall(call)
	}
	request := func(user, role, path, subjects string, search url.Values) (int, string) {
		claims := actorClaimsForTest(now, http.MethodGet, path, nil)
		claims.UserID, claims.Role, claims.WorkSubjects = user, role, subjects
		r := actorRequest(http.MethodGet, path, nil, signActorAssertionForTest(t, key, claims))
		r.Header.Set("Authorization", "Bearer machine-token")
		r.Header.Set("X-Synaxis-Work-Subjects", "usr_other")
		if search != nil {
			r.Header.Set(activityQueryHeader, search.Encode())
		}
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, r)
		return response.Code, response.Body.String()
	}
	type page struct {
		Calls   []CallRecord `json:"calls"`
		HasMore bool         `json:"hasMore"`
	}
	read := func(user, role, subjects string, search url.Values) (page, string) {
		t.Helper()
		code, body := request(user, role, "/api/activity/calls", subjects, search)
		var out page
		if code != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil {
			t.Fatalf("%s search = %d %s", role, code, body)
		}
		return out, body
	}
	summary := func(user, role, subjects string) CallSummary {
		t.Helper()
		code, body := request(user, role, "/api/activity/summary", subjects, nil)
		var out CallSummary
		if code != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil {
			t.Fatalf("%s summary = %d %s", role, code, body)
		}
		return out
	}

	got, body := read("usr_operator", "operator", "usr_operator,agt_owned", nil)
	if len(got.Calls) != 2 || got.HasMore || strings.Contains(body, "other-") || strings.Contains(body, "unknown-caller") || got.Calls[1].Error != "own error" {
		t.Fatalf("operator search = %s", body)
	}
	if got, _ = read("usr_operator", "operator", "usr_operator,agt_owned", url.Values{"limit": {"1"}}); len(got.Calls) != 1 || !got.HasMore {
		t.Fatalf("first page = %+v", got)
	}
	if got := summary("usr_operator", "operator", "usr_operator,agt_owned"); got.OpenFlags != 1 {
		t.Fatalf("operator open flags = %d", got.OpenFlags)
	}
	if got, _ = read("usr_viewer", "viewer", "", nil); len(got.Calls) != 0 {
		t.Fatalf("viewer search = %+v", got)
	}
	if got := summary("usr_viewer", "viewer", ""); got.OpenFlags != 0 {
		t.Fatalf("viewer open flags = %d", got.OpenFlags)
	}
	got, body = read("usr_owner", "owner", "", nil)
	if len(got.Calls) != 4 || strings.Contains(body, "PRIVATE-ERROR") {
		t.Fatalf("owner search = %s", body)
	}
	if got := summary("usr_owner", "owner", ""); got.OpenFlags != 2 {
		t.Fatalf("owner open flags = %d", got.OpenFlags)
	}
	if code, body := request("usr_owner", "owner", "/api/activity/calls", "", url.Values{"status": {"nonsense"}}); code != http.StatusBadRequest {
		t.Fatalf("unknown status = %d %s", code, body)
	}
}

func TestActivityErrorSaysWhenASearchTookTooLong(t *testing.T) {
	response := httptest.NewRecorder()
	writeActivityError(response, context.DeadlineExceeded)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "activity_search_timeout") {
		t.Fatalf("timeout = %d %s", response.Code, response.Body)
	}
	response = httptest.NewRecorder()
	writeActivityError(response, nil)
	if response.Code != http.StatusBadGateway {
		t.Fatalf("store failure = %d", response.Code)
	}
}

func TestFileStoreActivityNonPositiveLimitsReturnEmpty(t *testing.T) {
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	store.LogCall(CallRecord{Account: "linear", Tool: "get_issue", OK: true, CallerSubject: "usr_a"})
	for _, limit := range []int{0, -1} {
		if got, err := store.SearchCalls(t.Context(), CallQuery{Scope: CallScope{Everyone: true}, Limit: limit}); err != nil || len(got) != 0 {
			t.Fatalf("SearchCalls(limit=%d) = %v, %v; want empty nil", limit, got, err)
		}
		if got, err := store.RecentCalls(t.Context(), limit); err != nil || len(got) != 0 {
			t.Fatalf("RecentCalls(limit=%d) = %v, %v; want empty nil", limit, got, err)
		}
		if got, err := store.RecentCallsBefore(t.Context(), time.Now().UTC().Add(time.Hour), 100, limit); err != nil || len(got) != 0 {
			t.Fatalf("RecentCallsBefore(limit=%d) = %v, %v; want empty nil", limit, got, err)
		}
	}
}

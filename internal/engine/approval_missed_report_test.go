package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// platformReports collects the missed-call events a Gateway sends.
func platformReports(t *testing.T, g *Gateway) (next func(event string) missedCallReport, none func()) {
	t.Helper()
	reports := make(chan missedCallReport, 50)
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var report missedCallReport
		if err := json.Unmarshal(body, &report); err != nil {
			t.Error(err)
		}
		if report.Event == eventCallMissed || report.Event == eventCallSettled {
			reports <- report
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(platform.Close)
	g.SetPlatformEvents(platform.URL, "admin-token")
	next = func(event string) missedCallReport {
		t.Helper()
		select {
		case report := <-reports:
			if report.Event != event {
				t.Fatalf("report = %+v, want %s", report, event)
			}
			return report
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s", event)
		}
		return missedCallReport{}
	}
	none = func() {
		t.Helper()
		select {
		case report := <-reports:
			t.Fatalf("unexpected report %+v", report)
		case <-time.After(150 * time.Millisecond):
		}
	}
	return next, none
}

func parkedCall(t *testing.T, g *Gateway) PendingCall {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		calls, err := g.PendingApprovals(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range calls {
			if p.Status == ApprovalPending {
				return p
			}
		}
	}
	t.Fatal("no call is waiting")
	return PendingCall{}
}

func TestMissedCallIsReportedUntilAPersonDealsWithIt(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	next, none := platformReports(t, g)
	args := map[string]any{"title": "Refund"}

	first := missCall(t, g, args)
	got := next(eventCallMissed)
	expires, err := time.Parse(time.RFC3339, got.ExpiresAt)
	if err != nil || !expires.Equal(first.TS.Add(approvalRetryWindow).UTC().Truncate(time.Second)) {
		t.Fatalf("expires_at = %q, want 24 hours after %v", got.ExpiresAt, first.TS)
	}
	want := missedCallReport{Event: eventCallMissed, ID: "prk_" + first.ID, FirstID: "prk_" + first.ID, Tool: "save_issue", Account: "linear", Connector: "/work", ExpiresAt: got.ExpiresAt}
	if got != want {
		t.Fatalf("report = %+v, want %+v", got, want)
	}
	// The agent asks again: one call, named by its first try.
	second := missCall(t, g, args)
	if got := next(eventCallMissed); got.ID != "prk_"+second.ID || got.FirstID != "prk_"+first.ID {
		t.Fatalf("second try = %+v", got)
	}
	// Other arguments are another call.
	other := missCall(t, g, map[string]any{"title": "Else"})
	if got := next(eventCallMissed); got.FirstID != "prk_"+other.ID {
		t.Fatalf("another call = %+v", got)
	}

	if _, err := approveMissed(t, g, second); err != nil {
		t.Fatal(err)
	}
	if got := next(eventCallSettled); got != (missedCallReport{Event: eventCallSettled, ID: "prk_" + first.ID}) {
		t.Fatalf("settled = %+v", got)
	}
	// A second press changes nothing, and the approved try itself is no news.
	if _, err := approveMissed(t, g, second); err != nil {
		t.Fatal(err)
	}
	callSaveIssue(t, g, args)
	none()

	// Deciding a later try directly settles the call as well.
	done := make(chan struct{})
	go func() { defer close(done); callSaveIssue(t, g, map[string]any{"title": "Else"}) }()
	waiting := parkedCall(t, g)
	if err := g.Decide(context.Background(), waiting.ID, ApprovalDenied); err != nil {
		t.Fatal(err)
	}
	<-done
	if got := next(eventCallSettled); got.ID != "prk_"+other.ID {
		t.Fatalf("settled by a decision = %+v", got)
	}
	// One decided the first time was never missed.
	go func() { callSaveIssue(t, g, map[string]any{"title": "Fresh"}) }()
	if err := g.Decide(context.Background(), parkedCall(t, g).ID, ApprovalDenied); err != nil {
		t.Fatal(err)
	}
	none()
}

func TestCallsNobodyElseCanApproveAreNotReported(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	next, none := platformReports(t, g)
	missed := missCall(t, g, map[string]any{"title": "Mine"})
	next(eventCallMissed) // still shared
	unbound := missed
	unbound.EndpointKind = "" // no endpoint to bind an approval to
	g.reportMissedCall(t.Context(), unbound)()
	none()

	account, _ := g.store.Account("linear")
	account.ConnectionScope, account.OwnerSubject = ConnectionScopePersonal, "usr_ada"
	if err := g.store.Upsert(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	g.reportMissedCall(t.Context(), missed)()
	g.reportSettledCall(t.Context(), missed)()
	none()
}

// The report has to be out before the call returns, also when the caller has
// gone, and a Platform that does not answer costs the agent a bounded wait.
func TestMissedCallAnswerWaitsForItsReport(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	var answered atomic.Int32
	release := make(chan struct{})
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report missedCallReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.Event != eventCallMissed {
			return // call.parked and call.timed_out are not waited for
		}
		if report.ID == approvalPublicID("hang") {
			<-release
			return
		}
		time.Sleep(150 * time.Millisecond)
		answered.Add(1)
	}))
	defer platform.Close()
	defer close(release)
	g.SetPlatformEvents(platform.URL, "admin-token")

	missed := missCall(t, g, map[string]any{"title": "Refund"})
	if got := answered.Load(); got != 1 {
		t.Fatalf("reports answered when the call returned = %d, want 1", got)
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	g.reportMissedCall(gone, missed)()
	if got := answered.Load(); got != 2 {
		t.Fatalf("reports answered for a caller that has gone = %d, want 2", got)
	}

	// Only a tool the endpoint still exposes can be tried again and reported.
	if err := g.UpsertConnector(t.Context(), VirtualConnector{
		Slug: "work", Label: "Work",
		Tools:    map[string][]string{"linear": {"get_issue", "save_issue", "hang"}},
		Approval: map[string][]string{"linear": {"save_issue", "hang"}},
	}); err != nil {
		t.Fatal(err)
	}
	hang := missed
	hang.ID, hang.Args, hang.Status = "hang", map[string]any{"title": "Never answered"}, ApprovalPending
	past := time.Now().Add(-time.Millisecond)
	hang.TS, hang.ExpiresAt = past.Add(-time.Second), &past
	if err := g.store.(ApprovalLog).LogPending(t.Context(), hang); err != nil {
		t.Fatal(err)
	}
	if _, err := g.store.(ApprovalLifecycle).ExpirePending(t.Context(), hang.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	g.reportMissedCall(t.Context(), hang)()
	if took := time.Since(start); took < missedReportTimeout-time.Second || took > missedReportTimeout+2*time.Second {
		t.Fatalf("waited %v for a Platform that never answers, want about %v", took, missedReportTimeout)
	}
}

func TestFirstMissedIgnoresDecidedTries(t *testing.T) {
	now := time.Now()
	call := func(id, status string, minutes int) PendingCall {
		return PendingCall{ID: id, Status: status, RequestEnded: status == ApprovalCancelled, TS: now.Add(time.Duration(minutes) * time.Minute)}
	}
	if got := firstMissed([]PendingCall{call("d", ApprovalExpired, 3), call("c", ApprovalCancelled, 2), call("b", ApprovalExpired, 2), call("a", ApprovalDenied, 1)}); got != "b" {
		t.Fatalf("first = %q", got)
	}
	withdrawn := call("a", ApprovalCancelled, 1)
	withdrawn.RequestEnded = false
	if got := firstMissed([]PendingCall{call("a", ApprovalPending, 1), withdrawn}); got != "" {
		t.Fatalf("nothing missed = %q", got)
	}
}

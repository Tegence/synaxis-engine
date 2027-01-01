package engine

import (
	"context"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
)

func lifecycleFileStore(t *testing.T) *FileStore {
	t.Helper()
	s, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("LoadFileStore: %v", err)
	}
	return s
}

func lifecyclePending(id string, expires time.Time) PendingCall {
	return PendingCall{
		ID: id, TS: expires.Add(-time.Minute), ExpiresAt: &expires,
		Connector: "work", Account: "linear", Tool: "save_issue",
		Args: map[string]any{"issue": "ENG-1"}, Status: ApprovalPending,
	}
}

func TestFileStoreKeepsOlderLiveApproval(t *testing.T) {
	store := lifecycleFileStore(t)
	expires := time.Now().Add(time.Hour)
	if err := store.LogPending(t.Context(), lifecyclePending("older", expires)); err != nil {
		t.Fatal(err)
	}
	for range maxPendingRecords + 1 {
		id := newApprovalID()
		if err := store.LogPending(t.Context(), lifecyclePending(id, expires)); err != nil {
			t.Fatal(err)
		}
		if _, err := store.DecidePending(t.Context(), id, ApprovalDecision{Status: ApprovalDenied, Actor: "reviewer"}); err != nil {
			t.Fatal(err)
		}
	}
	calls, err := store.PendingCalls(t.Context())
	if err != nil || len(calls) != maxPendingRecords+1 || calls[len(calls)-1].ID != "older" {
		t.Fatalf("live call fell out of history: count %d, error %v", len(calls), err)
	}
}

func TestFileStoreApprovalDecisionIsConditionalAndIdempotent(t *testing.T) {
	s := lifecycleFileStore(t)
	if err := s.LogPending(context.Background(), lifecyclePending("cas", time.Now().Add(time.Minute))); err != nil {
		t.Fatal(err)
	}

	first, err := s.DecidePending(context.Background(), "cas", ApprovalDecision{
		Status: ApprovalApproved, Actor: "platform:operator-1", Note: "reviewed",
	})
	if err != nil {
		t.Fatalf("first decision: %v", err)
	}
	if first.Status != ApprovalApproved || first.DecidedAt == nil || first.DecidedBy != "platform:operator-1" || first.DecisionNote != "reviewed" {
		t.Fatalf("first decision = %+v", first)
	}

	// Retrying the same action succeeds but cannot mutate its original audit
	// attribution or note.
	retry, err := s.DecidePending(context.Background(), "cas", ApprovalDecision{
		Status: ApprovalApproved, Actor: "platform:other", Note: "must not overwrite",
	})
	if err != nil {
		t.Fatalf("same decision retry: %v", err)
	}
	if retry.DecidedBy != first.DecidedBy || retry.DecisionNote != first.DecisionNote || retry.DecidedAt == nil {
		t.Fatalf("same decision retry rewrote history: %+v", retry)
	}
	if _, err := s.DecidePending(context.Background(), "cas", ApprovalDecision{Status: ApprovalDenied}); !errors.Is(err, ErrApprovalNotPending) {
		t.Fatalf("contradictory decision err = %v, want ErrApprovalNotPending", err)
	}
}

func TestFileStoreLateDecisionExpiresInsteadOfRevivingCall(t *testing.T) {
	s := lifecycleFileStore(t)
	if err := s.LogPending(context.Background(), lifecyclePending("late", time.Now().Add(-time.Second))); err != nil {
		t.Fatal(err)
	}
	p, err := s.DecidePending(context.Background(), "late", ApprovalDecision{Status: ApprovalApproved})
	if !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("late decision err = %v, want ErrApprovalExpired", err)
	}
	if p.Status != ApprovalExpired || p.DecidedBy != "engine" {
		t.Fatalf("late decision must persist expiry, got %+v", p)
	}
}

type decisionWriteFailStore struct{ *FileStore }

func (s decisionWriteFailStore) DecidePending(context.Context, string, ApprovalDecision) (PendingCall, error) {
	return PendingCall{}, errors.New("database unavailable")
}

func TestGatewayKeepsWaiterWhenDurableDecisionWriteFails(t *testing.T) {
	base := lifecycleFileStore(t)
	store := decisionWriteFailStore{FileStore: base}
	g := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	if err := base.LogPending(context.Background(), lifecyclePending("write-failure", time.Now().Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	ch := g.registerWait("write-failure")
	if _, err := g.DecideWithMetadata(context.Background(), "write-failure", ApprovalDecision{Status: ApprovalApproved}); err == nil {
		t.Fatal("decision should fail when durable write fails")
	}

	g.approveMu.Lock()
	got, live := g.approveCh["write-failure"]
	g.approveMu.Unlock()
	if !live || got != ch {
		t.Fatal("waiter was removed before its durable decision write succeeded")
	}
	p, found, err := base.ApprovalCall(context.Background(), "write-failure")
	if err != nil || !found || p.Status != ApprovalPending {
		t.Fatalf("failed decision mutated durable row: found=%v err=%v row=%+v", found, err, p)
	}
}

func TestGatewayWaitObservesDurableDecisionFromAnotherInstance(t *testing.T) {
	s := lifecycleFileStore(t)
	if err := s.LogPending(context.Background(), lifecyclePending("cross-instance", time.Now().Add(2*time.Second))); err != nil {
		t.Fatal(err)
	}
	first := NewGateway(s, server.NewMCPServer("first", "0.0.0", server.WithToolCapabilities(true)))
	second := NewGateway(s, server.NewMCPServer("second", "0.0.0", server.WithToolCapabilities(true)))

	done := make(chan struct {
		approved bool
		reason   string
	}, 1)
	go func() {
		ok, reason := first.WaitDecision(context.Background(), "cross-instance", time.Second)
		done <- struct {
			approved bool
			reason   string
		}{ok, reason}
	}()
	time.Sleep(20 * time.Millisecond)
	if err := second.Decide(context.Background(), "cross-instance", ApprovalApproved); err != nil {
		t.Fatalf("second instance decision: %v", err)
	}
	select {
	case got := <-done:
		if !got.approved || got.reason != ApprovalApproved {
			t.Fatalf("waiter observed %+v, want approved", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first instance did not observe the durable decision")
	}
}

func TestGatewayCancelledRequestPersistsCancelledLifecycle(t *testing.T) {
	s := lifecycleFileStore(t)
	if err := s.LogPending(context.Background(), lifecyclePending("cancelled", time.Now().Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	g := NewGateway(s, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan string, 1)
	go func() {
		_, reason := g.WaitDecision(ctx, "cancelled", time.Second)
		done <- reason
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case reason := <-done:
		if reason != ApprovalCancelled {
			t.Fatalf("cancelled wait reason = %q, want %q", reason, ApprovalCancelled)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled request did not finish")
	}
	p, found, err := s.ApprovalCall(context.Background(), "cancelled")
	if err != nil || !found || p.Status != ApprovalCancelled || p.DecidedBy != "engine" {
		t.Fatalf("cancelled lifecycle = found=%v err=%v row=%+v", found, err, p)
	}
}

func TestApprovalDecisionActorDoesNotTrustRawPlatformIdentityHeaders(t *testing.T) {
	api := NewConsoleAPI(nil, nil, nil, "pw", "secret", "https://engine.example", "", "", WithAdminToken("machine"))
	machine := httptest.NewRequest("POST", "/", nil)
	machine.Header.Set("Authorization", "Bearer machine")
	machine.Header.Set("X-Synaxis-User-ID", "operator@example.test")
	if got := api.approvalDecisionActor(machine); got != "platform-admin" {
		t.Fatalf("raw platform actor must not be trusted, got %q", got)
	}
	local := httptest.NewRequest("POST", "/", nil)
	local.Header.Set("Authorization", "Bearer a-local-session")
	local.Header.Set("X-Synaxis-User-ID", "spoofed")
	if got := api.approvalDecisionActor(local); got != "local-admin" {
		t.Fatalf("unverified platform actor = %q, want local-admin", got)
	}
	machine.Header.Set("X-Synaxis-User-ID", "bad identity!")
	if got := api.approvalDecisionActor(machine); got != "platform-admin" {
		t.Fatalf("raw platform actor = %q, want platform-admin", got)
	}
}

func TestCopyPendingCallDeepCopiesArgsAndAnnotations(t *testing.T) {
	s := lifecycleFileStore(t)
	readOnly := false
	p := lifecyclePending("deep-copy", time.Now().Add(time.Minute))
	p.Args = map[string]any{"nested": map[string]any{"key": "original"}, "list": []any{"a"}}
	p.Annotations = &ToolHints{ReadOnly: &readOnly}
	if err := s.LogPending(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.ApprovalCall(context.Background(), "deep-copy")
	if err != nil || !found {
		t.Fatalf("ApprovalCall = found=%v err=%v", found, err)
	}
	got.Args["nested"].(map[string]any)["key"] = "mutated"
	got.Args["list"].([]any)[0] = "mutated"
	*got.Annotations.ReadOnly = true

	stored, _, _ := s.ApprovalCall(context.Background(), "deep-copy")
	if stored.Args["nested"].(map[string]any)["key"] != "original" || stored.Args["list"].([]any)[0] != "a" {
		t.Fatalf("store Args mutated through returned copy: %+v", stored.Args)
	}
	if stored.Annotations == nil || stored.Annotations.ReadOnly == nil || *stored.Annotations.ReadOnly {
		t.Fatalf("store Annotations mutated through returned copy: %+v", stored.Annotations)
	}
}

type failingReadApprovalStore struct{ *FileStore }

func (failingReadApprovalStore) ApprovalCall(context.Context, string) (PendingCall, bool, error) {
	return PendingCall{}, false, errors.New("read failed")
}

func TestFinishWaitDropsWaiterOnReadError(t *testing.T) {
	base := lifecycleFileStore(t)
	g := NewGateway(failingReadApprovalStore{FileStore: base}, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	ch := g.registerWait("read-err-id")
	approved, reason := g.finishWait(context.Background(), "read-err-id", ch, ApprovalCancelled)
	if approved || reason != "unavailable" {
		t.Fatalf("finishWait = (%v, %q), want (false, unavailable)", approved, reason)
	}
	g.approveMu.Lock()
	_, leaked := g.approveCh["read-err-id"]
	g.approveMu.Unlock()
	if leaked {
		t.Fatal("finishWait leaked waiter entry on read error")
	}
}

func TestPendingClientApprovalsReturnsOldestFirst(t *testing.T) {
	s := lifecycleFileStore(t)
	g := NewGateway(s, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	now := time.Now()
	first := lifecyclePending("oldest", now.Add(time.Minute))
	first.TS = now.Add(-20 * time.Second)
	first.CallerSubject = "agt_worker"
	second := lifecyclePending("newest", now.Add(time.Minute))
	second.TS = now.Add(-5 * time.Second)
	second.CallerSubject = "agt_worker"
	if err := s.LogPending(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if err := s.LogPending(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	got, err := g.PendingClientApprovals(context.Background(), "agt_worker")
	if err != nil || len(got) != 2 {
		t.Fatalf("PendingClientApprovals = %+v, %v", got, err)
	}
	if got[0].ID != "oldest" || got[1].ID != "newest" {
		t.Fatalf("order = [%s %s], want oldest-first [oldest newest]", got[0].ID, got[1].ID)
	}
}

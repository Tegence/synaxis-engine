package engine

import (
	"testing"
	"time"
)

// Both approval tables persist the display-only hints, and a row without any
// reads back as nil so the console shows its estimate.
func TestPgPendingCallToolHintsRoundTrip(t *testing.T) {
	s := newPgConnectionsStore(t)
	account, create := privateApprovalPgFixture(t, s)
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	private := create(now, expires)
	public := PendingCall{ID: newApprovalID(), TS: now, ExpiresAt: &expires, Account: account, Tool: "delete_issue",
		Status: ApprovalPending, Annotations: &ToolHints{Destructive: boolPtr(true), ReadOnly: boolPtr(false)}}
	if err := s.LogPending(t.Context(), public); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.ApprovalCall(t.Context(), public.ID)
	if err != nil || !found {
		t.Fatalf("read public row: found=%t err=%v", found, err)
	}
	if h := got.Annotations; h == nil || h.Destructive == nil || !*h.Destructive || h.ReadOnly == nil || *h.ReadOnly || h.Idempotent != nil {
		t.Fatalf("public hints = %+v", h)
	}
	got, found, err = s.ApprovalCall(t.Context(), private.ID)
	if err != nil || !found || got.Annotations != nil {
		t.Fatalf("private row without hints = %+v found=%t err=%v", got.Annotations, found, err)
	}
	rows, err := s.PendingCalls(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.ID == public.ID && (row.Annotations == nil || row.Annotations.Destructive == nil) {
			t.Fatalf("listed hints lost: %+v", row.Annotations)
		}
	}
}

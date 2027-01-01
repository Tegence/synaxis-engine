package engine

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newPgRetryStore(t *testing.T) *PgStore {
	t.Helper()
	s := newPgConnectionsStore(t)
	t.Cleanup(func() {
		if _, err := s.pool.Exec(context.Background(), `DELETE FROM pending_calls WHERE account LIKE 'linear-retry-%'`); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestPgApprovalRetryContract(t *testing.T) {
	testApprovalRetryStoreContract(t, newPgRetryStore(t))
}

// Two Engine instances race the same approval: one call goes through.
func TestPgApprovalRetryIsUsedOnceAcrossInstances(t *testing.T) {
	a, b := newPgRetryStore(t), newPgRetryStore(t)
	now := time.Now().UTC()
	id := "retry-" + newApprovalID()
	p := testRetryCall(id, "linear-"+id, now.Add(-time.Hour))
	if err := a.LogPending(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ExpirePending(t.Context(), p.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.ApproveRetry(t.Context(), p.ID, "platform:usr_a", now); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := a.pool.QueryRow(t.Context(), `SELECT retry_approved_by FROM pending_calls WHERE id=$1`, p.ID).Scan(&raw); err != nil || !strings.HasPrefix(raw, encPrefix) {
		t.Fatalf("approver at rest = %q, %v; want it encrypted", raw, err)
	}
	var used atomic.Int32
	var wg sync.WaitGroup
	for i := range 16 {
		store := a
		if i%2 == 1 {
			store = b
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, found, err := store.SettleRetry(context.Background(), p, true, now)
			if err != nil {
				t.Error(err)
			}
			if found {
				used.Add(1)
			}
		}()
	}
	wg.Wait()
	if used.Load() != 1 {
		t.Fatalf("approval used %d times", used.Load())
	}
}

// Withdrawing an agent's access reaches an approval however many newer rows
// there are: PendingCalls lists only the last 500.
func TestPgCancelClientApprovalsReachesOldRetryApprovals(t *testing.T) {
	s := newPgRetryStore(t)
	now := time.Now().UTC()
	id := "retry-" + newApprovalID()
	p := testRetryCall(id, "linear-"+id, now.Add(-time.Hour))
	p.CallerSubject = "agent:" + id
	if err := s.LogPending(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExpirePending(t.Context(), p.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ApproveRetry(t.Context(), p.ID, "platform:usr_a", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(t.Context(), `INSERT INTO pending_calls (id, account, status) SELECT $1 || '-' || n, $2, 'denied' FROM generate_series(1, 501) n`, id, p.Account); err != nil {
		t.Fatal(err)
	}
	g := &Gateway{store: s}
	if n, err := g.CancelClientApprovals(t.Context(), p.CallerSubject, "platform", "agent disconnected"); err != nil || n != 1 {
		t.Fatalf("withdrawn = %d, %v; want 1", n, err)
	}
	if _, found, err := s.SettleRetry(t.Context(), p, true, now); err != nil || found {
		t.Fatalf("use after withdrawal: found=%t err=%v", found, err)
	}
}

// Rows cancelled by an Engine that did not record why are never retried, not
// even on an approval it already took.
func TestPgCancelledRowWithoutAReasonIsNotRetryable(t *testing.T) {
	s := newPgRetryStore(t)
	now := time.Now().UTC()
	id := "retry-" + newApprovalID()
	p := testRetryCall(id, "linear-"+id, now.Add(-time.Second))
	if err := s.LogPending(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(t.Context(), `UPDATE pending_calls SET status='cancelled', decided_at=now(), decided_by='engine',
decision_note=$2 WHERE id=$1`, p.ID, requestEndedNote); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ApproveRetry(t.Context(), p.ID, "a", now); !errors.Is(err, ErrRetryNotEligible) {
		t.Fatalf("approve = %v", err)
	}
	if _, err := s.pool.Exec(t.Context(), `UPDATE pending_calls SET retry_approved_at=$2, retry_expires_at=$3 WHERE id=$1`, p.ID, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, found, err := s.SettleRetry(t.Context(), p, true, now); err != nil || found {
		t.Fatalf("use an old approval: found=%t err=%v", found, err)
	}
}

package engine

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestPgInspectionCallOwnershipPersists(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL for PostgreSQL")
	}
	s, err := NewPgStore(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const account = "inspection-original-source"
	defer s.pool.Exec(t.Context(), "DELETE FROM tool_calls WHERE account=$1", account)
	rec := CallRecord{CallerSubject: "agt_original", Account: account, AccountIncarnationID: "original-incarnation", AccountOwnerSubject: "usr_original", Tool: "read", TS: time.Now().UTC(), Args: "private-args", Result: "private-body"}
	if err := s.persistAuditCall(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := s.pool.QueryRow(t.Context(), "SELECT id FROM tool_calls WHERE account=$1 ORDER BY id DESC LIMIT 1", account).Scan(&id); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.CallDetail(t.Context(), id)
	if err != nil || !found || got.AccountIncarnationID != rec.AccountIncarnationID || got.AccountOwnerSubject != rec.AccountOwnerSubject || got.Result != rec.Result || got.CallerSubject != rec.CallerSubject {
		t.Fatalf("ownership roundtrip=%+v %v %v", got, found, err)
	}
}

func TestPgInspectionApprovalCallerPersists(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL for PostgreSQL")
	}
	s, err := NewPgStore(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := PendingCall{ID: "private_" + newApprovalID(), Account: "shared-source", CallerSubject: "agt_original", PrivateOwnerSubject: "usr_original", Tool: "write", Status: ApprovalPending, Args: map[string]any{"body": "PRIVATE"}}
	defer s.pool.Exec(t.Context(), "DELETE FROM narthex_private_pending_calls WHERE id=$1", p.ID)
	if err := s.LogPending(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.ApprovalCall(t.Context(), p.ID)
	if err != nil || !found || got.CallerSubject != p.CallerSubject || got.PrivateOwnerSubject != p.PrivateOwnerSubject {
		t.Fatalf("pending caller lost: %+v %v %v", got, found, err)
	}
	got, err = s.DecidePending(t.Context(), p.ID, ApprovalDecision{Status: ApprovalDenied, Actor: "usr_owner"})
	if err != nil || got.CallerSubject != p.CallerSubject || got.PrivateOwnerSubject != p.PrivateOwnerSubject {
		t.Fatalf("terminal caller lost: %+v %v", got, err)
	}
}

func TestPgSetCallTriageIfUntriagedAtomic(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL for PostgreSQL")
	}
	s, err := NewPgStore(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const account = "triage-cas-test-account"
	defer s.pool.Exec(t.Context(), "DELETE FROM tool_calls WHERE account=$1", account)
	rec, err := s.RecordCall(t.Context(), CallRecord{
		Account: account, Tool: "read", OK: true, TS: time.Now().UTC(), Guard: "flagged:injection",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetCallTriageIfUntriaged(t.Context(), rec.ID, "blocked"); err != nil {
		t.Fatalf("first CAS triage failed: %v", err)
	}
	if err := s.SetCallTriageIfUntriaged(t.Context(), rec.ID, "false_positive"); !errors.Is(err, ErrCallAlreadyTriaged) {
		t.Fatalf("second CAS triage = %v, want ErrCallAlreadyTriaged", err)
	}
	if err := s.SetCallTriageIfUntriaged(t.Context(), 999999999, "blocked"); err == nil || errors.Is(err, ErrCallAlreadyTriaged) {
		t.Fatalf("unknown ID CAS triage = %v, want not found error", err)
	}
}

func TestPgActivityLimitZeroAndCallerSubjectParity(t *testing.T) {
	var zeroStore PgStore
	for _, limit := range []int{0, -5} {
		if got, err := zeroStore.SearchCalls(t.Context(), CallQuery{Scope: CallScope{Everyone: true}, Limit: limit}); err != nil || len(got) != 0 {
			t.Fatalf("PgStore.SearchCalls(limit=%d) = %v, %v; want empty nil", limit, got, err)
		}
		if got, err := zeroStore.RecentCalls(t.Context(), limit); err != nil || len(got) != 0 {
			t.Fatalf("PgStore.RecentCalls(limit=%d) = %v, %v; want empty nil", limit, got, err)
		}
		if got, err := zeroStore.RecentCallsBefore(t.Context(), time.Now().UTC(), 10, limit); err != nil || len(got) != 0 {
			t.Fatalf("PgStore.RecentCallsBefore(limit=%d) = %v, %v; want empty nil", limit, got, err)
		}
	}
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL for PostgreSQL")
	}
	s, err := NewPgStore(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const account = "pg-replay-caller-subject"
	defer s.pool.Exec(t.Context(), "DELETE FROM tool_calls WHERE account=$1", account)
	rec, err := s.RecordCall(t.Context(), CallRecord{
		Account: account, Tool: "get_issue", OK: true, Decision: "replay", CallerSubject: "usr_operator", TS: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.CallerSubject != "usr_operator" {
		t.Fatalf("RecordCall caller subject = %q, want usr_operator", rec.CallerSubject)
	}
	got, err := s.SearchCalls(t.Context(), CallQuery{Scope: CallScope{Subjects: []string{"usr_operator"}}, Text: "get_issue", Limit: 10})
	if err != nil || len(got) != 1 || got[0].ID != rec.ID || got[0].CallerSubject != "usr_operator" {
		t.Fatalf("SearchCalls parity = %+v, %v", got, err)
	}
}

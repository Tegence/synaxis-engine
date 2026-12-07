package engine

import (
	"context"
	"testing"
)

// newPgAllowanceStore removes every fixture row afterwards, so no row
// encrypted under this test's key survives into another test.
func newPgAllowanceStore(t *testing.T) *PgStore {
	t.Helper()
	s := newPgConnectionsStore(t)
	t.Cleanup(func() {
		if _, err := s.pool.Exec(context.Background(), `DELETE FROM narthex_approval_allowances WHERE account LIKE 'linear-alw_%'`); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestPgApprovalAllowanceStoreContract(t *testing.T) {
	testApprovalAllowanceStoreContract(t, newPgAllowanceStore(t))
}

// Actor identities are encrypted at rest like approval decisions.
func TestPgApprovalAllowanceActorsEncryptedAtRest(t *testing.T) {
	s := newPgAllowanceStore(t)
	if s.cipher == nil {
		t.Skip("store has no cipher configured")
	}
	a := testAllowance("alw_" + newApprovalID())
	if _, err := s.GrantApprovalAllowance(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := s.pool.QueryRow(t.Context(), `SELECT granted_by FROM narthex_approval_allowances WHERE id=$1`, a.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw == a.GrantedBy {
		t.Fatalf("granted_by stored in plaintext: %q", raw)
	}
}

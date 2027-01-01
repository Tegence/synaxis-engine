package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

func copyApprovalAllowance(a ApprovalAllowance) ApprovalAllowance {
	if a.LastUsedAt != nil {
		t := *a.LastUsedAt
		a.LastUsedAt = &t
	}
	if a.RevokedAt != nil {
		t := *a.RevokedAt
		a.RevokedAt = &t
	}
	return a
}

func validNewAllowance(a ApprovalAllowance) bool {
	return a.ID != "" && a.key().complete() && a.RevokedAt == nil
}

// ---- FileStore ----

func (s *FileStore) GrantApprovalAllowance(ctx context.Context, a ApprovalAllowance) (ApprovalAllowance, error) {
	if !validNewAllowance(a) {
		return ApprovalAllowance{}, ErrAllowanceNotEligible
	}
	if err := ctx.Err(); err != nil {
		return ApprovalAllowance{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	active := 0
	for _, existing := range s.approvalAllowances {
		if existing.RevokedAt != nil {
			continue
		}
		if existing.key() == a.key() {
			return copyApprovalAllowance(*existing), nil
		}
		active++
	}
	if active >= maxApprovalAllowances {
		return ApprovalAllowance{}, ErrAllowanceCapacity
	}
	a.Calls, a.LastUsedAt = 0, nil
	stored := copyApprovalAllowance(a)
	s.approvalAllowances = append(s.approvalAllowances, &stored)
	if err := s.saveLocked(); err != nil {
		s.approvalAllowances = s.approvalAllowances[:len(s.approvalAllowances)-1]
		return ApprovalAllowance{}, err
	}
	return copyApprovalAllowance(stored), nil
}

func (s *FileStore) ApprovalAllowances(ctx context.Context) ([]ApprovalAllowance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ApprovalAllowance, 0, len(s.approvalAllowances))
	for _, a := range s.approvalAllowances {
		if a.RevokedAt == nil {
			out = append(out, copyApprovalAllowance(*a))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].GrantedAt.After(out[j].GrantedAt) })
	return out, nil
}

func (s *FileStore) ApprovalAllowance(ctx context.Context, id string) (ApprovalAllowance, bool, error) {
	if err := ctx.Err(); err != nil {
		return ApprovalAllowance{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.approvalAllowances {
		if a.ID == id {
			return copyApprovalAllowance(*a), true, nil
		}
	}
	return ApprovalAllowance{}, false, nil
}

func (s *FileStore) revokeApprovalAllowanceTransition(ctx context.Context, id, actor string, at time.Time) (ApprovalAllowance, bool, error) {
	if err := ctx.Err(); err != nil {
		return ApprovalAllowance{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.approvalAllowances {
		if a.ID != id {
			continue
		}
		if a.RevokedAt != nil {
			return copyApprovalAllowance(*a), false, nil
		}
		before := copyApprovalAllowance(*a)
		prevList := append([]*ApprovalAllowance(nil), s.approvalAllowances...)
		revoked := at.UTC()
		a.RevokedAt, a.RevokedBy = &revoked, actor
		s.pruneRevokedAllowancesLocked()
		if err := s.saveLocked(); err != nil {
			*a = before
			s.approvalAllowances = prevList
			return ApprovalAllowance{}, false, err
		}
		return copyApprovalAllowance(*a), true, nil
	}
	return ApprovalAllowance{}, false, ErrAllowanceNotFound
}

func (s *FileStore) pruneRevokedAllowancesLocked() {
	revokedCount := 0
	for _, entry := range s.approvalAllowances {
		if entry.RevokedAt != nil {
			revokedCount++
		}
	}
	if revokedCount <= maxApprovalAllowances {
		return
	}
	drop := revokedCount - maxApprovalAllowances
	kept := make([]*ApprovalAllowance, 0, len(s.approvalAllowances)-drop)
	for _, entry := range s.approvalAllowances {
		if entry.RevokedAt != nil && drop > 0 {
			drop--
			continue
		}
		kept = append(kept, entry)
	}
	s.approvalAllowances = kept
}

func (s *FileStore) RevokeApprovalAllowance(ctx context.Context, id, actor string, at time.Time) (ApprovalAllowance, error) {
	a, _, err := s.revokeApprovalAllowanceTransition(ctx, id, actor, at)
	return a, err
}

// UseApprovalAllowance counts the use in memory only: CALLS SINCE is a
// display counter, and rewriting the whole state file on every gated call
// would put a disk write on the hot path. The count survives until restart.
func (s *FileStore) UseApprovalAllowance(ctx context.Context, key allowanceKey, at time.Time) (ApprovalAllowance, bool, error) {
	if err := ctx.Err(); err != nil {
		return ApprovalAllowance{}, false, err
	}
	if !key.complete() {
		return ApprovalAllowance{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.approvalAllowances {
		if a.RevokedAt == nil && a.key() == key {
			used := at.UTC()
			a.Calls++
			a.LastUsedAt = &used
			return copyApprovalAllowance(*a), true, nil
		}
	}
	return ApprovalAllowance{}, false, nil
}

// ---- PgStore ----

// approvalAllowancesSchema has no CHECK constraints (see THE RULE in
// store_pg.go). The partial unique index makes a grant idempotent on its
// active binding while keeping revoked history.
const approvalAllowancesSchema = `
CREATE TABLE IF NOT EXISTS narthex_approval_allowances (
    id                      TEXT PRIMARY KEY,
    connector               TEXT NOT NULL,
    endpoint_kind           TEXT NOT NULL,
    endpoint_generation     TEXT NOT NULL,
    account                 TEXT NOT NULL,
    account_incarnation_id  TEXT NOT NULL,
    connection_namespace_id TEXT NOT NULL DEFAULT '',
    tool                    TEXT NOT NULL,
    granted_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    granted_by              TEXT NOT NULL DEFAULT '',
    granted_via             TEXT NOT NULL DEFAULT '',
    source_approval_id      TEXT NOT NULL DEFAULT '',
    calls                   BIGINT NOT NULL DEFAULT 0,
    last_used_at            TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    revoked_by              TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS narthex_approval_allowances_active_idx
    ON narthex_approval_allowances (connector, endpoint_kind, endpoint_generation, account, account_incarnation_id, connection_namespace_id, tool)
    WHERE revoked_at IS NULL;`

const approvalAllowanceColumns = `id,connector,endpoint_kind,endpoint_generation,account,account_incarnation_id,connection_namespace_id,tool,granted_at,granted_by,granted_via,source_approval_id,calls,last_used_at,revoked_at,revoked_by`

const approvalAllowanceKeyPredicate = `connector=$1 AND endpoint_kind=$2 AND endpoint_generation=$3 AND account=$4 AND account_incarnation_id=$5 AND connection_namespace_id=$6 AND tool=$7 AND revoked_at IS NULL`

func (s *PgStore) scanApprovalAllowance(row pgx.Row) (ApprovalAllowance, error) {
	var a ApprovalAllowance
	if err := row.Scan(&a.ID, &a.Connector, &a.EndpointKind, &a.EndpointGeneration, &a.Account, &a.AccountIncarnationID,
		&a.ConnectionNamespaceID, &a.Tool, &a.GrantedAt, &a.GrantedBy, &a.GrantedVia, &a.SourceApprovalID, &a.Calls,
		&a.LastUsedAt, &a.RevokedAt, &a.RevokedBy); err != nil {
		return ApprovalAllowance{}, err
	}
	// Actor identities are encrypted at rest like pending_calls.decided_by.
	grantedBy, err := s.dec(a.GrantedBy)
	if err != nil {
		return ApprovalAllowance{}, fmt.Errorf("decrypt allowance %q grantor: %w", a.ID, err)
	}
	revokedBy, err := s.dec(a.RevokedBy)
	if err != nil {
		return ApprovalAllowance{}, fmt.Errorf("decrypt allowance %q revoker: %w", a.ID, err)
	}
	a.GrantedBy, a.RevokedBy = grantedBy, revokedBy
	return a, nil
}

func allowanceKeyArgs(k allowanceKey) []any {
	return []any{k.Connector, k.EndpointKind, k.EndpointGeneration, k.Account, k.AccountIncarnationID, k.ConnectionNamespaceID, k.Tool}
}

// approvalAllowanceGrantLockID serializes concurrent PgStore grants inside
// a short transaction so active-allowance capacity checks never race.
const approvalAllowanceGrantLockID int64 = 0x53594e414c570001

func (s *PgStore) GrantApprovalAllowance(ctx context.Context, a ApprovalAllowance) (ApprovalAllowance, error) {
	if !validNewAllowance(a) {
		return ApprovalAllowance{}, ErrAllowanceNotEligible
	}
	grantedBy, err := s.enc(a.GrantedBy)
	if err != nil {
		return ApprovalAllowance{}, fmt.Errorf("encrypt allowance grantor: %w", err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ApprovalAllowance{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, approvalAllowanceGrantLockID); err != nil {
		return ApprovalAllowance{}, err
	}
	existing, err := s.scanApprovalAllowance(tx.QueryRow(ctx,
		`SELECT `+approvalAllowanceColumns+` FROM narthex_approval_allowances WHERE `+approvalAllowanceKeyPredicate, allowanceKeyArgs(a.key())...))
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return ApprovalAllowance{}, err
	}
	var active int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM narthex_approval_allowances WHERE revoked_at IS NULL`).Scan(&active); err != nil {
		return ApprovalAllowance{}, err
	}
	if active >= maxApprovalAllowances {
		return ApprovalAllowance{}, ErrAllowanceCapacity
	}
	args := append(allowanceKeyArgs(a.key()), a.ID, a.GrantedAt, grantedBy, a.GrantedVia, a.SourceApprovalID)
	inserted, err := s.scanApprovalAllowance(tx.QueryRow(ctx, `
INSERT INTO narthex_approval_allowances
    (connector,endpoint_kind,endpoint_generation,account,account_incarnation_id,connection_namespace_id,tool,id,granted_at,granted_by,granted_via,source_approval_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
RETURNING `+approvalAllowanceColumns, args...))
	if err != nil {
		return ApprovalAllowance{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ApprovalAllowance{}, err
	}
	return inserted, nil
}

func (s *PgStore) ApprovalAllowances(ctx context.Context) ([]ApprovalAllowance, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+approvalAllowanceColumns+` FROM narthex_approval_allowances WHERE revoked_at IS NULL ORDER BY granted_at DESC LIMIT `+fmt.Sprint(maxApprovalAllowances))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ApprovalAllowance{}
	for rows.Next() {
		a, err := s.scanApprovalAllowance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *PgStore) ApprovalAllowance(ctx context.Context, id string) (ApprovalAllowance, bool, error) {
	a, err := s.scanApprovalAllowance(s.pool.QueryRow(ctx, `SELECT `+approvalAllowanceColumns+` FROM narthex_approval_allowances WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalAllowance{}, false, nil
	}
	if err != nil {
		return ApprovalAllowance{}, false, err
	}
	return a, true, nil
}

func (s *PgStore) revokeApprovalAllowanceTransition(ctx context.Context, id, actor string, at time.Time) (ApprovalAllowance, bool, error) {
	revokedBy, err := s.enc(actor)
	if err != nil {
		return ApprovalAllowance{}, false, fmt.Errorf("encrypt allowance revoker: %w", err)
	}
	a, err := s.scanApprovalAllowance(s.pool.QueryRow(ctx, `
UPDATE narthex_approval_allowances SET revoked_at=$2, revoked_by=$3
WHERE id=$1 AND revoked_at IS NULL
RETURNING `+approvalAllowanceColumns, id, at.UTC(), revokedBy))
	if errors.Is(err, pgx.ErrNoRows) {
		existing, found, readErr := s.ApprovalAllowance(ctx, id)
		if readErr != nil {
			return ApprovalAllowance{}, false, readErr
		}
		if !found {
			return ApprovalAllowance{}, false, ErrAllowanceNotFound
		}
		return existing, false, nil // already revoked
	}
	if err != nil {
		return ApprovalAllowance{}, false, err
	}
	return a, true, nil
}

func (s *PgStore) RevokeApprovalAllowance(ctx context.Context, id, actor string, at time.Time) (ApprovalAllowance, error) {
	a, _, err := s.revokeApprovalAllowanceTransition(ctx, id, actor, at)
	return a, err
}

// UseApprovalAllowance is one conditional statement: it matches only a row
// that is still active at the moment of the call, so a committed revoke is
// the boundary for every later call on every Engine instance.
func (s *PgStore) UseApprovalAllowance(ctx context.Context, key allowanceKey, at time.Time) (ApprovalAllowance, bool, error) {
	if !key.complete() {
		return ApprovalAllowance{}, false, nil
	}
	args := append(allowanceKeyArgs(key), at.UTC())
	a, err := s.scanApprovalAllowance(s.pool.QueryRow(ctx, `
UPDATE narthex_approval_allowances SET calls=calls+1, last_used_at=$8
WHERE `+approvalAllowanceKeyPredicate+`
RETURNING `+approvalAllowanceColumns, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalAllowance{}, false, nil
	}
	if err != nil {
		return ApprovalAllowance{}, false, err
	}
	return a, true, nil
}

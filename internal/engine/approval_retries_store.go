package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type callerAccountRetryWithdrawer interface {
	WithdrawCallerAccountRetries(ctx context.Context, callerSubject, account string, now time.Time) (int, error)
}

func grantRetry(p *PendingCall, actor string, now time.Time) {
	expires := now.Add(approvalRetryWindow)
	p.Retry = approvalRetryGrant{ApprovedAt: &now, ApprovedBy: actor, ExpiresAt: &expires}
}

// ---- FileStore: in memory, like the approval rows themselves ----

func (s *FileStore) activeRetriesLocked(now time.Time) []PendingCall {
	var out []PendingCall
	for _, p := range s.pending {
		if p.Retry.active(now) {
			out = append(out, p)
		}
	}
	return out
}

func (s *FileStore) ApproveRetry(ctx context.Context, id, actor string, now time.Time) (PendingCall, bool, error) {
	if err := ctx.Err(); err != nil {
		return PendingCall{}, false, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.pending {
		p := &s.pending[i]
		if p.ID != id {
			continue
		}
		if p.Retry.active(now) {
			return copyPendingCall(*p), false, nil
		}
		if err := checkRetryApproval(*p, s.activeRetriesLocked(now), now); err != nil {
			return PendingCall{}, false, err
		}
		grantRetry(p, actor, now)
		return copyPendingCall(*p), true, nil
	}
	return PendingCall{}, false, ErrApprovalNotFound
}

func (s *FileStore) WithdrawRetry(ctx context.Context, id string, now time.Time) (PendingCall, bool, error) {
	if err := ctx.Err(); err != nil {
		return PendingCall{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.pending {
		p := &s.pending[i]
		if p.ID != id {
			continue
		}
		if p.Retry.UsedAt != nil {
			return PendingCall{}, false, ErrRetryUsed
		}
		if !p.Retry.active(now) {
			cp := copyPendingCall(*p)
			cp.Retry = approvalRetryGrant{} // never approved, or lapsed; match PgStore
			return cp, false, nil
		}
		p.Retry = approvalRetryGrant{}
		return copyPendingCall(*p), true, nil
	}
	return PendingCall{}, false, ErrApprovalNotFound
}

func (s *FileStore) SettleRetry(ctx context.Context, call PendingCall, used bool, now time.Time) (PendingCall, bool, error) {
	if err := ctx.Err(); err != nil {
		return PendingCall{}, false, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.pending {
		p := &s.pending[i]
		if !p.Retry.active(now) || !sameRetryCall(*p, call) {
			continue
		}
		if used && !p.retryUsable(s.pending) {
			p.Retry = approvalRetryGrant{}
			continue
		}
		if used {
			p.Retry.UsedAt = &now
		} else {
			p.Retry = approvalRetryGrant{}
		}
		return copyPendingCall(*p), true, nil
	}
	return PendingCall{}, false, nil
}

func (s *FileStore) WithdrawCallerRetries(ctx context.Context, callerSubject string, now time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for i := range s.pending {
		if p := &s.pending[i]; p.CallerSubject == callerSubject && p.Retry.active(now) {
			p.Retry = approvalRetryGrant{}
			n++
		}
	}
	return n, nil
}

func (s *FileStore) WithdrawCallerAccountRetries(ctx context.Context, callerSubject, account string, now time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for i := range s.pending {
		if p := &s.pending[i]; p.CallerSubject == callerSubject && p.Account == account && p.Retry.active(now) {
			p.Retry = approvalRetryGrant{}
			n++
		}
	}
	return n, nil
}

func (s *FileStore) WithdrawAccountRetries(ctx context.Context, account string, tools []string, now time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if account == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for i := range s.pending {
		if p := &s.pending[i]; p.Account == account && p.Retry.active(now) && (len(tools) == 0 || slices.Contains(tools, p.Tool)) {
			p.Retry = approvalRetryGrant{}
			n++
		}
	}
	return n, nil
}

func (s *FileStore) WithdrawEndpointRetries(ctx context.Context, slug, account string, tools []string, now time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if slug == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for i := range s.pending {
		p := &s.pending[i]
		if p.Connector != slug || !p.Retry.active(now) {
			continue
		}
		if account != "" && p.Account != account {
			continue
		}
		if account != "" && len(tools) > 0 && !slices.Contains(tools, p.Tool) {
			continue
		}
		p.Retry = approvalRetryGrant{}
		n++
	}
	return n, nil
}

// ---- PgStore ----

// pendingRetryMigrate adds the endpoint binding and the one-time retry
// approval to the approval rows, and whether a cancelled call's own request
// ended (PendingCall.RequestEnded; false for older rows). Older Engines name
// their columns, so they neither fill the binding (no retry is offered for
// such a row) nor read an approval (the call parks). The private table shares the column list only;
// its rows can never be approved for a retry.
const pendingRetryMigrate = `
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS endpoint_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS endpoint_generation TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS retry_approved_at TIMESTAMPTZ;
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS retry_approved_by TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS retry_expires_at TIMESTAMPTZ;
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS retry_used_at TIMESTAMPTZ;
ALTER TABLE narthex_private_pending_calls ADD COLUMN IF NOT EXISTS endpoint_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_private_pending_calls ADD COLUMN IF NOT EXISTS endpoint_generation TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_private_pending_calls ADD COLUMN IF NOT EXISTS retry_approved_at TIMESTAMPTZ;
ALTER TABLE narthex_private_pending_calls ADD COLUMN IF NOT EXISTS retry_approved_by TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_private_pending_calls ADD COLUMN IF NOT EXISTS retry_expires_at TIMESTAMPTZ;
ALTER TABLE narthex_private_pending_calls ADD COLUMN IF NOT EXISTS retry_used_at TIMESTAMPTZ;
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS request_ended BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE narthex_private_pending_calls ADD COLUMN IF NOT EXISTS request_ended BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS pending_calls_active_retry_idx
    ON pending_calls (account, tool) WHERE retry_approved_at IS NOT NULL AND retry_used_at IS NULL;`

// approvalRetryLockID serializes approving retries, so two rows of the same
// call cannot both be approved.
const approvalRetryLockID int64 = 0x53594e5254520001

const activeRetryPredicate = `retry_approved_at IS NOT NULL AND retry_used_at IS NULL AND retry_expires_at > `

type pgQuerier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// activeRetries reads the active approvals for p's gate and caller. The
// arguments are encrypted, so sameRetryCall compares them in Go.
func (s *PgStore) activeRetries(ctx context.Context, q pgQuerier, p PendingCall, now time.Time) ([]PendingCall, error) {
	return s.callsLike(ctx, q, p, activeRetryPredicate+`$5 ORDER BY retry_approved_at, id`, now)
}

// callsLike reads the rows for p's gate and caller that meet condition, whose
// argument is $5.
func (s *PgStore) callsLike(ctx context.Context, q pgQuerier, p PendingCall, condition string, arg any) ([]PendingCall, error) {
	rows, err := q.Query(ctx, `SELECT `+pendingCallColumns+` FROM pending_calls
WHERE account=$1 AND tool=$2 AND connector=$3 AND caller_subject=$4 AND `+condition, p.Account, p.Tool, p.Connector, p.CallerSubject, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingCall
	for rows.Next() {
		call, err := s.scanPendingCall(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, call)
	}
	return out, rows.Err()
}

func (s *PgStore) ApproveRetry(ctx context.Context, id, actor string, now time.Time) (PendingCall, bool, error) {
	now = now.UTC().Truncate(time.Microsecond)
	approvedBy, err := s.enc(actor)
	if err != nil {
		return PendingCall{}, false, fmt.Errorf("encrypt retry approver: %w", err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PendingCall{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, approvalRetryLockID); err != nil {
		return PendingCall{}, false, err
	}
	p, err := s.scanPendingCall(tx.QueryRow(ctx, `SELECT `+pendingCallColumns+` FROM pending_calls WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return PendingCall{}, false, ErrApprovalNotFound
	}
	if err != nil {
		return PendingCall{}, false, err
	}
	if p.Retry.active(now) {
		return p, false, nil
	}
	others, err := s.activeRetries(ctx, tx, p, now)
	if err != nil {
		return PendingCall{}, false, err
	}
	if err := checkRetryApproval(p, others, now); err != nil {
		return PendingCall{}, false, err
	}
	grantRetry(&p, actor, now)
	if _, err := tx.Exec(ctx, `UPDATE pending_calls SET retry_approved_at=$2, retry_approved_by=$3, retry_expires_at=$4 WHERE id=$1`,
		id, p.Retry.ApprovedAt, approvedBy, p.Retry.ExpiresAt); err != nil {
		return PendingCall{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return PendingCall{}, false, err
	}
	return p, true, nil
}

func (s *PgStore) WithdrawRetry(ctx context.Context, id string, now time.Time) (PendingCall, bool, error) {
	p, err := s.scanPendingCall(s.pool.QueryRow(ctx, `
UPDATE pending_calls SET retry_approved_at=NULL, retry_approved_by='', retry_expires_at=NULL
WHERE id=$1 AND `+activeRetryPredicate+`$2
RETURNING `+pendingCallColumns, id, now))
	if err == nil {
		return p, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return PendingCall{}, false, err
	}
	p, found, err := s.ApprovalCall(ctx, id)
	switch {
	case err != nil:
		return PendingCall{}, false, err
	case !found:
		return PendingCall{}, false, ErrApprovalNotFound
	case p.Retry.UsedAt != nil:
		return PendingCall{}, false, ErrRetryUsed
	}
	p.Retry = approvalRetryGrant{} // never approved, or lapsed
	return p, false, nil
}

// SettleRetry ends one approval with a conditional UPDATE, so of any number
// of concurrent identical calls on any Engine instance exactly one goes
// through, and a committed withdrawal stops every later one.
func (s *PgStore) SettleRetry(ctx context.Context, call PendingCall, used bool, now time.Time) (PendingCall, bool, error) {
	now = now.UTC().Truncate(time.Microsecond)
	active, err := s.activeRetries(ctx, s.pool, call, now)
	if err != nil {
		return PendingCall{}, false, err
	}
	for _, candidate := range active {
		if !sameRetryCall(candidate, call) {
			continue
		}
		usable := used
		if used {
			decided, err := s.callsLike(ctx, s.pool, candidate, `status IN ('approved','denied') AND decided_at >= $5`, candidate.Retry.ApprovedAt)
			if err != nil {
				return PendingCall{}, false, err
			}
			usable = candidate.retryUsable(decided)
		}
		set := `retry_approved_at=NULL, retry_approved_by='', retry_expires_at=NULL`
		if usable {
			set = `retry_used_at=$2`
		}
		p, err := s.scanPendingCall(s.pool.QueryRow(ctx, `UPDATE pending_calls SET `+set+`
WHERE id=$1 AND `+activeRetryPredicate+`$2
RETURNING `+pendingCallColumns, candidate.ID, now))
		if errors.Is(err, pgx.ErrNoRows) {
			continue // another call used it, or it was withdrawn
		}
		if err != nil {
			return PendingCall{}, false, err
		}
		if used && !usable {
			continue // withdrawn instead
		}
		return p, true, nil
	}
	return PendingCall{}, false, nil
}

func (s *PgStore) WithdrawCallerRetries(ctx context.Context, callerSubject string, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `
UPDATE pending_calls SET retry_approved_at=NULL, retry_approved_by='', retry_expires_at=NULL
WHERE caller_subject=$1 AND `+activeRetryPredicate+`$2`, callerSubject, now)
	return int(tag.RowsAffected()), err
}

func (s *PgStore) WithdrawCallerAccountRetries(ctx context.Context, callerSubject, account string, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `
UPDATE pending_calls SET retry_approved_at=NULL, retry_approved_by='', retry_expires_at=NULL
WHERE caller_subject=$1 AND account=$2 AND `+activeRetryPredicate+`$3`, callerSubject, account, now)
	return int(tag.RowsAffected()), err
}

func (s *PgStore) WithdrawAccountRetries(ctx context.Context, account string, tools []string, now time.Time) (int, error) {
	if account == "" {
		return 0, nil
	}
	if len(tools) == 0 {
		tag, err := s.pool.Exec(ctx, `
UPDATE pending_calls SET retry_approved_at=NULL, retry_approved_by='', retry_expires_at=NULL
WHERE account=$1 AND `+activeRetryPredicate+`$2`, account, now)
		return int(tag.RowsAffected()), err
	}
	tag, err := s.pool.Exec(ctx, `
UPDATE pending_calls SET retry_approved_at=NULL, retry_approved_by='', retry_expires_at=NULL
WHERE account=$1 AND tool = ANY($2) AND `+activeRetryPredicate+`$3`, account, tools, now)
	return int(tag.RowsAffected()), err
}

func (s *PgStore) WithdrawEndpointRetries(ctx context.Context, slug, account string, tools []string, now time.Time) (int, error) {
	if slug == "" {
		return 0, nil
	}
	if account == "" {
		tag, err := s.pool.Exec(ctx, `
UPDATE pending_calls SET retry_approved_at=NULL, retry_approved_by='', retry_expires_at=NULL
WHERE connector=$1 AND `+activeRetryPredicate+`$2`, slug, now)
		return int(tag.RowsAffected()), err
	}
	if len(tools) == 0 {
		tag, err := s.pool.Exec(ctx, `
UPDATE pending_calls SET retry_approved_at=NULL, retry_approved_by='', retry_expires_at=NULL
WHERE connector=$1 AND account=$2 AND `+activeRetryPredicate+`$3`, slug, account, now)
		return int(tag.RowsAffected()), err
	}
	tag, err := s.pool.Exec(ctx, `
UPDATE pending_calls SET retry_approved_at=NULL, retry_approved_by='', retry_expires_at=NULL
WHERE connector=$1 AND account=$2 AND tool = ANY($3) AND `+activeRetryPredicate+`$4`, slug, account, tools, now)
	return int(tag.RowsAffected()), err
}

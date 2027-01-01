package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const pendingSchema = `
CREATE TABLE IF NOT EXISTS pending_calls (
    id                      TEXT PRIMARY KEY,
    ts                      TIMESTAMPTZ NOT NULL DEFAULT now(),
    connector               TEXT NOT NULL DEFAULT '',
    account                 TEXT NOT NULL DEFAULT '',
    account_incarnation_id  TEXT NOT NULL DEFAULT '',
    account_revision        BIGINT NOT NULL DEFAULT 0,
    connection_namespace_id TEXT NOT NULL DEFAULT '',
    tool                    TEXT NOT NULL DEFAULT '',
    args                    TEXT NOT NULL DEFAULT '{}',
    status                  TEXT NOT NULL DEFAULT 'pending',
    expires_at              TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '3 minutes'),
    decided_at              TIMESTAMPTZ,
    decided_by              TEXT NOT NULL DEFAULT '',
    decision_note           TEXT NOT NULL DEFAULT '',
    kind                    TEXT NOT NULL DEFAULT '',
    owner_boot_id           TEXT NOT NULL DEFAULT '',
    heartbeat_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS pending_calls_ts_idx ON pending_calls (ts DESC);`

// idempotent migration for tables created when args was JSONB: the column
// becomes TEXT so it can hold the enc:-prefixed ciphertext (legacy plaintext
// JSON rows keep working — s.dec passes un-prefixed values through).
const pendingMigrate = `
ALTER TABLE pending_calls ALTER COLUMN args DROP DEFAULT;
ALTER TABLE pending_calls ALTER COLUMN args TYPE TEXT USING args::text;
ALTER TABLE pending_calls ALTER COLUMN args SET DEFAULT '{}';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS decided_by TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS decision_note TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS account_incarnation_id TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS account_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS connection_namespace_id TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS caller_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS private_owner_subject TEXT NOT NULL DEFAULT '';
-- Rows that exist when the column is first added (a previous revision may
-- still be serving them) read as freshly heartbeated, so that first boot's
-- recovery leaves them alone; see RecoverPendingApprovals.
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS owner_boot_id TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now();
UPDATE pending_calls
SET expires_at = ts + interval '3 minutes'
WHERE expires_at IS NULL;
ALTER TABLE pending_calls ALTER COLUMN expires_at SET DEFAULT (now() + interval '3 minutes');
ALTER TABLE pending_calls ALTER COLUMN expires_at SET NOT NULL;
CREATE INDEX IF NOT EXISTS pending_calls_pending_expiry_idx
    ON pending_calls (expires_at) WHERE status = 'pending';`

// pendingToolHintsMigrate adds the display-only upstream tool annotations to
// both approval tables (tool_hints.go). Older Engines name their columns
// explicitly, so the additive column is invisible to them.
const pendingToolHintsMigrate = `
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS tool_hints TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_private_pending_calls ADD COLUMN IF NOT EXISTS tool_hints TEXT NOT NULL DEFAULT '';
ALTER TABLE pending_calls ADD COLUMN IF NOT EXISTS approval_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_private_pending_calls ADD COLUMN IF NOT EXISTS approval_ref TEXT NOT NULL DEFAULT '';`

// Older Engines must never read private browser drafts or decide their actions.
// An additive column on pending_calls cannot provide that boundary: N-1 ignores
// it. Keep private rows in a separate table which N-1 does not know about.
const privatePendingSchema = `
CREATE TABLE IF NOT EXISTS narthex_private_pending_calls (
    id                      TEXT PRIMARY KEY,
    ts                      TIMESTAMPTZ NOT NULL DEFAULT now(),
    connector               TEXT NOT NULL DEFAULT '',
    account                 TEXT NOT NULL DEFAULT '',
    account_incarnation_id  TEXT NOT NULL DEFAULT '',
    account_revision        BIGINT NOT NULL DEFAULT 0,
    connection_namespace_id TEXT NOT NULL DEFAULT '',
    tool                    TEXT NOT NULL DEFAULT '',
    args                    TEXT NOT NULL DEFAULT '{}',
    status                  TEXT NOT NULL DEFAULT 'pending',
    expires_at              TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '3 minutes'),
    decided_at              TIMESTAMPTZ,
    decided_by              TEXT NOT NULL DEFAULT '',
    decision_note           TEXT NOT NULL DEFAULT '',
    kind                    TEXT NOT NULL DEFAULT '',
    caller_subject          TEXT NOT NULL DEFAULT '',
    private_owner_subject   TEXT NOT NULL CHECK (private_owner_subject <> ''),
    owner_boot_id           TEXT NOT NULL DEFAULT '',
    heartbeat_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS narthex_private_pending_calls_ts_idx ON narthex_private_pending_calls (ts DESC);
CREATE INDEX IF NOT EXISTS narthex_private_pending_calls_expiry_idx ON narthex_private_pending_calls (expires_at) WHERE status = 'pending';`

// ---- PgStore: durable approval lifecycle ----
//
// Approval decisions are conditional transitions. In particular, a decision
// may only move a still-pending row whose persisted deadline has not elapsed.
// This prevents a late Approve from reviving a timed-out call and gives every
// Engine instance one authoritative result to observe.

const pendingCallColumns = `id,ts,connector,account,account_incarnation_id,account_revision,connection_namespace_id,tool,args,status,expires_at,decided_at,decided_by,decision_note,kind,caller_subject,private_owner_subject,tool_hints,approval_ref,endpoint_kind,endpoint_generation,retry_approved_at,retry_approved_by,retry_expires_at,retry_used_at,request_ended`

var pendingCallTables = [...]string{"pending_calls", "narthex_private_pending_calls"}

// The reserved prefix chooses a fixed table, never caller-provided SQL. Private
// IDs are disjoint from legacy IDs so every transition retains one atomic CAS.
func pendingCallTable(id string) string {
	if strings.HasPrefix(id, "private_") {
		return "narthex_private_pending_calls"
	}
	return "pending_calls"
}

type pendingCallScanner interface {
	Scan(...any) error
}

func (s *PgStore) scanPendingCall(row pendingCallScanner) (PendingCall, error) {
	var (
		p       PendingCall
		args    string
		hints   string
		expires time.Time
	)
	if err := row.Scan(
		&p.ID, &p.TS, &p.Connector, &p.Account, &p.AccountIncarnationID, &p.AccountRevision, &p.ConnectionNamespaceID, &p.Tool, &args, &p.Status,
		&expires, &p.DecidedAt, &p.DecidedBy, &p.DecisionNote, &p.Kind, &p.CallerSubject, &p.PrivateOwnerSubject, &hints, &p.ApprovalRef,
		&p.EndpointKind, &p.EndpointGeneration, &p.Retry.ApprovedAt, &p.Retry.ApprovedBy, &p.Retry.ExpiresAt, &p.Retry.UsedAt, &p.RequestEnded,
	); err != nil {
		return PendingCall{}, err
	}
	p.ExpiresAt = &expires
	p.Annotations = decodeToolHints(hints)
	plainArgs, err := s.dec(args)
	if err != nil {
		return PendingCall{}, fmt.Errorf("decrypt pending call %q arguments: %w", p.ID, err)
	}
	if err := json.Unmarshal([]byte(plainArgs), &p.Args); err != nil {
		return PendingCall{}, fmt.Errorf("pending call %q args: %w", p.ID, err)
	}
	// decided_by/decision_note are encrypted at rest like the audit error
	// column; legacy plaintext rows read through s.dec's passthrough.
	decidedBy, err := s.dec(p.DecidedBy)
	if err != nil {
		return PendingCall{}, fmt.Errorf("decrypt pending call %q decider: %w", p.ID, err)
	}
	decisionNote, err := s.dec(p.DecisionNote)
	if err != nil {
		return PendingCall{}, fmt.Errorf("decrypt pending call %q decision note: %w", p.ID, err)
	}
	retryApprovedBy, err := s.dec(p.Retry.ApprovedBy)
	if err != nil {
		return PendingCall{}, fmt.Errorf("decrypt pending call %q retry approver: %w", p.ID, err)
	}
	p.DecidedBy, p.DecisionNote, p.Retry.ApprovedBy = decidedBy, decisionNote, retryApprovedBy
	return p, nil
}

func (s *PgStore) LogPending(ctx context.Context, p PendingCall) error {
	if err := normalizePendingCall(&p); err != nil {
		return err
	}
	args := p.Args
	if args == nil {
		args = map[string]any{} // column is NOT NULL '{}'
	}
	b, err := json.Marshal(args)
	if err != nil {
		return err
	}
	encryptedArgs, err := s.enc(string(b))
	if err != nil {
		return fmt.Errorf("encrypt pending call arguments: %w", err)
	}
	_, err = s.pool.Exec(ctx, `
INSERT INTO `+pendingCallTable(p.ID)+`
    (id,ts,connector,account,account_incarnation_id,account_revision,connection_namespace_id,tool,args,status,expires_at,kind,owner_boot_id,caller_subject,private_owner_subject,tool_hints,approval_ref,endpoint_kind,endpoint_generation)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
		p.ID, p.TS, p.Connector, p.Account, p.AccountIncarnationID, p.AccountRevision, p.ConnectionNamespaceID,
		p.Tool, encryptedArgs, p.Status, p.ExpiresAt, p.Kind, s.bootID, p.CallerSubject, p.PrivateOwnerSubject, encodeToolHints(p.Annotations), p.ApprovalRef, p.EndpointKind, p.EndpointGeneration)
	return err
}

// HeartbeatPending records that the process parking this call is still
// waiting on it. RecoverPendingApprovals only cancels rows whose heartbeat is
// older than approvalOwnerStaleAfter.
func (s *PgStore) HeartbeatPending(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE `+pendingCallTable(id)+` SET heartbeat_at=now() WHERE id=$1 AND status='pending'`, id)
	return err
}

// ApprovalCall reads one approval row for cross-instance waiters and console
// error handling. It intentionally includes terminal history.
func (s *PgStore) ApprovalCall(ctx context.Context, id string) (PendingCall, bool, error) {
	p, err := s.scanPendingCall(s.pool.QueryRow(ctx,
		`SELECT `+pendingCallColumns+` FROM `+pendingCallTable(id)+` WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return PendingCall{}, false, nil
	}
	if err != nil {
		return PendingCall{}, false, err
	}
	return p, true, nil
}

func (s *PgStore) pendingTransitionResult(ctx context.Context, id, wanted string, now time.Time) (PendingCall, error) {
	p, found, err := s.ApprovalCall(ctx, id)
	if err != nil {
		return PendingCall{}, err
	}
	if !found {
		return PendingCall{}, ErrApprovalNotFound
	}
	if p.Status == wanted { // idempotent retry of the same terminal action
		return p, nil
	}
	if p.Status == ApprovalPending && approvalIsDue(p, now) {
		expired, expireErr := s.expireDuePending(ctx, id, now)
		if expireErr == nil {
			return expired, ErrApprovalExpired
		}
		if errors.Is(expireErr, ErrApprovalNotPending) {
			return expired, ErrApprovalNotPending
		}
		return p, ErrApprovalExpired
	}
	if wanted == ApprovalExpired && p.Status == ApprovalPending && !approvalIsDue(p, now) {
		return p, ErrApprovalNotDue
	}
	return p, ErrApprovalNotPending
}

func (s *PgStore) expireDuePending(ctx context.Context, id string, now time.Time) (PendingCall, error) {
	p, err := s.scanPendingCall(s.pool.QueryRow(ctx, `
UPDATE `+pendingCallTable(id)+`
SET status='expired', decided_at=$2, decided_by='engine', decision_note='approval deadline elapsed'
WHERE id=$1 AND status='pending' AND expires_at <= $2
RETURNING `+pendingCallColumns, id, now))
	if err == nil {
		return p, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return PendingCall{}, err
	}
	existing, found, readErr := s.ApprovalCall(ctx, id)
	if readErr != nil {
		return PendingCall{}, readErr
	}
	if !found {
		return PendingCall{}, ErrApprovalNotFound
	}
	if existing.Status == ApprovalExpired {
		return existing, nil
	}
	return existing, ErrApprovalNotPending
}

// SetDecision is the compatibility wrapper for direct store callers. It uses
// DecidePending, so it never overwrites a previous terminal decision.
func (s *PgStore) SetDecision(ctx context.Context, id, status string) error {
	_, err := s.DecidePending(ctx, id, ApprovalDecision{Status: status})
	return err
}

// DecidePending atomically transitions pending -> approved|denied. The
// deadline predicate is inside the UPDATE using a single Go UTC timestamp so
// two console requests and a timeout race cannot both win and DB/Go clock
// skew cannot misclassify a due row.
func (s *PgStore) DecidePending(ctx context.Context, id string, decision ApprovalDecision) (PendingCall, error) {
	p, _, err := s.decidePendingTransition(ctx, id, decision)
	return p, err
}

func (s *PgStore) decidePendingTransition(ctx context.Context, id string, decision ApprovalDecision) (PendingCall, bool, error) {
	decision, err := normalizeHumanDecision(decision)
	if err != nil {
		return PendingCall{}, false, err
	}
	now := time.Now().UTC()
	// A call whose owning process stopped heartbeating has no waiter left to
	// dispatch it, so cancel it rather than record a decision for a call that
	// will never run. Rows without an owner were parked by an Engine that
	// predates heartbeats; their liveness is unknown, so they are left alone.
	abandoned, err := s.scanPendingCall(s.pool.QueryRow(ctx, `
UPDATE `+pendingCallTable(id)+`
SET status='cancelled', decided_at=$2, decided_by='engine',
    decision_note='Engine stopped; original MCP request was not replayed'
WHERE id=$1 AND status='pending' AND expires_at > $2 AND owner_boot_id <> ''
  AND heartbeat_at < now() - ($3::bigint * interval '1 second')
RETURNING `+pendingCallColumns, id, now, int64(approvalOwnerStaleAfter/time.Second)))
	if err == nil {
		return abandoned, false, ErrApprovalNotPending
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return PendingCall{}, false, err
	}
	actor, note, err := s.encryptDecisionMetadata(decision.Actor, decision.Note)
	if err != nil {
		return PendingCall{}, false, err
	}
	p, err := s.scanPendingCall(s.pool.QueryRow(ctx, `
UPDATE `+pendingCallTable(id)+`
SET status=$2, decided_at=$5, decided_by=$3, decision_note=$4
WHERE id=$1 AND status='pending' AND expires_at > $5
RETURNING `+pendingCallColumns, id, decision.Status, actor, note, now))
	if err == nil {
		return p, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return PendingCall{}, false, err
	}
	existing, resErr := s.pendingTransitionResult(ctx, id, decision.Status, now)
	return existing, false, resErr
}

// encryptDecisionMetadata applies the at-rest cipher to caller-supplied
// approval decision metadata before it is written to decided_by/decision_note.
// Engine-written constants (for example 'engine' / 'approval deadline
// elapsed') carry no caller input and stay plaintext literals in SQL; s.dec's
// passthrough reads both forms.
func (s *PgStore) encryptDecisionMetadata(actor, note string) (string, string, error) {
	encActor, err := s.enc(actor)
	if err != nil {
		return "", "", fmt.Errorf("encrypt approval actor: %w", err)
	}
	encNote, err := s.enc(note)
	if err != nil {
		return "", "", fmt.Errorf("encrypt approval note: %w", err)
	}
	return encActor, encNote, nil
}

// ExpirePending atomically transitions only a due pending call. Calling it
// again after a successful expiry is idempotent.
func (s *PgStore) ExpirePending(ctx context.Context, id string, now time.Time) (PendingCall, error) {
	now = now.UTC()
	p, err := s.scanPendingCall(s.pool.QueryRow(ctx, `
UPDATE `+pendingCallTable(id)+`
SET status='expired', decided_at=$2, decided_by='engine', decision_note='approval deadline elapsed'
WHERE id=$1 AND status='pending' AND expires_at <= $2
RETURNING `+pendingCallColumns, id, now))
	if err == nil {
		return p, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return PendingCall{}, err
	}
	return s.pendingTransitionResult(ctx, id, ApprovalExpired, now)
}

// CancelPending closes a call before a human decision. It cannot cancel a
// genuinely timed-out call; that row becomes expired instead.
func (s *PgStore) CancelPending(ctx context.Context, id, actor, note string) (PendingCall, error) {
	return s.cancelPending(ctx, id, actor, note, false)
}

func (s *PgStore) CancelEndedRequest(ctx context.Context, id string) (PendingCall, error) {
	return s.cancelPending(ctx, id, "engine", requestEndedNote, true)
}

func (s *PgStore) cancelPending(ctx context.Context, id, actor, note string, requestEnded bool) (PendingCall, error) {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "engine"
	}
	note = strings.TrimSpace(note)
	if len(actor) > maxApprovalActorBytes || len(note) > maxApprovalNoteBytes {
		return PendingCall{}, errors.New("approval cancellation metadata is too long")
	}
	encActor, encNote, err := s.encryptDecisionMetadata(actor, note)
	if err != nil {
		return PendingCall{}, err
	}
	now := time.Now().UTC()
	p, err := s.scanPendingCall(s.pool.QueryRow(ctx, `
UPDATE `+pendingCallTable(id)+`
SET status='cancelled', decided_at=$4, decided_by=$2, decision_note=$3, request_ended=$5
WHERE id=$1 AND status='pending' AND expires_at > $4
RETURNING `+pendingCallColumns, id, encActor, encNote, now, requestEnded))
	if err == nil {
		return p, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return PendingCall{}, err
	}
	return s.pendingTransitionResult(ctx, id, ApprovalCancelled, now)
}

// ExpireTimedOutPending is the safe maintenance sweep: only rows whose stored
// deadline has passed are marked expired. It deliberately does not blanket-
// expire all pending rows at process startup.
func (s *PgStore) ExpireTimedOutPending(ctx context.Context, now time.Time) (int64, error) {
	var count int64
	for _, table := range pendingCallTables {
		tag, err := s.pool.Exec(ctx, `
UPDATE `+table+`
SET status='expired', decided_at=now(), decided_by='engine', decision_note='approval deadline elapsed'
WHERE status='pending' AND expires_at <= $1`, now)
		if err != nil {
			return count, err
		}
		count += tag.RowsAffected()
	}
	return count, nil
}

// ApprovalRecovery summarizes startup recovery. Non-expired rows whose owning
// process stopped heartbeating are cancelled, not approved or replayed: their
// original MCP transport request ended with that process and generic tool
// calls are not safe to re-run from stored arguments. Rows a live process is
// still heartbeating (for example the previous revision during a rollout,
// which keeps serving while this one boots) stay parked with their waiter.
type ApprovalRecovery struct {
	Expired   int64
	Cancelled int64
}

func (s *PgStore) RecoverPendingApprovals(ctx context.Context, now time.Time) (ApprovalRecovery, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ApprovalRecovery{}, err
	}
	defer tx.Rollback(ctx)

	result := ApprovalRecovery{}
	for _, table := range pendingCallTables {
		tag, err := tx.Exec(ctx, `
UPDATE `+table+`
SET status='expired', decided_at=now(), decided_by='engine', decision_note='approval deadline elapsed'
WHERE status='pending' AND expires_at <= $1`, now)
		if err != nil {
			return ApprovalRecovery{}, err
		}
		result.Expired += tag.RowsAffected()

		// Only rows still pending after the deadline sweep, and whose owner stopped
		// heartbeating, are cancelled. Heartbeats use the database clock.
		tag, err = tx.Exec(ctx, `
UPDATE `+table+`
SET status='cancelled', decided_at=now(), decided_by='engine',
    decision_note='Engine restarted; original MCP request was not replayed'
WHERE status='pending' AND heartbeat_at < now() - ($1::bigint * interval '1 second')`, int64(approvalOwnerStaleAfter/time.Second))
		if err != nil {
			return ApprovalRecovery{}, err
		}
		result.Cancelled += tag.RowsAffected()
	}
	if err := tx.Commit(ctx); err != nil {
		return ApprovalRecovery{}, err
	}
	return result, nil
}

// ExpireOrphanedPending remains for source compatibility with older Engine
// callers. Its corrected behavior is deadline-only; use
// RecoverPendingApprovals at startup when interrupted waits should be marked
// cancelled as well.
func (s *PgStore) ExpireOrphanedPending(ctx context.Context) (int64, error) {
	return s.ExpireTimedOutPending(ctx, time.Now())
}

func (s *PgStore) PendingCalls(ctx context.Context) ([]PendingCall, error) {
	// Keep the existing recent history, plus every older live request. A busy
	// workspace must not lose a parked action behind newer completed calls.
	rows, err := s.pool.Query(ctx, `WITH recent AS (
		SELECT `+pendingCallColumns+` FROM pending_calls
		UNION ALL SELECT `+pendingCallColumns+` FROM narthex_private_pending_calls
		ORDER BY ts DESC LIMIT 500
	), active AS (
		SELECT `+pendingCallColumns+` FROM pending_calls WHERE status='pending' AND expires_at > now()
		UNION ALL SELECT `+pendingCallColumns+` FROM narthex_private_pending_calls WHERE status='pending' AND expires_at > now()
	)
	SELECT `+pendingCallColumns+` FROM recent
	UNION ALL SELECT `+pendingCallColumns+` FROM active WHERE NOT EXISTS (SELECT 1 FROM recent WHERE recent.id = active.id)
	ORDER BY ts DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingCall
	for rows.Next() {
		p, err := s.scanPendingCall(rows)
		if err != nil {
			// A single unreadable row (e.g. a decrypt failure from a
			// wrong/rotated key) must not fail the whole list: console.go turns
			// a PendingCalls error into a 502 for every caller, hiding all
			// pending and historical approvals instead of just the one bad
			// record. Match PgStore.Accounts: log (row content, never
			// decrypted/attempted-decrypt values) and skip just this row.
			// scanPendingCall's single-row callers (ApprovalCall,
			// DecidePending, ExpirePending, CancelPending) keep propagating the
			// error for their one row — only this list path omits-and-logs.
			log.Printf("engine: omit unreadable pending call: %v", err)
			continue
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

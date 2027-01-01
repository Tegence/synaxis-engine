package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
)

const callsSchema = `
CREATE TABLE IF NOT EXISTS tool_calls (
    id        BIGSERIAL PRIMARY KEY,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    account   TEXT NOT NULL,
    tool      TEXT NOT NULL,
    ok        BOOLEAN NOT NULL,
    ms        BIGINT NOT NULL,
    error     TEXT NOT NULL DEFAULT '',
    connector TEXT NOT NULL DEFAULT '',
    endpoint_kind TEXT NOT NULL DEFAULT '',
    endpoint_generation TEXT NOT NULL DEFAULT '',
    decision  TEXT NOT NULL DEFAULT '',
    args      TEXT NOT NULL DEFAULT '',
    result    TEXT NOT NULL DEFAULT '',
    guard     TEXT NOT NULL DEFAULT '',
    redacted_patterns TEXT NOT NULL DEFAULT '',
    triage    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS tool_calls_ts_idx ON tool_calls (ts DESC);`

// idempotent migrations for tables created before the flight-recorder /
// guardrail columns.
const callsMigrate = `
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS connector TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS endpoint_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS endpoint_generation TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS decision TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS args TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS result TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS guard TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS redacted_patterns TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS triage TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS account_incarnation_id TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS account_owner_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS caller_subject TEXT NOT NULL DEFAULT '';`

func encodeRedactedPatterns(m map[string]int) string {
	if len(m) == 0 {
		return ""
	}
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(b)
}

func decodeRedactedPatterns(raw string) map[string]int {
	if raw == "" {
		return nil
	}
	var m map[string]int
	if err := json.Unmarshal([]byte(raw), &m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

// LogCall is non-blocking: a tool call must never fail or wait on audit
// persistence. The bounded writer makes any overload explicit through its
// stats/logs rather than creating one goroutine per governed call. Args/Result
// are clamped and encrypted by the worker at rest (nil cipher = plaintext,
// same as token columns).
func (s *PgStore) LogCall(rec CallRecord) {
	if s == nil || s.audit == nil {
		return
	}
	s.audit.enqueue(rec)
}

// encryptAuditFields clamps and encrypts the at-rest-sensitive audit columns.
// The error text joins args/result behind the cipher: upstream errors can
// embed URLs with query tokens or echoed input, and incident review reads
// exactly these rows. Legacy plaintext rows predate encryption and keep
// reading through s.dec's passthrough.
func (s *PgStore) encryptAuditFields(rec CallRecord) (args, result, auditErr string, err error) {
	if args, err = s.enc(clampPayload(rec.Args, maxPayloadBytes)); err != nil {
		return "", "", "", fmt.Errorf("encrypt audit arguments: %w", err)
	}
	if result, err = s.enc(clampPayload(rec.Result, maxPayloadBytes)); err != nil {
		return "", "", "", fmt.Errorf("encrypt audit result: %w", err)
	}
	if auditErr, err = s.enc(clampErr(rec.Error)); err != nil {
		return "", "", "", fmt.Errorf("encrypt audit error: %w", err)
	}
	return args, result, auditErr, nil
}

func (s *PgStore) insertAuditCall(ctx context.Context, rec CallRecord) (int64, error) {
	args, result, auditErr, err := s.encryptAuditFields(rec)
	if err != nil {
		return 0, err
	}
	if s == nil || s.pool == nil {
		return 0, errors.New("Postgres audit pool is unavailable")
	}
	var id int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO tool_calls (
    ts,account,tool,ok,ms,error,connector,endpoint_kind,endpoint_generation,decision,args,result,guard,redacted_patterns,account_incarnation_id,account_owner_subject,caller_subject
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
RETURNING id`,
		rec.TS, rec.Account, rec.Tool, rec.OK, rec.Ms, auditErr,
		rec.Connector, rec.EndpointKind, rec.EndpointGeneration, rec.Decision,
		args, result,
		rec.Guard, encodeRedactedPatterns(rec.RedactedPatterns), rec.AccountIncarnationID, rec.AccountOwnerSubject, rec.CallerSubject).Scan(&id); err != nil {
		return 0, fmt.Errorf("insert audit record: %w", err)
	}
	return id, nil
}

func (s *PgStore) persistAuditCall(ctx context.Context, rec CallRecord) error {
	_, err := s.insertAuditCall(ctx, rec)
	return err
}

// RecordCall synchronously inserts one audit row and returns it with its
// durable ID and timestamp populated. Used by explicit console Replay so the
// UI can diff, inspect, and link the replayed row immediately.
func (s *PgStore) RecordCall(ctx context.Context, rec CallRecord) (CallRecord, error) {
	if rec.TS.IsZero() {
		rec.TS = time.Now().UTC()
	}
	rec.Error = clampErr(rec.Error)
	rec.Args = clampPayload(rec.Args, maxPayloadBytes)
	rec.Result = clampPayload(rec.Result, maxPayloadBytes)
	rec.RedactedPatterns = cloneRedactedPatterns(rec.RedactedPatterns)
	rec.FlaggedSpans = nil
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), engineAuditWriteAttemptTimeout)
	defer cancel()
	id, err := s.insertAuditCall(writeCtx, rec)
	if err != nil {
		return CallRecord{}, err
	}
	rec.ID = id
	return rec, nil
}

// AuditPersistenceStats returns bounded-writer health without exposing audit
// payloads. It is deliberately a concrete-store diagnostic rather than part
// of AuditSink so existing file-backed development stores remain unchanged.
func (s *PgStore) AuditPersistenceStats() AuditPersistenceStats {
	if s == nil {
		return AuditPersistenceStats{}
	}
	return s.audit.stats()
}

// undecryptableAuditErrorPlaceholder replaces an audit error field that fails
// to decrypt (wrong/rotated key, corrupt ciphertext). Only the error column is
// ever ciphertext here — successful calls store error="" and never touch the
// cipher — so a decrypt failure disproportionately affects FAILED-call rows,
// exactly what an incident investigator needs most. The row's other fields
// never needed decryption and stay trustworthy, so RecentCalls keeps the row
// (like PgStore.Accounts omits only the one unreadable field/record, not the
// whole list) instead of hiding it.
const undecryptableAuditErrorPlaceholder = "[undecryptable]"

func (s *PgStore) decryptSummaryAuditError(callID int64, raw string) string {
	auditErr, err := s.dec(raw)
	if err != nil {
		log.Printf("engine: omit unreadable audit error for call %d: %v", callID, err)
		return undecryptableAuditErrorPlaceholder
	}
	return auditErr
}

// scanSummaryCalls decodes the summary-only tool_calls projection shared by
// RecentCalls and RecentCallsBefore so both decrypt encrypted audit errors
// identically and propagate row iteration errors.
func (s *PgStore) scanSummaryCalls(rows pgx.Rows) ([]CallRecord, error) {
	var out []CallRecord
	for rows.Next() {
		var c CallRecord
		var redactedRaw string
		if err := rows.Scan(
			&c.ID, &c.TS, &c.Account, &c.Tool, &c.OK, &c.Ms, &c.Error,
			&c.Connector, &c.EndpointKind, &c.EndpointGeneration,
			&c.Decision, &c.Guard, &redactedRaw, &c.Triage, &c.CallerSubject,
		); err != nil {
			continue
		}
		c.RedactedPatterns = decodeRedactedPatterns(redactedRaw)
		// Legacy rows hold plaintext errors; s.dec passes them through. A
		// decrypt failure must not drop the whole row (see
		// undecryptableAuditErrorPlaceholder) — omit just the unreadable field,
		// log the row ID only (never decrypted/attempted-decrypt content), and
		// keep the rest of the row intact.
		c.Error = s.decryptSummaryAuditError(c.ID, c.Error)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// RecentCalls is summary-only: Args/Result are never selected, so the 100-row
// list response stays payload-free (and no decryption work happens per row).
// Guard IS selected — it's tiny and the Activity UI chips on it. The id
// tie-break matches RecentCallsBefore's ORDER BY exactly: without it, rows
// sharing one exact ts could sort differently between this query (which
// always produces the first /api/logs page) and RecentCallsBefore (which
// produces every page after it), duplicating some rows across the two pages
// and permanently losing others at the boundary.
func (s *PgStore) RecentCalls(ctx context.Context, limit int) ([]CallRecord, error) {
	if limit <= 0 {
		return []CallRecord{}, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT id,ts,account,tool,ok,ms,error,connector,endpoint_kind,endpoint_generation,decision,guard,redacted_patterns,triage,caller_subject
FROM tool_calls ORDER BY ts DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return s.scanSummaryCalls(rows)
}

// RecentCallsBefore pages backward from a keyset cursor for the Activity
// "Load older" control — RecentCalls alone hard-caps at the newest `limit`
// rows. Same summary-only contract as RecentCalls: Args/Result are never
// selected, Guard IS selected (it's tiny, and the Activity UI chips on it),
// and encrypted error values are decrypted through the exact same path.
func (s *PgStore) RecentCallsBefore(ctx context.Context, beforeTS time.Time, beforeID int64, limit int) ([]CallRecord, error) {
	if limit <= 0 {
		return []CallRecord{}, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT id,ts,account,tool,ok,ms,error,connector,endpoint_kind,endpoint_generation,decision,guard,redacted_patterns,triage,caller_subject
FROM tool_calls WHERE (ts, id) < ($2, $3) ORDER BY ts DESC, id DESC LIMIT $1`, limit, beforeTS, beforeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return s.scanSummaryCalls(rows)
}

// CallDetail returns one full record including decrypted payloads.
func (s *PgStore) CallDetail(ctx context.Context, id int64) (CallRecord, bool, error) {
	var c CallRecord
	var redactedRaw string
	err := s.pool.QueryRow(ctx, `
SELECT id,ts,account,tool,ok,ms,error,connector,endpoint_kind,endpoint_generation,decision,args,result,guard,redacted_patterns,triage,account_incarnation_id,account_owner_subject,caller_subject
FROM tool_calls WHERE id=$1`, id).Scan(
		&c.ID, &c.TS, &c.Account, &c.Tool, &c.OK, &c.Ms, &c.Error,
		&c.Connector, &c.EndpointKind, &c.EndpointGeneration,
		&c.Decision, &c.Args, &c.Result, &c.Guard, &redactedRaw, &c.Triage, &c.AccountIncarnationID, &c.AccountOwnerSubject, &c.CallerSubject,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return CallRecord{}, false, nil
	}
	if err != nil {
		return CallRecord{}, false, err
	}
	c.RedactedPatterns = decodeRedactedPatterns(redactedRaw)
	args, err := s.dec(c.Args)
	if err != nil {
		return CallRecord{}, false, fmt.Errorf("decrypt call %d arguments: %w", id, err)
	}
	result, err := s.dec(c.Result)
	if err != nil {
		return CallRecord{}, false, fmt.Errorf("decrypt call %d result: %w", id, err)
	}
	auditErr, err := s.dec(c.Error)
	if err != nil {
		return CallRecord{}, false, fmt.Errorf("decrypt call %d error: %w", id, err)
	}
	c.Args, c.Result, c.Error = args, result, auditErr
	return c, true, nil
}

func (s *PgStore) SetCallTriage(ctx context.Context, id int64, triage string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE tool_calls SET triage=$2 WHERE id=$1`, id, triage)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("call %d not found", id)
	}
	return nil
}

func (s *PgStore) SetCallTriageIfUntriaged(ctx context.Context, id int64, triage string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE tool_calls SET triage=$2 WHERE id=$1 AND triage=''`, id, triage)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var existing string
	if err := s.pool.QueryRow(ctx, `SELECT triage FROM tool_calls WHERE id=$1`, id).Scan(&existing); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("call %d not found", id)
		}
		return err
	}
	if existing != "" {
		return ErrCallAlreadyTriaged
	}
	return fmt.Errorf("call %d not found", id)
}

// PurgeCalls deletes audit rows older than the cutoff (retention). Cheap via
// tool_calls_ts_idx / pending_calls_ts_idx. Decided approval rows age out
// under the same window — they carry recorded args too; still-pending rows
// are kept (they expire via ExpireOrphanedPending, then age out).
func (s *PgStore) PurgeCalls(ctx context.Context, olderThan time.Duration) (int64, error) {
	secs := int64(olderThan.Seconds())
	tag, err := s.pool.Exec(ctx, `DELETE FROM tool_calls WHERE ts < now() - ($1::bigint * interval '1 second')`, secs)
	if err != nil {
		return 0, err
	}
	n := tag.RowsAffected()
	for _, table := range pendingCallTables {
		tag, err = s.pool.Exec(ctx, `DELETE FROM `+table+` WHERE status <> 'pending' AND ts < now() - ($1::bigint * interval '1 second')`, secs)
		if err != nil {
			return n, err
		}
		n += tag.RowsAffected()
	}
	return n, nil
}

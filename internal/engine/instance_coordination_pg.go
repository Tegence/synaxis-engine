package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// instanceCoordinationSchema is idempotent DDL for multi-instance
// coordination (instance_coordination.go, connect_pending.go and
// gateway_projection_sync.go). It runs under the schema bootstrap advisory
// lock, so concurrently starting replicas never race it.
//
// projection version: a single counter row advanced by DEFERRABLE INITIALLY
// DEFERRED constraint triggers. Deferral makes every transaction take the
// counter's row lock last, at commit, so the triggers add no lock-order
// deadlock to multi-table transactions, and a reader never observes a new
// version before the change it describes is visible. Token-only account
// updates (refresh, re-encryption) are filtered out by the WHEN clause:
// refreshing tokens must never make every replica re-project.
const instanceCoordinationSchema = `
CREATE TABLE IF NOT EXISTS narthex_engine_leases (
    name       TEXT PRIMARY KEY,
    holder     TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS narthex_upstream_oauth_connects (
    state_hash TEXT PRIMARY KEY,
    payload    TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS narthex_upstream_oauth_connects_expiry_idx ON narthex_upstream_oauth_connects (expires_at);
CREATE TABLE IF NOT EXISTS narthex_projection_version (
    id      SMALLINT PRIMARY KEY CHECK (id = 1),
    version BIGINT NOT NULL
);
INSERT INTO narthex_projection_version (id, version) VALUES (1, 1) ON CONFLICT (id) DO NOTHING;
CREATE OR REPLACE FUNCTION narthex_bump_projection_version() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE narthex_projection_version SET version = version + 1 WHERE id = 1;
    RETURN NULL;
END
$$;
DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'narthex_connectors',
        'narthex_namespaces',
        'narthex_namespace_accounts',
        'narthex_connection_namespaces',
        'narthex_connection_namespace_managers',
        'narthex_connection_grants',
        'narthex_mcp_clients',
        'narthex_mcp_client_namespaces',
        'narthex_subject_access'
    ] LOOP
        IF to_regclass(t) IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM pg_trigger WHERE tgname = 'narthex_projection_bump' AND tgrelid = to_regclass(t)
        ) THEN
            EXECUTE format(
                'CREATE CONSTRAINT TRIGGER narthex_projection_bump AFTER INSERT OR DELETE ON %I '
                'DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION narthex_bump_projection_version()', t);
        END IF;
        -- A no-op UPDATE (an identical upsert, a periodic reconcile writing
        -- the same values) must not make every replica re-project.
        IF to_regclass(t) IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM pg_trigger WHERE tgname = 'narthex_projection_bump_update' AND tgrelid = to_regclass(t)
        ) THEN
            EXECUTE format(
                'CREATE CONSTRAINT TRIGGER narthex_projection_bump_update AFTER UPDATE ON %I '
                'DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.* IS DISTINCT FROM NEW.*) '
                'EXECUTE FUNCTION narthex_bump_projection_version()', t);
        END IF;
    END LOOP;
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger WHERE tgname = 'narthex_projection_bump' AND tgrelid = 'narthex_accounts'::regclass
    ) THEN
        CREATE CONSTRAINT TRIGGER narthex_projection_bump AFTER INSERT OR DELETE ON narthex_accounts
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION narthex_bump_projection_version();
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger WHERE tgname = 'narthex_projection_bump_update' AND tgrelid = 'narthex_accounts'::regclass
    ) THEN
        CREATE CONSTRAINT TRIGGER narthex_projection_bump_update AFTER UPDATE ON narthex_accounts
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            WHEN (
                OLD.revision IS DISTINCT FROM NEW.revision
                OR OLD.incarnation_id IS DISTINCT FROM NEW.incarnation_id
                OR OLD.url IS DISTINCT FROM NEW.url
                OR OLD.label IS DISTINCT FROM NEW.label
                OR OLD.workspace IS DISTINCT FROM NEW.workspace
                OR OLD.auth_mode IS DISTINCT FROM NEW.auth_mode
                OR OLD.connection_namespace_id IS DISTINCT FROM NEW.connection_namespace_id
                OR OLD.connection_scope IS DISTINCT FROM NEW.connection_scope
                OR OLD.owner_subject IS DISTINCT FROM NEW.owner_subject
                OR OLD.disabled_tools IS DISTINCT FROM NEW.disabled_tools
                OR OLD.tool_overrides IS DISTINCT FROM NEW.tool_overrides
                OR OLD.read_only IS DISTINCT FROM NEW.read_only
                OR OLD.member_credentials IS DISTINCT FROM NEW.member_credentials
                OR OLD.caller_delegated IS DISTINCT FROM NEW.caller_delegated
                OR (OLD.access_token = '') IS DISTINCT FROM (NEW.access_token = '')
                OR (OLD.refresh_token = '') IS DISTINCT FROM (NEW.refresh_token = '')
                OR (OLD.bearer_token = '') IS DISTINCT FROM (NEW.bearer_token = '')
            )
            EXECUTE FUNCTION narthex_bump_projection_version();
    END IF;
END
$$;`

func (s *PgStore) ensureInstanceCoordinationSchema(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, instanceCoordinationSchema)
	return err
}

var _ EngineLeaseStore = (*PgStore)(nil)
var _ PendingConnectCleaner = (*PgStore)(nil)
var _ PendingConnectStore = (*PgStore)(nil)
var _ projectionVersionStore = (*PgStore)(nil)

// AcquireEngineLease takes, renews or fails to take a lease on the database
// clock, so instance clock skew cannot let two holders overlap.
func (s *PgStore) AcquireEngineLease(ctx context.Context, name, holder string, ttl time.Duration) (bool, error) {
	if name == "" || holder == "" || ttl <= 0 {
		return false, errors.New("lease name, holder and positive ttl are required")
	}
	var got string
	err := s.pool.QueryRow(ctx, `
INSERT INTO narthex_engine_leases (name, holder, expires_at)
VALUES ($1, $2, now() + ($3::bigint * interval '1 millisecond'))
ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
WHERE narthex_engine_leases.expires_at <= now() OR narthex_engine_leases.holder = EXCLUDED.holder
RETURNING holder`, name, holder, ttl.Milliseconds()).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return got == holder, nil
}

func (s *PgStore) ReleaseEngineLease(ctx context.Context, name, holder string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM narthex_engine_leases WHERE name = $1 AND holder = $2`, name, holder)
	return err
}

func (s *PgStore) ProjectionVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.pool.QueryRow(ctx, `SELECT version FROM narthex_projection_version WHERE id = 1`).Scan(&v)
	return v, err
}

func (s *PgStore) PutPendingConnect(ctx context.Context, stateHash string, payload []byte, expiresAt time.Time) error {
	if len(stateHash) != 64 || len(payload) == 0 {
		return errors.New("invalid pending connect")
	}
	sealed, err := s.enc(string(payload))
	if err != nil {
		return fmt.Errorf("seal pending connect: %w", err)
	}
	// Expired flows are swept on write; the table only ever holds flows
	// started within the last pendingConnectTTL.
	if _, err := s.pool.Exec(ctx, `DELETE FROM narthex_upstream_oauth_connects WHERE expires_at <= now()`); err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO narthex_upstream_oauth_connects (state_hash, payload, expires_at) VALUES ($1, $2, $3)`,
		stateHash, sealed, expiresAt)
	return err
}

func (s *PgStore) TakePendingConnect(ctx context.Context, stateHash string) ([]byte, bool, error) {
	var sealed string
	var live bool
	err := s.pool.QueryRow(ctx, `DELETE FROM narthex_upstream_oauth_connects WHERE state_hash = $1 RETURNING payload, expires_at > now()`,
		stateHash).Scan(&sealed, &live)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !live {
		return nil, false, nil
	}
	plain, err := s.dec(sealed)
	if err != nil {
		return nil, false, fmt.Errorf("open pending connect: %w", err)
	}
	return []byte(plain), true, nil
}

func (s *PgStore) DeletePendingConnectsWhere(ctx context.Context, match func(payload []byte) bool) (int, error) {
	if match == nil {
		return 0, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT state_hash, payload FROM narthex_upstream_oauth_connects WHERE expires_at > now()`)
	if err != nil {
		return 0, err
	}
	var toDelete []string
	for rows.Next() {
		var stateHash, sealed string
		if err := rows.Scan(&stateHash, &sealed); err != nil {
			rows.Close()
			return 0, err
		}
		plain, err := s.dec(sealed)
		if err != nil {
			rows.Close()
			return 0, fmt.Errorf("open pending connect: %w", err)
		}
		if match([]byte(plain)) {
			toDelete = append(toDelete, stateHash)
		}
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return 0, rowsErr
	}
	if len(toDelete) == 0 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM narthex_upstream_oauth_connects WHERE state_hash = ANY($1)`, toDelete)
	return int(tag.RowsAffected()), err
}

// encryptAccountSecretsInPlace is EncryptExisting's account pass. It seals
// only the four secret columns, re-reading each row under FOR UPDATE, and
// writes nothing when they are already sealed. A whole-row rewrite from an
// earlier snapshot would let a booting replica overwrite a refresh token that
// a serving replica had just rotated — a dead account on providers that
// revoke the old token family.
func (s *PgStore) encryptAccountSecretsInPlace(ctx context.Context) error {
	if s.cipher == nil {
		return ErrCipherUnavailable
	}
	// Only rows holding a plaintext secret are visited, so steady-state
	// restarts touch no account rows.
	rows, err := s.pool.Query(ctx, `SELECT name FROM narthex_accounts WHERE `+plaintextColumnPredicate(accountSecretColumns)+` ORDER BY name`)
	if err != nil {
		return fmt.Errorf("list accounts for encryption migration: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("read accounts for encryption migration: %w", err)
	}
	for _, name := range names {
		if err := s.encryptAccountSecretsRow(ctx, name); err != nil {
			return fmt.Errorf("encrypt account %q: %w", name, err)
		}
	}
	return nil
}

func (s *PgStore) encryptAccountSecretsRow(ctx context.Context, name string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var cols [4]string
	err = tx.QueryRow(ctx, `SELECT client_secret, access_token, refresh_token, bearer_token FROM narthex_accounts WHERE name = $1 FOR UPDATE`, name).
		Scan(&cols[0], &cols[1], &cols[2], &cols[3])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // deleted meanwhile
	}
	if err != nil {
		return err
	}
	sealed := cols
	changed := false
	for i, v := range cols {
		if sealed[i], err = s.ensureEnc(v); err != nil {
			return err
		}
		changed = changed || sealed[i] != v
	}
	if !changed {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE narthex_accounts SET client_secret = $2, access_token = $3, refresh_token = $4, bearer_token = $5 WHERE name = $1`,
		name, sealed[0], sealed[1], sealed[2], sealed[3]); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

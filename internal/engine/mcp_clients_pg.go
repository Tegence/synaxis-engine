package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// MCP clients are separate from OAuth authorization-server registrations. A
// row is the durable subject/scope policy for one named AI client; the public
// OAuth client ID is optional until a future DCR/consent path atomically binds
// it. Namespace grants deliberately reference the credential-folder table,
// never the legacy endpoint-bundle tables. This runs on every start, including
// the previous release's start over a newer database: its CHECK adds and its
// constraint drops follow THE RULE in store_pg.go (below libraryMigrate).
const mcpClientsSchema = `
CREATE TABLE IF NOT EXISTS narthex_mcp_clients (
    id              TEXT PRIMARY KEY,
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    subject         TEXT NOT NULL,
    oauth_client_id TEXT NOT NULL DEFAULT '',
	runtime_attestor_public_key TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'active',
    epoch           TEXT NOT NULL,
    revision        BIGINT NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at      TIMESTAMPTZ,
    revoked_by      TEXT NOT NULL DEFAULT '',
    agent_profile_id            TEXT NOT NULL DEFAULT '',
    agent_profile_revision      BIGINT NOT NULL DEFAULT 0,
    agent_profile_policy_digest TEXT NOT NULL DEFAULT '',
    agent_profile_bound_at      TIMESTAMPTZ,
    kind            TEXT NOT NULL DEFAULT 'interactive',
    CONSTRAINT narthex_mcp_clients_status_check CHECK (status IN ('active','revoked'))
);
CREATE TABLE IF NOT EXISTS narthex_mcp_client_namespaces (
    client_id               TEXT NOT NULL REFERENCES narthex_mcp_clients(id) ON DELETE CASCADE,
    connection_namespace_id TEXT NOT NULL REFERENCES narthex_connection_namespaces(id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, connection_namespace_id)
);
-- One DCR client ID binds one endpoint; a Client ID Metadata Document URL
-- (https://...) names an application and may bind many (sharedOAuthClientID).
-- The index keeps its name across the predicate change, so an older Engine's
-- CREATE ... IF NOT EXISTS is a no-op over this one and still starts. It is
-- rebuilt only when it lacks the https:// exemption.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_indexes
        WHERE schemaname = current_schema()
          AND indexname = 'narthex_mcp_clients_oauth_client_id_unique'
          AND indexdef NOT LIKE '%https://%'
    ) THEN
        DROP INDEX IF EXISTS narthex_mcp_clients_oauth_client_id_unique;
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS narthex_mcp_clients_oauth_client_id_unique
    ON narthex_mcp_clients (oauth_client_id)
    WHERE oauth_client_id <> '' AND left(oauth_client_id, 8) <> 'https://';
CREATE INDEX IF NOT EXISTS narthex_mcp_clients_subject_status_idx
    ON narthex_mcp_clients (subject, status, slug);
CREATE INDEX IF NOT EXISTS narthex_mcp_client_namespaces_namespace_idx
    ON narthex_mcp_client_namespaces (connection_namespace_id, client_id);
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS oauth_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS runtime_attestor_public_key TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS epoch TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS created_by TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS revoked_by TEXT NOT NULL DEFAULT '';
-- The agent profile binding is an opaque, revisioned reference installed by a
-- hosting control plane. Either every column is blank (unbound) or all four
-- describe one binding with a canonical SHA-256 policy digest.
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS agent_profile_id TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS agent_profile_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS agent_profile_policy_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS agent_profile_bound_at TIMESTAMPTZ;
-- Kind is fixed at creation. Every row that predates it is interactive, which
-- the column default supplies when the column is first added.
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'interactive';
-- Exact connection grants pin the immutable account incarnation, never a folder.
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS connection_grants JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS interactive_client_id TEXT NOT NULL DEFAULT '';
-- Library projection: '' is the full surface (every row that predates the
-- column), 'private_outputs' the reduced one. No CHECK: the application
-- reads an unknown value as the narrower projection.
ALTER TABLE narthex_mcp_clients ADD COLUMN IF NOT EXISTS library_projection TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS narthex_mcp_clients_active_interactive_link_unique
    ON narthex_mcp_clients (interactive_client_id)
    WHERE interactive_client_id <> '' AND status='active';
-- A revoked client retains its history but must not permanently prevent
-- deleting an otherwise-empty credential folder. Active grants are rejected
-- by the application before delete; cascade only prunes inert grant rows.
ALTER TABLE narthex_mcp_client_namespaces
    DROP CONSTRAINT IF EXISTS narthex_mcp_client_namespaces_connection_namespace_id_fkey;
ALTER TABLE narthex_mcp_client_namespaces
    ADD CONSTRAINT narthex_mcp_client_namespaces_connection_namespace_id_fkey
    FOREIGN KEY (connection_namespace_id)
    REFERENCES narthex_connection_namespaces(id) ON DELETE CASCADE;
UPDATE narthex_mcp_clients SET status='active' WHERE status='';
UPDATE narthex_mcp_clients SET revision=1 WHERE revision < 1;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'narthex_mcp_clients_status_check'
          AND conrelid = 'narthex_mcp_clients'::regclass
    ) THEN
        ALTER TABLE narthex_mcp_clients
            ADD CONSTRAINT narthex_mcp_clients_status_check
            CHECK (status IN ('active','revoked'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'narthex_mcp_clients_agent_profile_check'
          AND conrelid = 'narthex_mcp_clients'::regclass
    ) THEN
        ALTER TABLE narthex_mcp_clients
            ADD CONSTRAINT narthex_mcp_clients_agent_profile_check
            CHECK (
                (agent_profile_id = '' AND agent_profile_revision = 0
                    AND agent_profile_policy_digest = '' AND agent_profile_bound_at IS NULL)
                OR (agent_profile_id <> '' AND agent_profile_revision >= 1
                    AND agent_profile_policy_digest ~ '^[a-f0-9]{64}$' AND agent_profile_bound_at IS NOT NULL)
            );
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'narthex_mcp_clients_kind_check'
          AND conrelid = 'narthex_mcp_clients'::regclass
    ) THEN
        ALTER TABLE narthex_mcp_clients
            ADD CONSTRAINT narthex_mcp_clients_kind_check
            CHECK (kind IN ('interactive','workload'));
    END IF;
    -- The reserved OAuth namespace 'workload:' belongs to workload clients
    -- only, and a workload client may hold nothing but its own identity. DCR
    -- identities never contain ':', so every pre-existing row satisfies this.
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'narthex_mcp_clients_workload_binding_check'
          AND conrelid = 'narthex_mcp_clients'::regclass
    ) THEN
        ALTER TABLE narthex_mcp_clients
            ADD CONSTRAINT narthex_mcp_clients_workload_binding_check
            CHECK (
                (kind = 'workload' AND oauth_client_id IN ('', 'workload:' || id))
                OR (kind <> 'workload' AND left(oauth_client_id, 9) <> 'workload:')
            );
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'narthex_mcp_clients_interactive_link_check'
          AND conrelid = 'narthex_mcp_clients'::regclass
    ) THEN
        ALTER TABLE narthex_mcp_clients
            ADD CONSTRAINT narthex_mcp_clients_interactive_link_check
            CHECK (interactive_client_id = '' OR (kind = 'workload' AND interactive_client_id <> id));
    END IF;
END $$;`

var _ MCPClientStore = (*PgStore)(nil)

// mcpClientColumns is the one authoritative column list for the registry
// row. Every read (grouped list, single row, locked row) scans these columns in
// this order through scanMCPClientColumns so a new column cannot be added to
// one path and silently dropped from another.
const mcpClientColumns = `c.id,c.slug,c.name,c.subject,c.oauth_client_id,c.runtime_attestor_public_key,c.status,c.epoch,c.revision,
       c.created_by,c.created_at,c.updated_at,c.revoked_at,c.revoked_by,
       c.agent_profile_id,c.agent_profile_revision,c.agent_profile_policy_digest,c.agent_profile_bound_at,
       c.kind,c.connection_grants,c.interactive_client_id,c.library_projection`

const mcpClientSelect = `
SELECT ` + mcpClientColumns + `,
       COALESCE(
           array_agg(g.connection_namespace_id ORDER BY g.connection_namespace_id)
               FILTER (WHERE g.connection_namespace_id IS NOT NULL),
           ARRAY[]::TEXT[]
       )
FROM narthex_mcp_clients c
LEFT JOIN narthex_mcp_client_namespaces g ON g.client_id=c.id`

const mcpClientGroupBy = `
GROUP BY ` + mcpClientColumns

type mcpClientQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// mcpClientProfileColumns is the flat relational form of the optional
// binding. Scan targets are collected here and folded back into the pointer
// after the row is read.
type mcpClientProfileColumns struct {
	profileID       string
	profileRevision int64
	policyDigest    string
	boundAt         *time.Time
}

func (p mcpClientProfileColumns) binding() *MCPClientProfileBinding {
	if p.profileID == "" && p.profileRevision == 0 && p.policyDigest == "" && p.boundAt == nil {
		return nil
	}
	binding := MCPClientProfileBinding{ProfileID: p.profileID, ProfileRevision: p.profileRevision, PolicyDigest: p.policyDigest}
	if p.boundAt != nil {
		binding.BoundAt = p.boundAt.UTC()
	}
	return &binding
}

func mcpClientProfileColumnValues(binding *MCPClientProfileBinding) (string, int64, string, *time.Time) {
	if binding == nil {
		return "", 0, "", nil
	}
	at := binding.BoundAt.UTC()
	return binding.ProfileID, binding.ProfileRevision, binding.PolicyDigest, &at
}

func scanMCPClientColumns(row pgx.Row, extra ...any) (MCPClient, error) {
	var (
		client  MCPClient
		profile mcpClientProfileColumns
	)
	targets := []any{
		&client.ID, &client.Slug, &client.Name, &client.Subject, &client.OAuthClientID, &client.RuntimeAttestorPublicKey,
		&client.Status, &client.Epoch, &client.Revision, &client.CreatedBy,
		&client.CreatedAt, &client.UpdatedAt, &client.RevokedAt, &client.RevokedBy,
		&profile.profileID, &profile.profileRevision, &profile.policyDigest, &profile.boundAt,
		&client.Kind, &client.ConnectionGrants, &client.InteractiveClientID, &client.LibraryProjection,
	}
	targets = append(targets, extra...)
	if err := row.Scan(targets...); err != nil {
		return MCPClient{}, err
	}
	client.AgentProfileBinding = profile.binding()
	client.ConnectionIDs = mcpClientConnectionIDs(client.ConnectionGrants)
	// The CHECK admits only the two kinds; normalizing keeps an unexpected
	// value from ever being classified as a workload client.
	client.Kind = mcpClientKind(client)
	if projection, err := normalizeLibraryProjection(client.LibraryProjection); err != nil {
		client.LibraryProjection = LibraryProjectionPrivateOutputs // unreadable: fail closed
	} else {
		client.LibraryProjection = projection
	}
	return client, nil
}

func scanMCPClient(row pgx.Row) (MCPClient, error) {
	var namespaceIDs []string
	client, err := scanMCPClientColumns(row, &namespaceIDs)
	if err != nil {
		return MCPClient{}, err
	}
	client.ConnectionNamespaceIDs = namespaceIDs
	if client.ConnectionNamespaceIDs == nil {
		client.ConnectionNamespaceIDs = []string{}
	}
	return client, nil
}

func loadMCPClient(ctx context.Context, q mcpClientQueryer, id string) (MCPClient, error) {
	return scanMCPClient(q.QueryRow(ctx, mcpClientSelect+`
WHERE c.id=$1`+mcpClientGroupBy, id))
}

func loadMCPClientForUpdate(ctx context.Context, tx pgx.Tx, id string) (MCPClient, error) {
	// Lock the parent row first. The second select gets a stable grant set in
	// this transaction while all client mutations serialize on the row lock.
	client, err := scanMCPClientColumns(tx.QueryRow(ctx, `
SELECT `+mcpClientColumns+`
FROM narthex_mcp_clients c
WHERE c.id=$1
FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return MCPClient{}, ErrMCPClientNotFound
	}
	if err != nil {
		return MCPClient{}, err
	}
	rows, err := tx.Query(ctx, `
SELECT connection_namespace_id
FROM narthex_mcp_client_namespaces
WHERE client_id=$1
ORDER BY connection_namespace_id`, id)
	if err != nil {
		return MCPClient{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var namespaceID string
		if err := rows.Scan(&namespaceID); err != nil {
			return MCPClient{}, err
		}
		client.ConnectionNamespaceIDs = append(client.ConnectionNamespaceIDs, namespaceID)
	}
	if err := rows.Err(); err != nil {
		return MCPClient{}, err
	}
	if client.ConnectionNamespaceIDs == nil {
		client.ConnectionNamespaceIDs = []string{}
	}
	return client, nil
}

const mcpClientRegistryLock = "mcp-client-registry"

// lockMCPClientRegistryTx is the first lock for any transaction that can
// change the durable client registry or the account/namespace membership it
// projects. The canonical order is registry, account parents where needed,
// client rows in ID order, then namespace advisory locks.
func lockMCPClientRegistryTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, mcpClientRegistryLock)
	return err
}

func (s *PgStore) backfillMCPClients(ctx context.Context) error {
	// This registry has no predecessor table to infer from. The small repair
	// pass makes a pre-release/hand-authored table fail closed instead: empty
	// epoch values are regenerated, invalid revision values are normalized, and
	// any unresolvable namespace grant is revoked rather than served.
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockMCPClientRegistryTx(ctx, tx); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id FROM narthex_mcp_clients ORDER BY id FOR UPDATE`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, id := range ids {
		client, err := loadMCPClientForUpdate(ctx, tx, id)
		if err != nil {
			return err
		}
		if client.Epoch == "" || client.Revision < 1 {
			epoch := client.Epoch
			if epoch == "" {
				epoch = newEpoch()
			}
			revision := client.Revision
			if revision < 1 {
				revision = 1
			}
			if _, err := tx.Exec(ctx, `UPDATE narthex_mcp_clients SET epoch=$2,revision=$3 WHERE id=$1`, client.ID, epoch, revision); err != nil {
				return err
			}
		}
		if client.Status != MCPClientStatusActive {
			continue
		}
		if err := validateMCPClientNamespacesTx(ctx, tx, client); err != nil {
			// Never reactivate a pre-release/manual registration whose grants
			// include another subject's personal credential. The normal schema
			// FK prevents a missing namespace; this check covers the ownership
			// invariant that relational constraints cannot express.
			if !errors.Is(err, ErrConnectionNamespaceNotFound) && !errors.Is(err, ErrMCPClientNamespaceSubject) {
				return err
			}
			now := time.Now().UTC().Truncate(time.Microsecond)
			if _, err := tx.Exec(ctx, `
UPDATE narthex_mcp_clients
SET status='revoked',epoch=$2,revision=GREATEST(revision,1)+1,
    updated_at=$3,revoked_at=$3,revoked_by='migration'
WHERE id=$1`, client.ID, newEpoch(), now); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

func validateMCPClientNamespacesTx(ctx context.Context, tx pgx.Tx, client MCPClient) error {
	for _, namespaceID := range client.ConnectionNamespaceIDs {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM narthex_connection_namespaces WHERE id=$1)`, namespaceID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: %s", ErrConnectionNamespaceNotFound, namespaceID)
		}
		var crossSubjectPersonal bool
		if err := tx.QueryRow(ctx, `
SELECT EXISTS(
    SELECT 1 FROM narthex_accounts
    WHERE connection_namespace_id=$1
      AND connection_scope='personal'
      AND (owner_subject <> $2 OR $3 <> '')
)`, namespaceID, client.Subject, client.InteractiveClientID).Scan(&crossSubjectPersonal); err != nil {
			return err
		}
		if crossSubjectPersonal {
			return ErrMCPClientNamespaceSubject
		}
	}
	return nil
}

// lockMCPClientNamespacesTx serializes the two directions of the personal
// ownership invariant: assigning a client scope to a folder and moving or
// creating a personal account in that folder. Row locks alone cannot protect
// an empty namespace, so take deterministic transaction-scoped advisory locks
// for the durable namespace IDs before either side validates its view.
func lockMCPClientNamespacesTx(ctx context.Context, tx pgx.Tx, namespaceIDs []string) error {
	namespaceIDs, err := normalizeMCPClientNamespaceIDs(namespaceIDs)
	if err != nil {
		return err
	}
	for _, namespaceID := range namespaceIDs {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "mcp-client-namespace:"+namespaceID); err != nil {
			return err
		}
	}
	return nil
}

// lockActiveMCPClientsForAccountMoveTx locks active registrations that could
// gain or lose an account when it moves between the supplied namespaces. The
// caller must already hold the client-registry lock. The parent-row locks then
// serialize an epoch rotation with client OAuth and revoke mutations before
// the caller takes namespace advisory locks.
func lockActiveMCPClientsForAccountMoveTx(ctx context.Context, tx pgx.Tx, namespaceIDs []string) ([]MCPClient, error) {
	namespaceIDs, err := normalizeMCPClientNamespaceIDs(namespaceIDs)
	if err != nil {
		return nil, err
	}
	if len(namespaceIDs) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `
SELECT c.id
FROM narthex_mcp_clients c
WHERE c.status='active'
  AND (c.connection_grants <> '{}'::jsonb OR EXISTS (
      SELECT 1
      FROM narthex_mcp_client_namespaces g
      WHERE g.client_id=c.id
        AND g.connection_namespace_id=ANY($1)
  ))
ORDER BY c.id
FOR UPDATE`, namespaceIDs)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	clients := make([]MCPClient, 0, len(ids))
	for _, id := range ids {
		client, err := loadMCPClientForUpdate(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		// The initial SELECT filters active records and holds their parent
		// rows, but retain the check so manually-corrupt data always fails
		// closed instead of rotating a revoked historical registration.
		if client.Status == MCPClientStatusActive {
			clients = append(clients, client)
		}
	}
	return clients, nil
}

// prepareMCPClientEpochRotationForAccountOwnershipChangeTx takes the same
// deterministic locks used by an explicit account move before a legacy
// whole-account write can publish a different ownership boundary. The caller
// must already hold the client-registry lock, which freezes store-managed
// registration and scope membership while the client rows and then namespace
// advisories are acquired. The second selection is a defensive final snapshot
// of the locked rotation set. Callers persist the account and rotate the
// returned clients in the same transaction.
func prepareMCPClientEpochRotationForAccountOwnershipChangeTx(ctx context.Context, tx pgx.Tx, before, after Account) ([]MCPClient, error) {
	if !accountOwnershipChanged(before, after) {
		return nil, nil
	}
	namespaceIDs := []string{before.ConnectionNamespaceID, after.ConnectionNamespaceID}
	if _, err := lockActiveMCPClientsForAccountMoveTx(ctx, tx, namespaceIDs); err != nil {
		return nil, err
	}
	if err := lockMCPClientNamespacesTx(ctx, tx, namespaceIDs); err != nil {
		return nil, err
	}
	return lockActiveMCPClientsForAccountMoveTx(ctx, tx, namespaceIDs)
}

// rotateMCPClientEpochsForAccountMoveTx invalidates exactly the active
// registrations whose durable account-delivery boundary changes. It preserves
// the registration slug and OAuth client binding: the endpoint URL remains
// stable, while tokens and refresh grants for the previous epoch must be
// renewed before the new tool set is usable.
func rotateMCPClientEpochsForAccountMoveTx(ctx context.Context, tx pgx.Tx, clients []MCPClient, before, after Account) error {
	for _, client := range clients {
		if !mcpClientDeliveryChangesForAccountMove(client, before, after) {
			continue
		}
		tag, err := tx.Exec(ctx, `
UPDATE narthex_mcp_clients
SET epoch=$2,revision=revision+1,updated_at=now()
WHERE id=$1 AND status='active'`, client.ID, newEpoch())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrMCPClientNotFound
		}
	}
	return nil
}

func validatePersonalAccountMCPClientGrantsTx(ctx context.Context, tx pgx.Tx, account Account) error {
	if !account.IsPersonal() {
		return nil
	}
	var conflict bool
	if err := tx.QueryRow(ctx, `
SELECT EXISTS(
    SELECT 1
    FROM narthex_mcp_clients c
    LEFT JOIN narthex_mcp_client_namespaces g ON g.client_id=c.id
    WHERE c.status='active'
      AND (g.connection_namespace_id=$1 OR c.connection_grants->>$3=$4)
      AND (c.subject <> $2 OR c.interactive_client_id <> '')
)`, account.ConnectionNamespaceID, account.OwnerSubject, account.Name, account.IncarnationID).Scan(&conflict); err != nil {
		return err
	}
	if conflict {
		return ErrMCPClientNamespaceSubject
	}
	return nil
}

// ---- PgStore: MCPClientStore ----

func (s *PgStore) MCPClients(ctx context.Context) ([]MCPClient, error) {
	rows, err := s.pool.Query(ctx, mcpClientSelect+mcpClientGroupBy+`
ORDER BY c.slug,c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MCPClient, 0)
	for rows.Next() {
		client, err := scanMCPClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, client)
	}
	return out, rows.Err()
}

func (s *PgStore) ActiveMCPClients(ctx context.Context) ([]MCPClient, error) {
	rows, err := s.pool.Query(ctx, mcpClientSelect+`
WHERE c.status='active' AND (c.interactive_client_id='' OR EXISTS (SELECT 1 FROM narthex_mcp_clients source WHERE source.id=c.interactive_client_id AND source.status='active' AND source.kind='interactive'))`+mcpClientGroupBy+`
ORDER BY c.slug,c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MCPClient, 0)
	for rows.Next() {
		client, err := scanMCPClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, client)
	}
	return out, rows.Err()
}

func (s *PgStore) MCPClient(ctx context.Context, id string) (MCPClient, bool) {
	client, err := loadMCPClient(ctx, s.pool, strings.TrimSpace(id))
	if err != nil {
		return MCPClient{}, false
	}
	return client, true
}

// LookupMCPClient preserves database failures for lifecycle reconciliation.
// Only a successful query with no row is evidence that a client is missing.
func (s *PgStore) LookupMCPClient(ctx context.Context, id string) (MCPClient, bool, error) {
	client, err := loadMCPClient(ctx, s.pool, strings.TrimSpace(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return MCPClient{}, false, nil
	}
	if err != nil {
		return MCPClient{}, false, err
	}
	return client, true, nil
}

func (s *PgStore) MCPClientBySlug(ctx context.Context, slug string) (MCPClient, bool) {
	client, err := scanMCPClient(s.pool.QueryRow(ctx, mcpClientSelect+`
WHERE c.slug=$1`+mcpClientGroupBy, normalizeMCPClientSlug(slug)))
	if err != nil {
		return MCPClient{}, false
	}
	return client, true
}

// LookupActiveMCPClient resolves an endpoint slug in one query and, unlike
// ActiveMCPClient, reports a failed read as an error instead of "not found".
func (s *PgStore) LookupActiveMCPClient(ctx context.Context, slug string) (MCPClient, bool, error) {
	client, err := scanMCPClient(s.pool.QueryRow(ctx, mcpClientSelect+`
WHERE c.slug=$1`+mcpClientGroupBy, normalizeMCPClientSlug(slug)))
	if errors.Is(err, pgx.ErrNoRows) {
		return MCPClient{}, false, nil
	}
	if err != nil {
		return MCPClient{}, false, err
	}
	sourceActive, sourceErr := linkedMCPClientSourceActiveTx(ctx, s.pool, client)
	if sourceErr != nil {
		return MCPClient{}, false, sourceErr
	}
	if client.Status != MCPClientStatusActive || !sourceActive {
		return MCPClient{}, false, nil
	}
	return client, true, nil
}

func (s *PgStore) ActiveMCPClient(ctx context.Context, endpointIdentifier string) (MCPClient, bool) {
	if client, ok := s.MCPClient(ctx, endpointIdentifier); ok && client.Status == MCPClientStatusActive && linkedMCPClientSourceActive(ctx, s, client) {
		return client, true
	}
	client, ok := s.MCPClientBySlug(ctx, endpointIdentifier)
	if !ok || client.Status != MCPClientStatusActive || !linkedMCPClientSourceActive(ctx, s, client) {
		return MCPClient{}, false
	}
	return client, true
}

func (s *PgStore) ActiveMCPClientByOAuthClientID(ctx context.Context, oauthClientID string) (MCPClient, bool) {
	oauthClientID = strings.TrimSpace(oauthClientID)
	if oauthClientID == "" {
		return MCPClient{}, false
	}
	client, err := scanMCPClient(s.pool.QueryRow(ctx, mcpClientSelect+`
WHERE c.oauth_client_id=$1 AND c.status='active' AND (c.interactive_client_id='' OR EXISTS (SELECT 1 FROM narthex_mcp_clients source WHERE source.id=c.interactive_client_id AND source.status='active' AND source.kind='interactive'))`+mcpClientGroupBy, oauthClientID))
	if err != nil {
		return MCPClient{}, false
	}
	return client, true
}

func (s *PgStore) CreateMCPClient(ctx context.Context, client MCPClient) (MCPClient, error) {
	if err := prepareMCPClientForCreate(&client); err != nil {
		return MCPClient{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MCPClient{}, err
	}
	defer tx.Rollback(ctx)
	// This inexpensive workspace-local lock serializes the active-record cap,
	// slug suffix selection, and public OAuth-ID uniqueness across replicas.
	if err := lockMCPClientRegistryTx(ctx, tx); err != nil {
		return MCPClient{}, err
	}
	if err := validateLinkedMCPClientCreateTx(ctx, tx, client); err != nil {
		return MCPClient{}, err
	}
	var idExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM narthex_mcp_clients WHERE id=$1)`, client.ID).Scan(&idExists); err != nil {
		return MCPClient{}, err
	}
	if idExists {
		return MCPClient{}, ErrMCPClientExists
	}
	baseSlug := client.Slug
	for n := 1; ; n++ {
		candidate := baseSlug
		if n > 1 {
			candidate = fmt.Sprintf("%s-%d", baseSlug, n)
		}
		if len(candidate) > maxMCPClientSlugBytes {
			return MCPClient{}, ErrMCPClientExists
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM narthex_mcp_clients WHERE slug=$1)`, candidate).Scan(&exists); err != nil {
			return MCPClient{}, err
		}
		if !exists {
			client.Slug = candidate
			break
		}
	}
	if client.OAuthClientID != "" {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM narthex_mcp_clients WHERE oauth_client_id=$1)`, client.OAuthClientID).Scan(&exists); err != nil {
			return MCPClient{}, err
		}
		if exists {
			return MCPClient{}, ErrMCPClientOAuthBinding
		}
	}
	var active int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM narthex_mcp_clients WHERE status='active'`).Scan(&active); err != nil {
		return MCPClient{}, err
	}
	if active >= maxActiveMCPClients {
		return MCPClient{}, ErrMCPClientLimit
	}
	profileID, profileRevision, policyDigest, profileBoundAt := mcpClientProfileColumnValues(client.AgentProfileBinding)
	if _, err := tx.Exec(ctx, `
INSERT INTO narthex_mcp_clients
    (id,slug,name,subject,oauth_client_id,runtime_attestor_public_key,status,epoch,revision,created_by,created_at,updated_at,revoked_at,revoked_by,
     agent_profile_id,agent_profile_revision,agent_profile_policy_digest,agent_profile_bound_at,kind,interactive_client_id,library_projection)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
		client.ID, client.Slug, client.Name, client.Subject, client.OAuthClientID, client.RuntimeAttestorPublicKey,
		client.Status, client.Epoch, client.Revision, client.CreatedBy,
		client.CreatedAt, client.UpdatedAt, client.RevokedAt, client.RevokedBy,
		profileID, profileRevision, policyDigest, profileBoundAt, string(client.Kind), client.InteractiveClientID, client.LibraryProjection); err != nil {
		return MCPClient{}, err
	}
	// Once the managed manifest is installed, client creation keeps the global
	// registry lock while the built-in helper locks every durable client and
	// only then takes namespace advisories. Scope edits and account ownership
	// changes take the same registry -> client rows -> namespace order. The
	// enclosing transaction still makes the client, managed binding, namespace
	// validation, and grants one atomic commit.
	if err := s.reconcileInstalledBuiltInLibraryForNewClientTx(ctx, tx, client.ID); err != nil {
		return MCPClient{}, err
	}
	if err := lockMCPClientNamespacesTx(ctx, tx, client.ConnectionNamespaceIDs); err != nil {
		return MCPClient{}, err
	}
	if err := validateMCPClientNamespacesTx(ctx, tx, client); err != nil {
		return MCPClient{}, err
	}
	if err := captureMCPClientConnectionsTx(ctx, tx, &client); err != nil {
		return MCPClient{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE narthex_mcp_clients SET connection_grants=$2 WHERE id=$1`, client.ID, client.ConnectionGrants); err != nil {
		return MCPClient{}, err
	}
	for _, namespaceID := range client.ConnectionNamespaceIDs {
		if _, err := tx.Exec(ctx, `
INSERT INTO narthex_mcp_client_namespaces (client_id,connection_namespace_id)
VALUES ($1,$2)`, client.ID, namespaceID); err != nil {
			return MCPClient{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return MCPClient{}, err
	}
	return copyMCPClient(client), nil
}

func (s *PgStore) UpdateMCPClient(ctx context.Context, update MCPClient, precondition MCPClientPrecondition) (MCPClient, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MCPClient{}, err
	}
	defer tx.Rollback(ctx)
	client, err := loadMCPClientForUpdate(ctx, tx, strings.TrimSpace(update.ID))
	if err != nil {
		return MCPClient{}, err
	}
	if !mcpClientPreconditionMatches(client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	name := strings.TrimSpace(update.Name)
	if name != client.Name {
		if err := validateMCPClientNameForWrite(name); err != nil {
			return MCPClient{}, err
		}
	} else if err := validateMCPClientName(name); err != nil {
		return MCPClient{}, err
	}
	if update.Subject != "" && strings.TrimSpace(update.Subject) != client.Subject {
		return MCPClient{}, fmt.Errorf("%w: subject is immutable", ErrInvalidMCPClient)
	}
	if update.Slug != "" && normalizeMCPClientSlug(update.Slug) != client.Slug {
		return MCPClient{}, fmt.Errorf("%w: endpoint slug is immutable", ErrInvalidMCPClient)
	}
	if update.Kind != "" && update.Kind != mcpClientKind(client) {
		return MCPClient{}, fmt.Errorf("%w: kind is immutable", ErrInvalidMCPClient)
	}
	if update.InteractiveClientID != "" && update.InteractiveClientID != client.InteractiveClientID {
		return MCPClient{}, fmt.Errorf("%w: interactive link is immutable", ErrInvalidMCPClient)
	}
	if update.agentProfileBindingSet || update.AgentProfileBinding != nil {
		return MCPClient{}, fmt.Errorf("%w: agent profile binding changes require the profile-binding operation", ErrInvalidMCPClient)
	}
	key := client.RuntimeAttestorPublicKey
	if update.runtimeAttestorKeySet {
		var keyErr error
		key, keyErr = normalizeMCPClientRuntimeAttestorPublicKey(update.RuntimeAttestorPublicKey)
		if keyErr != nil {
			return MCPClient{}, keyErr
		}
	}
	projection, projectionErr := updatedMCPClientLibraryProjection(client, update)
	if projectionErr != nil {
		return MCPClient{}, projectionErr
	}
	if name == client.Name && key == client.RuntimeAttestorPublicKey && projection == client.LibraryProjection {
		if err := tx.Commit(ctx); err != nil {
			return MCPClient{}, err
		}
		return client, nil
	}
	// A new attestor key or Library projection is an authorization boundary
	// and rotates the epoch; a rename alone does not.
	if err := tx.QueryRow(ctx, `
UPDATE narthex_mcp_clients
SET name=$2,runtime_attestor_public_key=$3,library_projection=$5,
    epoch=CASE WHEN runtime_attestor_public_key IS DISTINCT FROM $3 OR library_projection IS DISTINCT FROM $5 THEN $4 ELSE epoch END,
    revision=revision+1,updated_at=now()
WHERE id=$1
RETURNING epoch,revision,updated_at`, client.ID, name, key, newEpoch(), projection).Scan(&client.Epoch, &client.Revision, &client.UpdatedAt); err != nil {
		return MCPClient{}, err
	}
	client.Name = name
	client.RuntimeAttestorPublicKey = key
	client.LibraryProjection = projection
	if err := tx.Commit(ctx); err != nil {
		return MCPClient{}, err
	}
	return client, nil
}

func (s *PgStore) SetMCPClientNamespaces(ctx context.Context, id string, namespaceIDs []string, precondition MCPClientPrecondition) (MCPClient, error) {
	return s.setMCPClientAccess(ctx, id, namespaceIDs, nil, precondition)
}

func (s *PgStore) SetMCPClientAccess(ctx context.Context, id string, namespaceIDs, connectionIDs []string, precondition MCPClientPrecondition) (MCPClient, error) {
	return s.setMCPClientAccess(ctx, id, namespaceIDs, &connectionIDs, precondition)
}

func (s *PgStore) setMCPClientAccess(ctx context.Context, id string, namespaceIDs []string, connectionIDs *[]string, precondition MCPClientPrecondition) (MCPClient, error) {
	namespaceIDs, err := normalizeMCPClientNamespaceIDs(namespaceIDs)
	if err != nil {
		return MCPClient{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MCPClient{}, err
	}
	defer tx.Rollback(ctx)
	if err := lockMCPClientRegistryTx(ctx, tx); err != nil {
		return MCPClient{}, err
	}
	client, err := loadMCPClientForUpdate(ctx, tx, strings.TrimSpace(id))
	if err != nil {
		return MCPClient{}, err
	}
	if !mcpClientPreconditionMatches(client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	proposed := copyMCPClient(client)
	proposed.ConnectionNamespaceIDs = namespaceIDs
	// Lock the union so a concurrent personal-account move cannot observe a
	// partially changed grant set while this request removes one folder and
	// adds another.
	lockIDs := append(append([]string(nil), client.ConnectionNamespaceIDs...), namespaceIDs...)
	if err := lockMCPClientNamespacesTx(ctx, tx, lockIDs); err != nil {
		return MCPClient{}, err
	}
	if err := validateMCPClientNamespacesTx(ctx, tx, proposed); err != nil {
		return MCPClient{}, err
	}
	if connectionIDs != nil {
		proposed.ConnectionIDs, err = normalizeMCPClientConnectionIDs(*connectionIDs)
		if err != nil {
			return MCPClient{}, err
		}
		if err := captureMCPClientConnectionsTx(ctx, tx, &proposed); err != nil {
			return MCPClient{}, err
		}
	}
	if sameStrings(client.ConnectionNamespaceIDs, namespaceIDs) && maps.Equal(client.ConnectionGrants, proposed.ConnectionGrants) {
		if err := tx.Commit(ctx); err != nil {
			return MCPClient{}, err
		}
		return client, nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM narthex_mcp_client_namespaces WHERE client_id=$1`, client.ID); err != nil {
		return MCPClient{}, err
	}
	for _, namespaceID := range namespaceIDs {
		if _, err := tx.Exec(ctx, `
INSERT INTO narthex_mcp_client_namespaces (client_id,connection_namespace_id)
VALUES ($1,$2)`, client.ID, namespaceID); err != nil {
			return MCPClient{}, err
		}
	}
	if err := tx.QueryRow(ctx, `
UPDATE narthex_mcp_clients
SET epoch=$2,revision=revision+1,updated_at=now(),connection_grants=$3
WHERE id=$1
RETURNING epoch,revision,updated_at`, client.ID, newEpoch(), proposed.ConnectionGrants).Scan(&client.Epoch, &client.Revision, &client.UpdatedAt); err != nil {
		return MCPClient{}, err
	}
	client.ConnectionNamespaceIDs = namespaceIDs
	client.ConnectionIDs = proposed.ConnectionIDs
	client.ConnectionGrants = proposed.ConnectionGrants
	if err := tx.Commit(ctx); err != nil {
		return MCPClient{}, err
	}
	return client, nil
}

func (s *PgStore) BindMCPClientOAuthClient(ctx context.Context, id, oauthClientID string, precondition MCPClientPrecondition, actor PlatformActor) (MCPClient, error) {
	return s.bindMCPClientOAuthClient(ctx, id, oauthClientID, precondition, actor, false)
}

func (s *PgStore) ReplaceMCPClientOAuthClient(ctx context.Context, id, oauthClientID string, precondition MCPClientPrecondition, actor PlatformActor) (MCPClient, error) {
	return s.bindMCPClientOAuthClient(ctx, id, oauthClientID, precondition, actor, true)
}

func (s *PgStore) bindMCPClientOAuthClient(ctx context.Context, id, oauthClientID string, precondition MCPClientPrecondition, actor PlatformActor, replace bool) (MCPClient, error) {
	oauthClientID = strings.TrimSpace(oauthClientID)
	if !validMCPClientOAuthClientID(oauthClientID) {
		return MCPClient{}, fmt.Errorf("%w: OAuth client ID is invalid", ErrInvalidMCPClient)
	}
	if isWorkloadOAuthClientID(oauthClientID) {
		// The consent path binds DCR identities only; the reserved namespace is
		// installed exclusively by BindMCPClientWorkloadIdentity.
		return MCPClient{}, fmt.Errorf("%w: OAuth client ID is reserved", ErrInvalidMCPClient)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MCPClient{}, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "mcp-client-oauth:"+oauthClientID); err != nil {
		return MCPClient{}, err
	}
	client, err := loadMCPClientForUpdate(ctx, tx, strings.TrimSpace(id))
	if err != nil {
		return MCPClient{}, err
	}
	if !mcpClientPreconditionMatches(client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	if !MCPClientAllowsActor(client, actor) {
		return MCPClient{}, fmt.Errorf("%w: actor cannot bind this client", ErrInvalidMCPClient)
	}
	if client.OAuthClientID == oauthClientID {
		if err := tx.Commit(ctx); err != nil {
			return MCPClient{}, err
		}
		return client, nil
	}
	if client.OAuthClientID != "" && !replace {
		return MCPClient{}, ErrMCPClientOAuthBinding
	}
	if !sharedOAuthClientID(oauthClientID) {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM narthex_mcp_clients WHERE oauth_client_id=$1)`, oauthClientID).Scan(&exists); err != nil {
			return MCPClient{}, err
		}
		if exists {
			return MCPClient{}, ErrMCPClientOAuthBinding
		}
	}
	if err := tx.QueryRow(ctx, `
UPDATE narthex_mcp_clients
SET oauth_client_id=$2,epoch=$3,revision=revision+1,updated_at=now()
WHERE id=$1
RETURNING epoch,revision,updated_at`, client.ID, oauthClientID, newEpoch()).Scan(&client.Epoch, &client.Revision, &client.UpdatedAt); err != nil {
		return MCPClient{}, err
	}
	client.OAuthClientID = oauthClientID
	if err := tx.Commit(ctx); err != nil {
		return MCPClient{}, err
	}
	return client, nil
}

func (s *PgStore) ResetMCPClientOAuthClient(ctx context.Context, id string, precondition MCPClientPrecondition) (MCPClient, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MCPClient{}, err
	}
	defer tx.Rollback(ctx)
	client, err := loadMCPClientForUpdate(ctx, tx, strings.TrimSpace(id))
	if err != nil {
		return MCPClient{}, err
	}
	if !mcpClientPreconditionMatches(client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	// Always rotate, including when the old binding is already blank. That
	// makes a user-initiated reconnect an explicit invalidation boundary for
	// any token an older deployment may have minted.
	if err := tx.QueryRow(ctx, `
UPDATE narthex_mcp_clients
SET oauth_client_id='',epoch=$2,revision=revision+1,updated_at=now()
WHERE id=$1
RETURNING epoch,revision,updated_at`, client.ID, newEpoch()).Scan(&client.Epoch, &client.Revision, &client.UpdatedAt); err != nil {
		return MCPClient{}, err
	}
	client.OAuthClientID = ""
	if err := s.revokeClientCollaborationsTx(ctx, tx, []string{client.ID}, "engine", client.UpdatedAt.UTC()); err != nil {
		return MCPClient{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MCPClient{}, err
	}
	return client, nil
}

func (s *PgStore) BindMCPClientWorkloadIdentity(ctx context.Context, id string) (MCPClient, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MCPClient{}, err
	}
	defer tx.Rollback(ctx)
	// The row lock is sufficient: the only installable value embeds this row's
	// unique ID, so no other row can compete for it (the partial unique index
	// on oauth_client_id and the workload binding CHECK back that up).
	client, err := loadMCPClientForUpdate(ctx, tx, strings.TrimSpace(id))
	if err != nil {
		return MCPClient{}, err
	}
	// Kind before status, matching FileStore: an interactive record is
	// reported the same way whether or not it is revoked.
	if mcpClientKind(client) != MCPClientKindWorkload {
		return MCPClient{}, ErrMCPClientKind
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	identity := workloadOAuthClientID(client.ID)
	if client.OAuthClientID == identity {
		if err := tx.Commit(ctx); err != nil {
			return MCPClient{}, err
		}
		return client, nil
	}
	if client.OAuthClientID != "" {
		return MCPClient{}, ErrMCPClientWorkloadBinding
	}
	if !validMCPClientOAuthClientID(identity) {
		return MCPClient{}, fmt.Errorf("%w: workload identity is invalid", ErrInvalidMCPClient)
	}
	// Revision, not Epoch: see MCPClientStore.BindMCPClientWorkloadIdentity.
	if err := tx.QueryRow(ctx, `
UPDATE narthex_mcp_clients
SET oauth_client_id=$2,revision=revision+1,updated_at=now()
WHERE id=$1 AND kind='workload' AND status='active' AND oauth_client_id=''
RETURNING revision,updated_at`, client.ID, identity).Scan(&client.Revision, &client.UpdatedAt); err != nil {
		return MCPClient{}, err
	}
	client.OAuthClientID = identity
	if err := tx.Commit(ctx); err != nil {
		return MCPClient{}, err
	}
	return client, nil
}

func (s *PgStore) RevokeMCPClient(ctx context.Context, id, revokedBy string, precondition MCPClientPrecondition) (MCPClient, error) {
	revokedBy = strings.TrimSpace(revokedBy)
	if revokedBy != "" && !validActorIdentifier(revokedBy) {
		return MCPClient{}, fmt.Errorf("%w: revoker is invalid", ErrInvalidMCPClient)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MCPClient{}, err
	}
	defer tx.Rollback(ctx)
	if err := lockMCPClientRegistryTx(ctx, tx); err != nil {
		return MCPClient{}, err
	}
	client, err := loadMCPClientForUpdate(ctx, tx, strings.TrimSpace(id))
	if err != nil {
		return MCPClient{}, err
	}
	if !mcpClientPreconditionMatches(client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		if err := tx.Commit(ctx); err != nil {
			return MCPClient{}, err
		}
		return client, nil
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := tx.QueryRow(ctx, `
UPDATE narthex_mcp_clients
SET status='revoked',epoch=$2,revision=revision+1,updated_at=$3,revoked_at=$3,revoked_by=$4
WHERE id=$1
RETURNING epoch,revision,updated_at,revoked_at,revoked_by`, client.ID, newEpoch(), now, revokedBy).Scan(
		&client.Epoch, &client.Revision, &client.UpdatedAt, &client.RevokedAt, &client.RevokedBy,
	); err != nil {
		return MCPClient{}, err
	}
	client.Status = MCPClientStatusRevoked
	revokedIDs := []string{client.ID}
	// Source revocation and every dependent workload epoch change commit together.
	rows, err := tx.Query(ctx, `UPDATE narthex_mcp_clients
SET status='revoked',epoch=$2,revision=revision+1,updated_at=$3,revoked_at=$3,revoked_by=$4
WHERE interactive_client_id=$1 AND status='active'
RETURNING id`, client.ID, newEpoch(), now, revokedBy)
	if err != nil {
		return MCPClient{}, err
	}
	for rows.Next() {
		var linkedID string
		if err := rows.Scan(&linkedID); err != nil {
			rows.Close()
			return MCPClient{}, err
		}
		revokedIDs = append(revokedIDs, linkedID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return MCPClient{}, err
	}
	rows.Close()
	grantRevoker := revokedBy
	if grantRevoker == "" {
		grantRevoker = "engine"
	}
	encryptedGrantRevoker, err := s.enc(grantRevoker)
	if err != nil {
		return MCPClient{}, fmt.Errorf("encrypt library memory grant revoker: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE narthex_library_memory_grants
SET revoked_by=$2,revoked_at=$3
WHERE revoked_at IS NULL
  AND (
    agent_surface_id = ANY($1)
    OR memory_id IN (SELECT id FROM narthex_library_memories WHERE agent_surface_id = ANY($1))
  )`, revokedIDs, encryptedGrantRevoker, now); err != nil {
		return MCPClient{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE narthex_library_artifact_grants SET revoked_by=$2,revoked_at=$3 WHERE agent_surface_id = ANY($1) AND revoked_at IS NULL`, revokedIDs, encryptedGrantRevoker, now); err != nil {
		return MCPClient{}, err
	}
	if err := s.revokeClientCollaborationsTx(ctx, tx, revokedIDs, grantRevoker, now); err != nil {
		return MCPClient{}, err
	}
	// Remove workspace skill bindings for revoked clients (preserving the
	// Engine-managed built-in guide binding) and bump each affected skill's
	// binding generation under deterministic parent-row lock ordering.
	skillRows, err := tx.Query(ctx, `
SELECT DISTINCT skill_id
FROM narthex_library_skill_bindings
WHERE scope_kind=$1 AND scope_id = ANY($2) AND skill_id <> $3
ORDER BY skill_id`, LibraryScopeAgentSurface, revokedIDs, usingSynaxisSkillID)
	if err != nil {
		return MCPClient{}, err
	}
	var affectedSkillIDs []string
	for skillRows.Next() {
		var skillID string
		if err := skillRows.Scan(&skillID); err != nil {
			skillRows.Close()
			return MCPClient{}, err
		}
		affectedSkillIDs = append(affectedSkillIDs, skillID)
	}
	if err := skillRows.Err(); err != nil {
		skillRows.Close()
		return MCPClient{}, err
	}
	skillRows.Close()
	if len(affectedSkillIDs) > 0 {
		lockSkillRows, err := tx.Query(ctx, `SELECT id FROM narthex_library_skills WHERE id = ANY($1) ORDER BY id FOR UPDATE`, affectedSkillIDs)
		if err != nil {
			return MCPClient{}, err
		}
		for lockSkillRows.Next() {
		}
		if err := lockSkillRows.Err(); err != nil {
			lockSkillRows.Close()
			return MCPClient{}, err
		}
		lockSkillRows.Close()
		if _, err := tx.Exec(ctx, `
DELETE FROM narthex_library_skill_bindings
WHERE scope_kind=$1 AND scope_id = ANY($2) AND skill_id <> $3`, LibraryScopeAgentSurface, revokedIDs, usingSynaxisSkillID); err != nil {
			return MCPClient{}, err
		}
		for _, skillID := range affectedSkillIDs {
			if _, err := s.bumpLibrarySkillBindingGenerationForUpdateTx(ctx, tx, skillID); err != nil {
				return MCPClient{}, err
			}
		}
	}
	if _, err := tx.Exec(ctx, `
UPDATE narthex_library_mcp_client_skill_authoring_leases
SET revoked_at=$2,revoked_by=$3,updated_at=$2
WHERE client_id = ANY($1) AND revoked_at IS NULL`, revokedIDs, now, encryptedGrantRevoker); err != nil {
		return MCPClient{}, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM narthex_mcp_client_egress_policies WHERE client_id = ANY($1)`, revokedIDs); err != nil {
		return MCPClient{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MCPClient{}, err
	}
	return client, nil
}

func (s *PgStore) revokeClientCollaborationsTx(ctx context.Context, tx pgx.Tx, clientIDs []string, revoker string, now time.Time) error {
	hashes := clientCollaborationPrincipalHashes(clientIDs)
	if len(hashes) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT artifact_id FROM narthex_library_collaboration_principals WHERE principal_hash = ANY($1) ORDER BY artifact_id`, hashes)
	if err != nil {
		return err
	}
	var artifactIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		artifactIDs = append(artifactIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(artifactIDs) == 0 {
		return nil
	}
	// Lock artifacts in canonical order before updating collaboration state so
	// concurrent Collaborate transactions (which also lock the artifact row
	// first) serialize cleanly.
	lockRows, err := tx.Query(ctx, `SELECT id FROM narthex_library_artifacts WHERE id = ANY($1) ORDER BY id FOR UPDATE`, artifactIDs)
	if err != nil {
		return err
	}
	for lockRows.Next() {
	}
	if err := lockRows.Err(); err != nil {
		lockRows.Close()
		return err
	}
	lockRows.Close()

	idSet := make(map[string]bool, len(clientIDs))
	for _, id := range clientIDs {
		if id != "" {
			idSet[id] = true
		}
	}
	for _, artifactID := range artifactIDs {
		var sealed string
		err := tx.QueryRow(ctx, `SELECT state FROM narthex_library_collaborations WHERE artifact_id=$1`, artifactID).Scan(&sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		plain, err := s.dec(sealed)
		if err != nil {
			return err
		}
		var state libraryCollaborationState
		if err := json.Unmarshal([]byte(plain), &state); err != nil {
			return err
		}
		if !revokeClientCollaborationGrants(&state, idSet, revoker, now) {
			continue
		}
		raw, err := json.Marshal(state)
		if err != nil {
			return err
		}
		reencoded, err := s.enc(string(raw))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE narthex_library_collaborations SET state=$2 WHERE artifact_id=$1`, artifactID, reencoded); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM narthex_library_collaboration_principals WHERE principal_hash = ANY($1)`, hashes); err != nil {
		return err
	}
	return nil
}

func (s *PgStore) BindMCPClientProfile(ctx context.Context, precondition MCPClientPrecondition, binding MCPClientProfileBinding) (MCPClient, error) {
	binding, err := normalizeMCPClientProfileBinding(binding)
	if err != nil {
		return MCPClient{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MCPClient{}, err
	}
	defer tx.Rollback(ctx)
	client, err := loadMCPClientForUpdate(ctx, tx, strings.TrimSpace(precondition.ID))
	if err != nil {
		return MCPClient{}, err
	}
	if !mcpClientPreconditionMatches(client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	if sameMCPClientProfileReference(client.AgentProfileBinding, &binding) {
		if err := tx.Commit(ctx); err != nil {
			return MCPClient{}, err
		}
		return client, nil
	}
	// A changed policy reference is an authorization boundary: rotate the
	// epoch in the same statement that installs the binding.
	var boundAtValue time.Time
	if err := tx.QueryRow(ctx, `
UPDATE narthex_mcp_clients
SET agent_profile_id=$2,agent_profile_revision=$3,agent_profile_policy_digest=$4,agent_profile_bound_at=now(),
    epoch=$5,revision=revision+1,updated_at=now()
WHERE id=$1
RETURNING agent_profile_bound_at,epoch,revision,updated_at`, client.ID, binding.ProfileID, binding.ProfileRevision, binding.PolicyDigest, newEpoch()).Scan(
		&boundAtValue, &client.Epoch, &client.Revision, &client.UpdatedAt,
	); err != nil {
		return MCPClient{}, err
	}
	binding.BoundAt = boundAtValue.UTC()
	client.AgentProfileBinding = &binding
	if err := tx.Commit(ctx); err != nil {
		return MCPClient{}, err
	}
	return client, nil
}

func (s *PgStore) UnbindMCPClientProfile(ctx context.Context, precondition MCPClientPrecondition) (MCPClient, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MCPClient{}, err
	}
	defer tx.Rollback(ctx)
	client, err := loadMCPClientForUpdate(ctx, tx, strings.TrimSpace(precondition.ID))
	if err != nil {
		return MCPClient{}, err
	}
	if !mcpClientPreconditionMatches(client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	if client.AgentProfileBinding == nil {
		if err := tx.Commit(ctx); err != nil {
			return MCPClient{}, err
		}
		return client, nil
	}
	if err := tx.QueryRow(ctx, `
UPDATE narthex_mcp_clients
SET agent_profile_id='',agent_profile_revision=0,agent_profile_policy_digest='',agent_profile_bound_at=NULL,
    epoch=$2,revision=revision+1,updated_at=now()
WHERE id=$1
RETURNING epoch,revision,updated_at`, client.ID, newEpoch()).Scan(&client.Epoch, &client.Revision, &client.UpdatedAt); err != nil {
		return MCPClient{}, err
	}
	client.AgentProfileBinding = nil
	if err := tx.Commit(ctx); err != nil {
		return MCPClient{}, err
	}
	return client, nil
}

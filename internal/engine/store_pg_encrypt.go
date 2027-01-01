package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (s *PgStore) encryptAccountSecrets(a Account) (clientSecret, accessToken, refreshToken, bearerToken string, err error) {
	if clientSecret, err = s.ensureEnc(a.ClientSecret); err != nil {
		return "", "", "", "", fmt.Errorf("encrypt client secret: %w", err)
	}
	if accessToken, err = s.ensureEnc(a.AccessToken); err != nil {
		return "", "", "", "", fmt.Errorf("encrypt access token: %w", err)
	}
	if refreshToken, err = s.ensureEnc(a.RefreshToken); err != nil {
		return "", "", "", "", fmt.Errorf("encrypt refresh token: %w", err)
	}
	if bearerToken, err = s.ensureEnc(a.BearerToken); err != nil {
		return "", "", "", "", fmt.Errorf("encrypt bearer token: %w", err)
	}
	return clientSecret, accessToken, refreshToken, bearerToken, nil
}

// EncryptExisting re-writes any plaintext token columns, recorded payloads,
// Library private fields, and audit/decision metadata so rows written before
// ENGINE_ENCRYPTION_KEY was enabled become encrypted at rest.
//
// Steady-state restarts skip already-encrypted rows at the SQL boundary
// (`NOT LIKE 'enc:v1:%'`) and batch remaining plaintext rows by primary key,
// while still verifying at least one existing ciphertext canary per encrypted
// column so a mismatched ENGINE_ENCRYPTION_KEY fails closed on startup.
func (s *PgStore) EncryptExisting(ctx context.Context) error {
	if s.cipher == nil {
		return ErrCipherUnavailable
	}
	// Check the key against every encrypted column before writing anything,
	// so a wrong key cannot seal one table's plaintext before a later table's
	// canary fails.
	if err := s.verifyAllCipherCanaries(ctx); err != nil {
		return err
	}
	if err := s.encryptExistingAccounts(ctx); err != nil {
		return err
	}
	if err := s.encryptExistingPendingCalls(ctx); err != nil {
		return err
	}
	if err := s.encryptExistingCallPayloads(ctx); err != nil {
		return err
	}
	if err := s.encryptExistingLibraryPrivateFields(ctx); err != nil {
		return err
	}
	if err := s.encryptExistingLinkedAccounts(ctx); err != nil {
		return err
	}
	if err := s.backfillEncryptedLibraryArtifactSurfaceIDs(ctx); err != nil {
		return err
	}
	// The manifest backfill runs last: it only measures skill versions and
	// must not sit in front of the ownership backfills that startup
	// serialization tests observe waiting on the client registry lock.
	return s.backfillLibrarySkillVersionManifests(ctx)
}

const encryptMigrationBatchSize = 500

type encryptedTextColumns struct {
	table   string
	columns []string
}

// encryptedTextColumnSets lists every text column EncryptExisting seals.
func encryptedTextColumnSets() []encryptedTextColumns {
	sets := []encryptedTextColumns{
		{"narthex_accounts", accountSecretColumns},
		{"tool_calls", callPayloadColumns},
		{"narthex_library_artifact_media_blobs", []string{"alt_text"}},
	}
	for _, table := range pendingCallTables {
		sets = append(sets, encryptedTextColumns{table, pendingCallEncryptedColumns})
	}
	for _, spec := range libraryPrivateTextColumns {
		sets = append(sets, encryptedTextColumns{spec.table, spec.columns})
	}
	for _, item := range linkedAccountPayloadTables {
		sets = append(sets, encryptedTextColumns{item.table, []string{"payload"}})
	}
	return sets
}

func (s *PgStore) verifyAllCipherCanaries(ctx context.Context) error {
	for _, set := range encryptedTextColumnSets() {
		if err := s.verifyCipherCanaryText(ctx, set.table, set.columns...); err != nil {
			return err
		}
	}
	return nil
}

func plaintextColumnPredicate(columns []string) string {
	parts := make([]string, len(columns))
	for i, col := range columns {
		parts[i] = fmt.Sprintf("(%s <> '' AND %s NOT LIKE 'enc:v1:%%')", col, col)
	}
	return strings.Join(parts, " OR ")
}

func buildEncryptBatchSelectSQL(table, idCol string, columns []string, hasCursor bool, limit int) string {
	cols := idCol + "," + strings.Join(columns, ",")
	pred := plaintextColumnPredicate(columns)
	if hasCursor {
		return fmt.Sprintf("SELECT %s FROM %s WHERE %s > $1 AND (%s) ORDER BY %s LIMIT %d", cols, table, idCol, pred, idCol, limit)
	}
	return fmt.Sprintf("SELECT %s FROM %s WHERE %s ORDER BY %s LIMIT %d", cols, table, pred, idCol, limit)
}

// buildEncryptRowUpdateSQL writes the sealed values only if every column
// still holds what was read ($2..$n+1 new, $n+2.. old). Another instance
// editing the row meanwhile wins; that row is sealed on a later start.
func buildEncryptRowUpdateSQL(table, idCol string, columns []string) string {
	sets := make([]string, len(columns))
	guards := make([]string, len(columns))
	for i, col := range columns {
		sets[i] = fmt.Sprintf("%s=$%d", col, i+2)
		guards[i] = fmt.Sprintf(" AND %s=$%d", col, i+2+len(columns))
	}
	return fmt.Sprintf("UPDATE %s SET %s WHERE %s=$1%s", table, strings.Join(sets, ","), idCol, strings.Join(guards, ""))
}

func (s *PgStore) verifyCipherCanaryText(ctx context.Context, table string, columns ...string) error {
	for _, col := range columns {
		var sample string
		err := s.pool.QueryRow(ctx, fmt.Sprintf("SELECT %s FROM %s WHERE %s LIKE 'enc:v1:%%' LIMIT 1", col, table, col)).Scan(&sample)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("verify %s.%s encryption key: %w", table, col, err)
		}
		if _, err := s.dec(sample); err != nil {
			return fmt.Errorf("verify %s.%s encryption key: %w", table, col, err)
		}
	}
	return nil
}

func (s *PgStore) encryptTextTableColumns(ctx context.Context, table, idCol string, columns []string, label string) error {
	if err := s.verifyCipherCanaryText(ctx, table, columns...); err != nil {
		return err
	}
	updateSQL := buildEncryptRowUpdateSQL(table, idCol, columns)
	var cursor string
	hasCursor := false
	for {
		querySQL := buildEncryptBatchSelectSQL(table, idCol, columns, hasCursor, encryptMigrationBatchSize)
		var (
			rows pgx.Rows
			err  error
		)
		if hasCursor {
			rows, err = s.pool.Query(ctx, querySQL, cursor)
		} else {
			rows, err = s.pool.Query(ctx, querySQL)
		}
		if err != nil {
			return fmt.Errorf("list %s for encryption migration: %w", label, err)
		}
		type rowItem struct {
			id   string
			vals []string
		}
		var batch []rowItem
		for rows.Next() {
			vals := make([]string, len(columns))
			dest := make([]any, 1+len(columns))
			var id string
			dest[0] = &id
			for i := range columns {
				dest[i+1] = &vals[i]
			}
			if err := rows.Scan(dest...); err != nil {
				rows.Close()
				return fmt.Errorf("read %s for encryption migration: %w", label, err)
			}
			batch = append(batch, rowItem{id: id, vals: vals})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("iterate %s for encryption migration: %w", label, err)
		}
		rows.Close()
		if len(batch) == 0 {
			return nil
		}
		for _, item := range batch {
			updated := make([]string, len(columns))
			changed := false
			for i, raw := range item.vals {
				encVal, err := s.ensureEnc(raw)
				if err != nil {
					return fmt.Errorf("encrypt %s %q (%s): %w", label, item.id, columns[i], err)
				}
				updated[i] = encVal
				if encVal != raw {
					changed = true
				}
			}
			if !changed {
				continue
			}
			args := make([]any, 1+2*len(columns))
			args[0] = item.id
			for i, v := range updated {
				args[i+1] = v
				args[i+1+len(columns)] = item.vals[i]
			}
			if _, err := s.pool.Exec(ctx, updateSQL, args...); err != nil {
				return fmt.Errorf("write encrypted %s %q: %w", label, item.id, err)
			}
		}
		if len(batch) < encryptMigrationBatchSize {
			return nil
		}
		cursor = batch[len(batch)-1].id
		hasCursor = true
	}
}

var (
	accountSecretColumns        = []string{"client_secret", "access_token", "refresh_token", "bearer_token"}
	callPayloadColumns          = []string{"args", "result", "error"}
	pendingCallEncryptedColumns = []string{"args", "decided_by", "decision_note", "retry_approved_by"}
)

// encryptExistingAccounts verifies the key against an existing sealed secret,
// then seals legacy plaintext through encryptAccountSecretsInPlace, which
// re-reads each row under FOR UPDATE so a booting replica never writes back a
// token older than one a serving replica just rotated.
func (s *PgStore) encryptExistingAccounts(ctx context.Context) error {
	if err := s.verifyCipherCanaryText(ctx, "narthex_accounts", accountSecretColumns...); err != nil {
		return err
	}
	return s.encryptAccountSecretsInPlace(ctx)
}

// backfillPlainLibraryArtifactSurfaceIDs covers self-hosted PgStores that do
// not enable at-rest encryption. It intentionally uses only an exact existing
// client ID/subject match; encrypted legacy provenance is handled later by the
// cipher-aware startup migration below.
func (s *PgStore) backfillPlainLibraryArtifactSurfaceIDs(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
UPDATE narthex_library_artifacts AS artifact
SET agent_surface_id=run.surface_ref
FROM narthex_library_runs AS run
JOIN narthex_mcp_clients AS client ON client.id=run.surface_ref AND client.subject=run.actor_ref
WHERE artifact.agent_surface_id=''
  AND artifact.origin='agent_direct'
  AND artifact.run_id=run.id
  AND run.origin='agent_direct'
  AND artifact.created_by=run.actor_ref`)
	return err
}

// backfillEncryptedLibraryArtifactSurfaceIDs is the same conservative
// migration after a cipher is configured. Actor/surface refs are private
// AES-GCM values, so a queryable opaque client ID can only be populated after
// authenticating/decrypting both sides in-process.
func (s *PgStore) backfillEncryptedLibraryArtifactSurfaceIDs(ctx context.Context) error {
	type candidate struct {
		artifactID string
		createdBy  string
		actorRef   string
		surfaceRef string
	}
	rows, err := s.pool.Query(ctx, `
SELECT artifact.id,artifact.created_by,run.actor_ref,run.surface_ref
FROM narthex_library_artifacts AS artifact
JOIN narthex_library_runs AS run ON run.id=artifact.run_id
WHERE artifact.agent_surface_id=''
  AND artifact.origin='agent_direct'
  AND run.origin='agent_direct'
ORDER BY artifact.id`)
	if err != nil {
		return fmt.Errorf("list Library artifact surface projections: %w", err)
	}
	var candidates []candidate
	for rows.Next() {
		var raw candidate
		if err := rows.Scan(&raw.artifactID, &raw.createdBy, &raw.actorRef, &raw.surfaceRef); err != nil {
			rows.Close()
			return fmt.Errorf("read Library artifact surface projection: %w", err)
		}
		candidates = append(candidates, raw)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate Library artifact surface projections: %w", err)
	}
	rows.Close()
	for _, raw := range candidates {
		createdBy, err := s.dec(raw.createdBy)
		if err != nil {
			return fmt.Errorf("decrypt Library artifact %q creator for surface projection: %w", raw.artifactID, err)
		}
		actorRef, err := s.dec(raw.actorRef)
		if err != nil {
			return fmt.Errorf("decrypt Library artifact %q run actor for surface projection: %w", raw.artifactID, err)
		}
		surfaceRef, err := s.dec(raw.surfaceRef)
		if err != nil {
			return fmt.Errorf("decrypt Library artifact %q run surface for surface projection: %w", raw.artifactID, err)
		}
		if createdBy != actorRef || surfaceRef == "" {
			continue
		}
		var matches bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM narthex_mcp_clients WHERE id=$1 AND subject=$2)`, surfaceRef, actorRef).Scan(&matches); err != nil {
			return fmt.Errorf("verify Library artifact %q client surface: %w", raw.artifactID, err)
		}
		if !matches {
			continue
		}
		if _, err := s.pool.Exec(ctx, `UPDATE narthex_library_artifacts SET agent_surface_id=$2 WHERE id=$1 AND agent_surface_id=''`, raw.artifactID, surfaceRef); err != nil {
			return fmt.Errorf("write Library artifact %q surface projection: %w", raw.artifactID, err)
		}
	}
	return nil
}

// encryptExistingLibraryPrivateFields upgrades portable Library authored text,
// generated/manual drafts, evaluation annotations, artifact metadata/body,
// and user/agent provenance identifiers that were written before an Engine
// enabled ENGINE_ENCRYPTION_KEY. The rows remain readable during the migration
// because Cipher.Decrypt accepts legacy plaintext, but a successful hosted
// startup must not leave a second private text or provenance store in
// plaintext.
func (s *PgStore) encryptExistingLibraryPrivateFields(ctx context.Context) error {
	for _, spec := range libraryPrivateTextColumns {
		if err := s.encryptTextTableColumns(ctx, spec.table, "id", spec.columns, spec.label); err != nil {
			return err
		}
	}
	return s.encryptExistingLibraryArtifactMedia(ctx)
}

// encryptExistingPendingCalls covers args plus the decided_by/decision_note
// approval-decision metadata added alongside audit-at-rest encryption. Those
// two columns are write-once (set only at decision time, never UPDATEd
// again), so a row decided before this migration existed would otherwise stay
// plaintext forever without this pass.
func (s *PgStore) encryptExistingPendingCalls(ctx context.Context) error {
	for _, table := range pendingCallTables {
		if err := s.encryptExistingPendingTable(ctx, table); err != nil {
			return err
		}
	}
	return nil
}

func (s *PgStore) encryptExistingPendingTable(ctx context.Context, table string) error {
	return s.encryptTextTableColumns(
		ctx,
		table,
		"id",
		pendingCallEncryptedColumns,
		"pending call",
	)
}

// encryptExistingCallPayloads covers args/result plus the error column that
// encryptAuditFields now encrypts on write. error is write-once (set only at
// insert, never UPDATEd again), so a row logged before this migration existed
// would otherwise stay plaintext forever without this pass.
func (s *PgStore) encryptExistingCallPayloads(ctx context.Context) error {
	columns := callPayloadColumns
	if err := s.verifyCipherCanaryText(ctx, "tool_calls", columns...); err != nil {
		return err
	}
	var cursor int64
	hasCursor := false
	for {
		querySQL := buildEncryptBatchSelectSQL("tool_calls", "id", columns, hasCursor, encryptMigrationBatchSize)
		var (
			rows pgx.Rows
			err  error
		)
		if hasCursor {
			rows, err = s.pool.Query(ctx, querySQL, cursor)
		} else {
			rows, err = s.pool.Query(ctx, querySQL)
		}
		if err != nil {
			return fmt.Errorf("list call payloads for encryption migration: %w", err)
		}
		type callPayload struct {
			id                   int64
			args, result, errTxt string
		}
		var payloads []callPayload
		for rows.Next() {
			var payload callPayload
			if err := rows.Scan(&payload.id, &payload.args, &payload.result, &payload.errTxt); err != nil {
				rows.Close()
				return fmt.Errorf("read call payload for encryption migration: %w", err)
			}
			payloads = append(payloads, payload)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("iterate call payloads for encryption migration: %w", err)
		}
		rows.Close()
		if len(payloads) == 0 {
			return nil
		}
		for _, payload := range payloads {
			args, err := s.ensureEnc(payload.args)
			if err != nil {
				return fmt.Errorf("encrypt call %d arguments: %w", payload.id, err)
			}
			result, err := s.ensureEnc(payload.result)
			if err != nil {
				return fmt.Errorf("encrypt call %d result: %w", payload.id, err)
			}
			errTxt, err := s.ensureEnc(payload.errTxt)
			if err != nil {
				return fmt.Errorf("encrypt call %d error: %w", payload.id, err)
			}
			if args == payload.args && result == payload.result && errTxt == payload.errTxt {
				continue
			}
			if _, err := s.pool.Exec(ctx, `UPDATE tool_calls SET args=$2,result=$3,error=$4 WHERE id=$1 AND args=$5 AND result=$6 AND error=$7`,
				payload.id, args, result, errTxt, payload.args, payload.result, payload.errTxt); err != nil {
				return fmt.Errorf("write encrypted call %d payload: %w", payload.id, err)
			}
		}
		if len(payloads) < encryptMigrationBatchSize {
			return nil
		}
		cursor = payloads[len(payloads)-1].id
		hasCursor = true
	}
}

// libraryPrivateTextColumns are the Library text columns sealed at rest.
var libraryPrivateTextColumns = []struct {
	table   string
	columns []string
	label   string
}{
	{
		table:   "narthex_library_skills",
		columns: []string{"name", "description", "created_by"},
		label:   "library skill",
	},
	{
		table:   "narthex_library_skill_versions",
		columns: []string{"content", "created_by", "changelog", "generator", "model"},
		label:   "library skill version",
	},
	{
		table:   "narthex_library_skill_drafts",
		columns: []string{"rationale", "assumptions", "name", "description", "content", "generator", "model", "created_by"},
		label:   "library skill draft",
	},
	{
		table:   "narthex_library_artifact_drafts",
		columns: []string{"title", "summary", "content", "rationale", "assumptions", "generator", "model", "source_artifact_id", "source_artifact_version_id", "source_artifact_digest", "created_by"},
		label:   "library artifact draft",
	},
	{
		table:   "narthex_library_artifact_versions",
		columns: []string{"changelog", "generator", "model", "review_comment", "body", "created_by", "reviewed_by"},
		label:   "library artifact version",
	},
	{
		table:   "narthex_library_skill_bindings",
		columns: []string{"created_by"},
		label:   "library skill binding",
	},
	{
		table:   "narthex_library_skill_evaluations",
		columns: []string{"evaluator", "summary", "created_by"},
		label:   "library skill evaluation",
	},
	{
		table:   "narthex_library_runs",
		columns: []string{"actor_ref", "surface_ref", "source_artifact_id", "source_artifact_version_id", "source_artifact_digest"},
		label:   "library run",
	},
	{
		table:   "narthex_library_artifacts",
		columns: []string{"title", "summary", "created_by", "source_artifact_id", "source_artifact_version_id", "source_artifact_digest"},
		label:   "library artifact",
	},
	{
		table:   "narthex_library_artifact_grants",
		columns: []string{"created_by", "revoked_by"},
		label:   "library artifact grant",
	},
	{
		table:   "narthex_library_memories",
		columns: []string{"created_by", "reviewed_by"},
		label:   "library memory",
	},
	{
		table:   "narthex_library_memory_versions",
		columns: []string{"content", "source_run_id", "source_artifact_id", "source_artifact_version_id", "source_digest", "created_by"},
		label:   "library memory version",
	},
	{
		table:   "narthex_library_memory_grants",
		columns: []string{"created_by", "revoked_by"},
		label:   "library memory grant",
	},
	{
		table:   "narthex_library_mcp_client_skill_authoring_leases",
		columns: []string{"granted_by", "revoked_by"},
		label:   "MCP client skill authoring lease",
	},
	{
		table:   "narthex_library_mcp_client_skill_authoring_audit_events",
		columns: []string{"actor_ref"},
		label:   "MCP client skill authoring audit event",
	},
}

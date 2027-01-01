package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"narthex/backend/internal/oauthas"
)

// oauthAppSchema records which outside app is connected to which shared
// endpoint. A disconnected app keeps its row: revoked_at refuses the access
// tokens it was given, which are signed and not stored.
const oauthAppSchema = `
CREATE TABLE IF NOT EXISTS narthex_oauth_apps (
    id             TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    resource       TEXT NOT NULL,
    resource_epoch TEXT NOT NULL DEFAULT '',
    generation     TEXT NOT NULL,
    app_host       TEXT NOT NULL DEFAULT '',
    returns_to     TEXT NOT NULL DEFAULT '',
    connected_by   TEXT NOT NULL DEFAULT '',
    connected_at   TIMESTAMPTZ NOT NULL,
    last_used_at   TIMESTAMPTZ,
    revoked_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS narthex_oauth_apps_revoked_idx
    ON narthex_oauth_apps (revoked_at) WHERE revoked_at IS NOT NULL;`

// oauthAppRetention is longer than any refresh grant lives (180 days), so a
// row is only dropped once nothing it describes can still work.
const oauthAppRetention = 200 * 24 * time.Hour

var _ oauthas.OAuthAppStore = (*PgStore)(nil)

func validateOAuthApp(app oauthas.DurableOAuthApp) error {
	if len(app.ID) < 32 || len(app.ID) > 256 ||
		len(app.ClientID) == 0 || len(app.ClientID) > 1024 ||
		len(app.Resource) == 0 || len(app.Resource) > 2048 ||
		len(app.ResourceEpoch) > 2048 ||
		len(app.Generation) == 0 || len(app.Generation) > 512 ||
		len(app.Host) > 2048 || len(app.ReturnsTo) > 2048 || len(app.ConnectedBy) > 512 ||
		app.ConnectedAt.IsZero() {
		return errors.New("invalid OAuth app")
	}
	return nil
}

func (s *PgStore) SaveOAuthApp(ctx context.Context, app oauthas.DurableOAuthApp) error {
	if err := validateOAuthApp(app); err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, `
DELETE FROM narthex_oauth_apps
WHERE GREATEST(connected_at, last_used_at, revoked_at) < $1`, app.ConnectedAt.Add(-oauthAppRetention)); err != nil {
		return fmt.Errorf("clean OAuth apps: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `
INSERT INTO narthex_oauth_apps (
  id,client_id,resource,resource_epoch,generation,app_host,returns_to,connected_by,connected_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (id) DO UPDATE SET
  resource_epoch=EXCLUDED.resource_epoch, generation=EXCLUDED.generation,
  app_host=EXCLUDED.app_host, returns_to=EXCLUDED.returns_to,
  connected_by=EXCLUDED.connected_by, connected_at=EXCLUDED.connected_at`,
		app.ID, app.ClientID, app.Resource, app.ResourceEpoch, app.Generation,
		app.Host, app.ReturnsTo, app.ConnectedBy, app.ConnectedAt); err != nil {
		return fmt.Errorf("save OAuth app: %w", err)
	}
	return nil
}

func (s *PgStore) TouchOAuthApp(ctx context.Context, app oauthas.DurableOAuthApp) error {
	if err := validateOAuthApp(app); err != nil || app.LastUsedAt.IsZero() {
		return errors.New("invalid OAuth app use")
	}
	if _, err := s.pool.Exec(ctx, `
INSERT INTO narthex_oauth_apps AS stored (
  id,client_id,resource,resource_epoch,generation,app_host,connected_at,last_used_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (id) DO UPDATE SET
  last_used_at=GREATEST(stored.last_used_at, EXCLUDED.last_used_at),
  connected_by=CASE WHEN stored.generation=EXCLUDED.generation AND stored.resource_epoch=EXCLUDED.resource_epoch
    THEN stored.connected_by ELSE '' END,
  connected_at=CASE WHEN stored.generation=EXCLUDED.generation AND stored.resource_epoch=EXCLUDED.resource_epoch
    THEN stored.connected_at ELSE EXCLUDED.connected_at END,
  generation=EXCLUDED.generation, resource_epoch=EXCLUDED.resource_epoch`,
		app.ID, app.ClientID, app.Resource, app.ResourceEpoch, app.Generation,
		app.Host, app.ConnectedAt, app.LastUsedAt); err != nil {
		return fmt.Errorf("record OAuth app use: %w", err)
	}
	return nil
}

func (s *PgStore) ListOAuthApps(ctx context.Context, now time.Time) ([]oauthas.DurableOAuthApp, []oauthas.DurableRefreshGrant, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id,client_id,resource,resource_epoch,generation,app_host,returns_to,connected_by,connected_at,last_used_at,revoked_at
FROM narthex_oauth_apps`)
	if err != nil {
		return nil, nil, fmt.Errorf("list OAuth apps: %w", err)
	}
	apps, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (oauthas.DurableOAuthApp, error) {
		var app oauthas.DurableOAuthApp
		var lastUsedAt, revokedAt *time.Time
		err := row.Scan(&app.ID, &app.ClientID, &app.Resource, &app.ResourceEpoch, &app.Generation,
			&app.Host, &app.ReturnsTo, &app.ConnectedBy, &app.ConnectedAt, &lastUsedAt, &revokedAt)
		if lastUsedAt != nil {
			app.LastUsedAt = *lastUsedAt
		}
		if revokedAt != nil {
			app.RevokedAt = *revokedAt
		}
		return app, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("read OAuth apps: %w", err)
	}
	rows, err = s.pool.Query(ctx, `
SELECT client_id,resource,resource_epoch,generation,
  min(COALESCE(issued_at, expires_at - interval '720 hours')),max(expires_at)
FROM narthex_oauth_refresh_grants
WHERE expires_at > $1 AND resource NOT LIKE '/mcp/clients/%'
GROUP BY client_id,resource,resource_epoch,generation`, now)
	if err != nil {
		return nil, nil, fmt.Errorf("list OAuth app grants: %w", err)
	}
	grants, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (oauthas.DurableRefreshGrant, error) {
		var grant oauthas.DurableRefreshGrant
		err := row.Scan(&grant.ClientID, &grant.Resource, &grant.ResourceEpoch, &grant.Generation, &grant.IssuedAt, &grant.ExpiresAt)
		return grant, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("read OAuth app grants: %w", err)
	}
	return apps, grants, nil
}

func (s *PgStore) RevokeOAuthApp(ctx context.Context, app oauthas.DurableOAuthApp) error {
	if err := validateOAuthApp(app); err != nil || app.RevokedAt.IsZero() {
		return errors.New("invalid OAuth app disconnect")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin OAuth app disconnect: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
INSERT INTO narthex_oauth_apps AS stored (
  id,client_id,resource,resource_epoch,generation,app_host,returns_to,connected_by,connected_at,last_used_at,revoked_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (id) DO UPDATE SET revoked_at=GREATEST(stored.revoked_at, EXCLUDED.revoked_at)`,
		app.ID, app.ClientID, app.Resource, app.ResourceEpoch, app.Generation,
		app.Host, app.ReturnsTo, app.ConnectedBy, app.ConnectedAt, nullableTime(app.LastUsedAt), app.RevokedAt); err != nil {
		return fmt.Errorf("fence OAuth app: %w", err)
	}
	for _, table := range []string{"narthex_oauth_authorization_codes", "narthex_oauth_refresh_grants"} {
		if _, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE client_id=$1 AND resource=$2", app.ClientID, app.Resource); err != nil {
			return fmt.Errorf("delete OAuth app grants: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit OAuth app disconnect: %w", err)
	}
	return nil
}

func (s *PgStore) OAuthAppRevokedAt(ctx context.Context, id string) (time.Time, error) {
	var revokedAt *time.Time
	err := s.pool.QueryRow(ctx, `SELECT revoked_at FROM narthex_oauth_apps WHERE id=$1`, id).Scan(&revokedAt)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && revokedAt == nil {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read OAuth app disconnect: %w", err)
	}
	return *revokedAt, nil
}

func (s *PgStore) OAuthAppRevocations(ctx context.Context, since time.Time) (map[string]time.Time, error) {
	rows, err := s.pool.Query(ctx, `SELECT id,revoked_at FROM narthex_oauth_apps WHERE revoked_at >= $1`, since)
	if err != nil {
		return nil, fmt.Errorf("list OAuth app disconnects: %w", err)
	}
	fences := map[string]time.Time{}
	var id string
	var revokedAt time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &revokedAt}, func() error {
		fences[id] = revokedAt
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read OAuth app disconnects: %w", err)
	}
	return fences, nil
}

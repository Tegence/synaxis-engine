package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"narthex/backend/internal/oauthas"
)

type fileOAuthApp struct {
	ClientID      string    `json:"client_id"`
	Resource      string    `json:"resource"`
	ResourceEpoch string    `json:"resource_epoch,omitempty"`
	Generation    string    `json:"generation"`
	Host          string    `json:"app_host,omitempty"`
	ReturnsTo     string    `json:"returns_to,omitempty"`
	ConnectedBy   string    `json:"connected_by,omitempty"`
	ConnectedAt   time.Time `json:"connected_at"`
	LastUsedAt    time.Time `json:"last_used_at,omitzero"`
	RevokedAt     time.Time `json:"revoked_at,omitzero"`
}

var _ oauthas.OAuthAppStore = (*FileStore)(nil)

func fileOAuthAppFromDurable(app oauthas.DurableOAuthApp) fileOAuthApp {
	return fileOAuthApp{
		ClientID: app.ClientID, Resource: app.Resource, ResourceEpoch: app.ResourceEpoch,
		Generation: app.Generation, Host: app.Host, ReturnsTo: app.ReturnsTo, ConnectedBy: app.ConnectedBy,
		ConnectedAt: app.ConnectedAt, LastUsedAt: app.LastUsedAt, RevokedAt: app.RevokedAt,
	}
}

func (app fileOAuthApp) durable(id string) oauthas.DurableOAuthApp {
	return oauthas.DurableOAuthApp{
		ID: id, ClientID: app.ClientID, Resource: app.Resource, ResourceEpoch: app.ResourceEpoch,
		Generation: app.Generation, Host: app.Host, ReturnsTo: app.ReturnsTo, ConnectedBy: app.ConnectedBy,
		ConnectedAt: app.ConnectedAt, LastUsedAt: app.LastUsedAt, RevokedAt: app.RevokedAt,
	}
}

func laterTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// changeOAuthApps applies change to a copy of the rows and keeps it only when
// it was saved.
func (s *FileStore) changeOAuthApps(ctx context.Context, change func(map[string]fileOAuthApp)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	before := s.oauthApps
	s.oauthApps = maps.Clone(before)
	if s.oauthApps == nil {
		s.oauthApps = map[string]fileOAuthApp{}
	}
	change(s.oauthApps)
	if err := s.saveLocked(); err != nil {
		s.oauthApps = before
		return fmt.Errorf("persist OAuth apps: %w", err)
	}
	return nil
}

func (s *FileStore) SaveOAuthApp(ctx context.Context, app oauthas.DurableOAuthApp) error {
	if err := validateOAuthApp(app); err != nil {
		return err
	}
	return s.changeOAuthApps(ctx, func(apps map[string]fileOAuthApp) {
		cutoff := app.ConnectedAt.Add(-oauthAppRetention)
		maps.DeleteFunc(apps, func(_ string, old fileOAuthApp) bool {
			return laterTime(old.ConnectedAt, laterTime(old.LastUsedAt, old.RevokedAt)).Before(cutoff)
		})
		saved := fileOAuthAppFromDurable(app)
		saved.LastUsedAt, saved.RevokedAt = apps[app.ID].LastUsedAt, apps[app.ID].RevokedAt
		apps[app.ID] = saved
	})
}

func (s *FileStore) TouchOAuthApp(ctx context.Context, app oauthas.DurableOAuthApp) error {
	if err := validateOAuthApp(app); err != nil || app.LastUsedAt.IsZero() {
		return errors.New("invalid OAuth app use")
	}
	return s.changeOAuthApps(ctx, func(apps map[string]fileOAuthApp) {
		stored, found := apps[app.ID]
		if !found {
			stored = fileOAuthAppFromDurable(app)
			stored.ReturnsTo, stored.ConnectedBy, stored.RevokedAt = "", "", time.Time{}
		} else if stored.Generation != app.Generation || stored.ResourceEpoch != app.ResourceEpoch {
			stored.Generation, stored.ResourceEpoch = app.Generation, app.ResourceEpoch
			stored.ConnectedAt, stored.ConnectedBy = app.ConnectedAt, ""
		}
		stored.LastUsedAt = laterTime(stored.LastUsedAt, app.LastUsedAt)
		apps[app.ID] = stored
	})
}

func (s *FileStore) ListOAuthApps(ctx context.Context, now time.Time) ([]oauthas.DurableOAuthApp, []oauthas.DurableRefreshGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var apps []oauthas.DurableOAuthApp
	for id, app := range s.oauthApps {
		apps = append(apps, app.durable(id))
	}
	var grants []oauthas.DurableRefreshGrant
	for _, grant := range s.oauthRefreshGrants {
		if now.Before(grant.ExpiresAt) && !strings.HasPrefix(grant.Resource, "/mcp/clients/") {
			grants = append(grants, durableRefreshGrantFromFile("", grant))
		}
	}
	return apps, grants, nil
}

func (s *FileStore) RevokeOAuthApp(ctx context.Context, app oauthas.DurableOAuthApp) error {
	if err := validateOAuthApp(app); err != nil || app.RevokedAt.IsZero() {
		return errors.New("invalid OAuth app disconnect")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	apps, codes, refresh := s.oauthApps, s.oauthAuthorizationCodes, s.oauthRefreshGrants
	s.oauthApps, s.oauthAuthorizationCodes, s.oauthRefreshGrants = maps.Clone(apps), maps.Clone(codes), maps.Clone(refresh)
	if s.oauthApps == nil {
		s.oauthApps = map[string]fileOAuthApp{}
	}
	stored, found := s.oauthApps[app.ID]
	if !found {
		stored = fileOAuthAppFromDurable(app)
	}
	stored.RevokedAt = laterTime(stored.RevokedAt, app.RevokedAt)
	s.oauthApps[app.ID] = stored
	maps.DeleteFunc(s.oauthAuthorizationCodes, func(_ string, grant fileOAuthAuthorizationCode) bool {
		return grant.ClientID == app.ClientID && grant.Resource == app.Resource
	})
	maps.DeleteFunc(s.oauthRefreshGrants, func(_ string, grant fileOAuthRefreshGrant) bool {
		return grant.ClientID == app.ClientID && grant.Resource == app.Resource
	})
	if err := s.saveLocked(); err != nil {
		s.oauthApps, s.oauthAuthorizationCodes, s.oauthRefreshGrants = apps, codes, refresh
		return fmt.Errorf("persist OAuth app disconnect: %w", err)
	}
	return nil
}

func (s *FileStore) OAuthAppRevokedAt(ctx context.Context, id string) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.oauthApps[id].RevokedAt, ctx.Err()
}

func (s *FileStore) OAuthAppRevocations(ctx context.Context, since time.Time) (map[string]time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fences := map[string]time.Time{}
	for id, app := range s.oauthApps {
		if !app.RevokedAt.IsZero() && !app.RevokedAt.Before(since) {
			fences[id] = app.RevokedAt
		}
	}
	return fences, ctx.Err()
}

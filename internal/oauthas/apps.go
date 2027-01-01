package oauthas

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"sort"
	"time"
)

const (
	// appTouchInterval bounds how often one app's use is written down, so
	// "last used" is right to about an hour and costs one write an hour.
	appTouchInterval = time.Hour
	appTouchTimeout  = time.Second
	// appAccessLifetime is how long an approval can matter without a refresh
	// grant: the code waits codeTTL, then its access token lives accessTTL.
	appAccessLifetime = accessTTL + codeTTL
)

var (
	// ErrAppsUnavailable reports a store that does not keep connected apps.
	ErrAppsUnavailable = errors.New("connected apps are not recorded by this store")
	// ErrAppNotFound reports an app that is not connected (any more).
	ErrAppNotFound = errors.New("app is not connected")
)

// DurableOAuthApp is one OAuth client's connection to one shared resource
// (/mcp or /mcp/{endpoint}). The row outlives a disconnect: RevokedAt is the
// fence that refuses the stateless access tokens issued up to that moment.
// Client-bound resources never appear here; they have their own registry.
type DurableOAuthApp struct {
	ID            string
	ClientID      string
	Resource      string
	ResourceEpoch string
	Generation    string
	Host          string // host of a published client_id, else empty
	ReturnsTo     string // what consentAppOf says; empty when only seen in use
	ConnectedBy   string // subject that approved; empty when only seen in use
	ConnectedAt   time.Time
	LastUsedAt    time.Time
	RevokedAt     time.Time
}

// OAuthAppStore is the optional extension that lets an owner see the apps
// connected to shared resources and disconnect one of them.
type OAuthAppStore interface {
	OAuthGrantStore
	// SaveOAuthApp records an approval. It keeps LastUsedAt and RevokedAt of
	// an earlier connection with the same ID.
	SaveOAuthApp(context.Context, DurableOAuthApp) error
	// TouchOAuthApp moves LastUsedAt forward. It adds the row for a connection
	// from before apps were recorded, and starts it over when the stored one
	// belongs to another generation or endpoint epoch.
	TouchOAuthApp(context.Context, DurableOAuthApp) error
	// ListOAuthApps returns every row, and the refresh grants for shared
	// resources that are live at now. Token hashes may be left out, and grants
	// that differ in nothing else may be merged (earliest IssuedAt, latest
	// ExpiresAt).
	ListOAuthApps(ctx context.Context, now time.Time) ([]DurableOAuthApp, []DurableRefreshGrant, error)
	// RevokeOAuthApp atomically moves the fence to app.RevokedAt, adding the
	// row if needed, and deletes the app's codes and refresh grants.
	RevokeOAuthApp(context.Context, DurableOAuthApp) error
	// OAuthAppRevokedAt reads one fence; zero when there is none.
	OAuthAppRevokedAt(ctx context.Context, id string) (time.Time, error)
	// OAuthAppRevocations returns the fences set at or after since, by app ID.
	OAuthAppRevocations(ctx context.Context, since time.Time) (map[string]time.Time, error)
}

// ConnectedApp is one entry of the list an owner sees.
type ConnectedApp struct {
	ID           string     `json:"id"`
	Host         string     `json:"app_host,omitempty"`
	ReturnsTo    string     `json:"returns_to,omitempty"`
	ResourcePath string     `json:"resource_path"`
	ConnectedBy  string     `json:"connected_by,omitempty"`
	ConnectedAt  time.Time  `json:"connected_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
}

func oauthAppID(clientID, resource string) string {
	sum := sha256.Sum256([]byte("synaxis-oauth-app|v1|" + clientID + "|" + resource))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func newOAuthApp(clientID, resource, resourceEpoch, generation string) DurableOAuthApp {
	app := DurableOAuthApp{
		ID: oauthAppID(clientID, resource), ClientID: clientID, Resource: resource,
		ResourceEpoch: resourceEpoch, Generation: generation,
	}
	if IsClientIDMetadataDocumentURL(clientID) {
		app.Host = displayHost(clientID)
	}
	return app
}

func (s *Server) appStore() (OAuthAppStore, bool) {
	store, ok := s.grantStoreForRequest().(OAuthAppStore)
	return store, ok
}

// recordApproval writes down who let which app in. An approval that cannot be
// recorded is refused, so an app never gets in without appearing in the list.
func (s *Server) recordApproval(ctx context.Context, request authorizationRequest, subject string) error {
	store, ok := s.appStore()
	if !ok || clientBoundResource(request.resourcePath) {
		return nil
	}
	epoch, live := s.resourceEpoch(request.resourcePath)
	if !live {
		return nil // createAuthorizationCodeLocked refuses it
	}
	app := newOAuthApp(request.clientID, request.resourcePath, epoch, request.generation)
	app.ReturnsTo = consentAppOf(request).ReturnsTo
	app.ConnectedBy = subject
	app.ConnectedAt = s.now()
	ctx, cancel := grantStoreContext(ctx)
	defer cancel()
	return store.SaveOAuthApp(ctx, app)
}

// touchApp notes that an app used the resource. It never fails the request.
func (s *Server) touchApp(ctx context.Context, clientID, resource string, issued time.Time) {
	store, ok := s.appStore()
	if !ok || clientBoundResource(resource) {
		return
	}
	now := s.now()
	id := oauthAppID(clientID, resource)
	s.appTouchMu.Lock()
	if last, seen := s.appTouched[id]; seen && now.Sub(last) < appTouchInterval {
		s.appTouchMu.Unlock()
		return
	}
	for key, last := range s.appTouched {
		if now.Sub(last) >= appTouchInterval {
			delete(s.appTouched, key)
		}
	}
	s.appTouched[id] = now
	s.appTouchMu.Unlock()

	epoch, live := s.resourceEpoch(resource)
	if !live {
		return
	}
	s.mu.RLock()
	generation := s.tokenGeneration
	s.mu.RUnlock()
	app := newOAuthApp(clientID, resource, epoch, generation)
	app.ConnectedAt, app.LastUsedAt = issued, now
	ctx, cancel := context.WithTimeout(ctx, appTouchTimeout)
	defer cancel()
	if err := store.TouchOAuthApp(ctx, app); err != nil {
		log.Printf("oauthas: record app use: %v", err)
	}
}

// appDisconnectedSince reads the fence from durable state, not from the cache.
// Token issuance calls it last: a disconnect may have committed after the code
// or refresh grant was read, and the token signed since would pass the fence.
func (s *Server) appDisconnectedSince(ctx context.Context, clientID, resource string, granted time.Time) (bool, error) {
	store, ok := s.appStore()
	if !ok || clientBoundResource(resource) {
		return false, nil
	}
	ctx, cancel := grantStoreContext(ctx)
	defer cancel()
	revoked, err := store.OAuthAppRevokedAt(ctx, oauthAppID(clientID, resource))
	if err != nil {
		return false, fmt.Errorf("read app disconnect: %w", err)
	}
	return !revoked.IsZero() && !granted.After(revoked), nil
}

// appFencedLocked reports an access token issued before its app was
// disconnected. Tokens carry whole seconds, so one from the same second is
// refused as well. It requires s.mu.
func (s *Server) appFencedLocked(clientID, resource string, expiresAtUnix int64) bool {
	if len(s.appFences) == 0 || clientBoundResource(resource) {
		return false
	}
	revoked, ok := s.appFences[oauthAppID(clientID, resource)]
	return ok && expiresAtUnix-int64(accessTTL/time.Second) <= revoked.Unix()
}

// readAppFences loads the fences that can still matter to an access token.
func (s *Server) readAppFences(ctx context.Context, store TokenGenerationStore) (map[string]time.Time, error) {
	apps, ok := store.(OAuthAppStore)
	if !ok {
		return nil, nil
	}
	fences, err := apps.OAuthAppRevocations(ctx, s.now().Add(-accessTTL-time.Hour))
	if err != nil {
		return nil, fmt.Errorf("read app disconnects: %w", err)
	}
	return fences, nil
}

// addAppFencesLocked merges, because a read that began before a local
// disconnect must not take that fence away. It requires s.mu for writing.
func (s *Server) addAppFencesLocked(fences map[string]time.Time) {
	if len(fences) == 0 && len(s.appFences) == 0 {
		return
	}
	if s.appFences == nil {
		s.appFences = map[string]time.Time{}
	}
	for id, at := range fences {
		if at.After(s.appFences[id]) {
			s.appFences[id] = at
		}
	}
	oldest := s.now().Add(-accessTTL - time.Hour)
	for id, at := range s.appFences {
		if at.Before(oldest) {
			delete(s.appFences, id)
		}
	}
}

// ConnectedApps lists the apps that can use a shared resource now, newest
// first. An app stays listed while any token it was given could still work.
func (s *Server) ConnectedApps(ctx context.Context) ([]ConnectedApp, error) {
	apps, err := s.connectedApps(ctx)
	if err != nil {
		return nil, err
	}
	list := make([]ConnectedApp, 0, len(apps))
	for _, app := range apps {
		list = append(list, app.view())
	}
	return list, nil
}

func (app DurableOAuthApp) view() ConnectedApp {
	view := ConnectedApp{
		ID: app.ID, Host: app.Host, ReturnsTo: app.ReturnsTo, ResourcePath: app.Resource,
		ConnectedBy: app.ConnectedBy, ConnectedAt: app.ConnectedAt.UTC(),
	}
	if app.LastUsedAt.After(app.RevokedAt) {
		used := app.LastUsedAt.UTC()
		view.LastUsedAt = &used
	}
	return view
}

func (s *Server) connectedApps(ctx context.Context) ([]DurableOAuthApp, error) {
	store, ok := s.appStore()
	if !ok {
		return nil, ErrAppsUnavailable
	}
	if err := s.syncTokenGeneration(ctx); err != nil {
		return nil, err
	}
	now := s.now()
	readCtx, cancel := grantStoreContext(ctx)
	defer cancel()
	rows, grants, err := store.ListOAuthApps(readCtx, now)
	if err != nil {
		return nil, fmt.Errorf("list connected apps: %w", err)
	}
	s.mu.RLock()
	generation := s.tokenGeneration
	s.mu.RUnlock()
	current := func(resource, epoch, grantGeneration string) bool {
		live, ok := s.resourceEpoch(resource)
		return ok && !clientBoundResource(resource) && grantGeneration == generation && resourceEpochMatches(epoch, live)
	}

	stored := make(map[string]DurableOAuthApp, len(rows))
	for _, row := range rows {
		stored[row.ID] = row
	}
	connected := map[string]DurableOAuthApp{}
	for _, row := range rows {
		lastSeen := row.ConnectedAt
		if row.LastUsedAt.After(lastSeen) {
			lastSeen = row.LastUsedAt
		}
		if current(row.Resource, row.ResourceEpoch, row.Generation) &&
			row.ConnectedAt.After(row.RevokedAt) && now.Before(lastSeen.Add(appAccessLifetime)) {
			connected[row.ID] = row
		}
	}
	for _, grant := range grants {
		if !current(grant.Resource, grant.ResourceEpoch, grant.Generation) {
			continue
		}
		issued := refreshGrantFromDurable(grant).issued
		id := oauthAppID(grant.ClientID, grant.Resource)
		row, known := stored[id]
		if known && !issued.After(row.RevokedAt) {
			continue
		}
		app, listed := connected[id]
		switch {
		case listed:
		case known && row.ConnectedAt.After(row.RevokedAt):
			app = row
		default:
			app = newOAuthApp(grant.ClientID, grant.Resource, grant.ResourceEpoch, grant.Generation)
			app.ConnectedAt, app.LastUsedAt, app.RevokedAt = issued, row.LastUsedAt, row.RevokedAt
		}
		// Nobody recorded this approval, so the oldest grant dates it best.
		if app.ConnectedBy == "" && issued.Before(app.ConnectedAt) {
			app.ConnectedAt = issued
		}
		connected[id] = app
	}

	apps := make([]DurableOAuthApp, 0, len(connected))
	for _, app := range connected {
		apps = append(apps, app)
	}
	sort.Slice(apps, func(i, j int) bool {
		if !apps[i].ConnectedAt.Equal(apps[j].ConnectedAt) {
			return apps[i].ConnectedAt.After(apps[j].ConnectedAt)
		}
		return apps[i].ID < apps[j].ID
	})
	return apps, nil
}

// DisconnectApp ends one app's access to one shared resource: its codes and
// refresh grants are deleted, and its access tokens stop here at once and on
// other Engine instances within tokenGenerationCacheTTL. Every other app stays
// connected, and this one can be approved again.
func (s *Server) DisconnectApp(ctx context.Context, id string) (ConnectedApp, error) {
	apps, err := s.connectedApps(ctx)
	if err != nil {
		return ConnectedApp{}, err
	}
	store, ok := s.appStore()
	if !ok {
		return ConnectedApp{}, ErrAppsUnavailable
	}
	for _, app := range apps {
		if app.ID != id {
			continue
		}
		view := app.view()
		// Twice on purpose. Once the first fence is committed, no token exchange
		// that began earlier can finish (appDisconnectedSince). The second moves
		// the fence past any token signed just before that commit, and deletes a
		// refresh grant stored meanwhile.
		for range 2 {
			app.RevokedAt = s.now()
			writeCtx, cancel := grantStoreContext(ctx)
			err := store.RevokeOAuthApp(writeCtx, app)
			cancel()
			if err != nil {
				return ConnectedApp{}, fmt.Errorf("disconnect app: %w", err)
			}
		}
		s.mu.Lock()
		s.addAppFencesLocked(map[string]time.Time{id: app.RevokedAt})
		for token, grant := range s.refresh {
			if grant.clientID == app.ClientID && grant.resource == app.Resource {
				delete(s.refresh, token)
			}
		}
		for code, grant := range s.codes {
			if grant.clientID == app.ClientID && grant.resource == app.Resource {
				delete(s.codes, code)
			}
		}
		s.mu.Unlock()
		return view, nil
	}
	return ConnectedApp{}, ErrAppNotFound
}

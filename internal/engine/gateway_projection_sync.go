package engine

// Cross-instance endpoint projection. Each Engine instance projects durable
// state (accounts, connectors, endpoint bundles, connection folders, MCP
// clients and their grants) into in-memory MCP servers. A mutation applies
// to the projection of the instance that served it at once; every other
// instance learns of it through a durable projection version that PgStore
// advances, at commit, whenever one of those tables changes (see
// projectionVersionSchema). Token refreshes do not advance it.
//
// An instance compares the version at most once per projectionCheckInterval
// on the request path, before routing and token validation, so a connector,
// MCP client or account created through another instance is served at once
// rather than after the next watch tick; the watch loop does the same in the
// background so connected listeners get tools/list_changed. A changed version
// rebuilds the endpoint projection synchronously (database reads only) and
// then re-lists changed accounts in the background.

import (
	"context"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// projectionVersionStore is the optional store facet that exposes the
// durable projection version. FileStore is single-instance and has none.
type projectionVersionStore interface {
	ProjectionVersion(ctx context.Context) (int64, error)
}

const (
	// projectionCheckInterval bounds how stale another instance's change can
	// be on a busy instance: one cheap primary-key read per interval.
	projectionCheckInterval = time.Second
	// projectionVersionReadTimeout keeps a slow database from holding the
	// request path; a failed check serves the current projection.
	projectionVersionReadTimeout = 2 * time.Second
	// projectionPollInterval is the watch loop's background cadence.
	projectionPollInterval = 5 * time.Second
)

type projectionSyncState struct {
	// mu is held across a due check and its synchronous rebuild, so requests
	// that arrive meanwhile wait for the rebuilt projection instead of
	// racing it.
	mu        sync.Mutex
	checkedAt atomic.Int64 // unix nanos of the last version read
	applied   atomic.Int64 // last version whose endpoint projection was rebuilt
	// relisting is set while a background account re-list runs; rerun asks
	// it for one more pass because a newer version arrived meanwhile.
	relisting atomic.Bool
	rerun     atomic.Bool
}

// SyncProjection brings this instance's projection up to the durable
// version if it is due for a check. It is cheap when nothing changed and
// safe to call from every request.
func (g *Gateway) SyncProjection(ctx context.Context) {
	versions, ok := g.store.(projectionVersionStore)
	if !ok {
		return
	}
	state := &g.coord.projection
	if time.Since(time.Unix(0, state.checkedAt.Load())) < projectionCheckInterval {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if time.Since(time.Unix(0, state.checkedAt.Load())) < projectionCheckInterval {
		return // another request just checked (and rebuilt, if needed)
	}
	readCtx, cancel := context.WithTimeout(ctx, projectionVersionReadTimeout)
	version, err := versions.ProjectionVersion(readCtx)
	cancel()
	state.checkedAt.Store(time.Now().UnixNano())
	if err != nil {
		log.Printf("engine: read projection version: %v", err)
		return
	}
	if version == state.applied.Load() {
		return
	}
	// The version is read before the state it describes, so a change that
	// commits between the two is either included now or re-detected next
	// check: never silently skipped.
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), projectionTimeout)
	err = g.refreshProjectionFromStore(pctx)
	cancel()
	if err != nil {
		return // applied stays behind, so the next check retries
	}
	state.applied.Store(version)
	g.relistChangedAccounts(ctx)
}

// refreshProjectionFromStore rebuilds every endpoint from durable state and
// drops accounts deleted elsewhere — including the last one, which
// RefreshConnectors deliberately does not prune on an empty listing.
func (g *Gateway) refreshProjectionFromStore(ctx context.Context) error {
	if lister, ok := g.store.(accountLister); ok {
		accounts, err := lister.ListAccounts(ctx)
		if err != nil {
			log.Printf("engine: projection sync: list accounts: %v", err)
			return err
		}
		if len(accounts) == 0 {
			g.pruneOrphanedAccounts(map[string]bool{})
		}
	}
	return g.RefreshConnectors(ctx)
}

// relistChangedAccounts re-aggregates, in the background, every account
// whose live projection no longer matches its durable row (new, recreated,
// re-pointed, or with an edited tool policy). Until it lands, a changed
// account's old tools fail closed at dispatch (accountSnapshotLive). A
// listing that fails is retried on the connection-write schedule
// (aggregationRetryDelays, about a minute), then by the watch tick.
func (g *Gateway) relistChangedAccounts(ctx context.Context) {
	state := &g.coord.projection
	state.rerun.Store(true)
	if !state.relisting.CompareAndSwap(false, true) {
		return // the running pass takes another turn for this version
	}
	go func() {
		for {
			for state.rerun.Swap(false) {
				g.relistChangedAccountsNow(context.WithoutCancel(ctx))
			}
			state.relisting.Store(false)
			// A request may have set rerun between the last Swap and the
			// Store above without starting a pass; take it over if so.
			if !state.rerun.Load() || !state.relisting.CompareAndSwap(false, true) {
				return
			}
		}
	}()
}

// WithFreshProjection wraps the Engine's HTTP surface so each request is
// routed and authorized against a projection no older than
// projectionCheckInterval. Liveness stays database-free.
func (g *Gateway) WithFreshProjection(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			g.SyncProjection(r.Context())
		}
		next.ServeHTTP(w, r)
	})
}

// PrimeProjectionVersion records the durable version before the startup
// aggregation, so the first request does not rebuild a projection that boot
// has just built. Reading it first keeps the ordering rule: a change that
// commits during boot is re-detected, never skipped.
func (g *Gateway) PrimeProjectionVersion(ctx context.Context) {
	versions, ok := g.store.(projectionVersionStore)
	if !ok {
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, projectionVersionReadTimeout)
	defer cancel()
	if version, err := versions.ProjectionVersion(readCtx); err == nil {
		g.coord.projection.applied.Store(version)
	}
}

func (g *Gateway) relistChangedAccountsNow(ctx context.Context) {
	accounts, err := g.listAccounts(ctx)
	if err != nil {
		log.Printf("engine: projection sync: list accounts: %v", err)
		return
	}
	for _, a := range accounts {
		if g.accountProjected(a) || accountNeverAuthorized(a) {
			continue
		}
		actx, cancel := context.WithTimeout(ctx, aggregateAccountTimeout)
		g.replaceAccountListingSoon(actx, a.Name)
		cancel()
	}
}

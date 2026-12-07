package engine

// Multi-instance coordination. Every piece of Engine state that more than one
// process must agree on lives in the store; this file holds the small
// primitives the Gateway uses to coordinate through it:
//
//   - credential leases, so two instances never spend the same rotating
//     refresh token (Gateway.refreshAccount and its two sibling writers);
//   - the watch lease, so refresh-ahead, health alerts and audit purge run
//     on one instance at a time;
//   - window claims, so periodic reconcilers run at most once per window.
//
// FileStore has none of these facets. It is a single-process store, and the
// Engine refuses a second process on the same file (see LockFileStore), so
// the in-process mutexes alone are sufficient there.
//
// The inventory of process-local state, and which of it is a cache, lives in
// docs/PLATFORM_ARCHITECTURE.md ("Running more than one Engine instance").

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// EngineLeaseStore is the optional store facet for named, expiring leases
// held on the database clock. A lease is a row, not a held connection, so it
// costs nothing while a provider call is in flight on the Engine's two-
// connection pool.
type EngineLeaseStore interface {
	// AcquireEngineLease takes or renews name for holder until now+ttl. It
	// succeeds when the lease is free, expired, or already held by holder.
	AcquireEngineLease(ctx context.Context, name, holder string, ttl time.Duration) (bool, error)
	// ReleaseEngineLease frees name only if holder still holds it.
	ReleaseEngineLease(ctx context.Context, name, holder string) error
}

const (
	// credentialLeaseTTL outlives one provider refresh plus its persistence
	// (refreshAccountTimeout), so a live holder never loses the lease
	// mid-refresh. A crashed holder blocks the account for at most this long.
	credentialLeaseTTL = refreshAccountTimeout + 30*time.Second
	// credentialLeaseWait bounds how long a writer waits for another
	// instance's refresh of the same credential. It is longer than one
	// holder's maximum refresh, so an orderly holder always finishes first.
	credentialLeaseWait = refreshAccountTimeout + 10*time.Second
	// credentialLeasePoll is the retry cadence while another instance holds
	// the lease. Contention is rare (it needs two instances refreshing the
	// same account at once), so a short fixed poll is enough.
	credentialLeasePoll = 150 * time.Millisecond
	// leaseReleaseTimeout bounds the detached release write.
	leaseReleaseTimeout = 5 * time.Second

	watchLeaseName = "engine:watch"
)

// ErrCredentialLeaseBusy reports that another Engine instance kept a
// credential's refresh lease for longer than credentialLeaseWait.
var ErrCredentialLeaseBusy = errors.New("another Engine instance is refreshing this credential")

// instanceCoordination is the Gateway's zero-value-ready coordination state.
type instanceCoordination struct {
	idOnce sync.Once
	id     string

	// watchMu guards watchLeader: whether this process held the watch lease
	// at its last tick. A tick that newly acquires it reloads alert state,
	// because another instance may have changed it meanwhile.
	watchMu     sync.Mutex
	watchLeader bool
	watchCtx    context.Context // cancelled when leadership is lost
	watchCancel context.CancelFunc
	// leaderGained wakes the watch loop when this instance becomes leader;
	// tickMissed makes it run the tick it skipped as a follower, so a new
	// process taking over after a crash does not wait a whole interval.
	leaderGained chan struct{}
	gainedOnce   sync.Once
	tickMissed   atomic.Bool
	// Test overrides; zero values use the production constants.
	watchName          string
	watchTTLOverride   time.Duration
	watchRenewOverride time.Duration

	projection projectionSyncState
}

// instanceID is this process's random identity, used as a lease holder
// prefix. It is never persisted beyond lease rows.
func (c *instanceCoordination) instanceID() string {
	c.idOnce.Do(func() { c.id = newApprovalID() })
	return c.id
}

func (g *Gateway) leaseStore() (EngineLeaseStore, bool) {
	ls, ok := g.store.(EngineLeaseStore)
	return ls, ok
}

// credentialLeaseName hashes the refresh lock key: a member credential key
// carries the member's subject, which lease rows must not store in clear.
func credentialLeaseName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "credential:" + hex.EncodeToString(sum[:16])
}

// credentialLock is a held credential lock. confirm re-asserts the
// cross-instance lease immediately before a refresh token is spent, so a
// holder stalled past the lease TTL (a slow pool, a paused instance) aborts
// instead of racing the instance that took the lease over.
type credentialLock struct {
	unlock  func()
	confirm func(context.Context) error
}

// lockCredential serializes every writer of one credential (refresh,
// reauthorization, a member's own connect): first within this process, then
// across instances through a store lease. It never returns without holding
// both, so a rotating refresh token is spent by exactly one writer at a time.
func (g *Gateway) lockCredential(ctx context.Context, key string) (credentialLock, error) {
	mu := g.refreshLock(key)
	mu.Lock()
	leases, shared := g.leaseStore()
	if !shared {
		return credentialLock{unlock: mu.Unlock, confirm: func(context.Context) error { return nil }}, nil
	}
	name := credentialLeaseName(key)
	// Per acquisition, not per process: a holder string must never let a
	// second local writer re-enter a lease it does not own.
	holder := g.coord.instanceID() + ":" + newApprovalID()
	waitCtx, cancel := context.WithTimeout(ctx, credentialLeaseWait)
	defer cancel()
	for {
		ok, err := leases.AcquireEngineLease(waitCtx, name, holder, credentialLeaseTTL)
		if err == nil && ok {
			break
		}
		if err != nil && waitCtx.Err() == nil {
			// A failed lease write is no permission to refresh: the store that
			// would persist the new token is the same one that just failed.
			mu.Unlock()
			return credentialLock{}, fmt.Errorf("acquire credential lease: %w", err)
		}
		select {
		case <-waitCtx.Done():
			mu.Unlock()
			if ctx.Err() != nil {
				return credentialLock{}, ctx.Err()
			}
			return credentialLock{}, ErrCredentialLeaseBusy
		case <-time.After(credentialLeasePoll):
		}
	}
	unlock := func() {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseReleaseTimeout)
		defer cancel()
		if err := leases.ReleaseEngineLease(releaseCtx, name, holder); err != nil {
			// The lease expires on its own; until then the next writer waits.
			log.Printf("engine: release credential lease: %v", err)
		}
		mu.Unlock()
	}
	confirm := func(ctx context.Context) error {
		// Renewing succeeds only while this holder still owns the lease, and
		// restarts its TTL for the provider round trip that follows.
		ok, err := leases.AcquireEngineLease(ctx, name, holder, credentialLeaseTTL)
		if err != nil {
			return fmt.Errorf("renew credential lease: %w", err)
		}
		if !ok {
			return ErrCredentialLeaseBusy
		}
		return nil
	}
	return credentialLock{unlock: unlock, confirm: confirm}, nil
}

// The watch lease is short and heartbeat-renewed, independently of the
// watch interval: a leader that dies without SIGTERM (a crash, an OOM kill)
// is replaced within watchLeaseTTL, and a leader that cannot renew stops its
// watch work at once.
const (
	watchLeaseTTL   = 90 * time.Second
	watchLeaseRenew = 30 * time.Second
)

func (c *instanceCoordination) watchTTL() time.Duration {
	if c.watchTTLOverride > 0 {
		return c.watchTTLOverride
	}
	return watchLeaseTTL
}

func (c *instanceCoordination) watchRenewEvery() time.Duration {
	if c.watchRenewOverride > 0 {
		return c.watchRenewOverride
	}
	return watchLeaseRenew
}

// leaderGainedChan is created lazily; callers hold watchMu or only receive.
func (c *instanceCoordination) leaderGainedChan() chan struct{} {
	c.gainedOnce.Do(func() { c.leaderGained = make(chan struct{}, 1) })
	return c.leaderGained
}

// watchLease is the watch lease's name; tests use their own.
func (c *instanceCoordination) watchLease() string {
	if c.watchName != "" {
		return c.watchName
	}
	return watchLeaseName
}

// holdWatchLease takes or renews the watch lease and reports whether this
// instance is the watch leader. Stores without leases are single-instance:
// always true. Becoming leader drops the cached alert state, so evalAlerts
// reloads what the previous leader persisted instead of re-announcing or
// missing a transition. Losing the lease (a failed or refused renewal)
// cancels the leader context, which stops any watch work in flight.
func (g *Gateway) holdWatchLease(ctx context.Context) bool {
	leases, shared := g.leaseStore()
	if !shared {
		return true
	}
	ok, err := leases.AcquireEngineLease(ctx, g.coord.watchLease(), g.coord.instanceID(), g.coord.watchTTL())
	if err != nil {
		log.Printf("engine: watch lease: %v", err)
		ok = false
	}
	g.coord.watchMu.Lock()
	wasLeader := g.coord.watchLeader
	g.coord.watchLeader = ok
	switch {
	case ok && !wasLeader:
		g.coord.watchCtx, g.coord.watchCancel = context.WithCancel(context.Background())
		select {
		case g.coord.leaderGainedChan() <- struct{}{}:
		default:
		}
	case !ok && wasLeader:
		g.coord.watchCancel()
		log.Printf("engine: watch lease lost; stopping watch work on this instance")
	}
	g.coord.watchMu.Unlock()
	if ok && !wasLeader {
		g.alertMu.Lock()
		g.alertState, g.failStreak = nil, nil
		g.alertMu.Unlock()
	}
	return ok
}

// watchLeaderContext derives a context from ctx that is cancelled when this
// instance stops being the watch leader. ok is false when it is not leader.
func (g *Gateway) watchLeaderContext(ctx context.Context) (context.Context, context.CancelFunc, bool) {
	if _, shared := g.leaseStore(); !shared {
		ctx, cancel := context.WithCancel(ctx)
		return ctx, cancel, true
	}
	g.coord.watchMu.Lock()
	leader, leaderCtx := g.coord.watchLeader, g.coord.watchCtx
	g.coord.watchMu.Unlock()
	if !leader || leaderCtx == nil {
		return ctx, func() {}, false
	}
	merged, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(leaderCtx, cancel)
	return merged, func() { stop(); cancel() }, true
}

// renewWatchLease heartbeats the watch lease until ctx ends, then releases
// it. It runs beside the watch loop so a long tick cannot let it lapse.
func (g *Gateway) renewWatchLease(ctx context.Context) {
	if _, shared := g.leaseStore(); !shared {
		return
	}
	defer g.releaseWatchLease()
	ticker := time.NewTicker(g.coord.watchRenewEvery())
	defer ticker.Stop()
	for {
		g.holdWatchLease(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// releaseWatchLease hands the watch over at shutdown so the next instance
// takes over at once instead of after watchLeaseTTL.
func (g *Gateway) releaseWatchLease() {
	leases, shared := g.leaseStore()
	if !shared {
		return
	}
	g.coord.watchMu.Lock()
	leader := g.coord.watchLeader
	g.coord.watchLeader = false
	if leader && g.coord.watchCancel != nil {
		g.coord.watchCancel()
	}
	g.coord.watchMu.Unlock()
	if !leader {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), leaseReleaseTimeout)
	defer cancel()
	if err := leases.ReleaseEngineLease(ctx, g.coord.watchLease(), g.coord.instanceID()); err != nil {
		log.Printf("engine: release watch lease: %v", err)
	}
}

// claimLeaseWindow lets a periodic reconciler run at most once per window
// across instances: the claim is never released, it simply expires. Stores
// without leases are single-instance and always claim.
func claimLeaseWindow(ctx context.Context, store any, name string, window time.Duration) bool {
	leases, ok := store.(EngineLeaseStore)
	if !ok {
		return true
	}
	claimed, err := leases.AcquireEngineLease(ctx, name, newApprovalID(), window)
	if err != nil {
		log.Printf("engine: claim %s: %v", name, err)
		return false
	}
	return claimed
}

// MultiInstanceBlockers lists the reasons this Engine must stay at one
// application instance, or nil when more than one is safe. It is the
// store-aware successor to a constant list of process-local state: PgStore
// shares everything that must be shared, FileStore shares nothing.
//
// generatedSecret is true when ENGINE_SECRET was generated for this process
// (development mode): sealed consent requests, access tokens and stateless
// client registrations from one instance would not verify on another.
func MultiInstanceBlockers(store AccountStore, generatedSecret bool) []string {
	var blockers []string
	if _, ok := store.(EngineLeaseStore); !ok {
		blockers = append(blockers, "file_store")
	} else if _, ok := store.(projectionVersionStore); !ok {
		blockers = append(blockers, "endpoint_projection")
	}
	if _, ok := store.(PendingConnectStore); !ok && blockers == nil {
		blockers = append(blockers, "upstream_oauth_connect")
	}
	if generatedSecret {
		blockers = append(blockers, "generated_engine_secret")
	}
	return blockers
}

// ErrFileStoreInUse reports a second Engine process on one FileStore file.
// FileStore is single-instance; run more than one Engine only on PgStore.
var ErrFileStoreInUse = errors.New("file store is single-instance")

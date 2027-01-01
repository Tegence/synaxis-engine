package engine

// One-time retry approvals ("Approve next try").
//
// A gated call waits only APPROVAL_TIMEOUT_SECONDS, and many MCP clients give
// up sooner. When nobody decided in time, a person can still approve that
// exact call afterwards: the next identical call is then dispatched without
// parking, once. The Engine never replays the stored call itself; the agent
// has to send it again.
//
// "Identical" is everything the reviewer could have relied on: the delivery
// surface with its kind and generation, the account with its incarnation,
// revision and namespace, the caller, the tool, and every argument. Anything
// else parks as usual. Unlike a standing allowance (allowances.go) this is a
// decision about one reviewed call, so it also applies where a workspace
// policy or an egress hold asks, exactly as approving the parked call does.
//
// The state lives on the call's own approval row, so it ages out with it, and
// an Engine that predates the columns simply keeps parking.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync/atomic"
	"time"
)

const (
	// approvalRetryWindow bounds both how long after it was parked a call can
	// be approved, and how long that approval then waits for the retry.
	approvalRetryWindow = 24 * time.Hour

	ApprovalRetryAvailable = "available" // nobody decided; the next try can be approved
	ApprovalRetryApproved  = "approved"  // waiting for the agent to send it again
	ApprovalRetryUsed      = "used"      // the identical call was sent

	auditDecisionRetryApproved  = "retry_approved"
	auditDecisionRetryWithdrawn = "retry_withdrawn"
)

var (
	ErrRetryNotEligible = errors.New("the next try of this call cannot be approved")
	ErrRetryTooLate     = errors.New("this call is too old to approve; ask the agent to send it again")
	ErrRetryArguments   = errors.New("review the arguments of this call before approving it")
	ErrRetryStale       = errors.New("the connection or endpoint for this call has changed")
	ErrRetryToolChanged = errors.New("this tool changed at the provider; review the tool change before approving")
	ErrRetryWaiting     = errors.New("the same call is waiting for a decision now; decide that one")
	ErrRetryHandled     = errors.New("the same call has already been decided")
	ErrRetryUsed        = errors.New("the agent already used this approval")

	errRetriesUnsupported = errors.New("one-time retry approvals are not supported by this store")
)

// ApprovalRetry is the console's view of a call's one-time retry approval.
type ApprovalRetry struct {
	State      string     `json:"state"`
	ApprovedAt *time.Time `json:"approvedAt,omitempty"`
	ApprovedBy string     `json:"approvedBy,omitempty"`
	// ExpiresAt is when the offer (available) or the approval lapses.
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	UsedAt       *time.Time `json:"usedAt,omitempty"`
	PausedReason string     `json:"pausedReason,omitempty"`
}

// approvalRetryGrant is the durable part, stored on the approval row.
type approvalRetryGrant struct {
	ApprovedAt *time.Time
	ApprovedBy string
	ExpiresAt  *time.Time
	UsedAt     *time.Time
}

func (r approvalRetryGrant) active(now time.Time) bool {
	return r.ApprovedAt != nil && r.UsedAt == nil && r.ExpiresAt != nil && r.ExpiresAt.After(now)
}

// ApprovalRetryStore is the store facet; FileStore and PgStore implement it.
type ApprovalRetryStore interface {
	// ApproveRetry approves the next call identical to the undecided row id.
	// changed is false when that row was already approved. Two rows of the same
	// call never hold an approval at once (ErrRetryHandled).
	ApproveRetry(ctx context.Context, id, actor string, now time.Time) (p PendingCall, changed bool, err error)
	// WithdrawRetry takes back an unused approval.
	WithdrawRetry(ctx context.Context, id string, now time.Time) (p PendingCall, changed bool, err error)
	// SettleRetry atomically ends the active approval for a call identical to
	// p: used by the call it lets through, or withdrawn because a person has
	// just decided that same call directly. found=false means p must park. An
	// approval that is no longer usable (retryUsable) is withdrawn, not used.
	SettleRetry(ctx context.Context, p PendingCall, used bool, now time.Time) (approval PendingCall, found bool, err error)
	// WithdrawCallerRetries atomically takes back every unused approval for
	// one caller's calls, however many there are.
	WithdrawCallerRetries(ctx context.Context, callerSubject string, now time.Time) (int, error)
}

func (g *Gateway) retryStore() (ApprovalRetryStore, bool) {
	s, ok := g.store.(ApprovalRetryStore)
	return s, ok
}

// approvalArgsDigest names a caller's exact arguments, so the console never
// shows the same request from two people as one. encoding/json sorts object
// keys, so key order does not matter; no arguments equals {}.
func approvalArgsDigest(caller string, args map[string]any) (string, bool) {
	if args == nil {
		args = map[string]any{}
	}
	b, err := json.Marshal([]any{caller, args})
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(append([]byte("synaxis.approval.args\x00"), b...))
	return hex.EncodeToString(sum[:]), true
}

type retryIdentity struct {
	gate     allowanceKey
	revision int64
	digest   string // the caller and every argument
}

func (p PendingCall) retryGate() allowanceKey {
	return allowanceKey{p.Connector, p.EndpointKind, p.EndpointGeneration, p.Account, p.AccountIncarnationID, p.ConnectionNamespaceID, p.Tool}
}

// retryIdentity is false for a call that can never have a retry approval: a
// private browser action, or a row without a complete binding.
func (p PendingCall) retryIdentity() (retryIdentity, bool) {
	gate := p.retryGate()
	if p.PrivateOwnerSubject != "" || p.AccountRevision < 1 || p.ConnectionNamespaceID == "" || !gate.complete() {
		return retryIdentity{}, false
	}
	digest, ok := approvalArgsDigest(p.CallerSubject, p.Args)
	return retryIdentity{gate: gate, revision: p.AccountRevision, digest: digest}, ok
}

func sameRetryCall(a, b PendingCall) bool {
	if a.retryGate() != b.retryGate() || a.AccountRevision != b.AccountRevision || a.CallerSubject != b.CallerSubject {
		return false // cheap checks first; digests cost a marshal each
	}
	x, okX := a.retryIdentity()
	y, okY := b.retryIdentity()
	return okX && okY && x == y
}

// undecided reports a call that ended only because nobody answered in time. A
// cancelled one counts when its own request ended, not when it was withdrawn
// or its connection or session went away.
func (p PendingCall) undecided() bool {
	return p.Status == ApprovalExpired || p.Status == ApprovalCancelled && p.RequestEnded
}

// retryUsable reports whether p's active approval may still let a call
// through: not on a row that was never eligible, nor once a person has
// decided the same call after giving the approval. An Engine that predates
// retries decides without ending them.
func (p PendingCall) retryUsable(calls []PendingCall) bool {
	return p.undecided() && !slices.ContainsFunc(calls, p.retrySupersededBy)
}

func (p PendingCall) retrySupersededBy(other PendingCall) bool {
	if other.Status != ApprovalApproved && other.Status != ApprovalDenied ||
		other.DecidedAt == nil || p.Retry.ApprovedAt == nil || other.DecidedAt.Before(*p.Retry.ApprovedAt) {
		return false
	}
	if other.EndpointKind == "" && other.EndpointGeneration == "" {
		// Such an Engine does not record the endpoint either.
		other.EndpointKind, other.EndpointGeneration = p.EndpointKind, p.EndpointGeneration
	}
	return sameRetryCall(p, other)
}

func (p PendingCall) retryOfferOpen(now time.Time) bool {
	return p.undecided() && p.TS.Add(approvalRetryWindow).After(now)
}

// checkRetryApproval is the row-level rule both stores apply inside their
// write. others are the rows that hold an active approval.
func checkRetryApproval(p PendingCall, others []PendingCall, now time.Time) error {
	if _, ok := p.retryIdentity(); !ok || !p.undecided() {
		return ErrRetryNotEligible
	}
	if p.Retry.UsedAt != nil {
		return ErrRetryUsed
	}
	if !p.retryOfferOpen(now) {
		return ErrRetryTooLate
	}
	for _, other := range others {
		if other.ID != p.ID && sameRetryCall(other, p) {
			return ErrRetryHandled
		}
	}
	return nil
}

// retryEndpointLive delegates every valid endpoint kind to
// validateAndRefreshApprovedScope so active shared ConnectionGrants are
// enforced identically for retry approvals and dispatch.
func (g *Gateway) retryEndpointLive(ctx context.Context, p PendingCall) bool {
	switch p.EndpointKind {
	case endpointKindConnector, endpointKindNamespace, endpointKindClient:
		return g.validateAndRefreshApprovedScope(withAuditScope(ctx, &auditScope{
			connector: p.Connector, kind: p.EndpointKind, generation: p.EndpointGeneration,
		}), p)
	default:
		return false
	}
}

// retryConflict reports whether the same call has been dealt with since p was
// parked: it waits now, a person decided it, or its retry already went out.
// same holds the rows of that call.
func retryConflict(p PendingCall, same []PendingCall, now time.Time) error {
	for _, other := range same {
		if other.ID == p.ID {
			continue
		}
		switch {
		case other.Status == ApprovalPending && !approvalIsDue(other, now):
			return ErrRetryWaiting
		case (other.Status == ApprovalApproved || other.Status == ApprovalDenied) && other.TS.After(p.TS),
			other.Retry.UsedAt != nil && other.Retry.UsedAt.After(p.TS),
			other.Retry.active(now):
			return ErrRetryHandled
		}
	}
	return nil
}

// sameCalls groups rows by the exact call they are, hashing each row's
// arguments once.
func sameCalls(calls []PendingCall) (byCall map[retryIdentity][]PendingCall, identities map[string]retryIdentity) {
	byCall, identities = map[retryIdentity][]PendingCall{}, map[string]retryIdentity{}
	for _, p := range calls {
		if identity, ok := p.retryIdentity(); ok {
			byCall[identity] = append(byCall[identity], p)
			identities[p.ID] = identity
		}
	}
	return byCall, identities
}

// ApproveRetry lets the next call identical to p through once. digest is the
// arguments digest the console showed with them, so nobody approves arguments
// they were not shown. The caller has checked the actor's authority over p.
func (g *Gateway) ApproveRetry(ctx context.Context, p PendingCall, digest, actor, actorSubject string) (PendingCall, error) {
	approved, _, err := g.ApproveRetryWithStatus(ctx, p, digest, actor, actorSubject)
	return approved, err
}

// ApproveRetryWithStatus is ApproveRetry and also reports changed=true when
// this call granted a new retry approval rather than returning an existing one.
func (g *Gateway) ApproveRetryWithStatus(ctx context.Context, p PendingCall, digest, actor, actorSubject string) (PendingCall, bool, error) {
	store, ok := g.retryStore()
	lifecycle, durable := g.approvalLifecycle()
	if !ok || !durable {
		return PendingCall{}, false, errRetriesUnsupported
	}
	if p.Status == ApprovalPending && approvalIsDue(p, time.Now()) {
		// Its waiter is about to close it; the reviewer already sees it timed out.
		expired, err := g.expireDueCall(ctx, lifecycle, p)
		if err != nil {
			return PendingCall{}, false, err
		}
		p = expired
	}
	identity, ok := p.retryIdentity()
	if !ok || !p.undecided() {
		return PendingCall{}, false, ErrRetryNotEligible
	}
	if subtle.ConstantTimeCompare([]byte(identity.digest), []byte(digest)) != 1 {
		return PendingCall{}, false, ErrRetryArguments
	}
	if !g.pendingCallBindingLive(ctx, p) || !g.retryEndpointLive(ctx, p) {
		return PendingCall{}, false, ErrRetryStale
	}
	account, found := g.store.Account(p.Account)
	if !found {
		return PendingCall{}, false, ErrRetryStale
	}
	if g.toolHasUnreviewedChange(ctx, account, p.Tool) {
		return PendingCall{}, false, ErrRetryToolChanged
	}
	conflict := func() error {
		calls, err := lifecycle.PendingCalls(ctx)
		if err != nil {
			return err
		}
		byCall, _ := sameCalls(calls)
		return retryConflict(p, byCall[identity], time.Now())
	}
	if err := conflict(); err != nil {
		return PendingCall{}, false, err
	}
	approved, changed, err := store.ApproveRetry(ctx, p.ID, actor, time.Now().UTC())
	if err != nil {
		return PendingCall{}, false, err
	}
	if !changed {
		return approved, false, nil
	}
	// Someone may have decided the same call between the check and the write.
	if err := conflict(); err != nil {
		undoCtx, cancel := approvalWriteContext(ctx)
		defer cancel()
		if _, _, undoErr := store.WithdrawRetry(undoCtx, p.ID, time.Now().UTC()); undoErr != nil {
			log.Printf("engine: retry approval of call %s could not be withdrawn: %v", p.ID, undoErr)
		}
		return PendingCall{}, false, err
	}
	g.auditRetry(approved, actorSubject, auditDecisionRetryApproved)
	g.reportSettledCall(ctx, approved)()
	return approved, true, nil
}

// expireDueCall commits the timeout of a call whose deadline has passed, with
// the notification its waiter would have sent.
func (g *Gateway) expireDueCall(ctx context.Context, lifecycle ApprovalLifecycle, p PendingCall) (PendingCall, error) {
	writeCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	expired, err := lifecycle.ExpirePending(writeCtx, p.ID, time.Now())
	if errors.Is(err, ErrApprovalNotPending) {
		return PendingCall{}, ErrRetryNotEligible // decided or cancelled just now
	}
	if err != nil {
		return PendingCall{}, err
	}
	if g.approvalIsWorkspaceNotifiable(expired) {
		g.fireEvent(g.buildCallTimedOutEvent(expired, fmt.Sprintf(
			"⏳ Synaxis: approval timed out — %s: %s·%s.", expired.Connector, expired.Account, expired.Tool,
		)))
	}
	return expired, nil
}

// WithdrawRetry takes back an approval the agent has not used yet.
func (g *Gateway) WithdrawRetry(ctx context.Context, id, actorSubject string) (PendingCall, error) {
	p, _, err := g.WithdrawRetryWithStatus(ctx, id, actorSubject)
	return p, err
}

// WithdrawRetryWithStatus is WithdrawRetry and also reports changed=true when
// an active approval was withdrawn.
func (g *Gateway) WithdrawRetryWithStatus(ctx context.Context, id, actorSubject string) (PendingCall, bool, error) {
	store, ok := g.retryStore()
	if !ok {
		return PendingCall{}, false, errRetriesUnsupported
	}
	p, changed, err := store.WithdrawRetry(ctx, id, time.Now().UTC())
	if err != nil {
		return PendingCall{}, false, err
	}
	if changed {
		g.auditRetry(p, actorSubject, auditDecisionRetryWithdrawn)
	}
	return p, changed, nil
}

// settleRetry is SettleRetry on the call path. It fails closed: a ledger that
// cannot be read or written never lets a call through.
func (g *Gateway) settleRetry(ctx context.Context, p PendingCall, used bool) bool {
	store, ok := g.retryStore()
	if !ok {
		return false
	}
	if _, ok := p.retryIdentity(); !ok {
		return false
	}
	writeCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	_, found, err := store.SettleRetry(writeCtx, p, used, time.Now().UTC())
	if err != nil {
		log.Printf("engine: retry approval for a call on %s could not be settled: %v", p.Connector, err)
		return false
	}
	return found
}

// retryPass carries a used approval from the gate that spent it to another
// gate around the same dispatch, such as a tool policy inside an egress hold.
// It is only ever on the context handed inwards, names the exact call, and
// opens one gate, which hands on a new one.
type retryPass struct {
	call  retryIdentity
	spent atomic.Bool
}

type retryPassKey struct{}

func withRetryPass(ctx context.Context, p PendingCall) context.Context {
	identity, ok := p.retryIdentity()
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, retryPassKey{}, &retryPass{call: identity})
}

func takeRetryPass(ctx context.Context, p PendingCall) bool {
	pass, _ := ctx.Value(retryPassKey{}).(*retryPass)
	if pass == nil {
		return false
	}
	identity, ok := p.retryIdentity()
	return ok && identity == pass.call && pass.spent.CompareAndSwap(false, true)
}

type accountRetryWithdrawer interface {
	WithdrawAccountRetries(ctx context.Context, account string, tools []string, now time.Time) (int, error)
}

func (g *Gateway) withdrawAccountRetries(ctx context.Context, account string, tools []string) (int, error) {
	store, ok := g.store.(accountRetryWithdrawer)
	if !ok || account == "" {
		return 0, nil
	}
	return store.WithdrawAccountRetries(ctx, account, tools, time.Now().UTC())
}

type endpointRetryWithdrawer interface {
	WithdrawEndpointRetries(ctx context.Context, slug, account string, tools []string, now time.Time) (int, error)
}

func (g *Gateway) withdrawEndpointRetries(ctx context.Context, slug, account string, tools []string) (int, error) {
	store, ok := g.store.(endpointRetryWithdrawer)
	if !ok || slug == "" {
		return 0, nil
	}
	return store.WithdrawEndpointRetries(ctx, slug, account, tools, time.Now().UTC())
}

// withdrawCallerRetries is WithdrawCallerRetries where the store has it.
func (g *Gateway) withdrawCallerRetries(ctx context.Context, subject string) (int, error) {
	store, ok := g.retryStore()
	if !ok {
		return 0, nil
	}
	return store.WithdrawCallerRetries(ctx, subject, time.Now().UTC())
}

// approvalRetries returns the retry state of every call in calls that has one.
func (g *Gateway) approvalRetries(ctx context.Context, calls []PendingCall) map[string]*ApprovalRetry {
	out := map[string]*ApprovalRetry{}
	if _, ok := g.retryStore(); !ok {
		return out
	}
	now := time.Now()
	byCall, identities := sameCalls(calls)
	bindingLive := map[retryBinding]bool{}
	toolChangedCache := map[retryToolKey]bool{}
	for _, p := range calls {
		if p.Retry.UsedAt != nil {
			out[p.ID] = &ApprovalRetry{State: ApprovalRetryUsed, ApprovedAt: p.Retry.ApprovedAt, ApprovedBy: p.Retry.ApprovedBy, UsedAt: p.Retry.UsedAt}
			continue
		}
		approved := p.Retry.active(now)
		if approved && !p.retryUsable(calls) {
			continue
		}
		if !approved && !p.retryOfferOpen(now) {
			continue
		}
		identity, ok := identities[p.ID]
		if !ok {
			continue
		}
		binding := retryBinding{p.retryGate(), p.AccountRevision}
		live, known := bindingLive[binding]
		if !known {
			live = g.pendingCallBindingLive(ctx, p) && g.retryEndpointLive(ctx, p)
			bindingLive[binding] = live
		}
		if !live {
			continue // it could never match again
		}
		pausedReason := ""
		toolKey := retryToolKey{account: p.Account, incarnationID: p.AccountIncarnationID, tool: p.Tool}
		changed, checked := toolChangedCache[toolKey]
		if !checked {
			if account, found := g.store.Account(p.Account); found {
				changed = g.toolHasUnreviewedChange(ctx, account, p.Tool)
			}
			toolChangedCache[toolKey] = changed
		}
		if changed {
			pausedReason = "tool_changed"
		}
		if approved {
			out[p.ID] = &ApprovalRetry{
				State: ApprovalRetryApproved, ApprovedAt: p.Retry.ApprovedAt, ApprovedBy: p.Retry.ApprovedBy,
				ExpiresAt: p.Retry.ExpiresAt, PausedReason: pausedReason,
			}
			continue
		}
		if retryConflict(p, byCall[identity], now) != nil {
			continue
		}
		until := p.TS.Add(approvalRetryWindow)
		out[p.ID] = &ApprovalRetry{State: ApprovalRetryAvailable, ExpiresAt: &until, PausedReason: pausedReason}
	}
	return out
}

type retryBinding struct {
	gate     allowanceKey
	revision int64
}

type retryToolKey struct {
	account       string
	incarnationID string
	tool          string
}

// auditRetry records who approved or withdrew a retry in the call log. Like
// auditAllowance it has no payload and names no endpoint, because it is not a
// call a client made.
func (g *Gateway) auditRetry(p PendingCall, actorSubject, decision string) {
	if g.audit == nil {
		return
	}
	account, _ := g.store.Account(p.Account)
	g.audit.LogCall(CallRecord{
		CallerSubject: actorSubject, AccountIncarnationID: p.AccountIncarnationID, AccountOwnerSubject: account.OwnerSubject,
		Account: p.Account, Tool: p.Tool, OK: true, Connector: p.Connector, Decision: decision,
	})
}

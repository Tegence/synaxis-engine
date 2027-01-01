package engine

// Approval flow: a require_approval tool call PARKS — the connector handler
// records a PendingCall, fires the alert webhook, and waits for a durable human
// decision. The original MCP request remains the only thing that may dispatch
// upstream. We never replay a stored tool call after a restart: generic MCP
// arguments are not a safe durable command format.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

const (
	defaultApprovalTimeout       = 180 * time.Second
	approvalDecisionPollInterval = 250 * time.Millisecond
	approvalWriteTimeout         = 5 * time.Second
	// A parked call's waiter heartbeats its durable row; boot recovery on
	// another process cancels only rows that missed a few beats.
	approvalHeartbeatInterval = 10 * time.Second
	approvalOwnerStaleAfter   = 3 * approvalHeartbeatInterval
)

// approvalLog returns the store's ApprovalLog facet, if it has one (same
// pattern as the AuditSink / ConnectorStore type-asserts).
func (g *Gateway) approvalLog() (ApprovalLog, bool) {
	al, ok := g.store.(ApprovalLog)
	return al, ok
}

// approvalLifecycle is required for a gated call. The older ApprovalLog
// surface is intentionally insufficient: an Engine must not release a parked
// call until its decision has survived a conditional durable write.
func (g *Gateway) approvalLifecycle() (ApprovalLifecycle, bool) {
	al, ok := g.store.(ApprovalLifecycle)
	return al, ok
}

// SetApprovalTimeout overrides how long an approval-gated call waits for a
// decision (wired from APPROVAL_TIMEOUT_SECONDS; default 180s).
func (g *Gateway) SetApprovalTimeout(d time.Duration) { g.approvalTimeout = d }

// SetConsoleURL sets the console link included in approval webhook messages.
func (g *Gateway) SetConsoleURL(u string) { g.consoleURL = u }

func (g *Gateway) approvalWait() time.Duration {
	if g.approvalTimeout > 0 {
		return g.approvalTimeout
	}
	return defaultApprovalTimeout
}

// PendingApprovals lists recorded approval calls for the console (newest
// first). nil when the store has no approval support — mirrors RecentCalls.
func (g *Gateway) PendingApprovals(ctx context.Context) ([]PendingCall, error) {
	al, ok := g.approvalLog()
	if !ok {
		return nil, nil
	}
	return al.PendingCalls(ctx)
}

// ApprovalByID looks up one approval record by its durable id, for the
// unauthenticated one-time decide link (see console_decide.go / MOBI-15).
// Returns found=false when the store has no lifecycle facet at all, same
// fail-closed posture as approvalHandler.
func (g *Gateway) ApprovalByID(ctx context.Context, id string) (PendingCall, bool, error) {
	al, ok := g.approvalLifecycle()
	if !ok {
		return PendingCall{}, false, nil
	}
	return al.ApprovalCall(ctx, id)
}

// registerWait creates the decision channel for id. Called BEFORE the pending
// row and webhook exist, so a fast console decision can never miss the waiter.
func (g *Gateway) registerWait(id string) chan string {
	g.approveMu.Lock()
	defer g.approveMu.Unlock()
	if g.approveCh == nil {
		g.approveCh = map[string]chan string{}
	}
	ch := make(chan string, 1) // buffered: a persisted decision never blocks
	g.approveCh[id] = ch
	return ch
}

// waitFor returns the existing waiter, registering one for direct callers.
func (g *Gateway) waitFor(id string) chan string {
	g.approveMu.Lock()
	defer g.approveMu.Unlock()
	if g.approveCh == nil {
		g.approveCh = map[string]chan string{}
	}
	if ch, ok := g.approveCh[id]; ok {
		return ch
	}
	ch := make(chan string, 1)
	g.approveCh[id] = ch
	return ch
}

// dropWait is only used when LogPending failed, so there is no durable row to
// transition. All normal terminal paths call dropWaitIf only after observing a
// durable terminal state.
func (g *Gateway) dropWait(id string) {
	g.approveMu.Lock()
	delete(g.approveCh, id)
	g.approveMu.Unlock()
}

func (g *Gateway) dropWaitIf(id string, expected chan string) bool {
	g.approveMu.Lock()
	defer g.approveMu.Unlock()
	current, ok := g.approveCh[id]
	if !ok || current != expected {
		return false
	}
	delete(g.approveCh, id)
	return true
}

func (g *Gateway) takeWait(id string) (chan string, bool) {
	g.approveMu.Lock()
	defer g.approveMu.Unlock()
	ch, ok := g.approveCh[id]
	if ok {
		delete(g.approveCh, id)
	}
	return ch, ok
}

func approvalWriteContext(ctx context.Context) (context.Context, context.CancelFunc) {
	// An MCP caller may disconnect at exactly the moment a terminal state must
	// be committed. Persist against a bounded detached context so an approved
	// or cancelled state is never skipped solely because the caller disappeared.
	return context.WithTimeout(context.WithoutCancel(ctx), approvalWriteTimeout)
}

// Decide resolves a pending approval using the backwards-compatible minimal
// call shape. Console callers that can provide audit metadata use
// DecideWithMetadata.
func (g *Gateway) Decide(ctx context.Context, id, status string) error {
	_, err := g.DecideWithMetadata(ctx, id, ApprovalDecision{Status: status})
	return err
}

// DecideWithMetadata commits a compare-and-swap decision BEFORE it removes or
// signals any local waiter. A second identical button press is idempotent; a
// contradictory decision gets ErrApprovalNotPending.
func (g *Gateway) DecideWithMetadata(ctx context.Context, id string, decision ApprovalDecision) (PendingCall, error) {
	p, _, err := g.DecideWithMetadataTransition(ctx, id, decision)
	return p, err
}

// DecideWithMetadataTransition commits a compare-and-swap decision BEFORE it
// removes or signals any local waiter, returning transitioned=true only when
// this call moved the durable row from pending to decision.Status.
func (g *Gateway) DecideWithMetadataTransition(ctx context.Context, id string, decision ApprovalDecision) (PendingCall, bool, error) {
	al, ok := g.approvalLifecycle()
	if !ok {
		return PendingCall{}, false, fmt.Errorf("approvals require a durable lifecycle store")
	}
	decision, err := normalizeHumanDecision(decision)
	if err != nil {
		return PendingCall{}, false, err
	}
	writeCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	// Recheck the parked call's durable ownership binding before a decision is
	// committed. MoveAccountToConnectionNamespace also cancels pending calls in
	// its own store transaction, so either the move wins (and this returns a
	// terminal cancellation) or this decision wins before it. In the latter
	// case approvalHandler and the cached dispatch closure both revalidate again
	// immediately before upstream work, so an ownership move can never turn a
	// previously-authorized decision into credential access.
	existing, found, readErr := al.ApprovalCall(writeCtx, id)
	if readErr != nil {
		return PendingCall{}, false, readErr
	}
	if found && existing.PrivateOwnerSubject != "" {
		actor, verified := PlatformActorFromContext(ctx)
		if !verified || actor.UserID != existing.PrivateOwnerSubject {
			return PendingCall{}, false, ErrApprovalNotFound
		}
	}
	if found && existing.Status == ApprovalPending && (!g.pendingCallBindingLive(writeCtx, existing) || !g.endpointAccessLive(writeCtx, existing)) {
		cancelled, cancelErr := al.CancelPending(writeCtx, id, "engine", "connection ownership changed while approval was pending")
		if cancelErr == nil {
			if ch, live := g.takeWait(id); live {
				ch <- cancelled.Status
			}
			return cancelled, false, ErrApprovalNotPending
		}
		return cancelled, false, cancelErr
	}
	if found && existing.Status == ApprovalPending && decision.Status == ApprovalApproved && g.pendingCallToolHeld(writeCtx, existing) {
		cancelled, cancelErr := al.CancelPending(writeCtx, id, "engine", "tool was placed on hold pending review")
		if cancelErr == nil {
			if ch, live := g.takeWait(id); live {
				ch <- cancelled.Status
			}
			return cancelled, false, ErrApprovalToolHeld
		}
		return cancelled, false, cancelErr
	}
	// wasPending gates the call.timed_out notification and acts as the fallback
	// transition indicator for custom test stores that only implement
	// ApprovalLifecycle (FileStore and PgStore report transitions atomically).
	// Workspace webhooks and Platform broadcasts are never owner-scoped.
	wasPending := found && existing.Status == ApprovalPending && g.approvalIsWorkspaceNotifiable(existing)
	var (
		p            PendingCall
		transitioned bool
	)
	switch s := al.(type) {
	case *FileStore:
		p, transitioned, err = s.decidePendingTransition(writeCtx, id, decision)
	case *PgStore:
		p, transitioned, err = s.decidePendingTransition(writeCtx, id, decision)
	default:
		p, err = al.DecidePending(writeCtx, id, decision)
		transitioned = err == nil && found && existing.Status == ApprovalPending
	}
	if err != nil {
		// A move/cancel or another Engine's terminal decision may have won after
		// the pre-read above. Wake a local waiter promptly; otherwise it will
		// still observe the durable state on its polling interval.
		switch p.Status {
		case ApprovalApproved, ApprovalDenied, ApprovalExpired, ApprovalCancelled:
			if ch, live := g.takeWait(id); live {
				ch <- p.Status
			}
		}
		// Keep the visible lifecycle truthful when an Approve/Deny arrives
		// after the persisted deadline but before a waiter/sweeper marked it.
		if errors.Is(err, ErrApprovalExpired) {
			if expired, expireErr := al.ExpirePending(writeCtx, id, time.Now()); expireErr == nil {
				if wasPending {
					g.fireEvent(g.buildCallTimedOutEvent(expired, fmt.Sprintf(
						"⏳ Synaxis: approval timed out — %s: %s·%s.", expired.Connector, expired.Account, expired.Tool,
					)))
				}
				return expired, false, ErrApprovalExpired
			}
		}
		return p, false, err
	}

	// The row is terminal and durable at this point. It is safe to release a
	// local waiter, if this instance owns one. Waiters on another instance poll
	// the durable row and will see the same state.
	g.metrics.ApprovalsDecided.Add(1)
	if ch, live := g.takeWait(id); live {
		ch <- p.Status
	}
	if transitioned && g.approvalIsWorkspaceNotifiable(p) {
		verb, icon := "approved", "✅"
		if p.Status == ApprovalDenied {
			verb, icon = "denied", "🚫"
		}
		legacy := fmt.Sprintf("%s Synaxis: %s — %s: %s·%s (by %s).", icon, verb, p.Connector, p.Account, p.Tool, p.DecidedBy)
		g.fireEvent(g.buildCallDecidedEvent(p, legacy))
	}
	return p, transitioned, nil
}

func (g *Gateway) pendingCallToolHeld(ctx context.Context, p PendingCall) bool {
	if p.PrivateOwnerSubject != "" || p.Account == "" || p.Tool == "" {
		return false
	}
	account, found := g.store.Account(p.Account)
	if !found {
		return false
	}
	return g.toolHeldByReview(ctx, account, p.Tool)
}

// pendingCallBindingLive verifies the credential generation captured when a
// request was parked. Unbound historical rows remain readable in approval
// history, but only Gateway-created calls reach this dispatch path and those
// always carry a complete binding.
func (g *Gateway) pendingCallBindingLive(ctx context.Context, p PendingCall) bool {
	if p.PrivateOwnerSubject != "" && p.Connector == "browser" && p.ConnectionNamespaceID == "" && p.AccountIncarnationID != "" {
		accounts, ok := g.store.(LinkedAccountStore)
		if !ok {
			return false
		}
		records, err := accounts.LinkedAccounts(ctx, p.PrivateOwnerSubject)
		if err != nil {
			return false
		}
		for _, record := range records {
			if record.isWebsiteAccount() && pendingCallBoundToBrowserAccount(p, record, Account{}) {
				return true
			}
		}
		return false
	}
	if p.AccountIncarnationID == "" && p.AccountRevision == 0 && p.ConnectionNamespaceID == "" {
		return true // legacy audit-only record; it has no in-flight Gateway waiter
	}
	account, found := g.store.Account(p.Account)
	if !found || !pendingCallBoundToAccount(p, account) {
		return false
	}
	if slices.Contains(account.DisabledTools, p.Tool) {
		return false
	}
	if account.MemberCredentials {
		if p.CallerSubject == "" {
			return false
		}
		members, ok := g.memberCredentialStore()
		if !ok {
			return false
		}
		cred, found, err := members.MemberCredential(ctx, account.Name, p.CallerSubject)
		if err != nil || !found || cred.IncarnationID != account.IncarnationID {
			return false
		}
	}
	if p.Connector != "" && p.Connector != governancePolicyScope && p.Connector != "browser" {
		if clients, ok := g.mcpClientStore(); ok {
			if client, found := clients.MCPClientBySlug(ctx, p.Connector); found {
				if client.Status != MCPClientStatusActive || !linkedMCPClientSourceActive(ctx, clients, client) {
					return false
				}
				if access, ok := g.store.(ConnectionGrantStore); ok {
					allowed, err := access.SubjectAllowed(ctx, client.Subject)
					if err != nil || !allowed {
						return false
					}
				}
			}
		}
	}
	return true
}

// endpointAccessLive reports whether a parked connector or bundle call's
// account/tool is still exposed on that endpoint. Separated from
// pendingCallBindingLive so approvalHandler attributes removed endpoint tools
// to "endpoint access changed" while DecideWithMetadata still cancels them.
func (g *Gateway) endpointAccessLive(ctx context.Context, p PendingCall) bool {
	if p.Connector == "" || p.Connector == governancePolicyScope || p.Connector == "browser" {
		return true
	}
	if cs, ok := g.connectorStore(); ok {
		if vc, found := cs.VirtualConnector(ctx, p.Connector); found {
			return slices.Contains(vc.Tools[p.Account], p.Tool)
		}
	}
	if nsStore, ok := g.namespaceStore(); ok {
		if ns, found := nsStore.Namespace(ctx, p.Connector); found {
			return slices.Contains(ns.Accounts, p.Account)
		}
	}
	// Bound MCP-client calls must still have either direct account delivery or
	// an active shared tool grant at decision time; revoking/narrowing a grant
	// cancels parked approvals instead of letting a stale approval succeed.
	if p.AccountIncarnationID != "" && p.AccountRevision >= 1 && p.ConnectionNamespaceID != "" {
		if clients, ok := g.mcpClientStore(); ok {
			if client, found := clients.MCPClientBySlug(ctx, p.Connector); found {
				account, ok := g.store.Account(p.Account)
				if !ok {
					return false
				}
				if !mcpClientDeliversAccount(client, account) {
					granted, err := g.clientHasActiveGrantForTool(ctx, client, account, p.Tool)
					if err != nil || !granted {
						return false
					}
				}
			}
		}
	}
	return true
}

// CancelEndpointApprovals withdraws every pending call parked on an endpoint
// slug (for example, when an MCP client is revoked, reset, or re-scoped) and
// wakes any local waiter. Rows decided meanwhile are skipped.
func (g *Gateway) CancelEndpointApprovals(ctx context.Context, slug, actor, note string) (int, error) {
	return g.CancelEndpointApprovalsWhere(ctx, slug, actor, note, nil)
}

// CancelEndpointApprovalsWhere withdraws pending calls parked on slug that
// satisfy match (or all pending calls on slug when match is nil) and wakes any
// local waiter. Rows decided meanwhile are skipped.
func (g *Gateway) CancelEndpointApprovalsWhere(ctx context.Context, slug, actor, note string, match func(PendingCall) bool) (int, error) {
	al, ok := g.approvalLifecycle()
	if !ok || slug == "" {
		return 0, nil
	}
	calls, err := al.PendingCalls(ctx)
	if err != nil {
		return 0, err
	}
	writeCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	n := 0
	for _, call := range calls {
		if call.Connector != slug || call.Status != ApprovalPending {
			continue
		}
		if match != nil && !match(call) {
			continue
		}
		cancelled, err := al.CancelPending(writeCtx, call.ID, actor, note)
		switch {
		case err == nil:
			n++
			if ch, live := g.takeWait(call.ID); live {
				ch <- cancelled.Status
			}
		case errors.Is(err, ErrApprovalNotPending), errors.Is(err, ErrApprovalExpired), errors.Is(err, ErrApprovalNotFound):
		default:
			return n, err
		}
	}
	return n, nil
}

// CancelAccountApprovalsWhere withdraws pending calls parked for account that
// satisfy match (or all pending calls for account when match is nil) and wakes
// any local waiter. Rows decided meanwhile are skipped.
func (g *Gateway) CancelAccountApprovalsWhere(ctx context.Context, account, actor, note string, match func(PendingCall) bool) (int, error) {
	al, ok := g.approvalLifecycle()
	if !ok || account == "" {
		return 0, nil
	}
	calls, err := al.PendingCalls(ctx)
	if err != nil {
		return 0, err
	}
	writeCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	n := 0
	for _, call := range calls {
		if call.Account != account || call.Status != ApprovalPending {
			continue
		}
		if match != nil && !match(call) {
			continue
		}
		cancelled, err := al.CancelPending(writeCtx, call.ID, actor, note)
		switch {
		case err == nil:
			n++
			if ch, live := g.takeWait(call.ID); live {
				ch <- cancelled.Status
			}
		case errors.Is(err, ErrApprovalNotPending), errors.Is(err, ErrApprovalExpired), errors.Is(err, ErrApprovalNotFound):
		default:
			return n, err
		}
	}
	return n, nil
}

// wakeCancelledAccountApprovals signals local waiters whose rows for account
// were already cancelled inside a store transaction (such as an ownership move).
func (g *Gateway) wakeCancelledAccountApprovals(ctx context.Context, account string) {
	al, ok := g.approvalLifecycle()
	if !ok || account == "" {
		return
	}
	calls, err := al.PendingCalls(ctx)
	if err != nil {
		return
	}
	for _, call := range calls {
		if call.Account != account || call.Status != ApprovalCancelled {
			continue
		}
		if ch, live := g.takeWait(call.ID); live {
			ch <- call.Status
		}
	}
}

// validateAndRefreshApprovedScope reports whether the connector, bundle, or MCP
// client a parked call came in on still has the token generation and exposure
// it was authorized with, and recompiles live connector guardrails before
// dispatch so tightened redaction, size caps, injection scanning, or payload
// recording apply immediately to calls that waited across an edit.
func (g *Gateway) validateAndRefreshApprovedScope(ctx context.Context, p PendingCall) bool {
	sc := auditScopeFrom(ctx)
	if sc == nil {
		return true
	}
	readCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	switch sc.kind {
	case endpointKindConnector:
		cs, ok := g.connectorStore()
		if !ok {
			return false
		}
		vc, found := cs.VirtualConnector(readCtx, sc.connector)
		if !found || vc.Epoch != sc.generation || !slices.Contains(vc.Tools[p.Account], p.Tool) {
			return false
		}
		cg := compileGuards(vc)
		sc.guards = &cg
		if vc.Record {
			sc.record = true
		}
		return true
	case endpointKindNamespace:
		store, ok := g.namespaceStore()
		if !ok {
			return false
		}
		ns, found := store.Namespace(readCtx, sc.connector)
		return found && ns.Epoch == sc.generation && slices.Contains(ns.Accounts, p.Account)
	case endpointKindClient:
		clients, ok := g.mcpClientStore()
		if !ok {
			return false
		}
		client, found, err := lookupActiveMCPClient(readCtx, clients, sc.connector)
		if err != nil || !found || client.Epoch != sc.generation {
			return false
		}
		return g.mcpClientAccessLive(readCtx, client, p)
	}
	return true
}

func (g *Gateway) mcpClientAccessLive(ctx context.Context, client MCPClient, p PendingCall) bool {
	account, ok := g.store.Account(p.Account)
	if !ok {
		return false
	}
	if mcpClientDeliversAccount(client, account) {
		return true
	}
	granted, err := g.clientHasActiveGrantForTool(ctx, client, account, p.Tool)
	return err == nil && granted
}

// WaitDecision parks until a local signal, a durable decision from any Engine
// instance, the approval deadline, or caller cancellation. It never dispatches
// on a state that was only in memory.
func (g *Gateway) WaitDecision(ctx context.Context, id string, timeout time.Duration) (approved bool, reason string) {
	ch := g.waitFor(id)
	if timeout <= 0 {
		timeout = defaultApprovalTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	poll := time.NewTicker(approvalDecisionPollInterval)
	defer poll.Stop()
	heartbeat := time.NewTicker(approvalHeartbeatInterval)
	defer heartbeat.Stop()

	for {
		select {
		case status := <-ch:
			return status == ApprovalApproved, status
		case <-poll.C:
			if resolved, approved, status := g.observeDurableDecision(ctx, id, ch); resolved {
				return approved, status
			}
		case <-heartbeat.C:
			g.heartbeatPending(ctx, id)
		case <-timer.C:
			return g.finishWait(ctx, id, ch, ApprovalExpired)
		case <-ctx.Done():
			return g.finishWait(ctx, id, ch, ApprovalCancelled)
		}
	}
}

// observeDurableDecision allows a waiter running on one instance to observe a
// console decision written through another. Read failures deliberately keep
// the call parked; failure closed is safer than guessing a decision.
func (g *Gateway) observeDurableDecision(ctx context.Context, id string, ch chan string) (resolved, approved bool, status string) {
	al, ok := g.approvalLifecycle()
	if !ok {
		return true, false, "unavailable"
	}
	readCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	p, found, err := al.ApprovalCall(readCtx, id)
	if err != nil || !found {
		return false, false, ""
	}
	switch p.Status {
	case ApprovalApproved, ApprovalDenied, ApprovalExpired, ApprovalCancelled:
		// The durable transition happened before this bookkeeping deletion.
		g.dropWaitIf(id, ch)
		return true, p.Status == ApprovalApproved, p.Status
	default:
		return false, false, ""
	}
}

// heartbeatPending keeps another Engine process's boot recovery (for example
// the next revision starting during a rollout) from cancelling a call this
// process is still waiting on. FileStore is single-process and has no such
// recovery. A failed beat is harmless until approvalOwnerStaleAfter elapses.
func (g *Gateway) heartbeatPending(ctx context.Context, id string) {
	hb, ok := g.store.(interface {
		HeartbeatPending(ctx context.Context, id string) error
	})
	if !ok {
		return
	}
	writeCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	_ = hb.HeartbeatPending(writeCtx, id)
}

// approvalIsWorkspaceNotifiable reports whether an approval may be broadcast
// over workspace-wide notification channels (alert webhook, Slack Block Kit,
// Platform push/email fan-out). Private browser approvals and personal
// connections are owner-only and must never leak tool arguments or a
// bearer-less decide_url to workspace channels. A bound call whose account is
// gone or unreadable may have been personal, so it stays private too.
func (g *Gateway) approvalIsWorkspaceNotifiable(p PendingCall) bool {
	if p.PrivateOwnerSubject != "" {
		return false
	}
	account, ok := g.store.Account(p.Account)
	if !ok {
		return p.AccountIncarnationID == ""
	}
	return !account.IsPersonal()
}

// finishWait reaches the terminal state through the store's conditional
// transition. If another actor won the race, the row returned with the error
// is inspected and honored. If persistence is unavailable at the terminal
// time we drop the waiter and fail closed: the durable row remains the
// authority, and the waiter map is only a wake-up optimization.
func (g *Gateway) finishWait(ctx context.Context, id string, ch chan string, wanted string) (approved bool, reason string) {
	defer g.dropWaitIf(id, ch)
	al, ok := g.approvalLifecycle()
	if !ok {
		return false, "unavailable"
	}
	writeCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	now := time.Now()
	// wasPending is the same best-effort "this call performed the transition"
	// signal used by DecideWithMetadata — see notify.go and the comment there.
	preexisting, preFound, preErr := al.ApprovalCall(writeCtx, id)
	wasPending := preErr == nil && preFound && preexisting.Status == ApprovalPending && g.approvalIsWorkspaceNotifiable(preexisting)
	var (
		p   PendingCall
		err error
	)
	if wanted == ApprovalExpired {
		p, err = al.ExpirePending(writeCtx, id, now)
		if err == nil && wasPending {
			g.fireEvent(g.buildCallTimedOutEvent(p, fmt.Sprintf(
				"⏳ Synaxis: approval timed out — %s: %s·%s.", p.Connector, p.Account, p.Tool,
			)))
		}
	} else {
		// If the actual persisted deadline elapsed while the request context
		// was being cancelled, expire rather than mislabel it cancelled.
		if preErr != nil {
			return false, "unavailable"
		}
		if preFound && approvalIsDue(preexisting, now) {
			p, err = al.ExpirePending(writeCtx, id, now)
			if err == nil && wasPending {
				g.fireEvent(g.buildCallTimedOutEvent(p, fmt.Sprintf(
					"⏳ Synaxis: approval timed out — %s: %s·%s.", p.Connector, p.Account, p.Tool,
				)))
			}
		} else {
			p, err = al.CancelEndedRequest(writeCtx, id)
		}
	}
	if err == nil {
		return p.Status == ApprovalApproved, p.Status
	}

	// A concurrent decision/expiry is not an infrastructure failure. The
	// returned record is authoritative, and was committed before it is used.
	switch p.Status {
	case ApprovalApproved, ApprovalDenied, ApprovalExpired, ApprovalCancelled:
		return p.Status == ApprovalApproved, p.Status
	}
	return false, "unavailable"
}

func newApprovalID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("t%d", time.Now().UnixNano()) // rand never fails in practice
	}
	return hex.EncodeToString(b)
}

// Only the digest is exposed to readers of the run or approval. A reader of
// either record cannot attach unrelated calls to its step by copying the digest.
func approvalReference(source, value string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("synaxis.approval."+source+"\x00"+value)))
}

func toolApprovalReference(req mcp.CallToolRequest) string {
	if req.Params.Meta == nil {
		return ""
	}
	proof, _ := req.Params.Meta.AdditionalFields["io.synaxis/approval-nonce"].(string)
	if len(proof) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(proof); err != nil {
		return ""
	}
	return approvalReference("mcp", proof)
}

// approvalHandler wraps a cached tool handler so calls on this connector park
// for a human decision before dispatching upstream. Deny/timeout returns an
// MCP tool error result (isError), NOT a protocol error.
func (g *Gateway) approvalHandler(connector string, account Account, bare string, tool mcp.Tool, inner server.ToolHandlerFunc) server.ToolHandlerFunc {
	// Kind and the raw hints are computed once and only labelled onto the
	// parked row; neither decides whether the call parks.
	kind := approvalKind(readOnlyTool(tool, bare))
	hints := toolHintsFrom(tool)
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		// A global tool-governance policy can be nested inside a real connector
		// or client endpoint. Keep the approval/audit record attributed to that
		// outer delivery surface when one exists; otherwise the stable policy
		// scope makes the reason for the approval visible to operators.
		approvalConnector := connector
		if sc := auditScopeFrom(ctx); sc != nil && sc.connector != "" {
			approvalConnector = sc.connector
		}
		if accountDeliveredOnlyByExactGrant(account) {
			// FAIL CLOSED: a parked call would store this caller's arguments
			// for a Synaxis approver. Policy writes refuse such a policy
			// (approval_not_supported_for_delegated); this covers older rows.
			return mcp.NewToolResultError(callerDelegatedApprovalRefusal), nil
		}
		al, hasLog := g.approvalLog()
		if !hasLog {
			// FAIL CLOSED: a gated tool must never dispatch without a record.
			return mcp.NewToolResultError("approval required, but this store does not support approvals — call blocked"), nil
		}
		if _, durable := g.approvalLifecycle(); !durable {
			return mcp.NewToolResultError("approval required, but this store cannot durably transition approvals — call blocked"), nil
		}
		// A static connector server can briefly retain a tool from a prior
		// account projection. Never create a fresh pending action from that stale
		// surface: account name/incarnation alone are not enough because a move
		// deliberately preserves both.
		if !g.accountSnapshotLive(account.Name, account.IncarnationID, account.Revision, account.URL) {
			return mcp.NewToolResultError("this connection changed; refresh the MCP tool list"), nil
		}
		id := newApprovalID()
		now := time.Now()
		expires := now.Add(g.approvalWait())
		p := PendingCall{
			CallerSubject: auditCallerSubject(ctx), ApprovalRef: toolApprovalReference(req),
			ID: id, TS: now, ExpiresAt: &expires, Connector: approvalConnector, Account: account.Name,
			Tool: bare, Args: req.GetArguments(), Status: ApprovalPending, Kind: kind, Annotations: hints,
			AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
			ConnectionNamespaceID: account.ConnectionNamespaceID,
		}
		sc := auditScopeFrom(ctx)
		if sc != nil {
			p.EndpointKind, p.EndpointGeneration = sc.kind, sc.generation
		}
		start := time.Now()
		reviewCtx, reviewCancel := approvalWriteContext(ctx)
		toolChanged := g.toolHasUnreviewedChange(reviewCtx, account, bare)
		reviewCancel()
		if !toolChanged && (takeRetryPass(ctx, p) || g.settleRetry(ctx, p, true)) {
			// A person approved this exact call after an earlier try went
			// unanswered (approval_retries.go). The approval is spent even if
			// the checks below then refuse the call. A second gate further in
			// accepts the same approval for this one dispatch.
			return g.dispatchApproved(withRetryPass(ctx, p), req, p, account, ApprovalApproved, start, inner)
		}
		g.registerWait(id) // before the row/webhook: a fast decision must find the waiter
		if err := al.LogPending(ctx, p); err != nil {
			g.dropWait(id)
			return mcp.NewToolResultError("approval required, but the pending call could not be recorded: " + err.Error()), nil
		}
		g.metrics.ApprovalsParked.Add(1)
		if g.approvalIsWorkspaceNotifiable(p) {
			msg := fmt.Sprintf("⏸️ Synaxis: approval needed — %s: %s·%s.", approvalConnector, account.Name, bare)
			if g.consoleURL != "" {
				msg += " Approve in console: " + g.consoleURL
			}
			g.fireEvent(g.buildCallParkedEvent(p, msg))
		}
		ok, reason := g.WaitDecision(ctx, id, g.approvalWait())
		if ok || reason == ApprovalDenied {
			// This decision settles the call, so an approval waiting for the
			// same one must not let it through a second time.
			g.settleRetry(ctx, p, false)
			defer g.reportSettledCall(ctx, p)() // sent while an approved call is dispatched
		} else if reason == ApprovalExpired || reason == ApprovalCancelled {
			defer g.reportMissedCall(ctx, p)()
		}
		if !ok {
			outcome := "approval denied"
			switch reason {
			case ApprovalExpired:
				outcome = "approval expired"
			case ApprovalCancelled:
				outcome = "approval cancelled"
			case "unavailable":
				outcome = "approval could not be finalized safely"
			}
			if g.audit != nil {
				rec := CallRecord{CallerSubject: auditCallerSubject(ctx),
					AccountIncarnationID: account.IncarnationID, AccountOwnerSubject: account.OwnerSubject,
					Account: account.Name, Tool: bare, OK: false,
					Ms: time.Since(start).Milliseconds(), Error: outcome,
					Connector: approvalConnector, Decision: reason,
				}
				// Recording connectors capture what WOULD have been sent, so
				// a denied/expired call is replayable (with force) later.
				if sc := auditScopeFrom(ctx); sc != nil {
					rec.EndpointKind = sc.kind
					rec.EndpointGeneration = sc.generation
					if sc.record {
						rec.Args = marshalPayload(req.GetArguments())
					}
				}
				g.audit.LogCall(rec)
			}
			text := outcome + " — the call was not sent upstream"
			if _, retryable := p.retryIdentity(); retryable && reason == ApprovalExpired {
				text += approvalRetryHint
			}
			return mcp.NewToolResultError(text), nil
		}
		// A tool policy inside an egress hold or a shared grant accepts this
		// decision for the same call, so nobody is asked twice.
		return g.dispatchApproved(withRetryPass(ctx, p), req, p, account, reason, start, inner)
	}
}

// approvalRetryHint tells the agent what a late approval does, and not to
// poll for one: every retry before it parks a new call.
const approvalRetryHint = ". A person can still approve it in Synaxis within 24 hours. Tell them, and do not retry until they say it is approved. Then send the same call with exactly the same arguments, and it goes through once."

// dispatchApproved sends a call a person approved, after checking that the
// connection and endpoint it was approved on are still the same.
func (g *Gateway) dispatchApproved(ctx context.Context, req mcp.CallToolRequest, p PendingCall, account Account, reason string, start time.Time, inner server.ToolHandlerFunc) (*mcp.CallToolResult, error) {
	outcome := ""
	if !g.pendingCallBindingLive(ctx, p) {
		outcome = "connection ownership changed"
	} else if !g.validateAndRefreshApprovedScope(ctx, p) {
		outcome = "endpoint access changed"
	} else if g.toolHeldByReview(ctx, account, p.Tool) {
		outcome = "tool held pending review"
	}
	if outcome != "" {
		if g.audit != nil {
			rec := CallRecord{CallerSubject: auditCallerSubject(ctx),
				AccountIncarnationID: account.IncarnationID, AccountOwnerSubject: account.OwnerSubject,
				Account: account.Name, Tool: p.Tool, OK: false,
				Ms: time.Since(start).Milliseconds(), Error: outcome,
				Connector: p.Connector, Decision: outcome,
			}
			if sc := auditScopeFrom(ctx); sc != nil {
				rec.EndpointKind = sc.kind
				rec.EndpointGeneration = sc.generation
				if sc.record {
					rec.Args = marshalPayload(req.GetArguments())
				}
			}
			g.audit.LogCall(rec)
		}
		return mcp.NewToolResultError(outcome + " — the call was not sent upstream"), nil
	}
	// Approved: the wrapped dispatch closure writes the (single) audit row;
	// stamp the decision into the scope so it lands there.
	if sc := auditScopeFrom(ctx); sc != nil {
		sc.decision = reason
	}
	return inner(ctx, req)
}

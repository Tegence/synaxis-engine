package engine

// Standing approval allowances ("Always allow this tool", APPR-08/09).
//
// An allowance lets one tool on one ask-first gate skip the approval wait. It
// is granted only from a durable parked call, so its scope is derived
// server-side from that row rather than from caller-supplied names:
//
//   - the delivery surface the call parked on (connector or MCP-client slug),
//     plus that endpoint's kind and generation, so a slug deleted and reused
//     later does not inherit it;
//   - the account name, its incarnation and its connection namespace, so a
//     recreated or moved credential does not inherit it;
//   - the bare tool name.
//
// Approvals are not per-caller: an ask-first gate parks every caller of that
// surface the same way, and an MCP client's slug already identifies the
// client. The allowance therefore follows the surface, not a caller subject.
//
// Allowances relax only the per-surface ask-first gates (a connector's
// approval map and a shared tool grant on an MCP client). A workspace
// governance preset that requires approval is a policy that "connector
// policies cannot bypass" (gateway_governance.go); allowances are refused for
// it and never consulted there. A binding that no longer matches is inert.
//
// Enforcement reads the store on every gated call (no in-process cache), so a
// revoke on any Engine instance applies to the next call everywhere. A call
// that already matched is dispatching and cannot be recalled.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// Audit decisions written to the existing call log.
const (
	allowanceDecisionAllowed = "allowed"
	allowanceDecisionGranted = "allowance_granted"
	allowanceDecisionRevoked = "allowance_revoked"
	allowanceGrantedVia      = "console"
	maxApprovalAllowances    = 500
)

var (
	ErrAllowanceNotFound    = errors.New("standing allowance not found")
	ErrAllowanceNotEligible = errors.New("this call cannot have a standing allowance")
	ErrAllowanceGoverned    = errors.New("this tool always asks first; to change that, open it on its connection and set its governance preset to Standard")
	ErrAllowanceStale       = errors.New("the connection or endpoint for this call has changed")
	ErrAllowanceToolChanged = errors.New("this tool changed and needs review; review it in Tool changes, then try again")
	ErrAllowanceCapacity    = errors.New("too many standing allowances")
)

// ApprovalAllowance is one standing allowance, in its persisted (FileStore
// JSON) form. The console never serializes it directly: approvalAllowanceDTO
// leaves the binding fields out.
type ApprovalAllowance struct {
	ID                    string     `json:"id"`
	Connector             string     `json:"connector"`
	EndpointKind          string     `json:"endpoint_kind"`
	EndpointGeneration    string     `json:"endpoint_generation"`
	Account               string     `json:"account"`
	AccountIncarnationID  string     `json:"account_incarnation_id"`
	ConnectionNamespaceID string     `json:"connection_namespace_id,omitempty"`
	Tool                  string     `json:"tool"`
	GrantedAt             time.Time  `json:"granted_at"`
	GrantedBy             string     `json:"granted_by"`
	GrantedVia            string     `json:"granted_via"`
	SourceApprovalID      string     `json:"source_approval_id,omitempty"`
	Calls                 int64      `json:"calls"`
	LastUsedAt            *time.Time `json:"last_used_at,omitempty"`
	RevokedAt             *time.Time `json:"revoked_at,omitempty"`
	RevokedBy             string     `json:"revoked_by,omitempty"`
}

// allowanceKey is the exact binding a gated call must match.
type allowanceKey struct {
	Connector, EndpointKind, EndpointGeneration string
	Account, AccountIncarnationID               string
	ConnectionNamespaceID, Tool                 string
}

func (a ApprovalAllowance) key() allowanceKey {
	return allowanceKey{a.Connector, a.EndpointKind, a.EndpointGeneration, a.Account, a.AccountIncarnationID, a.ConnectionNamespaceID, a.Tool}
}

func (k allowanceKey) complete() bool {
	return k.Connector != "" && k.EndpointKind != "" && k.EndpointGeneration != "" && k.Account != "" && k.AccountIncarnationID != "" && k.Tool != ""
}

// ApprovalAllowanceStore is the ledger facet; FileStore and PgStore implement it.
type ApprovalAllowanceStore interface {
	// GrantApprovalAllowance is idempotent on the active binding: a second
	// grant returns the existing active allowance unchanged.
	GrantApprovalAllowance(ctx context.Context, a ApprovalAllowance) (ApprovalAllowance, error)
	// ApprovalAllowances lists active allowances, newest first.
	ApprovalAllowances(ctx context.Context) ([]ApprovalAllowance, error)
	ApprovalAllowance(ctx context.Context, id string) (ApprovalAllowance, bool, error)
	// RevokeApprovalAllowance soft-revokes; revoking a revoked row is a no-op
	// that returns it.
	RevokeApprovalAllowance(ctx context.Context, id, actor string, at time.Time) (ApprovalAllowance, error)
	// UseApprovalAllowance atomically matches an active allowance for key and
	// counts the use. found=false means the call must park.
	UseApprovalAllowance(ctx context.Context, key allowanceKey, at time.Time) (ApprovalAllowance, bool, error)
}

func (g *Gateway) allowanceStore() (ApprovalAllowanceStore, bool) {
	s, ok := g.store.(ApprovalAllowanceStore)
	return s, ok
}

// allowanceGate sits outside an ask-first approvalHandler. A matching active
// allowance dispatches directly; anything else — no store facet, no endpoint
// scope, a lookup error, live policy/read-only/egress drift, or a case
// approvalHandler would refuse — falls through to the parked path, which keeps
// every existing fail-closed check.
func (g *Gateway) allowanceGate(account Account, bare string, direct, parked server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		store, ok := g.allowanceStore()
		sc := auditScopeFrom(ctx)
		if !ok || sc == nil || !g.accountSnapshotLive(account.Name, account.IncarnationID, account.Revision, account.URL) {
			return parked(ctx, req)
		}
		liveAccount, found := g.store.Account(account.Name)
		if !found || accountDeliveredOnlyByExactGrant(liveAccount) ||
			slices.Contains(liveAccount.DisabledTools, bare) ||
			(liveAccount.ReadOnly && !g.accountToolIsReadOnly(liveAccount, bare)) {
			return parked(ctx, req)
		}
		if preset, err := g.liveToolGovernance(liveAccount, bare); err != nil || preset.requiresApproval() {
			return parked(ctx, req)
		}
		if g.clientEgressHeldBySlug(ctx, sc.connector) {
			return parked(ctx, req)
		}
		reviewCtx, reviewCancel := approvalWriteContext(ctx)
		unreviewed := g.toolHasUnreviewedChange(reviewCtx, liveAccount, bare)
		reviewCancel()
		if unreviewed {
			return parked(ctx, req)
		}
		key := allowanceKey{
			Connector: sc.connector, EndpointKind: sc.kind, EndpointGeneration: sc.generation,
			Account: liveAccount.Name, AccountIncarnationID: liveAccount.IncarnationID,
			ConnectionNamespaceID: liveAccount.ConnectionNamespaceID, Tool: bare,
		}
		if !key.complete() {
			return parked(ctx, req)
		}
		readCtx, cancel := approvalWriteContext(ctx)
		_, found, err := store.UseApprovalAllowance(readCtx, key, time.Now())
		cancel()
		if err != nil || !found {
			return parked(ctx, req) // fail closed: an unreadable ledger never allows
		}
		// The single dispatch audit row records the auto-allow.
		sc.decision = allowanceDecisionAllowed
		return direct(ctx, req)
	}
}

// validateAllowanceCandidate checks every eligibility, governance, egress, and
// endpoint precondition for granting a standing allowance from p without
// mutating state.
func (g *Gateway) validateAllowanceCandidate(ctx context.Context, p PendingCall) (Account, string, string, error) {
	if _, ok := g.allowanceStore(); !ok {
		return Account{}, "", "", errAllowancesUnsupported
	}
	if p.PrivateOwnerSubject != "" || strings.TrimSpace(p.Tool) == "" || p.AccountIncarnationID == "" ||
		p.Connector == "" || p.Connector == governancePolicyScope || strings.HasPrefix(p.Connector, "/") {
		return Account{}, "", "", ErrAllowanceNotEligible
	}
	account, found := g.store.Account(p.Account)
	if !found || account.IncarnationID != p.AccountIncarnationID || account.ConnectionNamespaceID != p.ConnectionNamespaceID {
		return Account{}, "", "", ErrAllowanceStale
	}
	if accountDeliveredOnlyByExactGrant(account) {
		return Account{}, "", "", ErrAllowanceNotEligible
	}
	if preset, err := g.liveToolGovernance(account, p.Tool); err != nil || preset.requiresApproval() {
		return Account{}, "", "", ErrAllowanceGoverned
	}
	// A client under an egress mark is always asked (egress_policy.go).
	if g.clientEgressHeldBySlug(ctx, p.Connector) {
		return Account{}, "", "", ErrAllowanceNotEligible
	}
	review, reviewed, err := g.toolReview(ctx, account)
	if err != nil {
		return Account{}, "", "", err // fail closed, without blaming the tool
	}
	if reviewed && review.hasUnreviewedChange(p.Tool) {
		return Account{}, "", "", ErrAllowanceToolChanged
	}
	kind, generation, err := g.allowanceEndpoint(ctx, p, account)
	if err != nil {
		return Account{}, "", "", err
	}
	return account, kind, generation, nil
}

// GrantAllowanceFromApproval creates (or returns the existing) standing
// allowance for the gate a durable approval row parked on. The caller has
// already checked the actor's authority over the row's account.
func (g *Gateway) GrantAllowanceFromApproval(ctx context.Context, p PendingCall, actor, actorSubject string) (ApprovalAllowance, error) {
	a, _, err := g.GrantAllowanceFromApprovalWithStatus(ctx, p, actor, actorSubject)
	return a, err
}

// GrantAllowanceFromApprovalWithStatus also reports created=true when this call
// inserted a new standing allowance rather than returning an existing active row.
func (g *Gateway) GrantAllowanceFromApprovalWithStatus(ctx context.Context, p PendingCall, actor, actorSubject string) (ApprovalAllowance, bool, error) {
	store, ok := g.allowanceStore()
	if !ok {
		return ApprovalAllowance{}, false, errAllowancesUnsupported
	}
	account, kind, generation, err := g.validateAllowanceCandidate(ctx, p)
	if err != nil {
		return ApprovalAllowance{}, false, err
	}
	candidate := "alw_" + newApprovalID()
	a, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID: candidate, Connector: p.Connector, EndpointKind: kind, EndpointGeneration: generation,
		Account: account.Name, AccountIncarnationID: account.IncarnationID, ConnectionNamespaceID: account.ConnectionNamespaceID,
		Tool: p.Tool, GrantedAt: time.Now().UTC(), GrantedBy: actor, GrantedVia: allowanceGrantedVia, SourceApprovalID: p.ID,
	})
	if err != nil {
		return ApprovalAllowance{}, false, err
	}
	created := a.ID == candidate
	if created { // an idempotent re-grant writes no second audit row
		g.auditAllowance(a, account, actorSubject, allowanceDecisionGranted)
	}
	return a, created, nil
}

// allowanceEndpoint resolves the ask-first gate the row parked on. Connector,
// endpoint-bundle and MCP-client slugs share one namespace (ErrEndpointCollision).
func (g *Gateway) allowanceEndpoint(ctx context.Context, p PendingCall, account Account) (kind, generation string, err error) {
	if cs, ok := g.connectorStore(); ok {
		if vc, found := cs.VirtualConnector(ctx, p.Connector); found {
			if !slices.Contains(vc.Approval[p.Account], p.Tool) || vc.Epoch == "" {
				return "", "", ErrAllowanceStale // the connector no longer asks first for this tool
			}
			return endpointKindConnector, vc.Epoch, nil
		}
	}
	if clients, ok := g.mcpClientStore(); ok {
		client, found, lookupErr := lookupActiveMCPClient(ctx, clients, p.Connector)
		if lookupErr != nil {
			return "", "", lookupErr
		}
		if found && client.Epoch != "" {
			// Direct client connections only ever park under egress or
			// outside-write holds, which never consult standing allowances.
			if mcpClientDeliversAccount(client, account) {
				return "", "", ErrAllowanceNotEligible
			}
			granted, grantErr := g.clientHasActiveGrantForTool(ctx, client, account, p.Tool)
			if grantErr != nil {
				return "", "", grantErr
			}
			if !granted {
				return "", "", ErrAllowanceStale
			}
			return endpointKindClient, client.Epoch, nil
		}
	}
	return "", "", ErrAllowanceStale
}

func (g *Gateway) clientHasActiveGrantForTool(ctx context.Context, client MCPClient, account Account, bare string) (bool, error) {
	store, ok := g.store.(ConnectionGrantStore)
	if !ok {
		return false, nil
	}
	if account.OwnerSubject != "" {
		allowed, err := store.SubjectAllowed(ctx, account.OwnerSubject)
		if err != nil || !allowed {
			return false, err
		}
	}
	grants, err := store.ConnectionGrants(ctx)
	if err != nil {
		return false, err
	}
	now, outdated := time.Now(), false
	for _, grant := range grants {
		if connectionGrantAllows(grant, account, client.Subject, bare, now) {
			return true, nil
		}
		// Saving a tool's settings moves the account's revision past its
		// grants until they are saved or synced again.
		atGrant := account
		atGrant.Revision = grant.SourceRevision
		outdated = outdated || connectionGrantAllows(grant, atGrant, client.Subject, bare, now)
	}
	if outdated {
		return false, errAllowanceGrantOutdated
	}
	return false, nil
}

type approvalAllowanceTransitionStore interface {
	revokeApprovalAllowanceTransition(ctx context.Context, id, actor string, at time.Time) (ApprovalAllowance, bool, error)
}

// RevokeAllowance soft-revokes an allowance. The next gated call parks again.
func (g *Gateway) RevokeAllowance(ctx context.Context, id, actor, actorSubject string) (ApprovalAllowance, error) {
	a, _, err := g.RevokeAllowanceWithStatus(ctx, id, actor, actorSubject)
	return a, err
}

// RevokeAllowanceWithStatus also reports changed=true only when this call
// moved an active allowance to revoked rather than answering an idempotent retry.
func (g *Gateway) RevokeAllowanceWithStatus(ctx context.Context, id, actor, actorSubject string) (ApprovalAllowance, bool, error) {
	store, ok := g.allowanceStore()
	if !ok {
		return ApprovalAllowance{}, false, errAllowancesUnsupported
	}
	if atomicStore, ok := store.(approvalAllowanceTransitionStore); ok {
		a, changed, err := atomicStore.revokeApprovalAllowanceTransition(ctx, id, actor, time.Now().UTC())
		if err != nil {
			return ApprovalAllowance{}, false, err
		}
		if changed {
			account, _ := g.store.Account(a.Account)
			g.auditAllowance(a, account, actorSubject, allowanceDecisionRevoked)
		}
		return a, changed, nil
	}
	before, found, err := store.ApprovalAllowance(ctx, id)
	if err != nil {
		return ApprovalAllowance{}, false, err
	}
	if !found {
		return ApprovalAllowance{}, false, ErrAllowanceNotFound
	}
	a, err := store.RevokeApprovalAllowance(ctx, id, actor, time.Now().UTC())
	if err != nil {
		return ApprovalAllowance{}, false, err
	}
	changed := before.RevokedAt == nil
	if changed {
		account, _ := g.store.Account(a.Account)
		g.auditAllowance(a, account, actorSubject, allowanceDecisionRevoked)
	}
	return a, changed, nil
}

// cleanupConnectionGrantAccess cancels parked calls and revokes standing
// allowances for affected recipients and tools after a shared connection grant
// is revoked, narrowed, or loses a recipient — except where direct delivery or
// another active grant still covers that client and tool.
func (g *Gateway) cleanupConnectionGrantAccess(ctx context.Context, accountName string, subjects, tools []string, actor, cancelNote string) {
	if accountName == "" || len(subjects) == 0 || len(tools) == 0 {
		return
	}
	clientsStore, ok := g.mcpClientStore()
	if !ok {
		return
	}
	cleanupCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	if actor == "" {
		actor = endpointCleanupActor(ctx)
	}
	clients, err := clientsStore.MCPClients(cleanupCtx)
	if err != nil {
		log.Printf("engine: list MCP clients for connection grant cleanup on %q: %v", accountName, err)
		return
	}
	subjectSet := make(map[string]bool, len(subjects))
	for _, subject := range subjects {
		if trimmed := strings.TrimSpace(subject); trimmed != "" {
			subjectSet[trimmed] = true
		}
	}
	account, accountFound := g.store.Account(accountName)
	for _, client := range clients {
		if client.Slug == "" || !subjectSet[client.Subject] {
			continue
		}
		revokedTools := make(map[string]bool, len(tools))
		for _, tool := range tools {
			if accountFound && mcpClientDeliversAccount(client, account) {
				continue
			}
			if accountFound {
				granted, grantErr := g.clientHasActiveGrantForTool(cleanupCtx, client, account, tool)
				if grantErr == nil && granted {
					continue
				}
				if grantErr != nil && !errors.Is(grantErr, errAllowanceGrantOutdated) {
					log.Printf("engine: check remaining grants for %s/%s/%s: %v", client.Slug, accountName, tool, grantErr)
				}
			}
			revokedTools[tool] = true
		}
		if len(revokedTools) == 0 {
			continue
		}
		if _, err := g.CancelEndpointApprovalsWhere(cleanupCtx, client.Slug, actor, cancelNote, func(call PendingCall) bool {
			return call.Account == accountName && revokedTools[call.Tool]
		}); err != nil {
			log.Printf("engine: cancel pending approvals for %s/%s: %v", client.Slug, accountName, err)
		}
		if err := g.revokeAccountAllowances(cleanupCtx, accountName, func(a ApprovalAllowance) bool {
			return a.EndpointKind == endpointKindClient && a.Connector == client.Slug && revokedTools[a.Tool]
		}); err != nil {
			log.Printf("engine: revoke standing allowances for %s/%s: %v", client.Slug, accountName, err)
		}
	}
}

// cleanupDisabledSubjectAccess cancels parked calls and revokes standing
// allowances tied to a disabled subject's MCP clients, caller identity, or
// personal accounts so re-enabling the subject later requires fresh consent.
func (g *Gateway) cleanupDisabledSubjectAccess(ctx context.Context, subject, actor, cancelNote string) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return
	}
	cleanupCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	if actor == "" {
		actor = endpointCleanupActor(ctx)
	}
	if clientsStore, ok := g.mcpClientStore(); ok {
		clients, err := clientsStore.MCPClients(cleanupCtx)
		if err != nil {
			log.Printf("engine: list MCP clients for disabled subject cleanup: %v", err)
		} else {
			for _, client := range clients {
				if client.Subject != subject || client.Slug == "" {
					continue
				}
				if _, err := g.CancelEndpointApprovals(cleanupCtx, client.Slug, actor, cancelNote); err != nil {
					log.Printf("engine: cancel pending approvals for disabled subject client %q: %v", client.Slug, err)
				}
				if err := g.revokeClientAllowances(cleanupCtx, client.Slug, ""); err != nil {
					log.Printf("engine: revoke standing allowances for disabled subject client %q: %v", client.Slug, err)
				}
			}
		}
	}
	if _, err := g.CancelClientApprovals(cleanupCtx, subject, actor, cancelNote); err != nil {
		log.Printf("engine: cancel caller approvals for disabled subject: %v", err)
	}
	if retries, ok := g.retryStore(); ok {
		if _, err := retries.WithdrawCallerRetries(cleanupCtx, subject, time.Now().UTC()); err != nil {
			log.Printf("engine: withdraw retry approvals for disabled subject: %v", err)
		}
	}
	for _, account := range g.store.Accounts() {
		if account.MemberCredentials {
			if err := g.DeleteMemberCredentialLocked(cleanupCtx, account.Name, subject); err != nil {
				log.Printf("engine: delete member credential for disabled subject on %q: %v", account.Name, err)
			}
		}
		if account.OwnerSubject != subject {
			continue
		}
		g.cleanupAccountLifecycle(cleanupCtx, account.Name, actor, cancelNote, nil, true, nil)
	}
	if cleaner, ok := g.store.(MemberCredentialCleaner); ok {
		if _, err := cleaner.DeleteSubjectMemberCredentials(cleanupCtx, subject); err != nil {
			log.Printf("engine: sweep member credentials for disabled subject: %v", err)
		}
	}
	if cleaner, ok := g.store.(PendingConnectCleaner); ok {
		if _, err := deleteMemberPendingConnects(cleanupCtx, cleaner, "", subject); err != nil {
			log.Printf("engine: delete pending member connects for disabled subject: %v", err)
		}
	}
}

// revokeConnectorAllowances ends the standing allowances of the connector's
// tools that match. Ask-first turned off and on again must ask again, so every
// change to a tool's ask-first entry comes through here.
func (g *Gateway) revokeConnectorAllowances(ctx context.Context, slug string, match func(account, tool string) bool) error {
	store, ok := g.allowanceStore()
	if !ok {
		return nil
	}
	active, err := store.ApprovalAllowances(ctx)
	if err != nil {
		return fmt.Errorf("read standing allowances: %w", err)
	}
	actor, subject := "engine", ""
	if platformActor, ok := PlatformActorFromContext(ctx); ok {
		actor, subject = "platform:"+platformActor.UserID, platformActor.UserID
	}
	for _, a := range active {
		if a.EndpointKind != endpointKindConnector || a.Connector != slug || !match(a.Account, a.Tool) {
			continue
		}
		if _, err := g.RevokeAllowance(ctx, a.ID, actor, subject); err != nil {
			return fmt.Errorf("revoke standing allowance: %w", err)
		}
	}
	return nil
}

// revokeClientAllowances ends standing allowances bound to an MCP client
// endpoint slug whose generation no longer matches keepGeneration (or all
// active allowances for that slug when keepGeneration is empty).
func (g *Gateway) revokeClientAllowances(ctx context.Context, slug, keepGeneration string) error {
	store, ok := g.allowanceStore()
	if !ok || slug == "" {
		return nil
	}
	active, err := store.ApprovalAllowances(ctx)
	if err != nil {
		return fmt.Errorf("read standing allowances: %w", err)
	}
	actor, subject := "engine", ""
	if platformActor, ok := PlatformActorFromContext(ctx); ok {
		actor, subject = "platform:"+platformActor.UserID, platformActor.UserID
	}
	for _, a := range active {
		if a.EndpointKind != endpointKindClient || a.Connector != slug || (keepGeneration != "" && a.EndpointGeneration == keepGeneration) {
			continue
		}
		if _, err := g.RevokeAllowance(ctx, a.ID, actor, subject); err != nil {
			return fmt.Errorf("revoke standing allowance: %w", err)
		}
	}
	return nil
}

// revokeConnectorAllowancesByEpoch ends standing allowances bound to a curated
// connector slug whose generation no longer matches keepGeneration (or all
// active allowances for that slug when keepGeneration is empty).
func (g *Gateway) revokeConnectorAllowancesByEpoch(ctx context.Context, slug, keepGeneration string) error {
	store, ok := g.allowanceStore()
	if !ok || slug == "" {
		return nil
	}
	active, err := store.ApprovalAllowances(ctx)
	if err != nil {
		return fmt.Errorf("read standing allowances: %w", err)
	}
	actor, subject := "engine", ""
	if platformActor, ok := PlatformActorFromContext(ctx); ok {
		actor, subject = "platform:"+platformActor.UserID, platformActor.UserID
	}
	for _, a := range active {
		if a.EndpointKind != endpointKindConnector || a.Connector != slug || (keepGeneration != "" && a.EndpointGeneration == keepGeneration) {
			continue
		}
		if _, err := g.RevokeAllowance(ctx, a.ID, actor, subject); err != nil {
			return fmt.Errorf("revoke standing allowance: %w", err)
		}
	}
	return nil
}

// revokeNamespaceAllowances ends standing allowances bound to an endpoint bundle
// slug whose generation no longer matches keepGeneration (or all generations
// when keepGeneration is empty) and whose account satisfies match (or all
// accounts when match is nil).
func (g *Gateway) revokeNamespaceAllowances(ctx context.Context, slug, keepGeneration string, match func(account string) bool) error {
	store, ok := g.allowanceStore()
	if !ok || slug == "" {
		return nil
	}
	active, err := store.ApprovalAllowances(ctx)
	if err != nil {
		return fmt.Errorf("read standing allowances: %w", err)
	}
	actor, subject := "engine", ""
	if platformActor, ok := PlatformActorFromContext(ctx); ok {
		actor, subject = "platform:"+platformActor.UserID, platformActor.UserID
	}
	for _, a := range active {
		if a.EndpointKind != endpointKindNamespace || a.Connector != slug || (keepGeneration != "" && a.EndpointGeneration == keepGeneration) {
			continue
		}
		if match != nil && !match(a.Account) {
			continue
		}
		if _, err := g.RevokeAllowance(ctx, a.ID, actor, subject); err != nil {
			return fmt.Errorf("revoke standing allowance: %w", err)
		}
	}
	return nil
}

// revokeAccountAllowances ends active standing allowances bound to account
// that satisfy match (or all active allowances for account when match is nil).
func (g *Gateway) revokeAccountAllowances(ctx context.Context, account string, match func(ApprovalAllowance) bool) error {
	store, ok := g.allowanceStore()
	if !ok || account == "" {
		return nil
	}
	active, err := store.ApprovalAllowances(ctx)
	if err != nil {
		return fmt.Errorf("read standing allowances: %w", err)
	}
	actor, subject := "engine", ""
	if platformActor, ok := PlatformActorFromContext(ctx); ok {
		actor, subject = "platform:"+platformActor.UserID, platformActor.UserID
	}
	for _, a := range active {
		if a.Account != account || (match != nil && !match(a)) {
			continue
		}
		if _, err := g.RevokeAllowance(ctx, a.ID, actor, subject); err != nil {
			return fmt.Errorf("revoke standing allowance: %w", err)
		}
	}
	return nil
}

// accountToolIsReadOnly checks whether bare is read-only using the account's
// cached upstream metadata for the same incarnation and URL, falling back to
// the conservative name heuristic when no snapshot is available.
func (g *Gateway) accountToolIsReadOnly(account Account, bare string) bool {
	if tool, found := g.knownAccountTool(account, bare); found {
		return readOnlyTool(tool, bare)
	}
	return readOnlyName(bare)
}

type allowanceState int

const (
	allowanceStateStale  allowanceState = iota // its account or endpoint changed; it never applies again
	allowanceStatePaused                       // still bound, but held back or unreadable right now
	allowanceStateLive
)

// allowanceState reports whether an allowance still matches its gate. Stale
// rows are inert; the console shows them so they can be revoked.
func (g *Gateway) allowanceState(ctx context.Context, a ApprovalAllowance) allowanceState {
	state, _ := g.allowanceStateWithReason(ctx, a)
	return state
}

// allowanceStateWithReason also reports why a still-bound allowance is paused
// when a known review condition holds it back.
func (g *Gateway) allowanceStateWithReason(ctx context.Context, a ApprovalAllowance) (allowanceState, string) {
	account, found := g.store.Account(a.Account)
	if !found {
		// PgStore answers a failed read the same way as a deleted account.
		if lister, ok := g.store.(accountLister); ok {
			if _, err := lister.ListAccounts(ctx); err != nil {
				return allowanceStatePaused, ""
			}
		}
		return allowanceStateStale, ""
	}
	if account.IncarnationID != a.AccountIncarnationID || account.ConnectionNamespaceID != a.ConnectionNamespaceID ||
		accountDeliveredOnlyByExactGrant(account) ||
		slices.Contains(account.DisabledTools, a.Tool) ||
		(account.ReadOnly && !g.accountToolIsReadOnly(account, a.Tool)) {
		return allowanceStateStale, ""
	}
	if account.MemberCredentials && a.EndpointKind == endpointKindClient {
		if clients, ok := g.mcpClientStore(); ok {
			if client, found := clients.MCPClientBySlug(ctx, a.Connector); found && client.Subject != "" {
				members, hasMembers := g.memberCredentialStore()
				if !hasMembers {
					return allowanceStateStale, ""
				}
				cred, found, err := members.MemberCredential(ctx, account.Name, client.Subject)
				if err != nil {
					return allowanceStatePaused, ""
				}
				if !found || cred.IncarnationID != account.IncarnationID {
					return allowanceStateStale, ""
				}
			}
		}
	}
	kind, generation, err := g.allowanceEndpoint(ctx, PendingCall{Connector: a.Connector, Account: a.Account, Tool: a.Tool}, account)
	switch {
	case errors.Is(err, errAllowanceGrantOutdated):
		return allowanceStatePaused, ""
	case errors.Is(err, ErrAllowanceStale), errors.Is(err, ErrAllowanceNotEligible):
		return allowanceStateStale, ""
	case err != nil:
		return allowanceStatePaused, ""
	case kind != a.EndpointKind || generation != a.EndpointGeneration:
		return allowanceStateStale, ""
	}
	if preset, err := g.liveToolGovernance(account, a.Tool); err != nil || preset.requiresApproval() {
		return allowanceStatePaused, ""
	}
	if g.clientEgressHeldBySlug(ctx, a.Connector) {
		return allowanceStatePaused, ""
	}
	if g.toolHasUnreviewedChange(ctx, account, a.Tool) {
		return allowanceStatePaused, "tool_changed"
	}
	return allowanceStateLive, ""
}

// auditAllowance writes grant/revoke to the existing call log. The row has
// no payload, so it is never replayable; CallerSubject attributes it to the
// person who acted, so it appears in their own Activity. It deliberately
// carries no endpoint kind or generation: those mark a row as a call a
// client made on that endpoint (connection evidence, replay), and a console
// action is not one.
func (g *Gateway) auditAllowance(a ApprovalAllowance, account Account, actorSubject, decision string) {
	if g.audit == nil {
		return
	}
	g.audit.LogCall(CallRecord{
		CallerSubject: actorSubject, AccountIncarnationID: a.AccountIncarnationID, AccountOwnerSubject: account.OwnerSubject,
		Account: a.Account, Tool: a.Tool, OK: true, Connector: a.Connector, Decision: decision,
	})
}

var errAllowanceGrantOutdated = fmt.Errorf("%w: its shared access is out of date", ErrAllowanceStale)

var errAllowancesUnsupported = errors.New("standing allowances are not supported by this store")

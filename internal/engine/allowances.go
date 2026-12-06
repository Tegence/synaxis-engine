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
	ErrAllowanceGoverned    = errors.New("this tool needs approval by workspace policy")
	ErrAllowanceStale       = errors.New("the connection or endpoint for this call has changed")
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
// scope, a lookup error, or a case approvalHandler would refuse — falls
// through to the parked path, which keeps every existing fail-closed check.
func (g *Gateway) allowanceGate(account Account, bare string, direct, parked server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		store, ok := g.allowanceStore()
		sc := auditScopeFrom(ctx)
		if !ok || sc == nil || accountDeliveredOnlyByExactGrant(account) ||
			!g.accountSnapshotLive(account.Name, account.IncarnationID, account.Revision, account.URL) {
			return parked(ctx, req)
		}
		key := allowanceKey{
			Connector: sc.connector, EndpointKind: sc.kind, EndpointGeneration: sc.generation,
			Account: account.Name, AccountIncarnationID: account.IncarnationID,
			ConnectionNamespaceID: account.ConnectionNamespaceID, Tool: bare,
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

// GrantAllowanceFromApproval creates (or returns the existing) standing
// allowance for the gate a durable approval row parked on. The caller has
// already checked the actor's authority over the row's account.
func (g *Gateway) GrantAllowanceFromApproval(ctx context.Context, p PendingCall, actor, actorSubject string) (ApprovalAllowance, error) {
	store, ok := g.allowanceStore()
	if !ok {
		return ApprovalAllowance{}, errAllowancesUnsupported
	}
	if p.PrivateOwnerSubject != "" || strings.TrimSpace(p.Tool) == "" || p.AccountIncarnationID == "" ||
		p.Connector == "" || p.Connector == governancePolicyScope || strings.HasPrefix(p.Connector, "/") {
		return ApprovalAllowance{}, ErrAllowanceNotEligible
	}
	account, found := g.store.Account(p.Account)
	if !found || account.IncarnationID != p.AccountIncarnationID || account.ConnectionNamespaceID != p.ConnectionNamespaceID {
		return ApprovalAllowance{}, ErrAllowanceStale
	}
	if accountDeliveredOnlyByExactGrant(account) {
		return ApprovalAllowance{}, ErrAllowanceNotEligible
	}
	if preset, err := normalizedGovernancePreset(account.ToolOverrides[p.Tool].GovernancePreset); err != nil || preset.requiresApproval() {
		return ApprovalAllowance{}, ErrAllowanceGoverned
	}
	kind, generation, err := g.allowanceEndpoint(ctx, p)
	if err != nil {
		return ApprovalAllowance{}, err
	}
	candidate := "alw_" + newApprovalID()
	a, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID: candidate, Connector: p.Connector, EndpointKind: kind, EndpointGeneration: generation,
		Account: account.Name, AccountIncarnationID: account.IncarnationID, ConnectionNamespaceID: account.ConnectionNamespaceID,
		Tool: p.Tool, GrantedAt: time.Now().UTC(), GrantedBy: actor, GrantedVia: allowanceGrantedVia, SourceApprovalID: p.ID,
	})
	if err != nil {
		return ApprovalAllowance{}, err
	}
	if a.ID == candidate { // an idempotent re-grant writes no second audit row
		g.auditAllowance(a, account, actorSubject, allowanceDecisionGranted)
	}
	return a, nil
}

// allowanceEndpoint resolves the ask-first gate the row parked on. Connector,
// endpoint-bundle and MCP-client slugs share one namespace (ErrEndpointCollision).
func (g *Gateway) allowanceEndpoint(ctx context.Context, p PendingCall) (kind, generation string, err error) {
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
			return endpointKindClient, client.Epoch, nil
		}
	}
	return "", "", ErrAllowanceStale
}

// RevokeAllowance soft-revokes an allowance. The next gated call parks again.
func (g *Gateway) RevokeAllowance(ctx context.Context, id, actor, actorSubject string) (ApprovalAllowance, error) {
	store, ok := g.allowanceStore()
	if !ok {
		return ApprovalAllowance{}, errAllowancesUnsupported
	}
	before, found, err := store.ApprovalAllowance(ctx, id)
	if err != nil {
		return ApprovalAllowance{}, err
	}
	if !found {
		return ApprovalAllowance{}, ErrAllowanceNotFound
	}
	a, err := store.RevokeApprovalAllowance(ctx, id, actor, time.Now().UTC())
	if err != nil {
		return ApprovalAllowance{}, err
	}
	if before.RevokedAt == nil {
		account, _ := g.store.Account(a.Account)
		g.auditAllowance(a, account, actorSubject, allowanceDecisionRevoked)
	}
	return a, nil
}

// allowanceLive reports whether an allowance still matches its gate. Stale
// rows are inert; the console shows them so they can be revoked.
func (g *Gateway) allowanceLive(ctx context.Context, a ApprovalAllowance) bool {
	account, found := g.store.Account(a.Account)
	if !found || account.IncarnationID != a.AccountIncarnationID || account.ConnectionNamespaceID != a.ConnectionNamespaceID {
		return false
	}
	kind, generation, err := g.allowanceEndpoint(ctx, PendingCall{Connector: a.Connector, Account: a.Account, Tool: a.Tool})
	return err == nil && kind == a.EndpointKind && generation == a.EndpointGeneration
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

var errAllowancesUnsupported = errors.New("standing allowances are not supported by this store")

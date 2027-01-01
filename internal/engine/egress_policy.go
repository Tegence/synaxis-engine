package engine

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// Egress policy (docs/adr/0006-governed-praxis-safe-connectors.md, first
// version).
//
// A hosting control plane may mark one MCP client's connections
// approval_required_egress. While the mark is set, every tool call the client
// makes on a connection it holds parks for a human decision unless the tool
// declares readOnlyHint true and does not declare destructiveHint true. A
// tool with no hints parks: the name heuristic of readOnlyTool is not
// trusted here. Such a call never matches a standing allowance ("Always
// allow" is refused for it), and a caller-delegated account is untouched
// (its arguments would be shown to an approver, see approvalHandler).
//
// The mark is read from the store on every call, so setting it holds the
// next call on every Engine instance without a tool-list refresh. The Engine
// does not know why a control plane sets it.

const (
	// EgressPolicyApprovalRequired holds every non-read call for approval.
	EgressPolicyApprovalRequired = "approval_required_egress"
	// controlCapabilityApprovalRequiredEgress tells a control plane this
	// Engine stores and enforces the mark and serves the client approval
	// routes (egress_policy_control.go).
	controlCapabilityApprovalRequiredEgress = "approval-required-egress"
)

var (
	errEgressPolicyInvalid          = errors.New("invalid egress policy")
	errEgressPolicyRevisionMismatch = errors.New("egress policy revision mismatch")
)

// MCPClientEgressPolicyState is one client's egress mark and its monotonic
// revision (0 before the mark has ever been written).
type MCPClientEgressPolicyState struct {
	Policy   string `json:"egressPolicy"`
	Revision int64  `json:"revision"`
}

// MCPClientEgressStore keeps the per-client mark. An empty policy is the
// default (no extra hold).
type MCPClientEgressStore interface {
	MCPClientEgressPolicy(ctx context.Context, clientID string) (string, error)
	SetMCPClientEgressPolicy(ctx context.Context, clientID, policy string) error
}

// MCPClientEgressCASStore extends MCPClientEgressStore with monotonic
// compare-and-set updates so a stale release cannot clear a newer hold.
type MCPClientEgressCASStore interface {
	MCPClientEgressStore
	MCPClientEgressPolicyWithRevision(ctx context.Context, clientID string) (MCPClientEgressPolicyState, error)
	SetMCPClientEgressPolicyWithRevision(ctx context.Context, clientID, policy string, expectedRevision *int64) (MCPClientEgressPolicyState, error)
}

func validEgressPolicy(policy string) bool {
	return policy == "" || policy == EgressPolicyApprovalRequired
}

// strictReadOnlyTool is the egress read test: the tool says it only reads
// and does not say it is destructive. No annotation means it may write.
func strictReadOnlyTool(t mcp.Tool) bool {
	a := t.Annotations
	return a.ReadOnlyHint != nil && *a.ReadOnlyHint && (a.DestructiveHint == nil || !*a.DestructiveHint)
}

// clientEgressHeld reports whether the client's calls are held. A store that
// cannot answer holds (fail closed); a store without the facet never holds.
func (g *Gateway) clientEgressHeld(ctx context.Context, clientID string) (bool, error) {
	store, ok := g.store.(MCPClientEgressStore)
	if !ok {
		return false, nil
	}
	policy, err := store.MCPClientEgressPolicy(ctx, clientID)
	if err != nil {
		return true, err
	}
	return policy == EgressPolicyApprovalRequired, nil
}

// egressHoldsCall reports whether a call on account must park: for the
// client's egress mark (held) or for the runner's outside-write meta.
func egressHoldsCall(held bool, account Account, bare string, tool mcp.Tool, req mcp.CallToolRequest) bool {
	if accountDeliveredOnlyByExactGrant(account) {
		return false
	}
	if held && !strictReadOnlyTool(tool) {
		return true
	}
	return outsideWriteApprovalRequested(req) && !readOnlyTool(tool, bare)
}

// outsideWriteApprovalHandler wraps one tool a workload client holds
// directly (an exact connection). The grant path applies the same test
// inside connectionGrantHandler so a call parks once.
func (g *Gateway) outsideWriteApprovalHandler(slug string, account Account, bare string, tool mcp.Tool, inner server.ToolHandlerFunc) server.ToolHandlerFunc {
	if accountDeliveredOnlyByExactGrant(account) {
		return inner
	}
	parked := g.approvalHandler(slug, account, bare, tool, inner)
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if egressHoldsCall(g.clientEgressHeldBySlug(ctx, slug), account, bare, tool, req) {
			return parked(ctx, req)
		}
		return inner(ctx, req)
	}
}

// clientEgressHeldBySlug answers for a delivery surface (a client slug, or
// the surface an approval row parked on); a surface that is not a held
// client is not held. A failed read holds.
func (g *Gateway) clientEgressHeldBySlug(ctx context.Context, slug string) bool {
	clients, ok := g.mcpClientStore()
	if !ok {
		return false
	}
	client, found, err := lookupActiveMCPClient(ctx, clients, slug)
	if err != nil {
		return true // fail closed: no allowance from an unreadable surface
	}
	if !found {
		return false
	}
	held, err := g.clientEgressHeld(ctx, client.ID)
	return held || err != nil
}

// ---- FileStore ----

func (s *FileStore) egressRevisionLocked(clientID string) int64 {
	if rev := s.mcpClientEgressRevisions[clientID]; rev > 0 {
		return rev
	}
	if s.mcpClientEgress[clientID] != "" {
		// Pre-upgrade FileStore JSON carried policies without revisions; match
		// Postgres's DEFAULT 1 so CAS sees an existing hold cleanly.
		return 1
	}
	return 0
}

func (s *FileStore) MCPClientEgressPolicy(ctx context.Context, clientID string) (string, error) {
	state, err := s.MCPClientEgressPolicyWithRevision(ctx, clientID)
	return state.Policy, err
}

func (s *FileStore) MCPClientEgressPolicyWithRevision(ctx context.Context, clientID string) (MCPClientEgressPolicyState, error) {
	if err := ctx.Err(); err != nil {
		return MCPClientEgressPolicyState{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return MCPClientEgressPolicyState{
		Policy:   s.mcpClientEgress[clientID],
		Revision: s.egressRevisionLocked(clientID),
	}, nil
}

func (s *FileStore) SetMCPClientEgressPolicy(ctx context.Context, clientID, policy string) error {
	_, err := s.SetMCPClientEgressPolicyWithRevision(ctx, clientID, policy, nil)
	return err
}

func (s *FileStore) SetMCPClientEgressPolicyWithRevision(ctx context.Context, clientID, policy string, expectedRevision *int64) (MCPClientEgressPolicyState, error) {
	if !validEgressPolicy(policy) || clientID == "" {
		return MCPClientEgressPolicyState{}, errEgressPolicyInvalid
	}
	if err := ctx.Err(); err != nil {
		return MCPClientEgressPolicyState{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	curRev := s.egressRevisionLocked(clientID)
	if expectedRevision != nil && *expectedRevision != curRev {
		return MCPClientEgressPolicyState{}, errEgressPolicyRevisionMismatch
	}
	before, had := s.mcpClientEgress[clientID]
	beforeRev, hadRev := s.mcpClientEgressRevisions[clientID]
	if policy == "" {
		delete(s.mcpClientEgress, clientID)
	} else {
		if s.mcpClientEgress == nil {
			s.mcpClientEgress = map[string]string{}
		}
		s.mcpClientEgress[clientID] = policy
	}
	if s.mcpClientEgressRevisions == nil {
		s.mcpClientEgressRevisions = map[string]int64{}
	}
	nextRev := curRev + 1
	s.mcpClientEgressRevisions[clientID] = nextRev
	if err := s.saveLocked(); err != nil {
		if had {
			s.mcpClientEgress[clientID] = before
		} else {
			delete(s.mcpClientEgress, clientID)
		}
		if hadRev {
			s.mcpClientEgressRevisions[clientID] = beforeRev
		} else {
			delete(s.mcpClientEgressRevisions, clientID)
		}
		return MCPClientEgressPolicyState{}, err
	}
	return MCPClientEgressPolicyState{Policy: policy, Revision: nextRev}, nil
}

// ---- PgStore ----

// mcpClientEgressSchema has no CHECK constraint (see THE RULE in
// store_pg.go); SetMCPClientEgressPolicy validates the value.
const mcpClientEgressSchema = `
CREATE TABLE IF NOT EXISTS narthex_mcp_client_egress_policies (
    client_id   TEXT PRIMARY KEY,
    policy      TEXT NOT NULL,
    revision    BIGINT NOT NULL DEFAULT 1,
    updated_at  TIMESTAMPTZ NOT NULL
)`

const mcpClientEgressMigrate = `ALTER TABLE narthex_mcp_client_egress_policies ADD COLUMN IF NOT EXISTS revision BIGINT NOT NULL DEFAULT 1`

func (s *PgStore) MCPClientEgressPolicy(ctx context.Context, clientID string) (string, error) {
	state, err := s.MCPClientEgressPolicyWithRevision(ctx, clientID)
	return state.Policy, err
}

func (s *PgStore) MCPClientEgressPolicyWithRevision(ctx context.Context, clientID string) (MCPClientEgressPolicyState, error) {
	var state MCPClientEgressPolicyState
	err := s.pool.QueryRow(ctx, `SELECT policy, revision FROM narthex_mcp_client_egress_policies WHERE client_id=$1`, clientID).Scan(&state.Policy, &state.Revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return MCPClientEgressPolicyState{}, nil
	}
	return state, err
}

func (s *PgStore) SetMCPClientEgressPolicy(ctx context.Context, clientID, policy string) error {
	_, err := s.SetMCPClientEgressPolicyWithRevision(ctx, clientID, policy, nil)
	return err
}

func (s *PgStore) SetMCPClientEgressPolicyWithRevision(ctx context.Context, clientID, policy string, expectedRevision *int64) (MCPClientEgressPolicyState, error) {
	if !validEgressPolicy(policy) || clientID == "" {
		return MCPClientEgressPolicyState{}, errEgressPolicyInvalid
	}
	now := time.Now().UTC()
	var state MCPClientEgressPolicyState
	var err error
	switch {
	case expectedRevision == nil:
		// Keep the row with policy='' on clear so revision advances monotonically.
		err = s.pool.QueryRow(ctx, `
INSERT INTO narthex_mcp_client_egress_policies (client_id, policy, revision, updated_at) VALUES ($1,$2,1,$3)
ON CONFLICT (client_id) DO UPDATE
SET policy=EXCLUDED.policy,
    revision=narthex_mcp_client_egress_policies.revision+1,
    updated_at=EXCLUDED.updated_at
RETURNING policy, revision`, clientID, policy, now).Scan(&state.Policy, &state.Revision)
	case *expectedRevision < 0:
		return MCPClientEgressPolicyState{}, errEgressPolicyRevisionMismatch
	case *expectedRevision == 0:
		err = s.pool.QueryRow(ctx, `
INSERT INTO narthex_mcp_client_egress_policies (client_id, policy, revision, updated_at) VALUES ($1,$2,1,$3)
ON CONFLICT (client_id) DO NOTHING
RETURNING policy, revision`, clientID, policy, now).Scan(&state.Policy, &state.Revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return MCPClientEgressPolicyState{}, errEgressPolicyRevisionMismatch
		}
	default:
		err = s.pool.QueryRow(ctx, `
UPDATE narthex_mcp_client_egress_policies
SET policy=$2, revision=revision+1, updated_at=$3
WHERE client_id=$1 AND revision=$4
RETURNING policy, revision`, clientID, policy, now, *expectedRevision).Scan(&state.Policy, &state.Revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return MCPClientEgressPolicyState{}, errEgressPolicyRevisionMismatch
		}
	}
	return state, err
}

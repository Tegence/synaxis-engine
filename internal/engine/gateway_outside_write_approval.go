package engine

import "github.com/mark3labs/mcp-go/mcp"

// Outside write approval (docs/PRAXIS_ORGANIZATION_ACCESS.md, "Agents with
// other connections").
//
// A Praxis organization may let agents that also have other connections
// read Praxis. What such an agent read must not leave through one of those
// connections unseen, so once it has read Praxis, Platform's cloud runner
// sends params._meta["io.synaxis/outside-write-approval"] on every tools/call
// that is not caller-delegated. On a workload client endpoint, such a call
// to a write tool parks for a human decision exactly as a require_approval
// policy does (approvalHandler). The parked row's caller subject is the
// agent, so its owner sees it as their own approval. Read tools pass, and a
// caller-delegated account (praxis itself) is never parked: its arguments
// would be shown to a Synaxis approver.
//
// The meta only ever adds a hold, so a caller that omits it gains nothing
// it did not already have; only Platform's runner holds a workload client's
// token. A call without the meta is untouched. The hold itself is applied
// with the egress mark in egress_policy.go.

const (
	outsideWriteApprovalMetaKey = "io.synaxis/outside-write-approval"
	// controlCapabilityOutsideWriteApproval tells Platform this Engine
	// honours the meta, so it may admit agents with other connections.
	controlCapabilityOutsideWriteApproval = "outside-write-approval"
)

// outsideWriteApprovalRequested reports a call that asks for the hold.
func outsideWriteApprovalRequested(req mcp.CallToolRequest) bool {
	if req.Params.Meta == nil {
		return false
	}
	value, _ := req.Params.Meta.AdditionalFields[outsideWriteApprovalMetaKey].(string)
	return value != ""
}

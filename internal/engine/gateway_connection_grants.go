package engine

import (
	"context"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// Authorization wraps both approval and final dispatch. Revocation or expiry
// during an approval wait must not release a call.
func (g *Gateway) connectionGrantHandler(slug, grantID string, account Account, bare string, tool mcp.Tool, inner server.ToolHandlerFunc) server.ToolHandlerFunc {
	guarded := func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		client, ok := g.clientMayUseGrantedTool(ctx, slug, grantID, account, bare)
		if !ok {
			return mcp.NewToolResultError("this shared tool grant is no longer available"), nil
		}
		return inner(withMemberCaller(ctx, memberCaller{subject: client.Subject, workload: client.Kind == MCPClientKindWorkload}), req)
	}
	parked := g.approvalHandler(slug, account, bare, tool, guarded)
	var dispatch server.ToolHandlerFunc = guarded
	// Pre-existing behaviour: a shared grant parks only tools readOnlyTool
	// classifies as mutating (annotation, else name heuristic).
	if !readOnlyTool(tool, bare) {
		dispatch = g.allowanceGate(account, bare, guarded, parked)
	}
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		client, ok := g.clientMayUseGrantedTool(ctx, slug, grantID, account, bare)
		if !ok {
			return mcp.NewToolResultError("this shared tool grant is no longer available"), nil
		}
		ctx = withMemberCaller(ctx, memberCaller{subject: client.Subject, workload: client.Kind == MCPClientKindWorkload})
		// A workload client under an egress mark, or a run that has read
		// Praxis, parks with the stricter read test and never through a
		// standing allowance (egress_policy.go).
		if client.Kind == MCPClientKindWorkload {
			held, err := g.clientEgressHeld(ctx, client.ID)
			if egressHoldsCall(held || err != nil, account, bare, tool, req) {
				return parked(ctx, req)
			}
		}
		return dispatch(ctx, req)
	}
}
func (g *Gateway) clientMayUseGrantedTool(ctx context.Context, slug, grantID string, snapshot Account, bare string) (MCPClient, bool) {
	clients, ok := g.mcpClientStore()
	if !ok {
		return MCPClient{}, false
	}
	client, found, err := lookupActiveMCPClient(ctx, clients, slug)
	if err != nil || !found {
		return MCPClient{}, false
	}
	account, found := g.store.Account(snapshot.Name)
	if !found || account.IncarnationID != snapshot.IncarnationID || account.Revision != snapshot.Revision {
		return MCPClient{}, false
	}
	store, ok := g.store.(ConnectionGrantStore)
	if !ok {
		return MCPClient{}, false
	}
	if account.OwnerSubject != "" {
		allowed, err := store.SubjectAllowed(ctx, account.OwnerSubject)
		if err != nil || !allowed {
			return MCPClient{}, false
		}
	}
	grants, err := store.ConnectionGrants(ctx)
	if err != nil {
		return MCPClient{}, false
	}
	for _, grant := range grants {
		if grant.ID == grantID && connectionGrantAllows(grant, account, client.Subject, bare, time.Now()) {
			return client, true
		}
	}
	return MCPClient{}, false
}

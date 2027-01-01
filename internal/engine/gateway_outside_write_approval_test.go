package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestOutsideWriteApprovalParksOnlyRequestedWrites(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	g.SetApprovalTimeout(60 * time.Millisecond)
	account, ok := g.store.Account("linear")
	if !ok {
		t.Fatal("account linear missing")
	}
	ctx := withMemberCaller(context.Background(), memberCaller{subject: "agt_owned", workload: true, clientID: "mcl_agent"})
	sent := 0
	inner := func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		sent++
		return mcp.NewToolResultText("sent"), nil
	}
	request := func(name string, hold bool) mcp.CallToolRequest {
		req := mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "linear__" + name, Arguments: map[string]any{"title": "x"}}}
		if hold {
			req.Params.Meta = &mcp.Meta{AdditionalFields: map[string]any{outsideWriteApprovalMetaKey: "praxis"}}
		}
		return req
	}
	write := g.outsideWriteApprovalHandler("agent", account, "save_issue", mcp.NewTool("save_issue"), inner)
	read := g.outsideWriteApprovalHandler("agent", account, "get_issue", mcp.Tool{Name: "get_issue"}, inner)

	// Without the meta nothing changes.
	if result, err := write(ctx, request("save_issue", false)); err != nil || result.IsError || sent != 1 {
		t.Fatalf("write without hold: result=%+v err=%v sent=%d; want dispatched", result, err, sent)
	}
	// A read tool passes even with the meta.
	if result, err := read(ctx, request("get_issue", true)); err != nil || result.IsError || sent != 2 {
		t.Fatalf("read with hold: result=%+v err=%v sent=%d; want dispatched", result, err, sent)
	}
	// A write tool with the meta parks; nobody decides, so it expires unsent.
	result, err := write(ctx, request("save_issue", true))
	if err != nil || result == nil || !result.IsError || sent != 2 {
		t.Fatalf("write with hold: result=%+v err=%v sent=%d; want parked and not sent", result, err, sent)
	}
	if text := result.Content[0].(mcp.TextContent).Text; !strings.Contains(text, "approval expired") {
		t.Fatalf("write with hold: %q; want approval expired", text)
	}
	pending, err := g.PendingApprovals(context.Background())
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending approvals = %+v err=%v; want one", pending, err)
	}
	if pending[0].CallerSubject != "agt_owned" || pending[0].Tool != "save_issue" || pending[0].Kind != "write" {
		t.Fatalf("parked row = %+v; want the agent's save_issue write", pending[0])
	}
}

func TestOutsideWriteApprovalApprovedCallIsSent(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	g.SetApprovalTimeout(5 * time.Second)
	account, _ := g.store.Account("linear")
	ctx := withMemberCaller(context.Background(), memberCaller{subject: "agt_owned", workload: true})
	sent := 0
	inner := func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		sent++
		return mcp.NewToolResultText("sent"), nil
	}
	write := g.outsideWriteApprovalHandler("agent", account, "save_issue", mcp.NewTool("save_issue"), inner)
	req := mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "linear__save_issue"}}
	req.Params.Meta = &mcp.Meta{AdditionalFields: map[string]any{outsideWriteApprovalMetaKey: "praxis"}}
	done := make(chan *mcp.CallToolResult, 1)
	go func() {
		result, _ := write(ctx, req)
		done <- result
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		pending, _ := g.PendingApprovals(context.Background())
		if len(pending) == 1 {
			if err := g.Decide(context.Background(), pending[0].ID, "approved"); err != nil {
				t.Fatalf("decide: %v", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("call never parked")
		}
		time.Sleep(10 * time.Millisecond)
	}
	result := <-done
	if result == nil || result.IsError || sent != 1 {
		t.Fatalf("approved call: result=%+v sent=%d; want sent once", result, sent)
	}
}

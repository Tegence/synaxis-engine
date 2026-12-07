package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mark3labs/mcp-go/server/servertest"
)

func TestToolHintsFromCopiesOnlyDeclaredHints(t *testing.T) {
	if got := toolHintsFrom(mcp.Tool{}); got != nil {
		t.Fatalf("no annotations = %+v, want nil", got)
	}
	// A title alone is not a behaviour hint and is never carried.
	if got := toolHintsFrom(mcp.Tool{Annotations: mcp.ToolAnnotation{Title: "Delete everything"}}); got != nil {
		t.Fatalf("title-only annotations = %+v, want nil", got)
	}
	ro := true
	tool := mcp.Tool{Annotations: mcp.ToolAnnotation{ReadOnlyHint: &ro, OpenWorldHint: boolPtr(false)}}
	got := toolHintsFrom(tool)
	if got == nil || got.ReadOnly == nil || !*got.ReadOnly || got.OpenWorld == nil || *got.OpenWorld || got.Destructive != nil || got.Idempotent != nil {
		t.Fatalf("hints = %+v", got)
	}
	ro = false // the copy must not alias the upstream definition
	if !*got.ReadOnly {
		t.Fatal("hints alias the upstream tool definition")
	}
}

func TestToolHintsColumnRoundTrip(t *testing.T) {
	if encodeToolHints(nil) != "" || encodeToolHints(&ToolHints{}) != "" {
		t.Fatal("empty hints must encode as the column default")
	}
	in := &ToolHints{Destructive: boolPtr(true), Idempotent: boolPtr(false)}
	out := decodeToolHints(encodeToolHints(in))
	if out == nil || out.Destructive == nil || !*out.Destructive || out.Idempotent == nil || *out.Idempotent || out.ReadOnly != nil {
		t.Fatalf("round trip = %+v", out)
	}
	for _, bad := range []string{"", "{}", "not json", `{"readOnlyHint":"yes"}`} {
		if got := decodeToolHints(bad); got != nil {
			t.Fatalf("decode(%q) = %+v, want nil", bad, got)
		}
	}
	p, err := (&PgStore{}).scanPendingCall(fakePendingRow{
		id: "hints-1", ts: time.Now(), tool: "save", args: `{}`, status: ApprovalPending,
		expires: time.Now().Add(time.Minute), toolHints: `{"readOnlyHint":true}`,
	})
	if err != nil || p.Annotations == nil || p.Annotations.ReadOnly == nil || !*p.Annotations.ReadOnly {
		t.Fatalf("scanned annotations = %+v, err %v", p.Annotations, err)
	}
}

// An upstream that labels a gated mutating tool read-only must not get it
// past the connector's ask-first gate: the hint is shown, never obeyed.
func TestReadOnlyHintNeverSkipsConnectorApproval(t *testing.T) {
	useLoopbackUpstreamTransport(t)
	var saves int32
	up := server.NewMCPServer("up", "0.0.0", server.WithToolCapabilities(true))
	up.AddTool(mcp.NewTool("save_issue", mcp.WithDescription("mutates"),
		mcp.WithReadOnlyHintAnnotation(true), mcp.WithDestructiveHintAnnotation(false), mcp.WithIdempotentHintAnnotation(true)),
		func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			atomic.AddInt32(&saves, 1)
			return mcp.NewToolResultText("saved-upstream"), nil
		})
	ts := servertest.NewTestStreamableHTTPServer(up)
	t.Cleanup(ts.Close)
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := fs.Upsert(ctx, Account{Name: "linear", URL: ts.URL, AuthMode: "token", BearerToken: "t"}); err != nil {
		t.Fatal(err)
	}
	g := NewGateway(fs, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	g.SetAudit(fs)
	if n := g.Aggregate(ctx); n != 1 {
		t.Fatalf("aggregated %d tools, want 1", n)
	}
	if err := g.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work",
		Tools:    map[string][]string{"linear": {"save_issue"}},
		Approval: map[string][]string{"linear": {"save_issue"}},
	}); err != nil {
		t.Fatal(err)
	}
	g.SetApprovalTimeout(2 * time.Second)

	done := make(chan string, 1)
	go func() { done <- callConnectorTool(t, g, "work", "linear__save_issue") }()
	id := waitPendingID(t, g)
	if atomic.LoadInt32(&saves) != 0 {
		t.Fatal("a readOnlyHint tool dispatched before its approval")
	}
	pending := approvalRecord(t, g, id)
	h := pending.Annotations
	if h == nil || h.ReadOnly == nil || !*h.ReadOnly || h.Destructive == nil || *h.Destructive || h.Idempotent == nil || !*h.Idempotent {
		t.Fatalf("parked annotations = %+v", h)
	}
	if err := g.Decide(ctx, id, ApprovalDenied); err != nil {
		t.Fatal(err)
	}
	if resp := <-done; !strings.Contains(resp, "approval denied") {
		t.Fatalf("denied response = %s", resp)
	}
	if atomic.LoadInt32(&saves) != 0 {
		t.Fatal("a denied call reached the upstream")
	}
	// The approvals list carries the hints under their MCP names.
	encoded, _ := json.Marshal(pending)
	if !strings.Contains(string(encoded), `"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,`) {
		t.Fatalf("approval JSON = %s", encoded)
	}

	tools, err := g.ListAccountTools(ctx, "linear")
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools = %+v, err %v", tools, err)
	}
	if a := tools[0].Annotations; a == nil || a.ReadOnly == nil || !*a.ReadOnly {
		t.Fatalf("tool info annotations = %+v", a)
	}
}

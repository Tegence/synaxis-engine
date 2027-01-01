package engine

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func TestDestructiveTool(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hints mcp.ToolAnnotation
		want  bool
	}{
		{"refund_order", mcp.ToolAnnotation{DestructiveHint: boolp(true)}, true},
		{"delete_draft", mcp.ToolAnnotation{DestructiveHint: boolp(false)}, false},
		{"deleteDraft", mcp.ToolAnnotation{}, true},
		{"purge-cache", mcp.ToolAnnotation{ReadOnlyHint: boolp(false)}, true},
		{"list_deleted", mcp.ToolAnnotation{ReadOnlyHint: boolp(true)}, false},
		{"create_order", mcp.ToolAnnotation{}, false},
	} {
		if got := destructiveTool(mcp.Tool{Name: tc.name, Annotations: tc.hints}, tc.name); got != tc.want {
			t.Errorf("destructiveTool(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// destructiveConsole is a connection with one tool of each kind.
func destructiveConsole(t *testing.T) (*http.ServeMux, string, *Gateway) {
	t.Helper()
	mux, tok, g := newConnectorConsole(t, map[string][]string{"linear": {"list_orders", "create_order", "delete_order"}})
	g.SetApprovalTimeout(5 * time.Second)
	// A provider that marks nothing, so the names decide.
	listed := g.listTools
	g.listTools = func(ctx context.Context, a Account) ([]mcp.Tool, error) {
		tools, err := listed(ctx, a)
		for i := range tools {
			tools[i].Annotations = mcp.ToolAnnotation{}
		}
		return tools, err
	}
	if _, err := g.ReplaceAccount(t.Context(), "linear"); err != nil {
		t.Fatal(err)
	}
	return mux, tok, g
}

func liveToolHandler(t *testing.T, g *Gateway, bare string) server.ToolHandlerFunc {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, ct := range g.cached["linear"] {
		if ct.sourceName == bare {
			return ct.handler
		}
	}
	t.Fatalf("%s is not live", bare)
	return nil
}

func listedPresets(t *testing.T, g *Gateway) map[string]GovernancePreset {
	t.Helper()
	tools, err := g.ListAccountTools(t.Context(), "linear")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]GovernancePreset{}
	for _, tool := range tools {
		out[tool.Name] = tool.GovernancePreset
	}
	return out
}

func TestConnectionAsksBeforeDestructiveTools(t *testing.T) {
	mux, tok, g := destructiveConsole(t)
	if presets := listedPresets(t, g); presets["delete_order"] != "" {
		t.Fatalf("a connection made without the setting asks: %v", presets)
	}

	rec, got := doJSON(t, mux, tok, http.MethodPatch, "/api/servers/linear", `{"askBeforeDestructive":true}`)
	if rec.Code != http.StatusOK || got["askBeforeDestructive"] != true {
		t.Fatalf("turn on = %d %v", rec.Code, got)
	}
	presets := listedPresets(t, g)
	if presets["delete_order"] != GovernancePresetSafeWrite || presets["create_order"] != "" || presets["list_orders"] != "" {
		t.Fatalf("presets = %v, want only delete_order to ask", presets)
	}
	account, _ := g.store.Account("linear")
	for bare, want := range map[string]bool{"delete_order": true, "create_order": false, "gone": true} {
		if preset, err := g.liveToolGovernance(account, bare); err != nil || preset.requiresApproval() != want {
			t.Errorf("%s asks = %v (%v), want %v", bare, preset.requiresApproval(), err, want)
		}
	}
	if !g.approvalRequiredNow(t.Context(), CallRecord{Account: "linear", Tool: "delete_order"}) {
		t.Error("a replay of delete_order would skip the approval")
	}

	// The live tool parks, and a refusal reaches the agent.
	done := make(chan *mcp.CallToolResult, 1)
	handler := liveToolHandler(t, g, "delete_order")
	go func() {
		result, _ := handler(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "linear__delete_order", Arguments: map[string]any{"id": "A-1"}}})
		done <- result
	}()
	var parked []PendingCall
	for deadline := time.Now().Add(3 * time.Second); len(parked) == 0 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		parked, _ = g.PendingApprovals(t.Context())
	}
	if len(parked) != 1 || parked[0].Tool != "delete_order" {
		t.Fatalf("parked = %+v", parked)
	}
	if err := g.Decide(t.Context(), parked[0].ID, ApprovalDenied); err != nil {
		t.Fatal(err)
	}
	if result := <-done; result == nil || !result.IsError || !strings.Contains(result.Content[0].(mcp.TextContent).Text, "approval denied") {
		t.Fatalf("denied call = %+v", result)
	}

	// Renaming a tool must not change whether it asks; "Standard" must.
	if rec, got = doJSON(t, mux, tok, http.MethodPut, "/api/servers/linear/tools/delete_order", `{"description":"Delete an order.","governancePreset":"safe_write"}`); rec.Code != http.StatusOK || got["governancePreset"] != "safe_write" {
		t.Fatalf("describe = %d %v", rec.Code, got)
	}
	if rec, got = doJSON(t, mux, tok, http.MethodPut, "/api/servers/linear/tools/delete_order", `{"governancePreset":""}`); rec.Code != http.StatusOK || got["governancePreset"] != nil {
		t.Fatalf("standard = %d %v", rec.Code, got)
	}
	if presets := listedPresets(t, g); presets["delete_order"] != "" {
		t.Fatalf("delete_order still asks: %v", presets)
	}

	// Off again: the setting leaves nothing behind.
	if rec, got = doJSON(t, mux, tok, http.MethodPatch, "/api/servers/linear", `{"askBeforeDestructive":false}`); rec.Code != http.StatusOK || got["askBeforeDestructive"] != false {
		t.Fatalf("turn off = %d %v", rec.Code, got)
	}
	account, _ = g.store.Account("linear")
	if _, left := account.ToolOverrides[destructiveDefaultKey]; left {
		t.Fatalf("overrides = %v", account.ToolOverrides)
	}
}

func TestDestructiveToolReadsTheProvidersHints(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name        string
		readOnly    *bool
		destructive *bool
		want        bool
	}{
		{"delete_order", nil, nil, true},
		{"deleteOrder", nil, nil, true},
		{"create_order", nil, nil, false},
		{"list_deleted", &yes, nil, false},
		{"list_orders", &yes, &yes, false}, // the hint says nothing about a read
		{"refund_order", &no, &yes, true},
		{"delete_draft", &no, &no, false},
	} {
		tool := mcp.Tool{Name: tc.name, Annotations: mcp.ToolAnnotation{ReadOnlyHint: tc.readOnly, DestructiveHint: tc.destructive}}
		if got := destructiveTool(tool, tc.name); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNewConnectionKeepsItsDestructiveAnswer(t *testing.T) {
	mux, tok, g := destructiveConsole(t)
	for prefix, body := range map[string]string{
		"asks": `{"name":"Asks","toolPrefix":"asks","url":"https://asks.example/mcp","askBeforeDestructive":true}`,
		"not":  `{"name":"Not","toolPrefix":"not","url":"https://not.example/mcp"}`,
	} {
		rec, got := doJSON(t, mux, tok, http.MethodPost, "/api/servers", body)
		if rec.Code != http.StatusCreated || got["askBeforeDestructive"] != (prefix == "asks") {
			t.Fatalf("create %s = %d %v", prefix, rec.Code, got)
		}
		if account, _ := g.store.Account(prefix); account.AsksBeforeDestructive() != (prefix == "asks") {
			t.Fatalf("%s overrides = %v", prefix, account.ToolOverrides)
		}
	}
}

func TestDestructiveDefaultIsNotForDelegatedAccounts(t *testing.T) {
	account := Account{CallerDelegated: true, ToolOverrides: withDestructiveDefault(nil, true)}
	if preset, _ := account.toolGovernance("delete_order", true); account.AsksBeforeDestructive() || preset != "" {
		t.Fatalf("delegated account asks: %q", preset)
	}
}

func TestOneApprovalPassesAnEgressHoldAndTheToolPolicy(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	egressTestClient(t, g)
	g.SetApprovalTimeout(5 * time.Second)
	sent := 0
	send := governedWrite(t, g, "send", &sent)
	done := make(chan string, 1)
	go func() { done <- send("agt_owned", map[string]any{"to": "ada"}) }()
	parked := waitPending(t, g, "agt_owned")
	names := (&ConsoleAPI{store: g.store}).approvalAgentNames(t.Context(), []PendingCall{parked})
	if clients, _ := g.store.(MCPClientStore).MCPClients(t.Context()); len(clients) != 1 || clients[0].Name == "" || names[parked.Connector] != clients[0].Name {
		t.Errorf("agent of %q = %v, want the name in %+v", parked.Connector, names, clients)
	}
	if err := g.Decide(t.Context(), parked.ID, ApprovalApproved); err != nil {
		t.Fatal(err)
	}
	select {
	case text := <-done:
		if text != "sent" || sent != 1 {
			t.Fatalf("after one approval: %q, sent %d", text, sent)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the same call asked a second time")
	}
}

package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

// TestListAccountToolsSizeBytes covers SOUR-10 (docs/design-upgrades/README.md
// §7 item 1): the tool catalog needs a real per-tool definition byte size
// instead of the hardcoded "Unknown" the frontend previously had no data for.
func TestListAccountToolsSizeBytes(t *testing.T) {
	g := newConnectorTestGateway(t, map[string][]string{
		"acct": {"search", "create_page"},
	})
	tools, err := g.ListAccountTools(context.Background(), "acct")
	if err != nil {
		t.Fatalf("ListAccountTools: %v", err)
	}
	if len(tools) != 2 {
		t.Fatalf("want 2 tools, got %d", len(tools))
	}
	for _, tool := range tools {
		if tool.SizeBytes <= 0 {
			t.Errorf("tool %q: want positive SizeBytes, got %d", tool.Name, tool.SizeBytes)
		}
		// Sanity bound: a two-word test tool's wire definition should be a
		// small fixed-overhead JSON object, not something wildly larger (a
		// regression that accidentally serialized, say, the whole Account
		// would blow well past this).
		if tool.SizeBytes > 500 {
			t.Errorf("tool %q: SizeBytes %d looks too large for a minimal test tool", tool.Name, tool.SizeBytes)
		}
	}
	// The field must actually reach the wire — writeJSON serializes ToolInfo
	// directly with no intermediate DTO, so a plain marshal round-trip is
	// sufficient to catch a future accidental omitempty/rename.
	encoded, err := json.Marshal(tools[0])
	if err != nil {
		t.Fatalf("marshal ToolInfo: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := decoded["sizeBytes"]; !ok {
		t.Errorf("encoded ToolInfo missing sizeBytes field: %s", encoded)
	}
	if len(tools[0].InputSchema) == 0 || !json.Valid(tools[0].InputSchema) {
		t.Errorf("tool %q: want valid non-empty InputSchema, got %s", tools[0].Name, tools[0].InputSchema)
	}
	if _, ok := decoded["inputSchema"]; !ok {
		t.Errorf("encoded ToolInfo missing inputSchema field: %s", encoded)
	}
}

// TestToolInfoSizeBytesMatchesWhatClientsReceive: a tool's reported size is
// its advertised definition (alias, override description, label-stamped
// title), so the sizes of a connector's tools add up to the connector's own
// exposure stats rather than to the raw upstream definitions.
func TestToolInfoSizeBytesMatchesWhatClientsReceive(t *testing.T) {
	mux, tok, g := newConnectorConsole(t, map[string][]string{"notion": {"search", "fetch", "create_page"}})
	if rec, _ := doJSON(t, mux, tok, http.MethodPatch, "/api/servers/notion", `{"label":"Tegence workspace"}`); rec.Code != http.StatusOK {
		t.Fatalf("label = %d %s", rec.Code, rec.Body)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPut, "/api/servers/notion/tools/search",
		`{"alias":"find_pages","description":"Find pages anywhere in the Tegence workspace, including archived ones.","enabled":true}`); rec.Code != http.StatusOK {
		t.Fatalf("policy = %d %s", rec.Code, rec.Body)
	}

	tools, err := g.ListAccountTools(context.Background(), "notion")
	if err != nil {
		t.Fatalf("ListAccountTools: %v", err)
	}
	size := map[string]int{}
	for _, tool := range tools {
		size[tool.Name] = tool.SizeBytes
	}
	account, _ := g.store.Account("notion")
	raw := mcp.NewTool("notion__search", mcp.WithDescription("test tool search"))
	rawBytes, _ := json.Marshal(raw)
	if size["search"] == len(rawBytes) || size["search"] != advertisedToolSize(account, raw, "search") {
		t.Fatalf("search size = %d, want the advertised %d (raw upstream is %d)", size["search"], advertisedToolSize(account, raw, "search"), len(rawBytes))
	}

	rec, got := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"Research","tools":{"notion":["search","fetch"]}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create connector = %d %s", rec.Code, rec.Body)
	}
	if exposed := int(got["exposedBytes"].(float64)); exposed != size["search"]+size["fetch"] {
		t.Fatalf("connector exposes %d bytes, tool sizes add up to %d", exposed, size["search"]+size["fetch"])
	}
	if total := int(got["totalBytes"].(float64)); total != size["search"]+size["fetch"]+size["create_page"] {
		t.Fatalf("connector total %d bytes, tool sizes add up to %d", total, size["search"]+size["fetch"]+size["create_page"])
	}
}

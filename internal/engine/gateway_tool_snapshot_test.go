package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

// dropToolSnapshot forgets an account's tool snapshot, so the next console
// read has to list live.
func dropToolSnapshot(g *Gateway, name string) {
	g.mu.Lock()
	delete(g.toolSnapshots, name)
	g.mu.Unlock()
}

// countingUpstream is a listTools seam whose tool set can change and which
// counts every upstream tools/list.
type countingUpstream struct {
	mu    sync.Mutex
	tools map[string][]string
	dials atomic.Int32
}

func (u *countingUpstream) set(account string, bare ...string) {
	u.mu.Lock()
	u.tools[account] = bare
	u.mu.Unlock()
}

func (u *countingUpstream) list(_ context.Context, a Account) ([]mcp.Tool, error) {
	u.dials.Add(1)
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []mcp.Tool
	for _, bare := range u.tools[a.Name] {
		out = append(out, mcp.NewTool(a.Name+"__"+bare, mcp.WithDescription("test tool "+bare)))
	}
	return out, nil
}

func newSnapshotConsole(t *testing.T, account string, bare ...string) (*http.ServeMux, string, *Gateway, *countingUpstream) {
	t.Helper()
	mux, token, g := newConnectorConsole(t, map[string][]string{account: bare})
	up := &countingUpstream{tools: map[string][]string{account: bare}}
	g.listTools = up.list
	return mux, token, g, up
}

func toolNames(t *testing.T, mux *http.ServeMux, token, method, path, body string) []string {
	t.Helper()
	rec, _ := doJSON(t, mux, token, method, path, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s %s = %d %s", method, path, rec.Code, rec.Body)
	}
	var tools []ToolInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &tools); err != nil {
		t.Fatalf("decode tools: %v", err)
	}
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		name := tool.Name
		if !tool.Enabled {
			name += "(off)"
		}
		names = append(names, name)
	}
	return names
}

// TestConsoleToolReadsDoNotDialTheUpstream: after aggregation, console tool
// reads (the catalog, the connector builder, policy edits) are answered from
// the aggregated snapshot; only an explicit refresh or a re-aggregation
// lists upstream again.
func TestConsoleToolReadsDoNotDialTheUpstream(t *testing.T) {
	mux, token, _, up := newSnapshotConsole(t, "notion", "search", "fetch")

	for range 3 {
		if got := toolNames(t, mux, token, http.MethodGet, "/api/servers/notion/tools", ""); !eq(got, []string{"search", "fetch"}) {
			t.Fatalf("tools = %v", got)
		}
	}
	if got := up.dials.Load(); got != 0 {
		t.Fatalf("console tool reads dialed the upstream %d times", got)
	}

	// Disabling a tool re-aggregates once; the disabled tool stays listed so
	// it can be re-enabled, still without another dial.
	toolNames(t, mux, token, http.MethodPut, "/api/servers/notion/tools", `{"disabled":["fetch"]}`)
	if got := up.dials.Load(); got != 1 {
		t.Fatalf("bulk curation dialed %d times, want 1", got)
	}
	if got := toolNames(t, mux, token, http.MethodGet, "/api/servers/notion/tools", ""); !eq(got, []string{"search", "fetch(off)"}) || up.dials.Load() != 1 {
		t.Fatalf("tools after curation = %v after %d dials", got, up.dials.Load())
	}

	// A one-tool policy edit dials once, for the re-aggregation it needs.
	rec, _ := doJSON(t, mux, token, http.MethodPut, "/api/servers/notion/tools/search", `{"alias":"","description":"Find pages.","enabled":true}`)
	if rec.Code != http.StatusOK || up.dials.Load() != 2 {
		t.Fatalf("policy edit = %d %s after %d dials, want 2", rec.Code, rec.Body, up.dials.Load())
	}

	// An upstream change is not seen until someone asks for a refresh.
	up.set("notion", "search", "fetch", "create_page")
	if got := toolNames(t, mux, token, http.MethodGet, "/api/servers/notion/tools", ""); len(got) != 2 {
		t.Fatalf("snapshot read = %v, want the two aggregated tools", got)
	}
	if got := toolNames(t, mux, token, http.MethodPost, "/api/servers/notion/tools/refresh", ""); !eq(got, []string{"search", "fetch(off)", "create_page"}) || up.dials.Load() != 3 {
		t.Fatalf("refresh = %v after %d dials, want 3", got, up.dials.Load())
	}
	if got := toolNames(t, mux, token, http.MethodGet, "/api/servers/notion/tools", ""); len(got) != 3 || up.dials.Load() != 3 {
		t.Fatalf("read after refresh = %v after %d dials", got, up.dials.Load())
	}
}

// TestToolSnapshotFollowsCredentialsAndIncarnation: new credentials serve the
// list they produce, and a deleted then recreated name never serves its
// predecessor's tools.
func TestToolSnapshotFollowsCredentialsAndIncarnation(t *testing.T) {
	mux, token, g, up := newSnapshotConsole(t, "notion", "search")

	up.set("notion", "search", "other_workspace_tool")
	if rec, _ := doJSON(t, mux, token, http.MethodPut, "/api/servers/notion/token", `{"token":"replacement"}`); rec.Code != http.StatusOK {
		t.Fatalf("replace token = %d %s", rec.Code, rec.Body)
	}
	if got := toolNames(t, mux, token, http.MethodGet, "/api/servers/notion/tools", ""); !eq(got, []string{"search", "other_workspace_tool"}) {
		t.Fatalf("tools after new credentials = %v", got)
	}

	// An OAuth re-authorization keeps the row's revision; the completion's
	// re-aggregation (AddAccountForIncarnation) replaces the snapshot.
	up.set("notion", "search", "after_reauth")
	account, _ := g.store.Account("notion")
	if _, err := g.AddAccountForIncarnation(context.Background(), "notion", account.IncarnationID); err != nil {
		t.Fatalf("re-aggregate after OAuth: %v", err)
	}
	before := up.dials.Load()
	if got := toolNames(t, mux, token, http.MethodGet, "/api/servers/notion/tools", ""); !eq(got, []string{"search", "after_reauth"}) || up.dials.Load() != before {
		t.Fatalf("tools after re-authorization = %v after %d dials", got, up.dials.Load()-before)
	}

	if rec, _ := doJSON(t, mux, token, http.MethodDelete, "/api/servers/notion", ""); rec.Code/100 != 2 {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	g.mu.Lock()
	_, kept := g.toolSnapshots["notion"]
	g.mu.Unlock()
	if kept {
		t.Fatal("a deleted account kept its tool snapshot")
	}
	up.set("notion", "recreated_only")
	if err := g.store.Upsert(context.Background(), Account{Name: "notion", URL: "http://unused", AuthMode: "token", BearerToken: "t2"}); err != nil {
		t.Fatal(err)
	}
	before = up.dials.Load()
	if got := toolNames(t, mux, token, http.MethodGet, "/api/servers/notion/tools", ""); !eq(got, []string{"recreated_only"}) || up.dials.Load() != before+1 {
		t.Fatalf("recreated account tools = %v after %d dials", got, up.dials.Load()-before)
	}
	// That live listing is kept for the next read.
	if got := toolNames(t, mux, token, http.MethodGet, "/api/servers/notion/tools", ""); !eq(got, []string{"recreated_only"}) || up.dials.Load() != before+1 {
		t.Fatalf("second read = %v after %d dials", got, up.dials.Load()-before)
	}
}

// TestToolSnapshotFence: a snapshot answers only for the exact row it was
// taken from, and an ownership-only rebind carries it to the new revision.
func TestToolSnapshotFence(t *testing.T) {
	g := newConnectorTestGateway(t, map[string][]string{"acct": {"search"}})
	a := Account{Name: "acct", IncarnationID: "inc-1", Revision: 3, URL: "https://a.example/mcp"}
	g.mu.Lock()
	g.storeToolSnapshotLocked(a, []mcp.Tool{mcp.NewTool("acct__search")})
	g.mu.Unlock()

	for name, other := range map[string]Account{
		"revision":    {Name: "acct", IncarnationID: "inc-1", Revision: 4, URL: a.URL},
		"incarnation": {Name: "acct", IncarnationID: "inc-2", Revision: 3, URL: a.URL},
		"url":         {Name: "acct", IncarnationID: "inc-1", Revision: 3, URL: "https://b.example/mcp"},
	} {
		if _, ok := g.cachedAccountTools(other); ok {
			t.Errorf("snapshot answered for a different %s", name)
		}
	}
	if tools, ok := g.cachedAccountTools(a); !ok || len(tools) != 1 {
		t.Fatalf("snapshot for its own row = %v %v", tools, ok)
	}

	moved := a
	moved.Revision = 4
	g.mu.Lock()
	g.rebindToolSnapshotLocked(moved, 3)
	g.mu.Unlock()
	if _, ok := g.cachedAccountTools(moved); !ok {
		t.Fatal("rebind dropped the snapshot")
	}
	g.mu.Lock()
	g.rebindToolSnapshotLocked(Account{Name: "acct", IncarnationID: "inc-1", Revision: 6}, 5)
	g.mu.Unlock()
	if _, ok := g.cachedAccountTools(moved); ok {
		t.Fatal("a rebind from an unexpected revision kept the snapshot")
	}
}

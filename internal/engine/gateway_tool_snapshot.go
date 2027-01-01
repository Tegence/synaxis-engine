package engine

import (
	"context"
	"net/http"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
)

// toolSnapshot is the raw upstream tools/list of one account as of its last
// successful aggregation (or live console listing), fenced to the exact
// account row it came from. The console's tool reads (ListAccountTools) are
// served from it instead of dialing the provider again; g.cached cannot serve
// them because it holds only the enabled, rewritten projection.
//
// A snapshot is valid only for the same incarnation, revision and URL, so a
// token, URL or policy change, or a delete and recreate of the same name,
// falls back to a live listing. An OAuth (re)connect keeps the revision but
// re-aggregates the account, which replaces the snapshot. Upstream
// notifications/tools/list_changed cannot invalidate it: upstream connections
// are dialed per call (Upstream.withConn) and never stay open to receive one.
// POST /api/servers/{id}/tools/refresh re-aggregates on request, and a health
// probe that lists something different does too (noticeToolChanges).
type toolSnapshot struct {
	incarnationID string
	revision      int64
	url           string
	tools         []mcp.Tool
	storedAt      time.Time
}

func newToolSnapshot(a Account, tools []mcp.Tool) toolSnapshot {
	return toolSnapshot{
		incarnationID: a.IncarnationID,
		revision:      a.Revision,
		url:           a.URL,
		tools:         append([]mcp.Tool(nil), tools...),
	}
}

func (s toolSnapshot) matches(a Account) bool {
	return a.IncarnationID != "" && s.incarnationID == a.IncarnationID &&
		s.revision == a.Revision && equalAccountSnapshotURL(s.url, a.URL)
}

// storeToolSnapshotLocked records tools as a's snapshot. Callers hold g.mu.
func (g *Gateway) storeToolSnapshotLocked(a Account, tools []mcp.Tool) {
	if g.toolSnapshots == nil {
		g.toolSnapshots = map[string]toolSnapshot{}
	}
	s := newToolSnapshot(a, tools)
	s.storedAt = time.Now()
	g.toolSnapshots[a.Name] = s
}

// rebindToolSnapshotLocked carries a snapshot across an ownership-only move,
// which advances the revision without re-listing (rebindCachedAccount).
// Callers hold g.mu.
func (g *Gateway) rebindToolSnapshotLocked(a Account, expectedPreviousRevision int64) {
	s, ok := g.toolSnapshots[a.Name]
	if !ok || s.incarnationID != a.IncarnationID || s.revision != expectedPreviousRevision {
		delete(g.toolSnapshots, a.Name)
		return
	}
	s.revision, s.url = a.Revision, a.URL
	g.toolSnapshots[a.Name] = s
}

// cachedAccountTools returns a's snapshot when it was taken from this exact
// account row.
func (g *Gateway) cachedAccountTools(a Account) ([]mcp.Tool, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.toolSnapshots[a.Name]
	if !ok || !s.matches(a) {
		return nil, false
	}
	return s.tools, true
}

// accountToolsForConsole serves a's upstream tools from the snapshot, or lists
// them live (bounded by accountToolsTimeout) and keeps the result as the
// snapshot when there is none for this account row.
func (g *Gateway) accountToolsForConsole(ctx context.Context, a Account) ([]mcp.Tool, error) {
	if tools, ok := g.cachedAccountTools(a); ok {
		return tools, nil
	}
	listCtx, cancel := context.WithTimeout(ctx, g.accountToolsListTimeout())
	defer cancel()
	begun := time.Now()
	tools, err := g.listAccountTools(listCtx, a)
	if err != nil {
		return nil, toolListingFailure(err, listCtx)
	}
	g.recordListedHealth(a, begun, len(tools))
	// Keep it only while a is still the stored row, so a slow listing never
	// replaces a snapshot a newer aggregation already committed.
	if current, live := g.store.Account(a.Name); live && newToolSnapshot(a, nil).matches(current) {
		g.mu.Lock()
		g.storeToolSnapshotLocked(a, tools)
		g.mu.Unlock()
	}
	return tools, nil
}

// RefreshAccountToolList re-lists one account upstream on an explicit request,
// re-aggregating it so the snapshot and the live /mcp projection stay equal,
// and returns the refreshed console listing.
func (g *Gateway) RefreshAccountToolList(ctx context.Context, name string) ([]ToolInfo, error) {
	if err := g.refreshAccountTools(ctx, name); err != nil {
		return nil, err
	}
	return g.ListAccountTools(ctx, name)
}

// handleToolsRefresh answers POST /api/servers/{id}/tools/refresh: the
// explicit "re-list from the provider" action. Ordinary GET reads use the
// snapshot. Failures follow writeToolListingError's contract.
func (c *ConsoleAPI) handleToolsRefresh(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, _, ok := c.managedAccount(w, r, id); !ok {
		return
	}
	tools, err := c.gw.RefreshAccountToolList(r.Context(), id)
	if err != nil {
		writeToolListingError(w, id, err, "")
		return
	}
	writeJSON(w, http.StatusOK, tools)
}

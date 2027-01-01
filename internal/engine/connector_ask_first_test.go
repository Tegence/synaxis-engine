package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
)

// Turning ask-first off and on again, by any write path, must ask again.
func TestAskFirstTurnedBackOnParksAgain(t *testing.T) {
	g, saves := newApprovalTestGateway(t)
	g.SetApprovalTimeout(2 * time.Second)
	parkAndGrant(t, g)
	ctx := context.Background()
	for _, approval := range []map[string][]string{nil, {"linear": {"save_issue"}}} {
		vc, _ := g.store.(ConnectorStore).VirtualConnector(ctx, "work")
		vc.Approval = approval
		if _, err := g.UpdateConnector(ctx, vc, nil); err != nil {
			t.Fatal(err)
		}
	}
	g.SetApprovalTimeout(80 * time.Millisecond)
	if resp := callConnectorTool(t, g, "work", "linear__save_issue"); !strings.Contains(resp, "approval expired") {
		t.Fatalf("call after ask-first was turned back on = %s; want it parked", resp)
	}
	if got := atomic.LoadInt32(saves); got != 1 {
		t.Fatalf("saves = %d, want 1", got)
	}
}

func TestFileAskFirstChangeEndsAllowances(t *testing.T) {
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	testAskFirstChangeEndsAllowances(t, store)
}

func TestPgAskFirstChangeEndsAllowances(t *testing.T) {
	testAskFirstChangeEndsAllowances(t, newPgAllowanceStore(t))
}

func testAskFirstChangeEndsAllowances(t *testing.T, store AccountStore) {
	ctx := context.Background()
	g := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	slug := "ask" + newPgFixtureSuffix()[:12]
	account := "linear-alw_" + slug
	asks := map[string][]string{account: {"save", "send"}}
	write := func(approval map[string][]string) {
		t.Helper()
		if err := g.UpsertConnector(ctx, VirtualConnector{Slug: slug, Label: "Ask", Tools: asks, Approval: approval}); err != nil {
			t.Fatal(err)
		}
	}
	write(asks)
	t.Cleanup(func() { _ = g.DeleteConnector(context.Background(), slug) })
	vc, _ := store.(ConnectorStore).VirtualConnector(ctx, slug)
	allowances := store.(ApprovalAllowanceStore)
	keys := map[string]allowanceKey{}
	for _, tool := range []string{"save", "send"} {
		a, err := allowances.GrantApprovalAllowance(ctx, ApprovalAllowance{
			ID: "alw_" + newApprovalID(), Connector: slug, EndpointKind: endpointKindConnector, EndpointGeneration: vc.Epoch,
			Account: account, AccountIncarnationID: "inc", Tool: tool, GrantedAt: time.Now(), GrantedBy: "local-admin", GrantedVia: "console",
		})
		if err != nil {
			t.Fatal(err)
		}
		keys[tool] = a.key()
	}
	// An import writes through UpsertConnector, like this.
	write(map[string][]string{account: {"send"}})
	write(asks)
	if _, found, err := allowances.UseApprovalAllowance(ctx, keys["save"], time.Now()); err != nil || found {
		t.Fatalf("changed tool still allowed: found=%v err=%v", found, err)
	}
	if _, found, err := allowances.UseApprovalAllowance(ctx, keys["send"], time.Now()); err != nil || !found {
		t.Fatalf("unchanged tool lost its allowance: found=%v err=%v", found, err)
	}
	// A later import keeps the generation a rotation minted.
	rotated, err := g.RotateConnectorTokens(ctx, slug, mustConnectorPrecondition(t, store, slug))
	if err != nil {
		t.Fatal(err)
	}
	write(nil)
	if after, _ := store.(ConnectorStore).VirtualConnector(ctx, slug); after.Epoch != rotated.Epoch {
		t.Fatalf("write after rotation changed the generation: %q, want %q", after.Epoch, rotated.Epoch)
	}
}

func mustConnectorPrecondition(t *testing.T, store AccountStore, slug string) ConnectorPrecondition {
	t.Helper()
	vc, ok := store.(ConnectorStore).VirtualConnector(context.Background(), slug)
	if !ok {
		t.Fatalf("connector %q missing", slug)
	}
	return ConnectorPrecondition{Generation: vc.Epoch, Revision: connectorRevision(vc)}
}

// "Require approval" on a logged call ends the "Always allow" it ran on.
func TestTriageRequireApprovalEndsAllowance(t *testing.T) {
	mux, tok, g, fs, _ := newRecorderConsole(t)
	ctx := context.Background()
	if err := g.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work", Tools: map[string][]string{"linear": {"get_issue"}}, Approval: map[string][]string{"linear": {"get_issue"}},
	}); err != nil {
		t.Fatal(err)
	}
	vc, _ := fs.VirtualConnector(ctx, "work")
	if _, err := fs.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID: "alw_triage", Connector: "work", EndpointKind: endpointKindConnector, EndpointGeneration: vc.Epoch,
		Account: "linear", AccountIncarnationID: "inc", Tool: "get_issue", GrantedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	fs.LogCall(CallRecord{Account: "linear", Tool: "get_issue", Connector: "work", OK: true, Guard: "flagged:injection"})
	id := callRows(t, fs, "get_issue")[0].ID
	if rec, got := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", id), `{"action":"require_approval"}`); rec.Code != http.StatusOK {
		t.Fatalf("triage = %d %v", rec.Code, got)
	}
	if active, _ := fs.ApprovalAllowances(ctx); len(active) != 0 {
		t.Fatalf("allowance survived require_approval: %+v", active)
	}
}

// revokeFails is a ledger that cannot be written.
type revokeFails struct{ *FileStore }

func (revokeFails) revokeApprovalAllowanceTransition(context.Context, string, string, time.Time) (ApprovalAllowance, bool, error) {
	return ApprovalAllowance{}, false, errors.New("ledger down")
}

func TestAskFirstChangeIsRefusedWhenAllowanceCannotEnd(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	g.SetApprovalTimeout(2 * time.Second)
	parkAndGrant(t, g)
	fs := g.store.(*FileStore)
	g.store = revokeFails{fs}
	vc, _ := fs.VirtualConnector(context.Background(), "work")
	vc.Approval = nil
	if _, err := g.UpdateConnector(context.Background(), vc, nil); err == nil {
		t.Fatal("policy saved although its allowance could not be ended")
	}
}

// Rotating or deleting an endpoint stops the calls its old tokens left waiting.
func TestApprovedCallDoesNotSurviveTokenRotation(t *testing.T) {
	for _, change := range []string{"rotate", "delete"} {
		t.Run(change, func(t *testing.T) {
			g, saves := newApprovalTestGateway(t)
			g.SetApprovalTimeout(2 * time.Second)
			ctx := context.Background()
			done := make(chan string, 1)
			go func() { done <- callConnectorTool(t, g, "work", "linear__save_issue") }()
			id := waitPendingID(t, g)
			var err error
			if change == "rotate" {
				_, err = g.RotateConnectorTokens(ctx, "work", mustConnectorPrecondition(t, g.store, "work"))
			} else {
				err = g.DeleteConnector(ctx, "work")
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := g.Decide(ctx, id, ApprovalApproved); !errors.Is(err, ErrApprovalNotPending) {
				t.Fatalf("Decide after %s = %v, want ErrApprovalNotPending", change, err)
			}
			if resp := <-done; !strings.Contains(resp, "approval cancelled") {
				t.Fatalf("call after %s = %s, want approval cancelled", change, resp)
			}
			if got := atomic.LoadInt32(saves); got != 0 {
				t.Fatalf("saves = %d, want 0", got)
			}
		})
	}
}

// staleRead changes the connector right after the PUT handler reads it.
type staleRead struct {
	*FileStore
	once func()
}

func (s *staleRead) VirtualConnector(ctx context.Context, slug string) (VirtualConnector, bool) {
	vc, ok := s.FileStore.VirtualConnector(ctx, slug)
	if once := s.once; once != nil {
		s.once = nil
		once()
	}
	return vc, ok
}

func TestConnectorPutWithoutRevisionCannotLoseAnUpdate(t *testing.T) {
	_, _, g := newConnectorConsole(t, map[string][]string{"linear": {"get_issue"}})
	fs := g.store.(*FileStore)
	ctx := context.Background()
	stale := &staleRead{FileStore: fs}
	api := NewConsoleAPI(stale, g, nil, "pw", "test-secret", "https://engine.example", "http://localhost:3000", "")
	mux := http.NewServeMux()
	api.Routes(mux)
	tok := api.signToken()
	if err := g.UpsertConnector(ctx, VirtualConnector{Slug: "work", Label: "Work", Tools: map[string][]string{}}); err != nil {
		t.Fatal(err)
	}
	stale.once = func() {
		if err := g.UpsertConnector(ctx, VirtualConnector{Slug: "work", Label: "Work", Record: true, Tools: map[string][]string{}}); err != nil {
			t.Error(err)
		}
	}
	rec, got := doJSON(t, mux, tok, http.MethodPut, "/api/connectors/work", `{"label":"Renamed"}`)
	if rec.Code != http.StatusConflict || got["code"] != "connector_changed" {
		t.Fatalf("PUT over a concurrent change = %d %v, want 409 connector_changed", rec.Code, got)
	}
	if vc, _ := fs.VirtualConnector(ctx, "work"); !vc.Record {
		t.Fatal("the concurrent change was lost")
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPut, "/api/connectors/work", `{"label":"Renamed"}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT without a revision = %d, want 200", rec.Code)
	}
}

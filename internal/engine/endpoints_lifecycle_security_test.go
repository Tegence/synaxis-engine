package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mark3labs/mcp-go/server/servertest"
)

func newEndpointLifecycleTestGateway(t *testing.T, upstreamText string) (*Gateway, *FileStore, *atomic.Int32) {
	t.Helper()
	useLoopbackUpstreamTransport(t)
	var saves atomic.Int32
	up := server.NewMCPServer("up", "0.0.0", server.WithToolCapabilities(true))
	up.AddTool(mcp.NewTool("save_issue", mcp.WithDescription("mutates")),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			saves.Add(1)
			return mcp.NewToolResultText(upstreamText), nil
		})
	up.AddTool(mcp.NewTool("get_issue", mcp.WithDescription("reads")),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("got-upstream"), nil
		})
	ts := servertest.NewTestStreamableHTTPServer(up)
	t.Cleanup(ts.Close)

	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("file store: %v", err)
	}
	ctx := context.Background()
	if err := store.Upsert(ctx, Account{Name: "linear", URL: ts.URL, AuthMode: "token", BearerToken: "t"}); err != nil {
		t.Fatalf("upsert account: %v", err)
	}
	gw := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	gw.SetAudit(store)
	gw.SetApprovalTimeout(2 * time.Second)
	if n := gw.Aggregate(ctx); n != 2 {
		t.Fatalf("aggregated %d tools, want 2", n)
	}
	if err := gw.UpsertConnector(ctx, VirtualConnector{
		Slug:     "work",
		Label:    "Work",
		Tools:    map[string][]string{"linear": {"get_issue", "save_issue"}},
		Approval: map[string][]string{"linear": {"save_issue"}},
	}); err != nil {
		t.Fatalf("upsert connector: %v", err)
	}
	return gw, store, &saves
}

func TestConnectorRemovedToolCancelsWaitingApproval(t *testing.T) {
	gw, store, saves := newEndpointLifecycleTestGateway(t, "saved-upstream")
	ctx := context.Background()

	done := make(chan string, 1)
	go func() { done <- callConnectorTool(t, gw, "work", "linear__save_issue") }()
	id := waitPendingID(t, gw)

	existing, ok := store.VirtualConnector(ctx, "work")
	if !ok {
		t.Fatal("connector work missing")
	}
	if _, err := gw.UpdateConnector(ctx, VirtualConnector{
		Slug:     "work",
		Label:    "Work",
		Tools:    map[string][]string{"linear": {"get_issue"}},
		Approval: map[string][]string{},
	}, &ConnectorPrecondition{Generation: existing.Epoch, Revision: connectorRevision(existing)}); err != nil {
		t.Fatalf("UpdateConnector remove tool: %v", err)
	}

	resp := <-done
	if !strings.Contains(resp, "approval cancelled") {
		t.Fatalf("resp = %q, want approval cancelled", resp)
	}
	if got := saves.Load(); got != 0 {
		t.Fatalf("upstream calls = %d, want 0", got)
	}
	call, found, err := store.ApprovalCall(ctx, id)
	if err != nil || !found || call.Status != ApprovalCancelled || call.DecisionNote != "endpoint tools changed" {
		t.Fatalf("call = %+v found=%v err=%v, want cancelled with 'endpoint tools changed'", call, found, err)
	}
}

func TestConnectorPostApprovalGuardRejectsRemovedTool(t *testing.T) {
	gw, store, saves := newEndpointLifecycleTestGateway(t, "saved-upstream")
	ctx := context.Background()

	vc, ok := store.VirtualConnector(ctx, "work")
	if !ok {
		t.Fatal("connector work missing")
	}
	account, ok := store.Account("linear")
	if !ok {
		t.Fatal("linear account missing")
	}

	// 1. DecideWithMetadata cancels and refuses approval when vc.Tools dropped the tool.
	expires := time.Now().Add(time.Hour)
	if err := store.LogPending(ctx, PendingCall{
		ID: "pend-removed-decide", TS: time.Now(), ExpiresAt: &expires,
		Connector: vc.Slug, Account: account.Name, Tool: "save_issue",
		Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
		AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}); err != nil {
		t.Fatal(err)
	}
	// Mutate store directly to simulate a race where the row wasn't cancelled yet.
	if _, err := store.UpdateConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work", Tools: map[string][]string{"linear": {"get_issue"}}, Approval: map[string][]string{},
	}, &ConnectorPrecondition{Generation: vc.Epoch, Revision: connectorRevision(vc)}); err != nil {
		t.Fatal(err)
	}
	cancelled, err := gw.DecideWithMetadata(ctx, "pend-removed-decide", ApprovalDecision{Status: ApprovalApproved, Actor: "usr_admin"})
	if !errors.Is(err, ErrApprovalNotPending) || cancelled.Status != ApprovalCancelled {
		t.Fatalf("DecideWithMetadata = (%+v, %v), want (cancelled, ErrApprovalNotPending)", cancelled, err)
	}

	// 2. Direct post-approval validateAndRefreshApprovedScope race fails closed without calling upstream.
	vc2, _ := store.VirtualConnector(ctx, "work")
	if _, err := store.UpdateConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work", Tools: map[string][]string{"linear": {"get_issue", "save_issue"}}, Approval: map[string][]string{"linear": {"save_issue"}},
	}, &ConnectorPrecondition{Generation: vc2.Epoch, Revision: connectorRevision(vc2)}); err != nil {
		t.Fatal(err)
	}
	vc3, _ := store.VirtualConnector(ctx, "work")
	inner := func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		saves.Add(1)
		return mcp.NewToolResultText("should-not-send"), nil
	}
	wrapped := gw.scopedHandler(
		vc3.Slug, endpointKindConnector, vc3.Epoch, false, nil,
		gw.approvalHandler(vc3.Slug, account, "save_issue", mcp.NewTool("save_issue"), inner),
	)
	done := make(chan string, 1)
	go func() {
		res, callErr := wrapped(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "linear__save_issue"}})
		if callErr != nil {
			done <- "ERR:" + callErr.Error()
			return
		}
		done <- res.Content[0].(mcp.TextContent).Text
	}()
	id := waitPendingID(t, gw)
	// Approve through store directly so DecideWithMetadata doesn't preempt the race,
	// then drop the tool before the waiter wakes up.
	if _, err := store.UpdateConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work", Tools: map[string][]string{"linear": {"get_issue"}}, Approval: map[string][]string{},
	}, &ConnectorPrecondition{Generation: vc3.Epoch, Revision: connectorRevision(vc3)}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DecidePending(ctx, id, ApprovalDecision{Status: ApprovalApproved, Actor: "usr_admin"}); err != nil {
		t.Fatal(err)
	}
	resp := <-done
	if saves.Load() != 0 {
		t.Fatalf("upstream calls = %d, want 0 (resp=%q)", saves.Load(), resp)
	}
	if !strings.Contains(resp, "endpoint access changed") {
		t.Fatalf("resp = %q, want endpoint access changed", resp)
	}
}

func TestConnectorLiveGuardrailTighteningAppliesAcrossApprovalWait(t *testing.T) {
	gw, store, saves := newEndpointLifecycleTestGateway(t, "result secret_99999 saved")
	ctx := context.Background()

	// Confirm the connector starts unredacted, uncapped, and unrecorded.
	vc, ok := store.VirtualConnector(ctx, "work")
	if !ok {
		t.Fatal("connector work missing")
	}
	if len(vc.Redact) != 0 || vc.MaxResultBytes != 0 || vc.Record {
		t.Fatalf("unexpected initial connector guards: %+v", vc)
	}

	done := make(chan string, 1)
	go func() { done <- callConnectorTool(t, gw, "work", "linear__save_issue") }()
	id := waitPendingID(t, gw)

	// Tighten guardrails while the approval is parked.
	if _, err := gw.UpdateConnector(ctx, VirtualConnector{
		Slug:           "work",
		Label:          "Work",
		Tools:          map[string][]string{"linear": {"get_issue", "save_issue"}},
		Approval:       map[string][]string{"linear": {"save_issue"}},
		Redact:         []string{`secret_[0-9]+`},
		MaxResultBytes: 256,
		Record:         true,
	}, &ConnectorPrecondition{Generation: vc.Epoch, Revision: connectorRevision(vc)}); err != nil {
		t.Fatalf("UpdateConnector tighten guardrails: %v", err)
	}

	if _, err := gw.DecideWithMetadata(ctx, id, ApprovalDecision{Status: ApprovalApproved, Actor: "usr_admin"}); err != nil {
		t.Fatalf("approve call: %v", err)
	}
	resp := <-done
	if got := saves.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
	if strings.Contains(resp, "secret_99999") {
		t.Fatalf("response leaked unredacted secret: %s", resp)
	}
	if !strings.Contains(resp, "[redacted]") {
		t.Fatalf("response missing redaction marker: %s", resp)
	}

	// Audit row must carry redacted:1 and post-redaction recorded output.
	time.Sleep(15 * time.Millisecond)
	calls, err := store.RecentCalls(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) == 0 {
		t.Fatal("expected recorded audit call")
	}
	detail, found, err := store.CallDetail(ctx, calls[0].ID)
	if err != nil || !found {
		t.Fatalf("CallDetail(%d): found=%v err=%v", calls[0].ID, found, err)
	}
	if !strings.Contains(detail.Guard, "redacted:1") {
		t.Fatalf("audit guard = %q, want redacted:1", detail.Guard)
	}
	if strings.Contains(detail.Result, "secret_99999") {
		t.Fatalf("audit result leaked secret: %q", detail.Result)
	}
	if !strings.Contains(detail.Result, "[redacted]") {
		t.Fatalf("audit result = %q, want recorded [redacted] payload", detail.Result)
	}
}

func TestConnectorRotateAndDeleteCancelApprovalsAndRevokeAllowances(t *testing.T) {
	t.Run("rotate_tokens", func(t *testing.T) {
		gw, store, _ := newEndpointLifecycleTestGateway(t, "saved-upstream")
		ctx := context.Background()
		allowance := parkAndGrant(t, gw)
		vc, ok := store.VirtualConnector(ctx, "work")
		if !ok {
			t.Fatal("connector work missing")
		}
		account, _ := store.Account("linear")
		expires := time.Now().Add(time.Hour)
		if err := store.LogPending(ctx, PendingCall{
			ID: "pend-rotate", TS: time.Now(), ExpiresAt: &expires,
			Connector: vc.Slug, Account: account.Name, Tool: "save_issue",
			Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
			AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
		}); err != nil {
			t.Fatal(err)
		}

		rotated, err := gw.RotateConnectorTokens(ctx, "work", ConnectorPrecondition{
			Generation: vc.Epoch, Revision: connectorRevision(vc),
		})
		if err != nil {
			t.Fatalf("RotateConnectorTokens: %v", err)
		}
		if rotated.Epoch == vc.Epoch {
			t.Fatalf("expected rotated epoch to change from %q", vc.Epoch)
		}
		call, found, err := store.ApprovalCall(ctx, "pend-rotate")
		if err != nil || !found || call.Status != ApprovalCancelled {
			t.Fatalf("pend-rotate = %+v found=%v err=%v, want cancelled", call, found, err)
		}
		alw, found, err := store.ApprovalAllowance(ctx, allowance.ID)
		if err != nil || !found || alw.RevokedAt == nil {
			t.Fatalf("allowance after rotate = %+v found=%v err=%v, want revoked", alw, found, err)
		}
		if active, err := store.ApprovalAllowances(ctx); err != nil || len(active) != 0 {
			t.Fatalf("active allowances after rotate = %+v err=%v, want empty", active, err)
		}
	})

	t.Run("delete_checked", func(t *testing.T) {
		gw, store, _ := newEndpointLifecycleTestGateway(t, "saved-upstream")
		ctx := context.Background()
		allowance := parkAndGrant(t, gw)
		vc, _ := store.VirtualConnector(ctx, "work")
		account, _ := store.Account("linear")
		expires := time.Now().Add(time.Hour)
		if err := store.LogPending(ctx, PendingCall{
			ID: "pend-del-checked", TS: time.Now(), ExpiresAt: &expires,
			Connector: vc.Slug, Account: account.Name, Tool: "save_issue",
			Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
			AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
		}); err != nil {
			t.Fatal(err)
		}
		if err := gw.DeleteConnectorWithPrecondition(ctx, "work", ConnectorPrecondition{
			Generation: vc.Epoch, Revision: connectorRevision(vc),
		}); err != nil {
			t.Fatalf("DeleteConnectorWithPrecondition: %v", err)
		}
		call, found, err := store.ApprovalCall(ctx, "pend-del-checked")
		if err != nil || !found || call.Status != ApprovalCancelled {
			t.Fatalf("pend-del-checked = %+v found=%v err=%v, want cancelled", call, found, err)
		}
		alw, found, err := store.ApprovalAllowance(ctx, allowance.ID)
		if err != nil || !found || alw.RevokedAt == nil {
			t.Fatalf("allowance after delete = %+v found=%v err=%v, want revoked", alw, found, err)
		}
	})

	t.Run("delete_legacy", func(t *testing.T) {
		gw, store, _ := newEndpointLifecycleTestGateway(t, "saved-upstream")
		ctx := context.Background()
		allowance := parkAndGrant(t, gw)
		vc, _ := store.VirtualConnector(ctx, "work")
		account, _ := store.Account("linear")
		expires := time.Now().Add(time.Hour)
		if err := store.LogPending(ctx, PendingCall{
			ID: "pend-del-legacy", TS: time.Now(), ExpiresAt: &expires,
			Connector: vc.Slug, Account: account.Name, Tool: "save_issue",
			Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
			AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
		}); err != nil {
			t.Fatal(err)
		}
		if err := gw.DeleteConnector(ctx, "work"); err != nil {
			t.Fatalf("DeleteConnector: %v", err)
		}
		call, found, err := store.ApprovalCall(ctx, "pend-del-legacy")
		if err != nil || !found || call.Status != ApprovalCancelled {
			t.Fatalf("pend-del-legacy = %+v found=%v err=%v, want cancelled", call, found, err)
		}
		alw, found, err := store.ApprovalAllowance(ctx, allowance.ID)
		if err != nil || !found || alw.RevokedAt == nil {
			t.Fatalf("allowance after delete = %+v found=%v err=%v, want revoked", alw, found, err)
		}
	})
}

func TestNamespaceBundleLifecycleCleanupAndPostApprovalCheck(t *testing.T) {
	newBundleFixture := func(t *testing.T) (*Gateway, *FileStore, Namespace, Account, *atomic.Int32) {
		t.Helper()
		gw, store, saves := newEndpointLifecycleTestGateway(t, "saved-upstream")
		ctx := context.Background()
		acct, ok := store.Account("linear")
		if !ok {
			t.Fatal("linear account missing")
		}
		overrides := map[string]ToolOverride{
			"save_issue": {GovernancePreset: GovernancePresetSafeWrite},
		}
		if _, err := store.UpdateAccountPolicy(ctx, acct.Name, accountPolicyPrecondition(acct), AccountPolicyMutation{
			ToolOverrides: &overrides,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := gw.AddAccount(ctx, acct.Name); err != nil {
			t.Fatal(err)
		}
		ns, err := gw.CreateNamespace(ctx, Namespace{
			Slug: "bundle", Label: "Bundle", Accounts: []string{"linear"},
		})
		if err != nil {
			t.Fatal(err)
		}
		acct, _ = store.Account("linear")
		return gw, store, ns, acct, saves
	}

	t.Run("remove_account_cancels_pending", func(t *testing.T) {
		gw, store, ns, _, saves := newBundleFixture(t)
		ctx := context.Background()
		done := make(chan string, 1)
		go func() { done <- callConnectorTool(t, gw, ns.Slug, "linear__save_issue") }()
		id := waitPendingID(t, gw)

		if _, err := gw.RemoveNamespaceAccount(ctx, ns.Slug, "linear", NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision}); err != nil {
			t.Fatal(err)
		}
		resp := <-done
		if saves.Load() != 0 || !strings.Contains(resp, "approval cancelled") {
			t.Fatalf("saves=%d resp=%q, want 0 and approval cancelled", saves.Load(), resp)
		}
		call, found, _ := store.ApprovalCall(ctx, id)
		if !found || call.Status != ApprovalCancelled {
			t.Fatalf("call=%+v found=%v, want cancelled", call, found)
		}
	})

	t.Run("update_namespace_removing_account_cancels_pending", func(t *testing.T) {
		gw, store, ns, _, saves := newBundleFixture(t)
		ctx := context.Background()
		done := make(chan string, 1)
		go func() { done <- callConnectorTool(t, gw, ns.Slug, "linear__save_issue") }()
		id := waitPendingID(t, gw)

		if _, err := gw.UpdateNamespace(ctx, Namespace{Slug: ns.Slug, Label: "Bundle", Accounts: []string{}}, NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision}); err != nil {
			t.Fatal(err)
		}
		resp := <-done
		if saves.Load() != 0 || !strings.Contains(resp, "approval cancelled") {
			t.Fatalf("saves=%d resp=%q, want 0 and approval cancelled", saves.Load(), resp)
		}
		call, found, _ := store.ApprovalCall(ctx, id)
		if !found || call.Status != ApprovalCancelled {
			t.Fatalf("call=%+v found=%v, want cancelled", call, found)
		}
	})

	t.Run("rotate_and_delete_namespace_cancel_pending", func(t *testing.T) {
		gw, store, ns, acct, _ := newBundleFixture(t)
		ctx := context.Background()
		expires := time.Now().Add(time.Hour)
		if err := store.LogPending(ctx, PendingCall{
			ID: "pend-ns-rot", TS: time.Now(), ExpiresAt: &expires,
			Connector: ns.Slug, Account: acct.Name, Tool: "save_issue",
			Status: ApprovalPending, AccountIncarnationID: acct.IncarnationID,
			AccountRevision: acct.Revision, ConnectionNamespaceID: acct.ConnectionNamespaceID,
		}); err != nil {
			t.Fatal(err)
		}
		rotated, err := gw.RotateNamespaceTokens(ctx, ns.Slug, NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision})
		if err != nil {
			t.Fatal(err)
		}
		if call, found, _ := store.ApprovalCall(ctx, "pend-ns-rot"); !found || call.Status != ApprovalCancelled {
			t.Fatalf("pend-ns-rot=%+v found=%v, want cancelled", call, found)
		}

		if err := store.LogPending(ctx, PendingCall{
			ID: "pend-ns-del", TS: time.Now(), ExpiresAt: &expires,
			Connector: ns.Slug, Account: acct.Name, Tool: "save_issue",
			Status: ApprovalPending, AccountIncarnationID: acct.IncarnationID,
			AccountRevision: acct.Revision, ConnectionNamespaceID: acct.ConnectionNamespaceID,
		}); err != nil {
			t.Fatal(err)
		}
		if err := gw.DeleteNamespace(ctx, ns.Slug, NamespacePrecondition{Generation: rotated.Epoch, Revision: rotated.Revision}); err != nil {
			t.Fatal(err)
		}
		if call, found, _ := store.ApprovalCall(ctx, "pend-ns-del"); !found || call.Status != ApprovalCancelled {
			t.Fatalf("pend-ns-del=%+v found=%v, want cancelled", call, found)
		}
	})

	t.Run("post_approval_race_after_account_removal", func(t *testing.T) {
		gw, store, ns, acct, saves := newBundleFixture(t)
		ctx := context.Background()
		inner := func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			saves.Add(1)
			return mcp.NewToolResultText("should-not-send"), nil
		}
		wrapped := gw.scopedHandler(
			ns.Slug, endpointKindNamespace, ns.Epoch, false, nil,
			gw.approvalHandler(ns.Slug, acct, "save_issue", mcp.NewTool("save_issue"), inner),
		)
		done := make(chan string, 1)
		go func() {
			res, err := wrapped(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "linear__save_issue"}})
			if err != nil {
				done <- "ERR:" + err.Error()
				return
			}
			done <- res.Content[0].(mcp.TextContent).Text
		}()
		id := waitPendingID(t, gw)
		// Bypass Gateway cleanup to simulate the direct race right after approval.
		if _, err := store.RemoveNamespaceAccount(ctx, ns.Slug, "linear", NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.DecidePending(ctx, id, ApprovalDecision{Status: ApprovalApproved, Actor: "usr_admin"}); err != nil {
			t.Fatal(err)
		}
		resp := <-done
		if saves.Load() != 0 || !strings.Contains(resp, "endpoint access changed") {
			t.Fatalf("saves=%d resp=%q, want 0 and endpoint access changed", saves.Load(), resp)
		}
	})
}

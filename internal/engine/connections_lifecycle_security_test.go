package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mark3labs/mcp-go/server/servertest"
)

func newConnectionLifecycleConsoleFixture(t *testing.T) (*Gateway, *FileStore, *http.ServeMux, string, *atomic.Int32) {
	t.Helper()
	useLoopbackUpstreamTransport(t)
	var listFails atomic.Bool
	var writes atomic.Int32
	up := server.NewMCPServer("up", "0.0.0", server.WithToolCapabilities(true))
	ro := true
	up.AddTool(mcp.Tool{
		Name:        "get_issue",
		Description: "reads an issue",
		Annotations: mcp.ToolAnnotation{ReadOnlyHint: &ro},
	}, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("read-ok"), nil
	})
	up.AddTool(mcp.NewTool("save_issue", mcp.WithDescription("mutates an issue")),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			writes.Add(1)
			return mcp.NewToolResultText("write-ok"), nil
		})
	ts := servertest.NewTestStreamableHTTPServer(up)
	t.Cleanup(ts.Close)

	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ns, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Engineering"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, Account{
		Name:                  "linear",
		Label:                 "Linear",
		Group:                 ns.Label,
		ConnectionNamespaceID: ns.ID,
		ConnectionScope:       ConnectionScopeShared,
		URL:                   ts.URL,
		AuthMode:              "token",
		BearerToken:           "tok-secret",
	}); err != nil {
		t.Fatal(err)
	}

	gw := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	gw.SetAudit(store)
	gw.SetApprovalTimeout(2 * time.Second)
	gw.listTools = func(ctx context.Context, a Account) ([]mcp.Tool, error) {
		if listFails.Load() {
			return nil, errors.New("upstream-secret-token=xyz")
		}
		return gw.upstreamFor(a).ListTools(ctx)
	}
	if n := gw.Aggregate(ctx); n != 2 {
		t.Fatalf("aggregated %d tools, want 2", n)
	}
	if err := gw.UpsertConnector(ctx, VirtualConnector{
		Slug:     "work",
		Label:    "Work",
		Tools:    map[string][]string{"linear": {"get_issue", "save_issue"}},
		Approval: map[string][]string{"linear": {"get_issue", "save_issue"}},
	}); err != nil {
		t.Fatal(err)
	}
	const adminToken = "admin-token-test"
	api := NewConsoleAPI(store, gw, nil, "pw", "sec", "https://engine.example", "https://app.example", "",
		WithAdminToken(adminToken), WithLocalAdminAuth(false))
	mux := http.NewServeMux()
	api.Routes(mux)
	return gw, store, mux, adminToken, &writes
}

func grantTestAllowanceForTool(t *testing.T, gw *Gateway, store *FileStore, tool string) ApprovalAllowance {
	t.Helper()
	ctx := context.Background()
	acct, ok := store.Account("linear")
	if !ok {
		t.Fatal("account linear missing")
	}
	expires := time.Now().Add(time.Hour)
	pendingID := "pend-grant-" + tool + "-" + newApprovalID()[:8]
	p := PendingCall{
		ID:                    pendingID,
		TS:                    time.Now(),
		ExpiresAt:             &expires,
		Connector:             "work",
		Account:               acct.Name,
		Tool:                  tool,
		Status:                ApprovalPending,
		AccountIncarnationID:  acct.IncarnationID,
		AccountRevision:       acct.Revision,
		ConnectionNamespaceID: acct.ConnectionNamespaceID,
	}
	if err := store.LogPending(ctx, p); err != nil {
		t.Fatal(err)
	}
	alw, err := gw.GrantAllowanceFromApproval(ctx, p, "platform:usr_owner", "usr_owner")
	if err != nil {
		t.Fatalf("GrantAllowanceFromApproval(%s): %v", tool, err)
	}
	// Mark the seed approval decided so waitPendingID only observes live parked calls.
	if _, err := store.DecidePending(ctx, pendingID, ApprovalDecision{Status: ApprovalApproved, Actor: "test"}); err != nil {
		t.Fatalf("DecidePending(%s): %v", pendingID, err)
	}
	return alw
}

func doAdminReq(t *testing.T, mux *http.ServeMux, token, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Buffer
	if body != "" {
		buf = bytes.NewBufferString(body)
	} else {
		buf = &bytes.Buffer{}
	}
	req := httptest.NewRequest(method, path, buf)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestDeleteAccountCancelsApprovalsRevokesAllowancesAndChecksRevision(t *testing.T) {
	gw, store, mux, token, writes := newConnectionLifecycleConsoleFixture(t)
	ctx := context.Background()
	alw := grantTestAllowanceForTool(t, gw, store, "save_issue")

	acct, ok := store.Account("linear")
	if !ok {
		t.Fatal("account missing")
	}

	// Stale revision must be rejected with 409 without deleting or revoking.
	rec := doAdminReq(t, mux, token, http.MethodDelete, "/api/servers/linear", fmt.Sprintf(`{"revision":%d}`, acct.Revision+99))
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale delete = %d: %s", rec.Code, rec.Body)
	}
	if _, found := store.Account("linear"); !found {
		t.Fatal("account deleted despite stale revision")
	}

	// Park a fresh approval call on get_issue (save_issue has an active allowance).
	done := make(chan string, 1)
	go func() { done <- callConnectorTool(t, gw, "work", "linear__get_issue") }()
	pendingID := waitPendingID(t, gw)

	// Delete with exact revision cancels parked approval and revokes allowance.
	rec = doAdminReq(t, mux, token, http.MethodDelete, "/api/servers/linear", fmt.Sprintf(`{"revision":%d}`, acct.Revision))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d: %s", rec.Code, rec.Body)
	}
	resp := <-done
	if !strings.Contains(resp, "approval cancelled") {
		t.Fatalf("waiter resp = %q, want approval cancelled", resp)
	}
	call, found, err := store.ApprovalCall(ctx, pendingID)
	if err != nil || !found || call.Status != ApprovalCancelled || call.DecisionNote != "connection was removed" {
		t.Fatalf("call = %+v found=%v err=%v, want cancelled with 'connection was removed'", call, found, err)
	}
	gotAlw, found, err := store.ApprovalAllowance(ctx, alw.ID)
	if err != nil || !found || gotAlw.RevokedAt == nil {
		t.Fatalf("allowance = %+v found=%v err=%v, want revoked", gotAlw, found, err)
	}
	if writes.Load() != 0 {
		t.Fatalf("upstream writes = %d, want 0", writes.Load())
	}
}

func TestMoveAccountWakesLocalWaiterAndRevokesPreviousNamespaceAllowances(t *testing.T) {
	gw, store, _, _, _ := newConnectionLifecycleConsoleFixture(t)
	ctx := context.Background()
	targetNS, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Finance"})
	if err != nil {
		t.Fatal(err)
	}
	alw := grantTestAllowanceForTool(t, gw, store, "save_issue")

	done := make(chan string, 1)
	go func() { done <- callConnectorTool(t, gw, "work", "linear__get_issue") }()
	pendingID := waitPendingID(t, gw)

	acct, ok := store.Account("linear")
	if !ok {
		t.Fatal("account missing")
	}
	start := time.Now()
	if _, err := gw.MoveAccountToConnectionNamespace(ctx, acct.Name, acct.IncarnationID, AccountConnectionAssignment{
		ConnectionNamespaceID: targetNS.ID,
		Scope:                 ConnectionScopeShared,
	}, acct.Revision); err != nil {
		t.Fatalf("MoveAccountToConnectionNamespace: %v", err)
	}
	select {
	case resp := <-done:
		if !strings.Contains(resp, "approval cancelled") {
			t.Fatalf("resp = %q, want approval cancelled", resp)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("local waiter did not wake promptly after move (elapsed %v)", time.Since(start))
	}
	call, found, err := store.ApprovalCall(ctx, pendingID)
	if err != nil || !found || call.Status != ApprovalCancelled {
		t.Fatalf("call = %+v found=%v err=%v, want cancelled", call, found, err)
	}
	gotAlw, found, err := store.ApprovalAllowance(ctx, alw.ID)
	if err != nil || !found || gotAlw.RevokedAt == nil {
		t.Fatalf("allowance after namespace move = %+v found=%v err=%v, want revoked", gotAlw, found, err)
	}
}

func TestDisableToolAndReadOnlyEnforceCleanupAndAllowanceState(t *testing.T) {
	gw, store, mux, token, _ := newConnectionLifecycleConsoleFixture(t)
	ctx := context.Background()
	writeAlw := grantTestAllowanceForTool(t, gw, store, "save_issue")
	readAlw := grantTestAllowanceForTool(t, gw, store, "get_issue")

	acct, _ := store.Account("linear")

	// Stale revision on PUT /api/servers/{id}/tools/{tool} returns 409.
	stale := doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools/save_issue",
		fmt.Sprintf(`{"enabled":false,"revision":%d}`, acct.Revision+5))
	if stale.Code != http.StatusConflict {
		t.Fatalf("stale tool policy = %d: %s", stale.Code, stale.Body)
	}

	// Switch to readOnly: true with current revision -> cancels pending write call, revokes write allowance, keeps read allowance.
	done := make(chan string, 1)
	go func() { done <- callConnectorTool(t, gw, "work", "linear__save_issue") }()
	// Park via direct row because writeAlw is active; verify allowanceState directly too.
	_ = writeAlw
	acct, _ = store.Account("linear")
	expires := time.Now().Add(time.Hour)
	parkID := "pend-ro-write"
	if err := store.LogPending(ctx, PendingCall{
		ID: parkID, TS: time.Now(), ExpiresAt: &expires,
		Connector: "work", Account: acct.Name, Tool: "save_issue", Status: ApprovalPending,
		AccountIncarnationID: acct.IncarnationID, AccountRevision: acct.Revision, ConnectionNamespaceID: acct.ConnectionNamespaceID,
	}); err != nil {
		t.Fatal(err)
	}

	roRec := doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear",
		fmt.Sprintf(`{"readOnly":true,"revision":%d}`, acct.Revision))
	if roRec.Code != http.StatusOK {
		t.Fatalf("readOnly PATCH = %d: %s", roRec.Code, roRec.Body)
	}
	<-done // completes immediately via allowance before PATCH or returns result cleanly
	parked, found, err := store.ApprovalCall(ctx, parkID)
	if err != nil || !found || parked.Status != ApprovalCancelled || parked.DecisionNote != "connection switched to read-only" {
		t.Fatalf("parked = %+v found=%v err=%v, want cancelled with read-only note", parked, found, err)
	}
	gotWriteAlw, _, _ := store.ApprovalAllowance(ctx, writeAlw.ID)
	if gotWriteAlw.RevokedAt == nil {
		t.Fatalf("write allowance was not revoked when switching to read-only: %+v", gotWriteAlw)
	}
	gotReadAlw, _, _ := store.ApprovalAllowance(ctx, readAlw.ID)
	if gotReadAlw.RevokedAt != nil {
		t.Fatalf("read-only allowance was unexpectedly revoked: %+v", gotReadAlw)
	}
	// Pre-existing allowanceState reports stale for disabled tool even if unrevoked row existed.
	acct, _ = store.Account("linear")
	bulkRec := doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools",
		fmt.Sprintf(`{"disabled":["get_issue"],"revision":%d}`, acct.Revision))
	if bulkRec.Code != http.StatusOK {
		t.Fatalf("bulk disable = %d: %s", bulkRec.Code, bulkRec.Body)
	}
	gotReadAlw, _, _ = store.ApprovalAllowance(ctx, readAlw.ID)
	if gotReadAlw.RevokedAt == nil {
		t.Fatalf("get_issue allowance not revoked after bulk disable: %+v", gotReadAlw)
	}
	fakeLive := gotReadAlw
	fakeLive.RevokedAt = nil
	if state := gw.allowanceState(ctx, fakeLive); state != allowanceStateStale {
		t.Fatalf("allowanceState for disabled tool = %v, want allowanceStateStale", state)
	}
	// pendingCallBindingLive also fails closed for disabled tools.
	acct, _ = store.Account("linear")
	if gw.pendingCallBindingLive(ctx, PendingCall{
		Connector: "work", Account: acct.Name, Tool: "get_issue",
		AccountIncarnationID: acct.IncarnationID, AccountRevision: acct.Revision, ConnectionNamespaceID: acct.ConnectionNamespaceID,
	}) {
		t.Fatal("pendingCallBindingLive allowed disabled tool")
	}
}

func TestAccountPatchAndTokenRevisionCASAndSanitizedRefreshError(t *testing.T) {
	gw, store, mux, token, _ := newConnectionLifecycleConsoleFixture(t)
	acct, _ := store.Account("linear")

	// Stale revision on non-move PATCH fails 409.
	rec := doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear",
		fmt.Sprintf(`{"displayName":"Renamed","revision":%d}`, acct.Revision+10))
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale non-move PATCH = %d: %s", rec.Code, rec.Body)
	}

	// Negative/zero revision fails 400.
	rec = doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear", `{"displayName":"Renamed","revision":0}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("zero revision PATCH = %d: %s", rec.Code, rec.Body)
	}

	// Stale revision on PUT /token fails 409.
	rec = doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/token",
		fmt.Sprintf(`{"token":"new-tok","revision":%d}`, acct.Revision+10))
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale PUT token = %d: %s", rec.Code, rec.Body)
	}

	// Valid PATCH with exact revision where live refresh fails sanitizes raw upstream error.
	gw.listTools = func(ctx context.Context, a Account) ([]mcp.Tool, error) {
		return nil, errors.New("RAW_SECRET_UPSTREAM_MARKER_12345")
	}
	rec = doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear",
		fmt.Sprintf(`{"displayName":"Linear Renamed","revision":%d}`, acct.Revision))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("PATCH with failing upstream = %d: %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "RAW_SECRET_UPSTREAM_MARKER_12345") {
		t.Fatalf("PATCH leaked raw upstream error: %s", rec.Body)
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(payload["error"], toolPolicySavedNotLive) {
		t.Fatalf("error = %q, want prefix %q", payload["error"], toolPolicySavedNotLive)
	}
}

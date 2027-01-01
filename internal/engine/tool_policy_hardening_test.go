package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func newToolPolicyHardeningFixture(t *testing.T) (*Gateway, *FileStore, *http.ServeMux, string) {
	t.Helper()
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
		URL:                   "https://mcp.linear.example/mcp",
		AuthMode:              "token",
		BearerToken:           "tok-secret",
	}); err != nil {
		t.Fatal(err)
	}
	ro := true
	gw := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	gw.SetAudit(store)
	gw.SetApprovalTimeout(2 * time.Second)
	gw.listTools = func(context.Context, Account) ([]mcp.Tool, error) {
		return []mcp.Tool{
			{
				Name:        "get_issue",
				Description: "reads an issue",
				Annotations: mcp.ToolAnnotation{ReadOnlyHint: &ro},
			},
			mcp.NewTool("save_issue", mcp.WithDescription("mutates an issue")),
		}, nil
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
	return gw, store, mux, adminToken
}

func seedActiveRetry(t *testing.T, store *FileStore, id, account, tool, caller string, now time.Time) PendingCall {
	t.Helper()
	ctx := context.Background()
	acct, ok := store.Account(account)
	if !ok {
		t.Fatalf("account %q not found", account)
	}
	p := testRetryCall(id, account, now.Add(-time.Hour))
	p.Tool = tool
	p.CallerSubject = caller
	p.AccountIncarnationID = acct.IncarnationID
	p.AccountRevision = acct.Revision
	p.ConnectionNamespaceID = acct.ConnectionNamespaceID
	p.Args = map[string]any{"id": id}
	if err := store.LogPending(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExpirePending(ctx, p.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ApproveRetry(ctx, p.ID, "platform:usr_owner", now); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestToolPolicyGovernanceTighteningRevokesAllowancesAndRetries(t *testing.T) {
	gw, store, mux, token := newToolPolicyHardeningFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()

	saveAlw := grantTestAllowanceForTool(t, gw, store, "save_issue")
	getAlw := grantTestAllowanceForTool(t, gw, store, "get_issue")
	saveRetry := seedActiveRetry(t, store, "ret-gov-save", "linear", "save_issue", "agent:a", now)
	getRetry := seedActiveRetry(t, store, "ret-gov-get", "linear", "get_issue", "agent:a", now)

	acct, _ := store.Account("linear")
	rec := doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools/save_issue",
		fmt.Sprintf(`{"governancePreset":"safe_write","revision":%d}`, acct.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT safe_write = %d: %s", rec.Code, rec.Body)
	}
	var updated ToolInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.ConnectionScope != string(ConnectionScopeShared) || updated.Revision <= acct.Revision {
		t.Fatalf("ToolInfo metadata = scope:%q rev:%d (prev %d)", updated.ConnectionScope, updated.Revision, acct.Revision)
	}
	if rec.Header().Get(headerPolicySaved) != "true" || rec.Header().Get(headerConnectionScope) != "shared" {
		t.Fatalf("policy headers missing: %v", rec.Header())
	}

	gotSaveAlw, _, _ := store.ApprovalAllowance(ctx, saveAlw.ID)
	if gotSaveAlw.RevokedAt == nil {
		t.Fatalf("safe_write did not revoke standing allowance for save_issue: %+v", gotSaveAlw)
	}
	gotGetAlw, _, _ := store.ApprovalAllowance(ctx, getAlw.ID)
	if gotGetAlw.RevokedAt != nil {
		t.Fatalf("safe_write revoked unrelated allowance for get_issue: %+v", gotGetAlw)
	}

	// Tightening to high_risk also withdraws active one-time retries for that tool.
	acct, _ = store.Account("linear")
	rec = doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools/save_issue",
		fmt.Sprintf(`{"governancePreset":"high_risk","revision":%d}`, acct.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT high_risk = %d: %s", rec.Code, rec.Body)
	}
	gotSaveRetry, _, _ := store.ApprovalCall(ctx, saveRetry.ID)
	if gotSaveRetry.Retry.active(now) {
		t.Fatalf("high_risk left active retry on save_issue: %+v", gotSaveRetry.Retry)
	}
	gotGetRetry, _, _ := store.ApprovalCall(ctx, getRetry.ID)
	if !gotGetRetry.Retry.active(now) {
		t.Fatalf("high_risk withdrew unrelated retry on get_issue: %+v", gotGetRetry.Retry)
	}
}

func TestToolDisableReadOnlyBlockAndDeleteWithdrawRetries(t *testing.T) {
	_, store, mux, token := newToolPolicyHardeningFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()

	// 1. Single-tool disable withdraws only that tool's retry.
	saveRetry := seedActiveRetry(t, store, "ret-dis-save", "linear", "save_issue", "agent:a", now)
	getRetry := seedActiveRetry(t, store, "ret-dis-get", "linear", "get_issue", "agent:a", now)
	acct, _ := store.Account("linear")
	rec := doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools/save_issue",
		fmt.Sprintf(`{"enabled":false,"revision":%d}`, acct.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT disable = %d: %s", rec.Code, rec.Body)
	}
	if got, _, _ := store.ApprovalCall(ctx, saveRetry.ID); got.Retry.active(now) {
		t.Fatalf("disable left save_issue retry active: %+v", got.Retry)
	}
	if got, _, _ := store.ApprovalCall(ctx, getRetry.ID); !got.Retry.active(now) {
		t.Fatalf("disable withdrew get_issue retry: %+v", got.Retry)
	}

	// 2. Bulk disable withdraws retries for newly disabled tools.
	getRetry2 := seedActiveRetry(t, store, "ret-bulk-get", "linear", "get_issue", "agent:a", now)
	acct, _ = store.Account("linear")
	rec = doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools",
		fmt.Sprintf(`{"disabled":["get_issue"],"revision":%d}`, acct.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk PUT tools = %d: %s", rec.Code, rec.Body)
	}
	if got, _, _ := store.ApprovalCall(ctx, getRetry2.ID); got.Retry.active(now) {
		t.Fatalf("bulk disable left get_issue retry active: %+v", got.Retry)
	}

	// Re-enable both tools and verify readOnly:true withdraws write retry but keeps read retry.
	acct, _ = store.Account("linear")
	if r := doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools",
		fmt.Sprintf(`{"disabled":[],"revision":%d}`, acct.Revision)); r.Code != http.StatusOK {
		t.Fatalf("re-enable = %d: %s", r.Code, r.Body)
	}
	writeRetry := seedActiveRetry(t, store, "ret-ro-write", "linear", "save_issue", "agent:a", now)
	readRetry := seedActiveRetry(t, store, "ret-ro-read", "linear", "get_issue", "agent:a", now)
	acct, _ = store.Account("linear")
	if r := doAdminReq(t, mux, token, http.MethodPatch, "/api/servers/linear",
		fmt.Sprintf(`{"readOnly":true,"revision":%d}`, acct.Revision)); r.Code != http.StatusOK {
		t.Fatalf("PATCH readOnly = %d: %s", r.Code, r.Body)
	}
	if got, _, _ := store.ApprovalCall(ctx, writeRetry.ID); got.Retry.active(now) {
		t.Fatalf("readOnly left write retry active: %+v", got.Retry)
	}
	if got, _, _ := store.ApprovalCall(ctx, readRetry.ID); !got.Retry.active(now) {
		t.Fatalf("readOnly withdrew read-only retry: %+v", got.Retry)
	}

	// 3. Call triage "block" withdraws active retry for the blocked tool.
	acct, _ = store.Account("linear")
	callRec := CallRecord{
		TS: now, Connector: "work", Account: "linear", Tool: "get_issue",
		AccountIncarnationID: acct.IncarnationID, Guard: "flagged:injection",
	}
	recorded, err := store.RecordCall(ctx, callRec)
	if err != nil {
		t.Fatal(err)
	}
	if r := doAdminReq(t, mux, token, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", recorded.ID), `{"action":"block"}`); r.Code != http.StatusOK {
		t.Fatalf("triage block = %d: %s", r.Code, r.Body)
	}
	if got, _, _ := store.ApprovalCall(ctx, readRetry.ID); got.Retry.active(now) {
		t.Fatalf("triage block left get_issue retry active: %+v", got.Retry)
	}

	// 4. Connection deletion withdraws all remaining active retries.
	delRetry := seedActiveRetry(t, store, "ret-del", "linear", "get_issue", "agent:a", now)
	acct, _ = store.Account("linear")
	if r := doAdminReq(t, mux, token, http.MethodDelete, "/api/servers/linear",
		fmt.Sprintf(`{"revision":%d}`, acct.Revision)); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE server = %d: %s", r.Code, r.Body)
	}
	if got, _, _ := store.ApprovalCall(ctx, delRetry.ID); got.Retry.active(now) {
		t.Fatalf("DELETE left active retry: %+v", got.Retry)
	}
}

func TestOfflineToolPolicyReprojectsCachedToolsAndSetsSavedHeaders(t *testing.T) {
	gw, store, mux, token := newToolPolicyHardeningFixture(t)
	acct, _ := store.Account("linear")

	// Confirm both tools are live in connector before upstream goes offline.
	if names := connectorNames(t, gw, "work"); !slices.Contains(names, "linear__save_issue") || !slices.Contains(names, "linear__get_issue") {
		t.Fatalf("initial connector tools = %v", names)
	}

	// Fail all subsequent upstream tool listings while keeping the snapshot cached.
	gw.listTools = func(context.Context, Account) ([]mcp.Tool, error) {
		return nil, errors.New("UPSTREAM_OFFLINE_RAW_SECRET")
	}

	rec := doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools/save_issue",
		fmt.Sprintf(`{"enabled":false,"revision":%d}`, acct.Revision))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("offline PUT tool = %d: %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "UPSTREAM_OFFLINE_RAW_SECRET") {
		t.Fatalf("leaked raw upstream error: %s", rec.Body)
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload) != 3 || !strings.HasPrefix(payload["error"], toolPolicySavedNotLive) {
		t.Fatalf("unexpected error payload: %v", payload)
	}
	updated, _ := store.Account("linear")
	if rec.Header().Get(headerPolicySaved) != "true" ||
		rec.Header().Get(headerConnectionScope) != "shared" ||
		rec.Header().Get(headerConnectionRevision) != fmt.Sprintf("%d", updated.Revision) {
		t.Fatalf("unexpected saved headers: saved=%q scope=%q rev=%q (want %d)",
			rec.Header().Get(headerPolicySaved),
			rec.Header().Get(headerConnectionScope),
			rec.Header().Get(headerConnectionRevision),
			updated.Revision,
		)
	}
	// Disabled tool MUST already be evicted from live gateway & connector via offline reprojection.
	if names := connectorNames(t, gw, "work"); slices.Contains(names, "linear__save_issue") || !slices.Contains(names, "linear__get_issue") {
		t.Fatalf("offline reprojection did not drop save_issue from connector: %v", names)
	}

	// Bulk disable also reprojects offline and emits headers.
	rec = doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools",
		fmt.Sprintf(`{"disabled":["save_issue","get_issue"],"revision":%d}`, updated.Revision))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("offline bulk PUT = %d: %s", rec.Code, rec.Body)
	}
	if rec.Header().Get(headerPolicySaved) != "true" {
		t.Fatalf("offline bulk PUT missing %s header", headerPolicySaved)
	}
	if names := connectorNames(t, gw, "work"); len(names) != 0 {
		t.Fatalf("offline bulk disable left tools live: %v", names)
	}
}

func TestListAccountToolsIncludesScopeAndRevision(t *testing.T) {
	_, store, mux, token := newToolPolicyHardeningFixture(t)
	acct, _ := store.Account("linear")
	rec := doAdminReq(t, mux, token, http.MethodGet, "/api/servers/linear/tools", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET tools = %d: %s", rec.Code, rec.Body)
	}
	var tools []ToolInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &tools); err != nil {
		t.Fatal(err)
	}
	if len(tools) == 0 {
		t.Fatal("expected tools")
	}
	for _, tool := range tools {
		if tool.ConnectionScope != "shared" || tool.Revision != acct.Revision {
			t.Fatalf("tool %s metadata = scope:%q rev:%d (want shared, %d)", tool.Name, tool.ConnectionScope, tool.Revision, acct.Revision)
		}
	}
}

func TestToolPolicyAndDisabledToolsValidationHardening(t *testing.T) {
	_, store, mux, token := newToolPolicyHardeningFixture(t)
	acct, _ := store.Account("linear")

	// Reject control/bidi/NUL runes and trailing JSON on single-tool policy PUT.
	for _, body := range []string{
		`{"description":"hello\u0000world"}`,
		`{"description":"hello\u0007world"}`,
		`{"description":"hello\u202eworld"}`,
		`{"description":"hello\u200bworld"}`,
		`{"description":"ok"}{"description":"extra"}`,
	} {
		rec := doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools/save_issue", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT single tool %s = %d %s, want 400", body, rec.Code, rec.Body)
		}
	}

	// Multiline descriptions with \n and \t remain valid.
	rec := doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools/save_issue",
		fmt.Sprintf(`{"description":"Line one.\n\tLine two.","revision":%d}`, acct.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("multiline description = %d %s, want 200", rec.Code, rec.Body)
	}

	// Bulk disabled-tools PUT rejects invalid names, oversized lists, and trailing JSON.
	for _, body := range []string{
		`{"disabled":[""]}`,
		`{"disabled":["   "]}`,
		`{"disabled":["save_issue\u202e"]}`,
		`{"disabled":["save_issue\n"]}`,
		`{"disabled":["` + strings.Repeat("x", maxToolNameBytes+1) + `"]}`,
		`{"disabled":["save_issue"]}{"disabled":[]}`,
	} {
		rec = doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT bulk tools %s = %d %s, want 400", body, rec.Code, rec.Body)
		}
	}
	tooMany := make([]string, maxDisabledTools+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("tool_%d", i)
	}
	rawTooMany, err := json.Marshal(map[string]any{"disabled": tooMany})
	if err != nil {
		t.Fatal(err)
	}
	rec = doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools", string(rawTooMany))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized disabled list = %d %s, want 400", rec.Code, rec.Body)
	}

	// Deduplicates repeated disabled tool names when persisting.
	acct, _ = store.Account("linear")
	rec = doAdminReq(t, mux, token, http.MethodPut, "/api/servers/linear/tools",
		fmt.Sprintf(`{"disabled":[" save_issue ","save_issue","get_issue"],"revision":%d}`, acct.Revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("dedup PUT tools = %d %s, want 200", rec.Code, rec.Body)
	}
	updated, _ := store.Account("linear")
	if !slices.Equal(updated.DisabledTools, []string{"save_issue", "get_issue"}) {
		t.Fatalf("DisabledTools = %v, want [save_issue get_issue]", updated.DisabledTools)
	}
}

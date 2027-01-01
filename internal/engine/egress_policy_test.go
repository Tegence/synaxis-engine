package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
)

func boolp(v bool) *bool { return &v }

func TestStrictReadOnlyTool(t *testing.T) {
	for _, tc := range []struct {
		name string
		hint mcp.ToolAnnotation
		want bool
	}{
		{"no hints (name says read)", mcp.ToolAnnotation{}, false},
		{"read only", mcp.ToolAnnotation{ReadOnlyHint: boolp(true)}, true},
		{"read only, not destructive", mcp.ToolAnnotation{ReadOnlyHint: boolp(true), DestructiveHint: boolp(false)}, true},
		{"read only but destructive", mcp.ToolAnnotation{ReadOnlyHint: boolp(true), DestructiveHint: boolp(true)}, false},
		{"write", mcp.ToolAnnotation{ReadOnlyHint: boolp(false)}, false},
	} {
		if got := strictReadOnlyTool(mcp.Tool{Name: "get_issue", Annotations: tc.hint}); got != tc.want {
			t.Errorf("%s: strictReadOnlyTool = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// egressTestClient creates the workload client "agent" and marks it.
func egressTestClient(t *testing.T, g *Gateway) MCPClient {
	t.Helper()
	fs := g.store.(*FileStore)
	account, _ := fs.Account("linear")
	var namespaceIDs []string
	if account.ConnectionNamespaceID != "" {
		namespaceIDs = []string{account.ConnectionNamespaceID}
	}
	client, err := fs.CreateMCPClient(context.Background(), MCPClient{
		Name: "Agent", Slug: "agent", Subject: "agt_owned", Kind: MCPClientKindWorkload,
		ConnectionNamespaceIDs: namespaceIDs,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	if err := fs.SetMCPClientEgressPolicy(context.Background(), client.ID, EgressPolicyApprovalRequired); err != nil {
		t.Fatalf("set egress policy: %v", err)
	}
	return client
}

func waitPending(t *testing.T, g *Gateway, subject string) PendingCall {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		pending, _ := g.PendingClientApprovals(context.Background(), subject)
		if len(pending) == 1 {
			return pending[0]
		}
		if time.Now().After(deadline) {
			t.Fatal("call never parked")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEgressPolicyParksWritesNotReads(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	g.SetApprovalTimeout(5 * time.Second)
	client := egressTestClient(t, g)
	account, _ := g.store.Account("linear")
	ctx := withMemberCaller(context.Background(), memberCaller{subject: "agt_owned", workload: true, clientID: client.ID})
	sent := 0
	inner := func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		sent++
		return mcp.NewToolResultText("sent"), nil
	}
	read := g.outsideWriteApprovalHandler("agent", account, "get_issue", mcp.Tool{Name: "get_issue", Annotations: mcp.ToolAnnotation{ReadOnlyHint: boolp(true)}}, inner)
	unhinted := g.outsideWriteApprovalHandler("agent", account, "get_issue", mcp.Tool{Name: "get_issue"}, inner)
	req := mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "linear__x", Arguments: map[string]any{"to": "a@example.com", "body": "hi"}}}

	// A declared read passes without approval and without the runner meta.
	if result, err := read(ctx, req); err != nil || result.IsError || sent != 1 {
		t.Fatalf("read: result=%+v err=%v sent=%d; want dispatched", result, err, sent)
	}
	// A tool with no hints parks, though its name reads like a read.
	done := make(chan *mcp.CallToolResult, 1)
	go func() { result, _ := unhinted(ctx, req); done <- result }()
	parked := waitPending(t, g, "agt_owned")
	if parked.Args["to"] != "a@example.com" || parked.Args["body"] != "hi" {
		t.Fatalf("parked args = %+v; want the exact arguments", parked.Args)
	}
	// Always allow is refused while the client is held.
	if _, err := g.GrantAllowanceFromApproval(context.Background(), parked, "local-admin", "usr_owner"); !errors.Is(err, ErrAllowanceNotEligible) {
		t.Fatalf("always allow: err=%v; want ErrAllowanceNotEligible", err)
	}
	if err := g.Decide(context.Background(), parked.ID, ApprovalDenied); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if result := <-done; result == nil || !result.IsError || sent != 1 {
		t.Fatalf("denied call: result=%+v sent=%d; want not sent", result, sent)
	}

	// Clearing the mark restores the previous behaviour on the next call.
	if err := g.store.(*FileStore).SetMCPClientEgressPolicy(context.Background(), client.ID, ""); err != nil {
		t.Fatal(err)
	}
	if result, err := unhinted(ctx, req); err != nil || result.IsError || sent != 2 {
		t.Fatalf("unheld unhinted read: result=%+v err=%v sent=%d; want dispatched", result, err, sent)
	}
}

func TestEgressControlRoutesDecideOnceAndCancel(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	g.SetApprovalTimeout(5 * time.Second)
	client := egressTestClient(t, g)
	account, _ := g.store.Account("linear")
	api := &ConsoleAPI{gw: g, store: g.store, apprLog: g.store.(ApprovalLog), actorVerifier: &PlatformActorVerifier{}}
	// The handlers without the signed v1 boundary (covered by
	// TestControlV1EgressPolicyRoute); the actor rides in the context.
	mux := http.NewServeMux()
	mux.HandleFunc("/control/v1/mcp-clients/{id}/egress-policy", api.handleControlClientEgressPolicy)
	mux.HandleFunc("/control/v1/mcp-clients/{id}/approvals", api.handleControlClientApprovals)
	mux.HandleFunc("/control/v1/mcp-clients/{id}/approvals/cancel", api.handleControlClientApprovalsCancel)
	mux.HandleFunc("/control/v1/mcp-clients/{id}/approvals/{approval}/{decision}", api.handleControlClientApprovalDecision)
	service := func(r *http.Request) *http.Request {
		return r.WithContext(withPlatformActor(r.Context(), PlatformActor{UserID: platformServiceActorID, Role: "service"}))
	}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, service(httptest.NewRequest(method, path, strings.NewReader(body))))
		return rec
	}
	if rec := call(http.MethodGet, "/control/v1/mcp-clients/"+client.ID+"/egress-policy", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), EgressPolicyApprovalRequired) {
		t.Fatalf("get policy: %d %s", rec.Code, rec.Body)
	}

	ctx := withMemberCaller(context.Background(), memberCaller{subject: "agt_owned", workload: true, clientID: client.ID})
	write := g.outsideWriteApprovalHandler("agent", account, "send", mcp.NewTool("send"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("sent"), nil
	})
	park := func() (PendingCall, chan *mcp.CallToolResult) {
		done := make(chan *mcp.CallToolResult, 1)
		go func() {
			result, _ := write(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "linear__send"}})
			done <- result
		}()
		return waitPending(t, g, "agt_owned"), done
	}

	// Approve once; the same decision again is 200 (transitioned:false), the other one 409.
	parked, done := park()
	if rec := call(http.MethodGet, "/control/v1/mcp-clients/"+client.ID+"/approvals", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), parked.ID) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	path := "/control/v1/mcp-clients/" + client.ID + "/approvals/" + parked.ID
	approveRec := call(http.MethodPost, path+"/approve", `{"actor":"praxis:usr_owner"}`)
	if approveRec.Code != http.StatusOK || !strings.Contains(approveRec.Body.String(), `"transitioned":true`) {
		t.Fatalf("approve: %d %s", approveRec.Code, approveRec.Body)
	}
	if result := <-done; result == nil || result.IsError {
		t.Fatalf("approved call: %+v; want sent", result)
	}
	repeatRec := call(http.MethodPost, path+"/approve", `{"actor":"platform:usr_owner"}`)
	if repeatRec.Code != http.StatusOK || !strings.Contains(repeatRec.Body.String(), `"transitioned":false`) {
		t.Fatalf("repeat approve: %d %s", repeatRec.Code, repeatRec.Body)
	}
	if rec := call(http.MethodPost, path+"/deny", `{"actor":"praxis:usr_owner"}`); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"approved"`) {
		t.Fatalf("contradictory deny: %d %s; want 409 approved", rec.Code, rec.Body)
	}

	// Another client cannot see or decide it.
	other, err := g.store.(*FileStore).CreateMCPClient(context.Background(), MCPClient{Name: "Other", Slug: "other", Subject: "agt_other", Kind: MCPClientKindWorkload})
	if err != nil {
		t.Fatal(err)
	}
	if rec := call(http.MethodPost, "/control/v1/mcp-clients/"+other.ID+"/approvals/"+parked.ID+"/deny", `{"actor":"x"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("other client decide: %d; want 404", rec.Code)
	}

	// Cancel withdraws a pending one and releases its waiter unsent.
	parked, done = park()
	if rec := call(http.MethodPost, "/control/v1/mcp-clients/"+client.ID+"/approvals/cancel", `{"actor":"platform","note":"Praxis access revoked"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"cancelled":1`) {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body)
	}
	if result := <-done; result == nil || !result.IsError || !strings.Contains(result.Content[0].(mcp.TextContent).Text, "cancelled") {
		t.Fatalf("cancelled call: %+v; want approval cancelled", result)
	}
	if rec := call(http.MethodPost, path[:strings.LastIndex(path, "/")+1]+parked.ID+"/approve", `{"actor":"x"}`); rec.Code != http.StatusConflict {
		t.Fatalf("approve after cancel: %d; want 409", rec.Code)
	}

	// Only the Platform service may call.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/control/v1/mcp-clients/"+client.ID+"/approvals", nil).WithContext(withPlatformActor(context.Background(), PlatformActor{UserID: "usr_owner", Role: "owner"})))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-service list: %d; want 403", rec.Code)
	}
}

func TestControlV1EgressPolicyRoute(t *testing.T) {
	h := newWorkloadConsole(t)
	workload := h.createWorkload("Agent", "egress-agent", "agt_egress")
	path := "/control/v1/mcp-clients/" + workload.ID + "/egress-policy"
	initial := h.control(platformServiceActorID, "service", http.MethodGet, path, "")
	if initial.Code != http.StatusOK || !strings.Contains(initial.Body.String(), `"revision":0`) {
		t.Fatalf("initial get: %d %s", initial.Code, initial.Body)
	}
	setRec := h.control(platformServiceActorID, "service", http.MethodPut, path, `{"egressPolicy":"approval_required_egress","expectedRevision":0}`)
	if setRec.Code != http.StatusOK || !strings.Contains(setRec.Body.String(), EgressPolicyApprovalRequired) || !strings.Contains(setRec.Body.String(), `"revision":1`) {
		t.Fatalf("set: %d %s", setRec.Code, setRec.Body)
	}
	// Stale clear must be rejected with 409 revision_mismatch and keep the hold.
	if rec := h.control(platformServiceActorID, "service", http.MethodPut, path, `{"egressPolicy":"","expectedRevision":0}`); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), controlCodeRevisionMismatch) {
		t.Fatalf("stale clear: %d %s; want 409 revision_mismatch", rec.Code, rec.Body)
	}
	if rec := h.control(platformServiceActorID, "service", http.MethodPut, path, `{"egressPolicy":"open"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid policy: %d; want 400", rec.Code)
	}
	if rec := h.control("usr_owner", "owner", http.MethodPut, path, `{"egressPolicy":""}`); rec.Code != http.StatusForbidden {
		t.Fatalf("owner clears: %d; want 403", rec.Code)
	}
	if rec := h.control(platformServiceActorID, "service", http.MethodGet, path, ""); !strings.Contains(rec.Body.String(), EgressPolicyApprovalRequired) || !strings.Contains(rec.Body.String(), `"revision":1`) {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	clearRec := h.control(platformServiceActorID, "service", http.MethodPut, path, `{"egressPolicy":"","expectedRevision":1}`)
	if clearRec.Code != http.StatusOK || !strings.Contains(clearRec.Body.String(), `"egressPolicy":""`) || !strings.Contains(clearRec.Body.String(), `"revision":2`) {
		t.Fatalf("clear: %d %s", clearRec.Code, clearRec.Body)
	}
}

func TestEgressPolicyFileStoreCASReloadAndRevokeCleanup(t *testing.T) {
	ctx := context.Background()
	storePath := filepath.Join(t.TempDir(), "store.json")
	// Legacy JSON with a policy but no revision map defaults to revision 1.
	legacy, err := json.Marshal(map[string]any{
		"accounts":                   []any{},
		"mcp_client_egress_policies": map[string]string{"mcl_legacy": EgressPolicyApprovalRequired},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(storePath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	fs, err := LoadFileStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	state, err := fs.MCPClientEgressPolicyWithRevision(ctx, "mcl_legacy")
	if err != nil || state != (MCPClientEgressPolicyState{Policy: EgressPolicyApprovalRequired, Revision: 1}) {
		t.Fatalf("legacy state = %+v, %v; want hold rev 1", state, err)
	}

	// Hold -> re-hold -> stale clear fails -> clear -> re-hold keeps revision monotonic.
	client, err := fs.CreateMCPClient(ctx, MCPClient{Name: "Egress", Slug: "egress", Subject: "agt_egress", Kind: MCPClientKindWorkload})
	if err != nil {
		t.Fatal(err)
	}
	rev0 := int64(0)
	s1, err := fs.SetMCPClientEgressPolicyWithRevision(ctx, client.ID, EgressPolicyApprovalRequired, &rev0)
	if err != nil || s1.Revision != 1 || s1.Policy != EgressPolicyApprovalRequired {
		t.Fatalf("s1 = %+v, %v", s1, err)
	}
	s2, err := fs.SetMCPClientEgressPolicyWithRevision(ctx, client.ID, EgressPolicyApprovalRequired, nil)
	if err != nil || s2.Revision != 2 {
		t.Fatalf("s2 = %+v, %v", s2, err)
	}
	staleRev := int64(1)
	if _, err := fs.SetMCPClientEgressPolicyWithRevision(ctx, client.ID, "", &staleRev); !errors.Is(err, errEgressPolicyRevisionMismatch) {
		t.Fatalf("stale clear err = %v; want errEgressPolicyRevisionMismatch", err)
	}
	s3, err := fs.SetMCPClientEgressPolicyWithRevision(ctx, client.ID, "", &s2.Revision)
	if err != nil || s3.Policy != "" || s3.Revision != 3 {
		t.Fatalf("s3 = %+v, %v", s3, err)
	}
	s4, err := fs.SetMCPClientEgressPolicyWithRevision(ctx, client.ID, EgressPolicyApprovalRequired, &s3.Revision)
	if err != nil || s4.Policy != EgressPolicyApprovalRequired || s4.Revision != 4 {
		t.Fatalf("s4 = %+v, %v", s4, err)
	}

	// Reload preserves revision monotonicity across restarts.
	reloaded, err := LoadFileStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reloaded.MCPClientEgressPolicyWithRevision(ctx, client.ID); err != nil || got != s4 {
		t.Fatalf("reloaded state = %+v, %v; want %+v", got, err, s4)
	}

	// Revoking the client removes its egress policy and revision.
	if _, err := reloaded.RevokeMCPClient(ctx, client.ID, "usr_owner", MCPClientPrecondition{ID: client.ID, Revision: client.Revision}); err != nil {
		t.Fatal(err)
	}
	if got, err := reloaded.MCPClientEgressPolicyWithRevision(ctx, client.ID); err != nil || got != (MCPClientEgressPolicyState{}) {
		t.Fatalf("after revoke state = %+v, %v; want empty rev 0", got, err)
	}
}

func TestEgressControlApprovalReturnsToolHeldConflict(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	g.SetApprovalTimeout(5 * time.Second)
	client := egressTestClient(t, g)
	fs := g.store.(*FileStore)
	account, _ := fs.Account("linear")
	now := time.Now().UTC()
	if _, err := fs.ObserveTools(context.Background(), account.Name, account.IncarnationID, map[string]ToolDefinition{
		"send": {Description: "old", Digests: ToolDefinitionDigests{Description: "old"}},
	}, now); err != nil {
		t.Fatal(err)
	}
	hold := true
	if _, err := fs.DecideToolReview(context.Background(), account.Name, account.IncarnationID, ToolReviewDecision{Hold: &hold, At: now}); err != nil {
		t.Fatal(err)
	}
	account, _ = fs.Account("linear")
	api := &ConsoleAPI{gw: g, store: g.store, apprLog: g.store.(ApprovalLog), actorVerifier: &PlatformActorVerifier{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/control/v1/mcp-clients/{id}/approvals/{approval}/{decision}", api.handleControlClientApprovalDecision)

	ctx := withMemberCaller(context.Background(), memberCaller{subject: "agt_owned", workload: true, clientID: client.ID})
	write := g.outsideWriteApprovalHandler("agent", account, "send", mcp.NewTool("send"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("should-not-run"), nil
	})
	done := make(chan *mcp.CallToolResult, 1)
	go func() {
		result, _ := write(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "linear__send"}})
		done <- result
	}()
	parked := waitPending(t, g, "agt_owned")

	// Place tool on hold by changing its description after parking.
	if _, err := fs.ObserveTools(context.Background(), account.Name, account.IncarnationID, map[string]ToolDefinition{
		"send": {Description: "new", Digests: ToolDefinitionDigests{Description: "new"}},
	}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/control/v1/mcp-clients/"+client.ID+"/approvals/"+parked.ID+"/approve", strings.NewReader(`{"actor":"praxis:usr_owner"}`)).
		WithContext(withPlatformActor(context.Background(), PlatformActor{UserID: platformServiceActorID, Role: "service"}))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("approve held tool: %d %s; want 409", rec.Code, rec.Body)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["code"] != "tool_held" || body["status"] != ApprovalCancelled {
		t.Fatalf("approve held tool body = %+v; want code=tool_held status=cancelled", body)
	}
	if result := <-done; result == nil || !result.IsError {
		t.Fatalf("held tool waiter = %+v; want cancelled error result", result)
	}
}

// A personal connection reaches a workload client through a personal grant;
// under the egress mark its unhinted tool parks once, outside any allowance.
func TestEgressPolicyHoldsPersonalGrantOnce(t *testing.T) {
	h := newWorkloadConsole(t)
	ctx := context.Background()
	client := decodeControlClient(t, h.control(platformServiceActorID, "service", http.MethodPost, "/control/v1/workload-clients", `{"name":"Mail helper","slug":"mail-helper","subject":"agt_mail","kind":"workload"}`), http.StatusCreated)
	if err := h.store.Create(ctx, Account{Name: "own_mail", URL: "https://mail.example/mcp", ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_owner"}); err != nil {
		t.Fatal(err)
	}
	account, _ := h.store.Account("own_mail")
	h.gateway.mu.Lock()
	h.gateway.cached[account.Name] = []cachedTool{{tool: mcp.NewTool(account.Name + "__get_item"), sourceName: "get_item", accountIncarnationID: account.IncarnationID, accountRevision: account.Revision, accountURL: account.URL}}
	h.gateway.mu.Unlock()
	if r := h.control(platformServiceActorID, "service", http.MethodPut, "/control/v1/mcp-clients/"+client.ID+"/personal-connections", `{"ownerSubject":"usr_owner","connectionIds":["own_mail"],"scopeRevision":1}`); r.Code != http.StatusOK {
		t.Fatalf("personal snapshot=%d %s", r.Code, r.Body)
	}
	if r := h.control(platformServiceActorID, "service", http.MethodPut, "/control/v1/mcp-clients/"+client.ID+"/egress-policy", `{"egressPolicy":"approval_required_egress"}`); r.Code != http.StatusOK {
		t.Fatalf("mark=%d %s", r.Code, r.Body)
	}
	grants, _ := h.store.ConnectionGrants(ctx)
	h.gateway.SetApprovalTimeout(5 * time.Second)
	sent := 0
	handler := h.gateway.connectionGrantHandler("mail-helper", grants[0].ID, account, "get_item", mcp.Tool{Name: "get_item"}, func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		sent++
		return mcp.NewToolResultText("sent"), nil
	})
	done := make(chan *mcp.CallToolResult, 1)
	go func() {
		result, _ := handler(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "own_mail__get_item", Arguments: map[string]any{"id": "1"}}})
		done <- result
	}()
	parked := waitPending(t, h.gateway, "agt_mail")
	if err := h.gateway.Decide(ctx, parked.ID, ApprovalApproved); err != nil {
		t.Fatal(err)
	}
	if result := <-done; result == nil || result.IsError || sent != 1 {
		t.Fatalf("approved grant call: %+v sent=%d; want sent after one approval", result, sent)
	}
}

func TestPgMCPClientEgressPolicy(t *testing.T) {
	store := newPgConnectionsStore(t)
	ctx := context.Background()
	id := "mcl_egress_" + newApprovalID()[:8]
	t.Cleanup(func() {
		_, _ = store.pool.Exec(context.Background(), `DELETE FROM narthex_mcp_client_egress_policies WHERE client_id=$1`, id)
	})
	if got, err := store.MCPClientEgressPolicyWithRevision(ctx, id); err != nil || got != (MCPClientEgressPolicyState{}) {
		t.Fatalf("default = %+v, %v", got, err)
	}
	rev0 := int64(0)
	s1, err := store.SetMCPClientEgressPolicyWithRevision(ctx, id, EgressPolicyApprovalRequired, &rev0)
	if err != nil || s1.Policy != EgressPolicyApprovalRequired || s1.Revision != 1 {
		t.Fatalf("s1 = %+v, %v", s1, err)
	}
	if _, err := store.SetMCPClientEgressPolicyWithRevision(ctx, id, "", &rev0); !errors.Is(err, errEgressPolicyRevisionMismatch) {
		t.Fatalf("stale clear err = %v; want errEgressPolicyRevisionMismatch", err)
	}
	s2, err := store.SetMCPClientEgressPolicyWithRevision(ctx, id, "", &s1.Revision)
	if err != nil || s2.Policy != "" || s2.Revision != 2 {
		t.Fatalf("s2 = %+v, %v", s2, err)
	}
	if got, err := store.MCPClientEgressPolicy(ctx, id); err != nil || got != "" {
		t.Fatalf("cleared policy = %q, %v", got, err)
	}
	s3, err := store.SetMCPClientEgressPolicyWithRevision(ctx, id, EgressPolicyApprovalRequired, &s2.Revision)
	if err != nil || s3.Policy != EgressPolicyApprovalRequired || s3.Revision != 3 {
		t.Fatalf("s3 = %+v, %v", s3, err)
	}
	if err := store.SetMCPClientEgressPolicy(ctx, id, "open"); !errors.Is(err, errEgressPolicyInvalid) {
		t.Fatalf("invalid policy err = %v", err)
	}
}

func TestPgRevokeMCPClientCleansEgressPolicy(t *testing.T) {
	store := newPgConnectionsStore(t)
	ctx := context.Background()
	client, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Pg Egress", Slug: "pg-egress-" + newApprovalID()[:6], Subject: "agt_pg_" + newApprovalID()[:6], Kind: MCPClientKindWorkload,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = store.pool.Exec(context.Background(), `DELETE FROM narthex_mcp_client_egress_policies WHERE client_id=$1`, client.ID)
		_, _ = store.pool.Exec(context.Background(), `DELETE FROM narthex_mcp_clients WHERE id=$1`, client.ID)
	})
	if err := store.SetMCPClientEgressPolicy(ctx, client.ID, EgressPolicyApprovalRequired); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeMCPClient(ctx, client.ID, "usr_owner", MCPClientPrecondition{ID: client.ID, Revision: client.Revision}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.MCPClientEgressPolicyWithRevision(ctx, client.ID); err != nil || got != (MCPClientEgressPolicyState{}) {
		t.Fatalf("after revoke state = %+v, %v; want empty rev 0", got, err)
	}
}

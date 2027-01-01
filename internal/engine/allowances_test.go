package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
)

// parkAndGrant parks one save_issue call on connector "work", grants a
// standing allowance from it, and approves that call.
func parkAndGrant(t *testing.T, g *Gateway) ApprovalAllowance {
	t.Helper()
	done := make(chan string, 1)
	go func() { done <- callConnectorTool(t, g, "work", "linear__save_issue") }()
	id := waitPendingID(t, g)
	allowance, err := g.GrantAllowanceFromApproval(context.Background(), approvalRecord(t, g, id), "local-admin", "usr_admin")
	if err != nil {
		t.Fatalf("grant allowance: %v", err)
	}
	if err := g.Decide(context.Background(), id, ApprovalApproved); err != nil {
		t.Fatalf("approve source call: %v", err)
	}
	if resp := <-done; !strings.Contains(resp, "saved-upstream") {
		t.Fatalf("approved source call = %s", resp)
	}
	return allowance
}

func pendingCount(t *testing.T, g *Gateway) int {
	t.Helper()
	ps, err := g.PendingApprovals(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, p := range ps {
		if p.Status == ApprovalPending {
			n++
		}
	}
	return n
}

func auditDecisions(t *testing.T, store AuditSink) []string {
	t.Helper()
	time.Sleep(10 * time.Millisecond)
	calls, err := store.RecentCalls(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range calls {
		out = append(out, c.Decision)
	}
	return out
}

func containsDecision(decisions []string, want string) int {
	n := 0
	for _, d := range decisions {
		if d == want {
			n++
		}
	}
	return n
}

func TestAllowanceSkipsAskFirstUntilRevoked(t *testing.T) {
	g, saves := newApprovalTestGateway(t)
	g.SetApprovalTimeout(2 * time.Second)
	ctx := context.Background()
	allowance := parkAndGrant(t, g)
	if allowance.Connector != "work" || allowance.Account != "linear" || allowance.Tool != "save_issue" ||
		allowance.EndpointKind != endpointKindConnector || allowance.EndpointGeneration == "" || allowance.AccountIncarnationID == "" {
		t.Fatalf("allowance binding = %+v", allowance)
	}

	// A matching call runs at once and leaves no parked row.
	if resp := callConnectorTool(t, g, "work", "linear__save_issue"); !strings.Contains(resp, "saved-upstream") {
		t.Fatalf("allowed call = %s", resp)
	}
	if n := pendingCount(t, g); n != 0 {
		t.Fatalf("allowed call parked: %d pending", n)
	}
	if got := atomic.LoadInt32(saves); got != 2 {
		t.Fatalf("upstream saves = %d, want 2", got)
	}
	listed, _ := g.store.(ApprovalAllowanceStore).ApprovalAllowances(ctx)
	if len(listed) != 1 || listed[0].Calls != 1 || listed[0].LastUsedAt == nil {
		t.Fatalf("listed allowance = %+v", listed)
	}
	// Granting again is idempotent on the binding.
	again, err := g.GrantAllowanceFromApproval(ctx, approvalRecord(t, g, allowance.SourceApprovalID), "local-admin", "usr_admin")
	if err != nil || again.ID != allowance.ID {
		t.Fatalf("second grant = %+v, %v; want %s", again, err, allowance.ID)
	}

	if _, err := g.RevokeAllowance(ctx, allowance.ID, "local-admin", "usr_admin"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	g.SetApprovalTimeout(80 * time.Millisecond)
	if resp := callConnectorTool(t, g, "work", "linear__save_issue"); !strings.Contains(resp, "approval expired") {
		t.Fatalf("call after revoke = %s; want it parked and expired", resp)
	}
	if got := atomic.LoadInt32(saves); got != 2 {
		t.Fatalf("revoked allowance still dispatched: saves=%d", got)
	}
	// Revoking twice is a no-op and writes one audit row.
	if _, err := g.RevokeAllowance(ctx, allowance.ID, "local-admin", "usr_admin"); err != nil {
		t.Fatalf("second revoke: %v", err)
	}

	decisions := auditDecisions(t, g.store.(AuditSink))
	if containsDecision(decisions, allowanceDecisionGranted) != 1 || containsDecision(decisions, allowanceDecisionAllowed) != 1 || containsDecision(decisions, allowanceDecisionRevoked) != 1 {
		t.Fatalf("audit decisions = %v", decisions)
	}
}

func TestAllowanceIsInertAfterItsBindingChanges(t *testing.T) {
	g, saves := newApprovalTestGateway(t)
	g.SetApprovalTimeout(2 * time.Second)
	ctx := context.Background()
	allowance := parkAndGrant(t, g)

	// Deleting and recreating the slug mints a new endpoint generation.
	if err := g.DeleteConnector(ctx, "work"); err != nil {
		t.Fatal(err)
	}
	if err := g.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work again",
		Tools:    map[string][]string{"linear": {"get_issue", "save_issue"}},
		Approval: map[string][]string{"linear": {"save_issue"}},
	}); err != nil {
		t.Fatal(err)
	}
	g.SetApprovalTimeout(80 * time.Millisecond)
	if resp := callConnectorTool(t, g, "work", "linear__save_issue"); !strings.Contains(resp, "approval expired") {
		t.Fatalf("call on a reused slug = %s; want it parked", resp)
	}
	if got := atomic.LoadInt32(saves); got != 1 {
		t.Fatalf("stale allowance dispatched: saves=%d", got)
	}
	if g.allowanceState(ctx, allowance) != allowanceStateStale {
		t.Fatal("allowance on a reused slug reported live")
	}
}

func TestAllowanceRefusedForWorkspacePolicyAndPrivateCalls(t *testing.T) {
	g, _ := newApprovalTestGateway(t)
	ctx := context.Background()
	account, _ := g.store.Account("linear")
	base := PendingCall{ID: "p1", Connector: "work", Account: "linear", Tool: "save_issue", Status: ApprovalPending,
		AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID}

	for name, mutate := range map[string]func(*PendingCall){
		"workspace policy scope": func(p *PendingCall) { p.Connector = governancePolicyScope },
		"private call":           func(p *PendingCall) { p.PrivateOwnerSubject = "usr_owner" },
		"legacy unbound row":     func(p *PendingCall) { p.AccountIncarnationID = "" },
	} {
		p := base
		mutate(&p)
		if _, err := g.GrantAllowanceFromApproval(ctx, p, "local-admin", ""); !errors.Is(err, ErrAllowanceNotEligible) {
			t.Fatalf("%s: err = %v, want not eligible", name, err)
		}
	}
	stale := base
	stale.AccountIncarnationID = "another-incarnation"
	if _, err := g.GrantAllowanceFromApproval(ctx, stale, "local-admin", ""); !errors.Is(err, ErrAllowanceStale) {
		t.Fatalf("stale incarnation: err = %v", err)
	}
	ungated := base
	ungated.Tool = "get_issue" // on the connector, but not ask-first
	if _, err := g.GrantAllowanceFromApproval(ctx, ungated, "local-admin", ""); !errors.Is(err, ErrAllowanceStale) {
		t.Fatalf("ungated tool: err = %v", err)
	}

	// A high-risk governance preset is a workspace policy: no allowance.
	applyGovernancePreset(t, g, "save_issue", GovernancePresetHighRisk)
	account, _ = g.store.Account("linear")
	governed := base
	governed.AccountIncarnationID, governed.AccountRevision = account.IncarnationID, account.Revision
	if _, err := g.GrantAllowanceFromApproval(ctx, governed, "local-admin", ""); !errors.Is(err, ErrAllowanceGoverned) {
		t.Fatalf("governed tool: err = %v", err)
	}
}

// failingAllowanceStore loses its ledger reads: gated calls must park.
type failingAllowanceStore struct{ *FileStore }

func (failingAllowanceStore) UseApprovalAllowance(context.Context, allowanceKey, time.Time) (ApprovalAllowance, bool, error) {
	return ApprovalAllowance{}, false, errors.New("ledger unavailable")
}

func TestAllowanceLookupFailureParks(t *testing.T) {
	g, saves := newApprovalTestGateway(t)
	g.SetApprovalTimeout(2 * time.Second)
	parkAndGrant(t, g)
	fs := g.store.(*FileStore)
	g.store = failingAllowanceStore{fs}
	g.SetApprovalTimeout(80 * time.Millisecond)
	if resp := callConnectorTool(t, g, "work", "linear__save_issue"); !strings.Contains(resp, "approval expired") {
		t.Fatalf("call with an unreadable ledger = %s; want it parked", resp)
	}
	if got := atomic.LoadInt32(saves); got != 1 {
		t.Fatalf("unreadable ledger dispatched: saves=%d", got)
	}
}

func TestFileStoreAllowancesSurviveReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	fs, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	granted := testAllowance("alw_file")
	if _, err := fs.GrantApprovalAllowance(context.Background(), granted); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, found, err := reloaded.ApprovalAllowance(context.Background(), "alw_file"); err != nil || !found || got.key() != granted.key() || got.GrantedBy != "platform:usr_admin" {
		t.Fatalf("reloaded allowance = %+v found=%t err=%v", got, found, err)
	}
}

func TestFileApprovalAllowanceStoreContract(t *testing.T) {
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	testApprovalAllowanceStoreContract(t, fs)
}

func testAllowance(id string) ApprovalAllowance {
	return ApprovalAllowance{
		ID: id, Connector: "work", EndpointKind: endpointKindConnector, EndpointGeneration: "epoch-1",
		Account: "linear-" + id, AccountIncarnationID: "inc-1", ConnectionNamespaceID: "ns-1", Tool: "save_issue",
		GrantedAt: time.Now().UTC().Truncate(time.Microsecond), GrantedBy: "platform:usr_admin", GrantedVia: allowanceGrantedVia, SourceApprovalID: "src-1",
	}
}

// testApprovalAllowanceStoreContract is the FileStore/PgStore parity suite.
func testApprovalAllowanceStoreContract(t *testing.T, store ApprovalAllowanceStore) {
	t.Helper()
	ctx := context.Background()
	a := testAllowance("alw_" + newApprovalID())
	if _, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{ID: "x"}); !errors.Is(err, ErrAllowanceNotEligible) {
		t.Fatalf("incomplete grant: err = %v", err)
	}
	granted, err := store.GrantApprovalAllowance(ctx, a)
	if err != nil || granted.ID != a.ID || granted.GrantedBy != a.GrantedBy || granted.Calls != 0 {
		t.Fatalf("grant = %+v, %v", granted, err)
	}
	dup := a
	dup.ID = "alw_" + newApprovalID()
	if again, err := store.GrantApprovalAllowance(ctx, dup); err != nil || again.ID != a.ID {
		t.Fatalf("duplicate active grant = %+v, %v; want the existing %s", again, err, a.ID)
	}

	other := a.key()
	other.Tool = "delete_issue"
	if _, found, err := store.UseApprovalAllowance(ctx, other, time.Now()); err != nil || found {
		t.Fatalf("use on another tool: found=%t err=%v", found, err)
	}
	for i := 0; i < 2; i++ {
		if used, found, err := store.UseApprovalAllowance(ctx, a.key(), time.Now()); err != nil || !found || used.ID != a.ID {
			t.Fatalf("use %d = %+v found=%t err=%v", i, used, found, err)
		}
	}
	listed, err := store.ApprovalAllowances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var row *ApprovalAllowance
	for i := range listed {
		if listed[i].ID == a.ID {
			row = &listed[i]
		}
	}
	if row == nil || row.Calls != 2 || row.LastUsedAt == nil {
		t.Fatalf("listed = %+v", row)
	}

	revoked, err := store.RevokeApprovalAllowance(ctx, a.ID, "platform:usr_owner", time.Now())
	if err != nil || revoked.RevokedAt == nil || revoked.RevokedBy != "platform:usr_owner" {
		t.Fatalf("revoke = %+v, %v", revoked, err)
	}
	if again, err := store.RevokeApprovalAllowance(ctx, a.ID, "someone-else", time.Now()); err != nil || again.RevokedBy != "platform:usr_owner" {
		t.Fatalf("second revoke = %+v, %v", again, err)
	}
	if _, err := store.RevokeApprovalAllowance(ctx, "alw_missing", "x", time.Now()); !errors.Is(err, ErrAllowanceNotFound) {
		t.Fatalf("revoke missing: err = %v", err)
	}
	if _, found, err := store.UseApprovalAllowance(ctx, a.key(), time.Now()); err != nil || found {
		t.Fatalf("use after revoke: found=%t err=%v", found, err)
	}
	listed, _ = store.ApprovalAllowances(ctx)
	for _, l := range listed {
		if l.ID == a.ID {
			t.Fatal("revoked allowance still listed")
		}
	}
	// History is kept, and the binding can be granted afresh.
	if kept, found, err := store.ApprovalAllowance(ctx, a.ID); err != nil || !found || kept.RevokedAt == nil {
		t.Fatalf("revoked history = %+v found=%t err=%v", kept, found, err)
	}
	if fresh, err := store.GrantApprovalAllowance(ctx, dup); err != nil || fresh.ID != dup.ID {
		t.Fatalf("re-grant after revoke = %+v, %v", fresh, err)
	}
}

func TestHostedAllowanceAuthorityMatchesApprovalAuthority(t *testing.T) {
	mux, store, gateway, key, now, _, _ := hostedNamespaceConsole(t)
	ctx := context.Background()
	if err := gateway.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work",
		Tools:    map[string][]string{"team_notion": {"save"}, "private_notion": {"save"}},
		Approval: map[string][]string{"team_notion": {"save"}, "private_notion": {"save"}},
	}); err != nil {
		t.Fatal(err)
	}
	park := func(id, accountName string) {
		account, _ := store.Account(accountName)
		expires := time.Now().Add(time.Hour)
		if err := store.LogPending(ctx, PendingCall{ID: id, TS: time.Now(), ExpiresAt: &expires, Connector: "work", Account: accountName, Tool: "save",
			Status: ApprovalPending, AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID}); err != nil {
			t.Fatal(err)
		}
	}
	park("team-approval", "team_notion")
	park("private-approval", "private_notion")
	request := func(user, role, method, path string) *httpResponse {
		r := hostedNamespaceRequest(t, mux, key, now, user, role, method, path, "")
		return &httpResponse{code: r.Code, body: r.Body.String()}
	}

	// Viewers and non-managing operators cannot grant, and learn nothing.
	for _, attempt := range []struct{ user, role, path string }{
		{"usr_viewer", "viewer", "/api/approvals/team-approval/always-allow"},
		{"usr_operator", "operator", "/api/approvals/private-approval/always-allow"},
	} {
		if r := request(attempt.user, attempt.role, http.MethodPost, attempt.path); r.code != http.StatusNotFound {
			t.Fatalf("%s grant %s = %d %s; want 404", attempt.role, attempt.path, r.code, r.body)
		}
	}
	// The managing operator grants and releases the call in one step.
	r := request("usr_operator", "operator", http.MethodPost, "/api/approvals/team-approval/always-allow")
	if r.code != http.StatusOK {
		t.Fatalf("operator grant = %d %s", r.code, r.body)
	}
	var granted struct {
		Allowance approvalAllowanceDTO    `json:"allowance"`
		Approval  struct{ Status string } `json:"approval"`
	}
	if err := json.Unmarshal([]byte(r.body), &granted); err != nil || granted.Allowance.Tool != "save" || granted.Approval.Status != ApprovalApproved {
		t.Fatalf("grant body = %s err=%v", r.body, err)
	}
	if strings.Contains(r.body, "ncarnation") || strings.Contains(r.body, "eneration") {
		t.Fatalf("grant leaked binding fields: %s", r.body)
	}
	if r := request("usr_owner", "owner", http.MethodPost, "/api/approvals/private-approval/always-allow"); r.code != http.StatusOK {
		t.Fatalf("owner grant = %d %s", r.code, r.body)
	}

	list := func(user, role string) []approvalAllowanceDTO {
		r := request(user, role, http.MethodGet, "/api/approval-allowances")
		if r.code != http.StatusOK {
			t.Fatalf("%s list = %d %s", role, r.code, r.body)
		}
		var out []approvalAllowanceDTO
		if err := json.Unmarshal([]byte(r.body), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := list("usr_owner", "owner"); len(got) != 2 {
		t.Fatalf("owner sees %d allowances, want 2", len(got))
	}
	operatorView := list("usr_operator", "operator")
	if len(operatorView) != 1 || operatorView[0].Account != "team_notion" || !operatorView[0].Live {
		t.Fatalf("operator list = %+v", operatorView)
	}
	if got := list("usr_viewer", "viewer"); len(got) != 0 {
		t.Fatalf("viewer list = %+v", got)
	}

	var privateID string
	for _, a := range list("usr_owner", "owner") {
		if a.Account == "private_notion" {
			privateID = a.ID
		}
	}
	if r := request("usr_operator", "operator", http.MethodPost, "/api/approval-allowances/"+privateID+"/revoke"); r.code != http.StatusNotFound {
		t.Fatalf("operator revoke of unmanaged allowance = %d %s; want 404", r.code, r.body)
	}
	if r := request("usr_operator", "operator", http.MethodPost, "/api/approval-allowances/"+operatorView[0].ID+"/revoke"); r.code != http.StatusOK {
		t.Fatalf("operator revoke = %d %s", r.code, r.body)
	}
	if got := list("usr_operator", "operator"); len(got) != 0 {
		t.Fatalf("revoked allowance still listed: %+v", got)
	}
}

type httpResponse struct {
	code int
	body string
}

// A shared tool grant on a personal connection parks writes for its owner.
// Only that owner may grant an allowance; it then releases the recipient
// agent's later writes, and goes inert when the agent's epoch rotates.
func TestAllowanceOnSharedGrantFollowsOwnerAndClientEpoch(t *testing.T) {
	ctx := context.Background()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	g, a, client, writes := governedGrantFixture(t, store, "allowance")
	g.SetAudit(store)
	g.SetApprovalTimeout(3 * time.Second)
	verifier, key, now := newActorVerifier(t)
	api := NewConsoleAPI(store, g, nil, "", "local-secret", "https://engine.example", "https://app.example", "",
		WithAdminToken("machine-token"), WithLocalAdminAuth(false), WithPlatformActorVerifier(verifier))
	mux := http.NewServeMux()
	api.Routes(mux)
	share, _ := json.Marshal(map[string]any{"name": "Writes", "connectionId": a.Name, "recipientKind": "subject", "recipientRef": client.Subject,
		"recipientSubjects": []string{client.Subject}, "tools": []string{"update_item"}, "expiresAt": time.Now().Add(time.Hour)})
	if r := hostedNamespaceRequest(t, mux, key, now, a.OwnerSubject, "owner", http.MethodPost, "/control/v1/connection-grants", string(share)); r.Code != http.StatusCreated {
		t.Fatalf("create grant = %d %s", r.Code, r.Body)
	}
	write := func() string { return callSubjectClientTool(t, g, client.Slug, a.Name+"__update_item") }

	done := make(chan string, 1)
	go func() { done <- write() }()
	id := waitPendingID(t, g)
	// A workspace admin who is not the connection's owner cannot relax it.
	if r := hostedNamespaceRequest(t, mux, key, now, "usr_admin", "admin", http.MethodPost, "/api/approvals/"+id+"/always-allow", ""); r.Code != http.StatusForbidden {
		t.Fatalf("non-owner admin grant = %d %s; want 403", r.Code, r.Body)
	}
	if r := hostedNamespaceRequest(t, mux, key, now, a.OwnerSubject, "owner", http.MethodPost, "/api/approvals/"+id+"/always-allow", ""); r.Code != http.StatusOK {
		t.Fatalf("owner grant = %d %s", r.Code, r.Body)
	}
	if body := <-done; !strings.Contains(body, "upstream-write") {
		t.Fatalf("source call after grant = %s", body)
	}
	if body := write(); !strings.Contains(body, "upstream-write") || writes.Load() != 2 {
		t.Fatalf("allowed shared write = %s writes=%d", body, writes.Load())
	}
	if n := pendingCount(t, g); n != 0 {
		t.Fatalf("allowed shared write parked: %d", n)
	}
	allowances, _ := store.ApprovalAllowances(ctx)
	if len(allowances) != 1 || allowances[0].EndpointKind != endpointKindClient || allowances[0].Connector != client.Slug {
		t.Fatalf("allowances = %+v", allowances)
	}
	// Console actions are not evidence that the agent called a tool.
	calls, _ := store.RecentCalls(ctx, 100)
	for _, call := range calls {
		if call.Decision == allowanceDecisionGranted && (call.EndpointKind != "" || call.EndpointGeneration != "") {
			t.Fatalf("grant audit row looks like an endpoint call: %+v", call)
		}
	}

	store.mu.Lock()
	for _, c := range store.mcpClients {
		if c.Slug == client.Slug {
			c.Epoch = newEpoch()
		}
	}
	store.mu.Unlock()
	if err := g.RefreshMCPClients(ctx); err != nil {
		t.Fatal(err)
	}
	g.SetApprovalTimeout(80 * time.Millisecond)
	if body := write(); !strings.Contains(body, "approval expired") || writes.Load() != 2 {
		t.Fatalf("write after epoch rotation = %s writes=%d; want it parked", body, writes.Load())
	}
}

func TestAlwaysAllowRefusesDeniedCallAndAcceptsPublicPrefix(t *testing.T) {
	mux, store, gateway, key, now, _, _ := hostedNamespaceConsole(t)
	ctx := context.Background()
	if err := gateway.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work",
		Tools:    map[string][]string{"team_notion": {"save"}},
		Approval: map[string][]string{"team_notion": {"save"}},
	}); err != nil {
		t.Fatal(err)
	}
	account, _ := store.Account("team_notion")
	expires := time.Now().Add(time.Hour)
	for _, id := range []string{"denied-call", "prefixed-call"} {
		if err := store.LogPending(ctx, PendingCall{
			ID: id, TS: time.Now(), ExpiresAt: &expires, Connector: "work", Account: "team_notion", Tool: "save",
			Status: ApprovalPending, AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
			ConnectionNamespaceID: account.ConnectionNamespaceID,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gateway.DecideWithMetadata(ctx, "denied-call", ApprovalDecision{Status: ApprovalDenied, Actor: "usr_operator"}); err != nil {
		t.Fatal(err)
	}

	// Already-denied call must conflict and must NOT leave an active allowance behind.
	r := hostedNamespaceRequest(t, mux, key, now, "usr_operator", "operator", http.MethodPost, "/api/approvals/denied-call/always-allow", "")
	if r.Code != http.StatusConflict {
		t.Fatalf("always-allow on denied call = %d %s, want 409", r.Code, r.Body)
	}
	if listed, _ := store.ApprovalAllowances(ctx); len(listed) != 0 {
		t.Fatalf("denied call leaked standing allowance: %+v", listed)
	}

	// A refused grant leaves the call waiting instead of releasing it.
	store.mu.Lock()
	for i := range maxApprovalAllowances {
		store.approvalAllowances = append(store.approvalAllowances, &ApprovalAllowance{ID: fmt.Sprintf("alw_fill_%d", i), Tool: fmt.Sprintf("tool_%d", i)})
	}
	store.mu.Unlock()
	r = hostedNamespaceRequest(t, mux, key, now, "usr_operator", "operator", http.MethodPost, "/api/approvals/prefixed-call/always-allow", "")
	if r.Code != http.StatusConflict {
		t.Fatalf("always-allow at capacity = %d %s, want 409", r.Code, r.Body)
	}
	if waiting, _, _ := gateway.ApprovalByID(ctx, "prefixed-call"); waiting.Status != ApprovalPending {
		t.Fatalf("call after refused grant = %q, want still pending", waiting.Status)
	}
	store.mu.Lock()
	store.approvalAllowances = nil
	store.mu.Unlock()

	// prk_-prefixed pending call grants and approves cleanly.
	r = hostedNamespaceRequest(t, mux, key, now, "usr_operator", "operator", http.MethodPost, "/api/approvals/prk_prefixed-call/always-allow", "")
	if r.Code != http.StatusOK {
		t.Fatalf("prk_ always-allow = %d %s, want 200", r.Code, r.Body)
	}
	if listed, _ := store.ApprovalAllowances(ctx); len(listed) != 1 {
		t.Fatalf("expected 1 allowance after prk_ grant, got %d", len(listed))
	}
}

// undecidableStore accepts everything except the decision itself.
type undecidableStore struct{ *FileStore }

func (undecidableStore) DecidePending(context.Context, string, ApprovalDecision) (PendingCall, error) {
	return PendingCall{}, errors.New("database unavailable")
}

func TestAlwaysAllowTakesBackAllowanceWhenCallIsNotApproved(t *testing.T) {
	mux, store, gateway, key, now, _, _ := hostedNamespaceConsole(t)
	ctx := context.Background()
	if err := gateway.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work",
		Tools:    map[string][]string{"team_notion": {"save"}},
		Approval: map[string][]string{"team_notion": {"save"}},
	}); err != nil {
		t.Fatal(err)
	}
	account, _ := store.Account("team_notion")
	expires := time.Now().Add(time.Hour)
	if err := store.LogPending(ctx, PendingCall{
		ID: "call", TS: time.Now(), ExpiresAt: &expires, Connector: "work", Account: "team_notion", Tool: "save",
		Status: ApprovalPending, AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
		ConnectionNamespaceID: account.ConnectionNamespaceID,
	}); err != nil {
		t.Fatal(err)
	}
	gateway.store = undecidableStore{store}
	r := hostedNamespaceRequest(t, mux, key, now, "usr_operator", "operator", http.MethodPost, "/api/approvals/call/always-allow", "")
	if r.Code != http.StatusBadGateway {
		t.Fatalf("always-allow with a failed decision = %d %s, want 502", r.Code, r.Body)
	}
	if listed, _ := store.ApprovalAllowances(ctx); len(listed) != 0 {
		t.Fatalf("allowance survived a decision that was not recorded: %+v", listed)
	}
	if waiting, _, _ := store.ApprovalCall(ctx, "call"); waiting.Status != ApprovalPending {
		t.Fatalf("call = %q, want still pending", waiting.Status)
	}
}

func TestAllowanceLiveTracksGovernanceAndRevokedSharedGrants(t *testing.T) {
	ctx := context.Background()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSubjectAllowed(ctx, "usr_owner", true); err != nil {
		t.Fatal(err)
	}
	ns, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		ID: "ns_personal", Slug: "owner-personal", Label: "Owner Personal", OwnerSubject: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	a := Account{
		Name: "pers_linear", Label: "Personal Linear", URL: "https://mcp.linear.example",
		ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_owner",
		ConnectionNamespaceID: ns.ID, IncarnationID: "inc_1", Revision: 1,
	}
	if err := store.Upsert(ctx, a); err != nil {
		t.Fatal(err)
	}
	a, _ = store.Account(a.Name)
	g := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	g.SetAudit(store)

	// Direct client account (outside-write hold) must never receive an allowance.
	directClient, err := store.CreateMCPClient(ctx, MCPClient{
		ID: "mcp_direct", Slug: "direct-agent", Name: "Direct Agent", Kind: MCPClientKindWorkload,
		Subject: "usr_owner", ConnectionIDs: []string{a.Name},
	})
	if err != nil {
		t.Fatal(err)
	}
	directCall := PendingCall{
		ID: "p-direct", Connector: directClient.Slug, Account: a.Name, Tool: "update_item", Status: ApprovalPending,
		AccountIncarnationID: a.IncarnationID, AccountRevision: a.Revision, ConnectionNamespaceID: a.ConnectionNamespaceID,
	}
	if _, err := g.GrantAllowanceFromApproval(ctx, directCall, "local-admin", a.OwnerSubject); !errors.Is(err, ErrAllowanceNotEligible) {
		t.Fatalf("direct outside-write allowance err = %v, want ErrAllowanceNotEligible", err)
	}

	// Shared grant allowance flips to live=false once the underlying grant is revoked.
	client, err := store.CreateMCPClient(ctx, MCPClient{
		ID: "mcp_shared", Slug: "shared-agent", Name: "Shared Agent", Kind: MCPClientKindWorkload,
		Subject: "agt_shared",
	})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := store.CreateConnectionGrant(ctx, ConnectionGrant{
		ID: "cg_live", Name: "Writes", ConnectionID: a.Name,
		IncarnationID: a.IncarnationID, SourceRevision: a.Revision, OwnerSubject: a.OwnerSubject,
		CreatedBy: a.OwnerSubject, RecipientKind: "subject", RecipientRef: client.Subject,
		RecipientSubjects: []string{client.Subject}, Tools: []string{"update_item"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		RequireWriteApproval: true,
	}, accountPolicyPrecondition(a))
	if err != nil {
		t.Fatal(err)
	}
	sharedCall := PendingCall{
		ID: "p-shared", Connector: client.Slug, Account: a.Name, Tool: "update_item", Status: ApprovalPending,
		AccountIncarnationID: a.IncarnationID, AccountRevision: a.Revision, ConnectionNamespaceID: a.ConnectionNamespaceID,
	}
	alw, err := g.GrantAllowanceFromApproval(ctx, sharedCall, "local-admin", a.OwnerSubject)
	if err != nil {
		t.Fatalf("grant shared allowance: %v", err)
	}
	if g.allowanceState(ctx, alw) != allowanceStateLive {
		t.Fatal("active shared grant allowance reported not live")
	}
	// Turning on a workspace governance preset that requires approval also marks it inert.
	governedOverrides := map[string]ToolOverride{
		"update_item": {GovernancePreset: GovernancePresetHighRisk},
	}
	if _, err := store.UpdateAccountPolicy(ctx, a.Name, accountPolicyPrecondition(a), AccountPolicyMutation{
		ToolOverrides: &governedOverrides,
	}); err != nil {
		t.Fatal(err)
	}
	if g.allowanceState(ctx, alw) != allowanceStatePaused {
		t.Fatal("governed tool allowance is not reported paused")
	}
	a, _ = store.Account(a.Name)
	emptyOverrides := map[string]ToolOverride{}
	if _, err := store.UpdateAccountPolicy(ctx, a.Name, accountPolicyPrecondition(a), AccountPolicyMutation{
		ToolOverrides: &emptyOverrides,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeConnectionGrant(ctx, grant.ID, grant.Revision); err != nil {
		t.Fatal(err)
	}
	if g.allowanceState(ctx, alw) != allowanceStateStale {
		t.Fatal("revoked shared grant allowance still reported live")
	}

	// Concurrent RevokeAllowance must emit at most one allowance_revoked audit row.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = g.RevokeAllowance(ctx, alw.ID, "local-admin", a.OwnerSubject)
		}()
	}
	wg.Wait()
	decisions := auditDecisions(t, store)
	if n := containsDecision(decisions, allowanceDecisionRevoked); n != 1 {
		t.Fatalf("concurrent revoke wrote %d audit rows, want 1 (%v)", n, decisions)
	}
}

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func TestSharedGrantCleanupPreventsAllowanceResurrection(t *testing.T) {
	ctx := context.Background()
	mux, store, g, priv, now, _, _ := hostedNamespaceConsole(t)
	for _, subject := range []string{"usr_owner", "agt_shared"} {
		if err := store.SetSubjectAllowed(ctx, subject, true); err != nil {
			t.Fatal(err)
		}
	}
	ns, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		ID: "ns_owner", Slug: "owner-personal", Label: "Owner Personal", OwnerSubject: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	account := Account{
		Name: "pers_linear", Label: "Personal Linear", URL: "https://mcp.linear.example",
		ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_owner",
		ConnectionNamespaceID: ns.ID, IncarnationID: "inc_1", Revision: 1,
	}
	if err := store.Upsert(ctx, account); err != nil {
		t.Fatal(err)
	}
	account, _ = store.Account(account.Name)

	g.SetAudit(store)
	g.mu.Lock()
	g.cached[account.Name] = []cachedTool{
		{
			sourceName: "update_issue", accountIncarnationID: account.IncarnationID,
			accountRevision: account.Revision, accountURL: account.URL,
			tool: mcp.NewTool(account.Name + "__update_issue"),
		},
		{
			sourceName: "delete_issue", accountIncarnationID: account.IncarnationID,
			accountRevision: account.Revision, accountURL: account.URL,
			tool: mcp.NewTool(account.Name + "__delete_issue"),
		},
	}
	g.mu.Unlock()

	client, err := store.CreateMCPClient(ctx, MCPClient{
		ID: "mcp_shared", Slug: "shared-agent", Name: "Shared Agent", Kind: MCPClientKindWorkload,
		Subject: "agt_shared",
	})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := store.CreateConnectionGrant(ctx, ConnectionGrant{
		ID: "cg_direct", Name: "Direct share", ConnectionID: account.Name,
		IncarnationID: account.IncarnationID, SourceRevision: account.Revision, OwnerSubject: account.OwnerSubject,
		CreatedBy: account.OwnerSubject, RecipientKind: "subject", RecipientRef: client.Subject,
		RecipientSubjects: []string{client.Subject}, Tools: []string{"update_issue", "delete_issue"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		RequireWriteApproval: true,
	}, accountPolicyPrecondition(account))
	if err != nil {
		t.Fatal(err)
	}

	updateCall := PendingCall{
		ID: "p-upd", Connector: client.Slug, Account: account.Name, Tool: "update_issue", Status: ApprovalPending,
		AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}
	deleteCall := PendingCall{
		ID: "p-del", Connector: client.Slug, Account: account.Name, Tool: "delete_issue", Status: ApprovalPending,
		AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}
	updateAlw, err := g.GrantAllowanceFromApproval(ctx, updateCall, "platform:usr_owner", "usr_owner")
	if err != nil {
		t.Fatalf("grant update allowance: %v", err)
	}
	deleteAlw, err := g.GrantAllowanceFromApproval(ctx, deleteCall, "platform:usr_owner", "usr_owner")
	if err != nil {
		t.Fatalf("grant delete allowance: %v", err)
	}
	if err := store.LogPending(ctx, deleteCall); err != nil {
		t.Fatal(err)
	}
	if err := store.LogPending(ctx, updateCall); err != nil {
		t.Fatal(err)
	}

	// Narrow grant to drop delete_issue: delete_issue allowance is revoked and parked call cancelled, update_issue stays live.
	patchBody := `{"revision":1,"tools":["update_issue"],"expiresAt":"` + time.Now().UTC().Add(2*time.Hour).Format(time.RFC3339) + `"}`
	rec := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "admin", http.MethodPatch, "/api/connection-grants/"+grant.ID, patchBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH grant = %d, body %s", rec.Code, rec.Body)
	}
	if got, _, _ := store.ApprovalAllowance(ctx, deleteAlw.ID); got.RevokedAt == nil {
		t.Fatal("narrowing grant did not revoke delete_issue standing allowance")
	}
	if got, _, _ := store.ApprovalCall(ctx, deleteCall.ID); got.Status != ApprovalCancelled {
		t.Fatalf("narrowing grant left delete_issue call %q, want cancelled", got.Status)
	}
	if got, _, _ := store.ApprovalAllowance(ctx, updateAlw.ID); got.RevokedAt != nil {
		t.Fatal("narrowing grant wrongly revoked update_issue standing allowance")
	}

	// Revoke grant while a second team grant still covers update_issue: allowance stays active!
	teamGrant, err := store.CreateConnectionGrant(ctx, ConnectionGrant{
		ID: "cg_team", Name: "Team share", ConnectionID: account.Name,
		IncarnationID: account.IncarnationID, SourceRevision: account.Revision, OwnerSubject: account.OwnerSubject,
		CreatedBy: account.OwnerSubject, RecipientKind: "team", RecipientRef: "team_eng",
		RecipientSubjects: []string{client.Subject}, Tools: []string{"update_issue"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		RequireWriteApproval: true,
	}, accountPolicyPrecondition(account))
	if err != nil {
		t.Fatal(err)
	}
	rec = hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "admin", http.MethodPost, "/api/connection-grants/"+grant.ID+"/revoke", `{"revision":2}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST revoke direct grant = %d, body %s", rec.Code, rec.Body)
	}
	if got, _, _ := store.ApprovalAllowance(ctx, updateAlw.ID); got.RevokedAt != nil {
		t.Fatal("revoking direct grant wrongly revoked allowance still covered by team grant")
	}

	// Remove recipient from team grant via control/v1 service endpoint: allowance is revoked and parked call cancelled.
	rec = hostedNamespaceRequest(t, mux, priv, now, platformServiceActorID, "service", http.MethodPut, "/control/v1/connection-grants/"+teamGrant.ID+"/recipients",
		`{"revision":1,"recipientSubjects":["agt_other"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT recipients = %d, body %s", rec.Code, rec.Body)
	}
	if got, _, _ := store.ApprovalAllowance(ctx, updateAlw.ID); got.RevokedAt == nil {
		t.Fatal("removing recipient from last covering grant did not revoke standing allowance")
	}
	if got, _, _ := store.ApprovalCall(ctx, updateCall.ID); got.Status != ApprovalCancelled {
		t.Fatalf("removing recipient left update_issue call %q, want cancelled", got.Status)
	}

	// Re-sharing the same account/tool to the same client epoch must NOT reuse the old allowance.
	reShared, err := store.CreateConnectionGrant(ctx, ConnectionGrant{
		ID: "cg_reshare", Name: "Re-share", ConnectionID: account.Name,
		IncarnationID: account.IncarnationID, SourceRevision: account.Revision, OwnerSubject: account.OwnerSubject,
		CreatedBy: account.OwnerSubject, RecipientKind: "subject", RecipientRef: client.Subject,
		RecipientSubjects: []string{client.Subject}, Tools: []string{"update_issue"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		RequireWriteApproval: true,
	}, accountPolicyPrecondition(account))
	if err != nil {
		t.Fatal(err)
	}
	_ = reShared
	key := updateAlw.key()
	if _, matched, err := store.UseApprovalAllowance(ctx, key, time.Now().UTC()); err != nil || matched {
		t.Fatalf("re-shared grant resurrected old standing allowance: matched=%v err=%v", matched, err)
	}
}

func TestDisableSubjectCancelsApprovalsAndRevokesAllowances(t *testing.T) {
	ctx := context.Background()
	mux, store, g, priv, now, _, _ := hostedNamespaceConsole(t)
	for _, subject := range []string{"usr_owner", "agt_worker"} {
		if err := store.SetSubjectAllowed(ctx, subject, true); err != nil {
			t.Fatal(err)
		}
	}
	ns, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		ID: "ns_owner", Slug: "owner-personal", Label: "Owner Personal", OwnerSubject: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	account := Account{
		Name: "pers_docs", Label: "Docs", URL: "https://mcp.docs.example",
		ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_owner",
		ConnectionNamespaceID: ns.ID, IncarnationID: "inc_1", Revision: 1,
	}
	if err := store.Upsert(ctx, account); err != nil {
		t.Fatal(err)
	}
	account, _ = store.Account(account.Name)
	client, err := store.CreateMCPClient(ctx, MCPClient{
		ID: "mcp_worker", Slug: "worker-agent", Name: "Worker", Kind: MCPClientKindWorkload,
		Subject: "agt_worker",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateConnectionGrant(ctx, ConnectionGrant{
		ID: "cg_worker", Name: "Worker share", ConnectionID: account.Name,
		IncarnationID: account.IncarnationID, SourceRevision: account.Revision, OwnerSubject: account.OwnerSubject,
		CreatedBy: account.OwnerSubject, RecipientKind: "subject", RecipientRef: client.Subject,
		RecipientSubjects: []string{client.Subject}, Tools: []string{"update_doc"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		RequireWriteApproval: true,
	}, accountPolicyPrecondition(account)); err != nil {
		t.Fatal(err)
	}
	g.SetAudit(store)
	call := PendingCall{
		ID: "p-worker", Connector: client.Slug, Account: account.Name, Tool: "update_doc", Status: ApprovalPending,
		CallerSubject:        client.Subject,
		AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}
	alw, err := g.GrantAllowanceFromApproval(ctx, call, "platform:usr_owner", "usr_owner")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LogPending(ctx, call); err != nil {
		t.Fatal(err)
	}

	rec := hostedNamespaceRequest(t, mux, priv, now, "usr_admin", "admin", http.MethodPut, "/control/v1/subjects/agt_worker/access",
		`{"allowed":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable subject = %d, body %s", rec.Code, rec.Body)
	}
	if got, _, _ := store.ApprovalAllowance(ctx, alw.ID); got.RevokedAt == nil {
		t.Fatal("disabling subject did not revoke standing allowance")
	}
	if got, _, _ := store.ApprovalCall(ctx, call.ID); got.Status != ApprovalCancelled {
		t.Fatalf("disabling subject left call %q, want cancelled", got.Status)
	}
}

func TestAllowanceGateFailsClosedOnLivePolicyDrift(t *testing.T) {
	ctx := context.Background()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	ns, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		ID: "ns_ws", Slug: "workspace", Label: "Workspace",
	})
	if err != nil {
		t.Fatal(err)
	}
	account := Account{
		Name: "linear", Label: "Linear", URL: "https://mcp.linear.example",
		ConnectionNamespaceID: ns.ID, IncarnationID: "inc_1", Revision: 1,
	}
	if err := store.Upsert(ctx, account); err != nil {
		t.Fatal(err)
	}
	account, _ = store.Account("linear")
	g := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	g.SetAudit(store)
	if err := g.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work", Epoch: "ep_1",
		Tools: map[string][]string{"linear": {"save_issue"}}, Approval: map[string][]string{"linear": {"save_issue"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.GrantAllowanceFromApproval(ctx, PendingCall{
		ID: "p-gate", Connector: "work", Account: "linear", Tool: "save_issue", Status: ApprovalPending,
		AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}, "local-admin", ""); err != nil {
		t.Fatal(err)
	}

	// Simulate an in-flight handler created at revision 1 when the account later turns read-only / high-risk.
	var directCalls, parkedCalls int
	gate := g.allowanceGate(account, "save_issue",
		func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			directCalls++
			return mcp.NewToolResultText("direct"), nil
		},
		func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			parkedCalls++
			return mcp.NewToolResultText("parked"), nil
		},
	)
	sc := &auditScope{connector: "work", kind: endpointKindConnector, generation: "ep_1"}
	scopedCtx := withAuditScope(ctx, sc)

	// Baseline: live allowance dispatches directly.
	if _, err := gate(scopedCtx, mcp.CallToolRequest{}); err != nil {
		t.Fatal(err)
	}
	if directCalls != 1 || parkedCalls != 0 {
		t.Fatalf("baseline: direct=%d parked=%d, want 1/0", directCalls, parkedCalls)
	}

	// Read-only account drift (same revision simulated via direct store mutation): must park.
	store.mu.Lock()
	for i := range store.accounts {
		if store.accounts[i].Name == "linear" {
			store.accounts[i].ReadOnly = true
		}
	}
	store.mu.Unlock()
	if _, err := gate(scopedCtx, mcp.CallToolRequest{}); err != nil {
		t.Fatal(err)
	}
	if directCalls != 1 || parkedCalls != 1 {
		t.Fatalf("read-only drift: direct=%d parked=%d, want 1/1", directCalls, parkedCalls)
	}

	// High-risk preset drift (same revision simulated): must park.
	store.mu.Lock()
	for i := range store.accounts {
		if store.accounts[i].Name == "linear" {
			store.accounts[i].ReadOnly = false
			store.accounts[i].ToolOverrides = map[string]ToolOverride{"save_issue": {GovernancePreset: GovernancePresetHighRisk}}
		}
	}
	store.mu.Unlock()
	if _, err := gate(scopedCtx, mcp.CallToolRequest{}); err != nil {
		t.Fatal(err)
	}
	if directCalls != 1 || parkedCalls != 2 {
		t.Fatalf("high-risk drift: direct=%d parked=%d, want 1/2", directCalls, parkedCalls)
	}
}

func TestDecideCancelsParkedCallWhenSharedGrantRevoked(t *testing.T) {
	ctx := context.Background()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"usr_owner", "agt_shared"} {
		if err := store.SetSubjectAllowed(ctx, subject, true); err != nil {
			t.Fatal(err)
		}
	}
	ns, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		ID: "ns_owner", Slug: "owner-personal", Label: "Owner Personal", OwnerSubject: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	account := Account{
		Name: "pers_notes", Label: "Notes", URL: "https://mcp.notes.example",
		ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_owner",
		ConnectionNamespaceID: ns.ID, IncarnationID: "inc_1", Revision: 1,
	}
	if err := store.Upsert(ctx, account); err != nil {
		t.Fatal(err)
	}
	account, _ = store.Account(account.Name)
	client, err := store.CreateMCPClient(ctx, MCPClient{
		ID: "mcp_shared", Slug: "shared-notes", Name: "Shared Notes", Kind: MCPClientKindWorkload,
		Subject: "agt_shared",
	})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := store.CreateConnectionGrant(ctx, ConnectionGrant{
		ID: "cg_notes", Name: "Notes share", ConnectionID: account.Name,
		IncarnationID: account.IncarnationID, SourceRevision: account.Revision, OwnerSubject: account.OwnerSubject,
		CreatedBy: account.OwnerSubject, RecipientKind: "subject", RecipientRef: client.Subject,
		RecipientSubjects: []string{client.Subject}, Tools: []string{"create_note"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
		RequireWriteApproval: true,
	}, accountPolicyPrecondition(account))
	if err != nil {
		t.Fatal(err)
	}
	g := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	call := PendingCall{
		ID: "p-notes", Connector: client.Slug, Account: account.Name, Tool: "create_note", Status: ApprovalPending,
		AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}
	if err := store.LogPending(ctx, call); err != nil {
		t.Fatal(err)
	}
	// Revoke directly in store (bypassing console cleanup) to prove DecideWithMetadata still fails closed.
	if _, err := store.RevokeConnectionGrant(ctx, grant.ID, grant.Revision); err != nil {
		t.Fatal(err)
	}
	decided, transitioned, err := g.DecideWithMetadataTransition(ctx, call.ID, ApprovalDecision{
		Status: ApprovalApproved, Actor: "platform:usr_owner",
	})
	if err != ErrApprovalNotPending || transitioned || decided.Status != ApprovalCancelled {
		t.Fatalf("decide after revoked grant = (%s, transitioned=%v, err=%v), want (cancelled, false, ErrApprovalNotPending)", decided.Status, transitioned, err)
	}
}

func TestApprovalAndAllowanceResponsesReportTransitionMetadata(t *testing.T) {
	mux, tok, g := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})
	seedPending(t, g, "ap-meta", "eng", "linear", "save_issue")

	// First approve transitions.
	rec, got := doJSON(t, mux, tok, http.MethodPost, "/api/approvals/ap-meta/approve", `{"note":"ok"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("first approve = %d, body %s", rec.Code, rec.Body)
	}
	if got["transitioned"] != true || got["tool"] != "save_issue" || got["account"] != "linear" || got["connector"] != "eng" || got["private"] != false {
		t.Fatalf("first approve metadata = %v", got)
	}
	// Idempotent retry reports transitioned=false.
	rec, got = doJSON(t, mux, tok, http.MethodPost, "/api/approvals/ap-meta/approve", `{"note":"ignored"}`)
	if rec.Code != http.StatusOK || got["transitioned"] != false {
		t.Fatalf("retry approve = %d %v, want 200 transitioned=false", rec.Code, got)
	}

	// Set up connector with ask-first and grant allowance from a pending call.
	account, _ := g.store.Account("linear")
	if err := g.UpsertConnector(context.Background(), VirtualConnector{
		Slug: "eng", Label: "Eng", Epoch: "ep_1",
		Tools: map[string][]string{"linear": {"save_issue"}}, Approval: map[string][]string{"linear": {"save_issue"}},
	}); err != nil {
		t.Fatal(err)
	}
	alwCall := PendingCall{
		ID: "ap-alw", Connector: "eng", Account: "linear", Tool: "save_issue", Status: ApprovalPending,
		AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}
	if err := g.store.(ApprovalLog).LogPending(context.Background(), alwCall); err != nil {
		t.Fatal(err)
	}
	rec, got = doJSON(t, mux, tok, http.MethodPost, "/api/approvals/ap-alw/always-allow", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("always-allow = %d, body %s", rec.Code, rec.Body)
	}
	if got["allowanceCreated"] != true || got["approvalTransitioned"] != true {
		t.Fatalf("always-allow flags = %v", got)
	}
	alwMap, _ := got["allowance"].(map[string]any)
	if alwMap["live"] != true {
		t.Fatalf("always-allow live = %v, want true", alwMap)
	}
	alwID, _ := alwMap["id"].(string)

	// Idempotent second always-allow reports created=false, transitioned=false.
	rec, got = doJSON(t, mux, tok, http.MethodPost, "/api/approvals/ap-alw/always-allow", "")
	if rec.Code != http.StatusOK || got["allowanceCreated"] != false || got["approvalTransitioned"] != false {
		t.Fatalf("retry always-allow = %d %v, want false/false", rec.Code, got)
	}

	// Revoke reports transitioned=true once, then transitioned=false.
	rec = httptestRecorderJSON(t, mux, tok, http.MethodPost, "/api/approval-allowances/"+alwID+"/revoke", "")
	var revoked map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &revoked); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || revoked["transitioned"] != true {
		t.Fatalf("first revoke = %d %v", rec.Code, revoked)
	}
	rec = httptestRecorderJSON(t, mux, tok, http.MethodPost, "/api/approval-allowances/"+alwID+"/revoke", "")
	revoked = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &revoked); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || revoked["transitioned"] != false {
		t.Fatalf("second revoke = %d %v", rec.Code, revoked)
	}
}

func httptestRecorderJSON(t *testing.T, mux *http.ServeMux, token, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec, _ := doJSON(t, mux, token, method, path, body)
	return rec
}

func TestHostedServiceActorRecordsSlackDecisionAndBlocksPrivateOrSpoofed(t *testing.T) {
	ctx := context.Background()
	mux, store, g, priv, now, _, _ := hostedNamespaceConsole(t)
	account := Account{
		Name: "linear", Label: "Linear", URL: "https://mcp.linear.example",
		IncarnationID: "inc_linear", Revision: 1,
	}
	if err := store.Upsert(ctx, account); err != nil {
		t.Fatal(err)
	}
	account, _ = store.Account("linear")
	callNow := time.Now().UTC()
	expires := callNow.Add(5 * time.Minute)
	if err := store.LogPending(ctx, PendingCall{
		ID: "slack_ok", TS: callNow, ExpiresAt: &expires, Connector: "eng", Account: "linear", Tool: "save_issue",
		Status: ApprovalPending, Kind: "write", AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
		ConnectionNamespaceID: account.ConnectionNamespaceID,
	}); err != nil {
		t.Fatal(err)
	}
	doSigned := func(userID, role, reqPath, decisionActor string) *httptest.ResponseRecorder {
		claims := actorClaimsForTest(now, http.MethodPost, reqPath, nil)
		claims.UserID, claims.Role = userID, role
		req := actorRequest(http.MethodPost, reqPath, nil, signActorAssertionForTest(t, priv, claims))
		req.Header.Set("Authorization", "Bearer machine-token")
		if decisionActor != "" {
			req.Header.Set("X-Synaxis-Decision-Actor", decisionActor)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Valid service actor assertion propagates X-Synaxis-Decision-Actor.
	rec := doSigned(platformServiceActorID, "service", "/api/approvals/prk_slack_ok/approve", "slack:U998877")
	if rec.Code != http.StatusOK {
		t.Fatalf("service slack approve = %d %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["decided_by"] != "slack:U998877" || got["transitioned"] != true {
		t.Fatalf("service slack approve payload = %v", got)
	}

	// Non-service human actor cannot spoof X-Synaxis-Decision-Actor.
	if err := store.LogPending(ctx, PendingCall{
		ID: "slack_spoof", TS: callNow, ExpiresAt: &expires, Connector: "eng", Account: "linear", Tool: "save_issue",
		Status: ApprovalPending, Kind: "write", AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
		ConnectionNamespaceID: account.ConnectionNamespaceID,
	}); err != nil {
		t.Fatal(err)
	}
	spoofRec := doSigned("usr_owner", "owner", "/api/approvals/prk_slack_spoof/approve", "slack:UFAKE")
	if spoofRec.Code != http.StatusOK {
		t.Fatalf("owner approve = %d %s", spoofRec.Code, spoofRec.Body.String())
	}
	var spoofGot map[string]any
	if err := json.Unmarshal(spoofRec.Body.Bytes(), &spoofGot); err != nil {
		t.Fatal(err)
	}
	if spoofGot["decided_by"] != "platform:usr_owner" {
		t.Fatalf("owner spoofed decision actor = %v, want platform:usr_owner", spoofGot["decided_by"])
	}

	// Invalid X-Synaxis-Decision-Actor falls back to platform-admin for service actor.
	if err := store.LogPending(ctx, PendingCall{
		ID: "slack_badhdr", TS: callNow, ExpiresAt: &expires, Connector: "eng", Account: "linear", Tool: "save_issue",
		Status: ApprovalPending, Kind: "write", AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
		ConnectionNamespaceID: account.ConnectionNamespaceID,
	}); err != nil {
		t.Fatal(err)
	}
	badHdrRec := doSigned(platformServiceActorID, "service", "/api/approvals/prk_slack_badhdr/approve", "platform:usr_owner")
	if badHdrRec.Code != http.StatusOK {
		t.Fatalf("service approve bad hdr = %d %s", badHdrRec.Code, badHdrRec.Body.String())
	}
	var badHdrGot map[string]any
	if err := json.Unmarshal(badHdrRec.Body.Bytes(), &badHdrGot); err != nil {
		t.Fatal(err)
	}
	if badHdrGot["decided_by"] != "platform-admin" {
		t.Fatalf("service invalid decision actor = %v, want platform-admin", badHdrGot["decided_by"])
	}

	// Private browser approval is rejected for the service principal.
	privID := "private_" + newApprovalID()
	if err := store.LogPending(ctx, PendingCall{
		ID: privID, TS: callNow, ExpiresAt: &expires, Connector: "browser", Account: "site", Tool: "browser_click",
		Status: ApprovalPending, PrivateOwnerSubject: "usr_owner",
	}); err != nil {
		t.Fatal(err)
	}
	privRec := doSigned(platformServiceActorID, "service", "/api/approvals/"+privID+"/approve", "")
	if privRec.Code != http.StatusUnauthorized {
		t.Fatalf("service private approve = %d %s, want 401", privRec.Code, privRec.Body.String())
	}

	// Tool placed on hold after parking returns 409 code=tool_held on approve and blocks dispatchApproved.
	if _, err := store.ObserveTools(ctx, account.Name, account.IncarnationID, map[string]ToolDefinition{
		"save_issue": {Description: "old", Digests: ToolDefinitionDigests{Description: "old"}},
	}, callNow); err != nil {
		t.Fatal(err)
	}
	hold := true
	if _, err := store.DecideToolReview(ctx, account.Name, account.IncarnationID, ToolReviewDecision{Hold: &hold, At: callNow}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ObserveTools(ctx, account.Name, account.IncarnationID, map[string]ToolDefinition{
		"save_issue": {Description: "new", Digests: ToolDefinitionDigests{Description: "new"}},
	}, callNow.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	account, _ = store.Account("linear")
	heldCall := PendingCall{
		ID: "held_api", TS: callNow, ExpiresAt: &expires, Connector: "eng", Account: "linear", Tool: "save_issue",
		Status: ApprovalPending, Kind: "write", AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
		ConnectionNamespaceID: account.ConnectionNamespaceID,
	}
	if err := store.LogPending(ctx, heldCall); err != nil {
		t.Fatal(err)
	}
	heldRec := doSigned("usr_owner", "owner", "/api/approvals/held_api/approve", "")
	if heldRec.Code != http.StatusConflict {
		t.Fatalf("approve held tool = %d %s, want 409", heldRec.Code, heldRec.Body.String())
	}
	var heldBody map[string]any
	if err := json.Unmarshal(heldRec.Body.Bytes(), &heldBody); err != nil {
		t.Fatal(err)
	}
	if heldBody["code"] != "tool_held" {
		t.Fatalf("approve held tool body = %v, want code=tool_held", heldBody)
	}
	dispatched := false
	res, dispatchErr := g.dispatchApproved(ctx, mcp.CallToolRequest{}, heldCall, account, ApprovalApproved, now, func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		dispatched = true
		return mcp.NewToolResultText("should-not-run"), nil
	})
	if dispatchErr != nil || dispatched || res == nil || !res.IsError {
		t.Fatalf("dispatchApproved held tool = (res=%+v err=%v dispatched=%v), want error result without dispatch", res, dispatchErr, dispatched)
	}
}

func TestApprovalDecisionValidationPrecedesSideEffectsAndRejectsControlBidi(t *testing.T) {
	ctx := context.Background()
	mux, store, g, priv, now, _, _ := hostedNamespaceConsole(t)
	g.SetAudit(store)

	account := Account{
		Name: "linear", Label: "Linear", URL: "https://mcp.linear.example",
		ConnectionScope: ConnectionScopeShared, IncarnationID: "inc_1", Revision: 1,
	}
	if err := store.Upsert(ctx, account); err != nil {
		t.Fatal(err)
	}
	account, _ = store.Account("linear")
	vc := VirtualConnector{
		Slug: "eng", Label: "Eng", Epoch: "ep_1",
		Tools:    map[string][]string{"linear": {"save_issue"}},
		Approval: map[string][]string{"linear": {"save_issue"}},
	}
	if _, err := store.CreateConnector(ctx, vc); err != nil {
		t.Fatal(err)
	}
	// Put the tool on hold first, then record heldCall at the live account revision
	// (matching TestHostedServiceActorRecordsSlackDecisionAndBlocksPrivateOrSpoofed)
	// so HTTP validation checks run before any premature CancelPending side effect.
	callNow := now.UTC()
	if _, err := store.ObserveTools(ctx, account.Name, account.IncarnationID, map[string]ToolDefinition{
		"save_issue": {Description: "old", Digests: ToolDefinitionDigests{Description: "old"}},
	}, callNow); err != nil {
		t.Fatal(err)
	}
	hold := true
	if _, err := store.DecideToolReview(ctx, account.Name, account.IncarnationID, ToolReviewDecision{Hold: &hold, At: callNow}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ObserveTools(ctx, account.Name, account.IncarnationID, map[string]ToolDefinition{
		"save_issue": {Description: "new", Digests: ToolDefinitionDigests{Description: "new"}},
	}, callNow.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	account, _ = store.Account("linear")
	expires := callNow.Add(5 * time.Minute)
	heldCall := PendingCall{
		ID: "val_first", TS: callNow, ExpiresAt: &expires, Connector: "eng", Account: "linear", Tool: "save_issue",
		Status: ApprovalPending, Kind: "write", AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
		ConnectionNamespaceID: account.ConnectionNamespaceID,
	}
	if err := store.LogPending(ctx, heldCall); err != nil {
		t.Fatal(err)
	}

	// Direct normalizeHumanDecision rejects control, bidi, format, line separators, and invalid UTF-8 in note and actor.
	for _, bad := range []string{"line1\nline2", "a\rb", "a\tb", "a\x00b", "a\x1bb", "a\x7fb", "a\u202eb", "a\u200bb", "a\u2028b", "a\u2029b", string([]byte{0xff, 0xfe})} {
		if _, err := normalizeHumanDecision(ApprovalDecision{Status: ApprovalApproved, Actor: "usr_owner", Note: bad}); err == nil {
			t.Fatalf("normalizeHumanDecision accepted unsafe note %q", bad)
		}
		if _, err := normalizeHumanDecision(ApprovalDecision{Status: ApprovalApproved, Actor: bad}); err == nil {
			t.Fatalf("normalizeHumanDecision accepted unsafe actor %q", bad)
		}
	}

	// Invalid status/note must fail BEFORE cancelling a tool-held call.
	for _, bad := range []ApprovalDecision{
		{Status: "maybe", Actor: "platform:usr_owner"},
		{Status: ApprovalApproved, Actor: "platform:usr_owner", Note: "bad\u202enote"},
		{Status: ApprovalApproved, Actor: "platform:usr_owner", Note: "bad\nnote"},
	} {
		if _, _, err := g.DecideWithMetadataTransition(ctx, heldCall.ID, bad); !errors.Is(err, ErrApprovalInvalidDecision) {
			t.Fatalf("DecideWithMetadataTransition(%+v) err = %v, want ErrApprovalInvalidDecision", bad, err)
		}
		stored, found, err := store.ApprovalCall(ctx, heldCall.ID)
		if err != nil || !found || stored.Status != ApprovalPending {
			t.Fatalf("invalid decision mutated held call: found=%v err=%v status=%q", found, err, stored.Status)
		}
	}

	// HTTP /approve and /deny reject control/bidi notes with 400 and leave the call pending.
	for _, path := range []string{"/api/approvals/val_first/approve", "/api/approvals/val_first/deny"} {
		body, _ := json.Marshal(map[string]string{"note": "spoof\u202eapproved"})
		rec := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "admin", http.MethodPost, path, string(body))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST %s unsafe note = %d %s, want 400", path, rec.Code, rec.Body.String())
		}
	}
	// Trailing JSON garbage on /approve-retry is rejected with 400.
	rec := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "admin", http.MethodPost, "/api/approvals/val_first/approve-retry", `{"argsDigest":"abc"}{"extra":1}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST approve-retry trailing JSON = %d %s, want 400", rec.Code, rec.Body.String())
	}
}

type racingToolHoldStore struct {
	*FileStore
	mu       sync.Mutex
	holdOnce bool
	held     bool
	account  string
	inc      string
	at       time.Time
}

func (s *racingToolHoldStore) GrantApprovalAllowance(ctx context.Context, a ApprovalAllowance) (ApprovalAllowance, error) {
	got, err := s.FileStore.GrantApprovalAllowance(ctx, a)
	if err == nil {
		s.mu.Lock()
		if s.holdOnce {
			s.holdOnce = false
			s.held = true
		}
		s.mu.Unlock()
	}
	return got, err
}

func (s *racingToolHoldStore) ToolReview(ctx context.Context, account string) (ToolReview, bool, error) {
	s.mu.Lock()
	held := s.held && account == s.account
	s.mu.Unlock()
	if held {
		return ToolReview{
			Account:       s.account,
			IncarnationID: s.inc,
			Hold:          true,
			Accepted:      map[string]ToolDefinition{"save_issue": {Description: "orig", Digests: ToolDefinitionDigests{Description: "orig"}}},
			Seen:          map[string]ToolDefinition{"save_issue": {Description: "changed", Digests: ToolDefinitionDigests{Description: "changed"}}},
			SeenAt:        s.at.Add(time.Second),
			ReviewedAt:    s.at,
		}, true, nil
	}
	return s.FileStore.ToolReview(ctx, account)
}

func TestAlwaysAllowRaceReturnsToolHeldAndKeepsExistingAllowance(t *testing.T) {
	ctx := context.Background()
	base, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	account := Account{
		Name: "linear", Label: "Linear", URL: "https://mcp.linear.example",
		ConnectionScope: ConnectionScopeShared, IncarnationID: "inc_1", Revision: 1,
	}
	if err := base.Upsert(ctx, account); err != nil {
		t.Fatal(err)
	}
	account, _ = base.Account("linear")
	vc := VirtualConnector{
		Slug: "eng", Label: "Eng", Epoch: "ep_1",
		Tools:    map[string][]string{"linear": {"save_issue"}},
		Approval: map[string][]string{"linear": {"save_issue"}},
	}
	if _, err := base.CreateConnector(ctx, vc); err != nil {
		t.Fatal(err)
	}
	callNow := time.Now().UTC().Truncate(time.Second)
	if _, err := base.ObserveTools(ctx, account.Name, account.IncarnationID, map[string]ToolDefinition{
		"save_issue": {Description: "orig", Digests: ToolDefinitionDigests{Description: "orig"}},
	}, callNow); err != nil {
		t.Fatal(err)
	}
	expires := callNow.Add(5 * time.Minute)
	call1 := PendingCall{
		ID: "race_1", TS: callNow, ExpiresAt: &expires, Connector: "eng", Account: "linear", Tool: "save_issue",
		Status: ApprovalPending, Kind: "write", AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
		ConnectionNamespaceID: account.ConnectionNamespaceID,
	}
	if err := base.LogPending(ctx, call1); err != nil {
		t.Fatal(err)
	}

	// Case 1: new allowance races with a tool hold -> 409 code=tool_held (not 502) and rolls back created allowance.
	racer := &racingToolHoldStore{FileStore: base, holdOnce: true, account: account.Name, inc: account.IncarnationID, at: callNow}
	g := NewGateway(racer, server.NewMCPServer("synaxis", "1.0"))
	g.SetAudit(racer)
	console := NewConsoleAPI(racer, g, nil, "", "test-secret", "https://engine.example", "https://app.example", "")
	req := httptest.NewRequest(http.MethodPost, "/api/approvals/race_1/always-allow", nil)
	req.SetPathValue("id", "race_1")
	req.Header.Set("Authorization", "Bearer test-secret")
	rec := httptest.NewRecorder()
	console.handleApprovalAlwaysAllow(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("raced always-allow = %d %s, want 409", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["code"] != "tool_held" {
		t.Fatalf("raced always-allow body = %s, want code=tool_held", rec.Body.String())
	}
	if all, _ := base.ApprovalAllowances(ctx); len(all) != 0 {
		t.Fatalf("created allowance was not rolled back after tool-hold race: %+v", all)
	}

	// Case 2: idempotent second call receives an existing allowance (SourceApprovalID == call2.ID, allowanceCreated == false);
	// a decideErr (denied concurrently) must NOT revoke the pre-existing allowance owned by the first caller.
	hold := false
	if _, err := base.DecideToolReview(ctx, account.Name, account.IncarnationID, ToolReviewDecision{Hold: &hold, At: callNow.Add(2 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if rev, ok, rErr := base.ToolReview(ctx, account.Name); rErr == nil && ok {
		if seen, hasSeen := rev.Seen["save_issue"]; hasSeen {
			if _, err := base.DecideToolReview(ctx, account.Name, account.IncarnationID, ToolReviewDecision{
				Accept: []ToolAcceptance{{Tool: "save_issue", Fingerprint: seen.Fingerprint()}},
				At:     callNow.Add(2 * time.Second),
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	call2 := PendingCall{
		ID: "race_2", TS: callNow, ExpiresAt: &expires, Connector: "eng", Account: "linear", Tool: "save_issue",
		Status: ApprovalPending, Kind: "write", AccountIncarnationID: account.IncarnationID, AccountRevision: account.Revision,
		ConnectionNamespaceID: account.ConnectionNamespaceID,
	}
	if err := base.LogPending(ctx, call2); err != nil {
		t.Fatal(err)
	}
	gSeed := NewGateway(base, server.NewMCPServer("synaxis", "1.0"))
	gSeed.SetAudit(base)
	existingAlw, created, err := gSeed.GrantAllowanceFromApprovalWithStatus(ctx, call2, "console", "local")
	if err != nil || !created {
		t.Fatalf("seed allowance: created=%v err=%v", created, err)
	}
	denyRacer := &denyOnGrantStore{FileStore: base, callID: call2.ID}
	g2 := NewGateway(denyRacer, server.NewMCPServer("synaxis", "1.0"))
	g2.SetAudit(denyRacer)
	console2 := NewConsoleAPI(denyRacer, g2, nil, "", "test-secret", "https://engine.example", "https://app.example", "")
	req2 := httptest.NewRequest(http.MethodPost, "/api/approvals/race_2/always-allow", nil)
	req2.SetPathValue("id", "race_2")
	req2.Header.Set("Authorization", "Bearer test-secret")
	rec2 := httptest.NewRecorder()
	console2.handleApprovalAlwaysAllow(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("idempotent raced always-allow = %d %s, want 409", rec2.Code, rec2.Body.String())
	}
	gotAlw, found, err := base.ApprovalAllowance(ctx, existingAlw.ID)
	if err != nil || !found || gotAlw.RevokedAt != nil {
		t.Fatalf("idempotent racer revoked pre-existing allowance: found=%v err=%v revokedAt=%v", found, err, gotAlw.RevokedAt)
	}
}

type denyOnGrantStore struct {
	*FileStore
	callID string
}

func (s *denyOnGrantStore) GrantApprovalAllowance(ctx context.Context, a ApprovalAllowance) (ApprovalAllowance, error) {
	got, err := s.FileStore.GrantApprovalAllowance(ctx, a)
	if err == nil {
		_, _ = s.FileStore.DecidePending(ctx, s.callID, ApprovalDecision{Status: ApprovalDenied, Actor: "other"})
	}
	return got, err
}

func TestFileStoreWithdrawRetryParityAndCopyPendingCallIsolation(t *testing.T) {
	ctx := context.Background()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	parked := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Microsecond)
	expires := parked.Add(time.Minute)
	call := PendingCall{
		ID: "wd_parity", TS: parked, ExpiresAt: &expires, Connector: "eng", Account: "linear", Tool: "save_issue",
		Status: ApprovalPending, Kind: "write", AccountIncarnationID: "inc_1", AccountRevision: 1,
		ConnectionNamespaceID: "ns_ws", CallerSubject: "usr_1", EndpointKind: endpointKindConnector, EndpointGeneration: "ep_1",
	}
	if err := store.LogPending(ctx, call); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExpirePending(ctx, call.ID, expires); err != nil {
		t.Fatal(err)
	}
	approved, changed, err := store.ApproveRetry(ctx, call.ID, "console", parked.Add(2*time.Minute))
	if err != nil || !changed || approved.Retry.ExpiresAt == nil {
		t.Fatalf("ApproveRetry: changed=%v err=%v retry=%+v", changed, err, approved.Retry)
	}
	// Mutating the returned copy's pointers must not mutate stored state.
	*approved.Retry.ExpiresAt = parked.Add(48 * time.Hour)
	if stored, found, _ := store.ApprovalCall(ctx, call.ID); !found || stored.Retry.ExpiresAt == nil || !stored.Retry.ExpiresAt.Equal(parked.Add(2*time.Minute).Add(approvalRetryWindow)) {
		t.Fatalf("copyPendingCall shared Retry.ExpiresAt pointer: stored=%+v", stored.Retry)
	}

	// Also verify CanDecide and RetryView deep copy isolation.
	can := true
	rvAt := parked
	orig := PendingCall{CanDecide: &can, RetryView: &ApprovalRetry{State: ApprovalRetryApproved, ApprovedAt: &rvAt}}
	cp := copyPendingCall(orig)
	*cp.CanDecide = false
	*cp.RetryView.ApprovedAt = parked.Add(time.Hour)
	if !*orig.CanDecide || !orig.RetryView.ApprovedAt.Equal(parked) {
		t.Fatal("copyPendingCall shared CanDecide or RetryView pointers")
	}

	// Withdrawing an already-lapsed retry returns changed=false and a zeroed copy without mutating stored history (PgStore parity).
	lapsedAt := parked.Add(2 * time.Minute).Add(approvalRetryWindow).Add(time.Minute)
	got, changed, err := store.WithdrawRetry(ctx, call.ID, lapsedAt)
	if err != nil || changed || got.Retry.ApprovedAt != nil || got.Retry.ExpiresAt != nil {
		t.Fatalf("WithdrawRetry(lapsed) = (changed=%v err=%v retry=%+v), want changed=false zeroed copy", changed, err, got.Retry)
	}
	stored, found, err := store.ApprovalCall(ctx, call.ID)
	if err != nil || !found || stored.Retry.ApprovedAt == nil || stored.Retry.ExpiresAt == nil {
		t.Fatalf("WithdrawRetry(lapsed) mutated stored expired retry grant: found=%v err=%v retry=%+v", found, err, stored.Retry)
	}
}

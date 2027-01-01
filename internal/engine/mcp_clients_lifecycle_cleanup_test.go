package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestMCPClientDirectApprovalBlockedAfterRevokeResetAndScopeChange(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(t *testing.T, mux *http.ServeMux, key ed25519.PrivateKey, now time.Time, client mcpClientDTO, otherNS string, store *FileStore, gw *Gateway)
		wantSent  int32
		wantErr   []string
		wantReply string
	}{
		{
			name: "revoke",
			mutate: func(t *testing.T, mux *http.ServeMux, key ed25519.PrivateKey, now time.Time, client mcpClientDTO, _ string, _ *FileStore, _ *Gateway) {
				t.Helper()
				rec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPost, "/api/mcp-clients/"+client.ID+"/revoke", `{"revision":`+jsonNumber(client.Revision)+`}`)
				if rec.Code != http.StatusOK {
					t.Fatalf("revoke = %d: %s", rec.Code, rec.Body)
				}
			},
			wantSent: 0,
			wantErr:  []string{"approval cancelled", "endpoint access changed"},
		},
		{
			name: "oauth_reset",
			mutate: func(t *testing.T, mux *http.ServeMux, key ed25519.PrivateKey, now time.Time, client mcpClientDTO, _ string, _ *FileStore, _ *Gateway) {
				t.Helper()
				rec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPost, "/api/mcp-clients/"+client.ID+"/oauth-client/reset", `{"revision":`+jsonNumber(client.Revision)+`}`)
				if rec.Code != http.StatusOK {
					t.Fatalf("oauth reset = %d: %s", rec.Code, rec.Body)
				}
			},
			wantSent: 0,
			wantErr:  []string{"approval cancelled", "endpoint access changed"},
		},
		{
			name: "scope_change",
			mutate: func(t *testing.T, mux *http.ServeMux, key ed25519.PrivateKey, now time.Time, client mcpClientDTO, otherNS string, _ *FileStore, _ *Gateway) {
				t.Helper()
				rec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPut, "/api/mcp-clients/"+client.ID+"/namespaces", `{"revision":`+jsonNumber(client.Revision)+`,"connectionNamespaceIds":["`+otherNS+`"]}`)
				if rec.Code != http.StatusOK {
					t.Fatalf("scope change = %d: %s", rec.Code, rec.Body)
				}
			},
			wantSent: 0,
			wantErr:  []string{"approval cancelled", "endpoint access changed"},
		},
		{
			name: "rename_preserves_inflight_approval",
			mutate: func(t *testing.T, mux *http.ServeMux, key ed25519.PrivateKey, now time.Time, client mcpClientDTO, _ string, _ *FileStore, _ *Gateway) {
				t.Helper()
				rec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/mcp-clients/"+client.ID, `{"name":"Renamed Client","revision":`+jsonNumber(client.Revision)+`}`)
				if rec.Code != http.StatusOK {
					t.Fatalf("rename = %d: %s", rec.Code, rec.Body)
				}
			},
			wantSent:  1,
			wantReply: "saved-upstream",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux, store, gw, key, now, team, private := hostedNamespaceConsole(t)
			gw.SetApprovalTimeout(2 * time.Second)
			ctx := context.Background()
			if err := store.SetSubjectAllowed(ctx, "usr_owner", true); err != nil {
				t.Fatal(err)
			}
			createRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPost, "/api/mcp-clients", `{"name":"Writer","subject":"usr_owner","connectionNamespaceIds":["`+team.ID+`"]}`)
			if createRec.Code != http.StatusCreated {
				t.Fatalf("create client = %d: %s", createRec.Code, createRec.Body)
			}
			var client mcpClientDTO
			if err := json.Unmarshal(createRec.Body.Bytes(), &client); err != nil {
				t.Fatal(err)
			}
			stored, ok := store.MCPClient(ctx, client.ID)
			if !ok {
				t.Fatal("created MCP client missing")
			}
			account, ok := store.Account("team_notion")
			if !ok {
				t.Fatal("team_notion account missing")
			}

			var sent atomic.Int32
			inner := func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				sent.Add(1)
				return mcp.NewToolResultText("saved-upstream"), nil
			}
			wrapped := gw.scopedHandler(
				stored.Slug,
				endpointKindClient,
				stored.Epoch,
				false,
				nil,
				gw.clientAccountHandler(
					stored.Slug,
					account.Name,
					account.IncarnationID,
					gw.approvalHandler(stored.Slug, account, "save_page", mcp.NewTool("save_page"), inner),
				),
			)

			done := make(chan string, 1)
			go func() {
				res, err := wrapped(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "team_notion__save_page"}})
				if err != nil {
					done <- "ERR:" + err.Error()
					return
				}
				if len(res.Content) == 0 {
					done <- ""
					return
				}
				done <- res.Content[0].(mcp.TextContent).Text
			}()

			id := waitPendingID(t, gw)
			tc.mutate(t, mux, key, now, client, private.ID, store, gw)

			// Attempt to approve after the mutation. If cleanup already cancelled it,
			// DecideWithMetadata returns ErrApprovalNotPending — which is expected.
			_, decideErr := gw.DecideWithMetadata(ctx, id, ApprovalDecision{Status: ApprovalApproved, Actor: "usr_owner"})
			if tc.wantSent == 1 && decideErr != nil {
				t.Fatalf("approve after rename failed: %v", decideErr)
			}

			resp := <-done
			if got := sent.Load(); got != tc.wantSent {
				t.Fatalf("upstream calls = %d, want %d (resp=%q decideErr=%v)", got, tc.wantSent, resp, decideErr)
			}
			if tc.wantReply != "" {
				if !strings.Contains(resp, tc.wantReply) {
					t.Fatalf("resp = %q, want substring %q", resp, tc.wantReply)
				}
				return
			}
			matched := false
			for _, want := range tc.wantErr {
				if strings.Contains(resp, want) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("resp = %q, want one of %v", resp, tc.wantErr)
			}
		})
	}
}

func TestMCPClientRevokeCancelsPendingAndRevokesAllowancesForClientAndLinkedWorkload(t *testing.T) {
	mux, store, gw, key, now, team, _ := hostedNamespaceConsole(t)
	ctx := context.Background()
	if err := store.SetSubjectAllowed(ctx, "usr_owner", true); err != nil {
		t.Fatal(err)
	}
	createRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPost, "/api/mcp-clients", `{"name":"Codex","subject":"usr_owner","connectionNamespaceIds":["`+team.ID+`"]}`)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create interactive = %d: %s", createRec.Code, createRec.Body)
	}
	var interactive mcpClientDTO
	if err := json.Unmarshal(createRec.Body.Bytes(), &interactive); err != nil {
		t.Fatal(err)
	}
	workload, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Linked Runner", Slug: "linked-runner", Subject: "agt_linked",
		Kind: MCPClientKindWorkload, InteractiveClientID: interactive.ID,
		SourceRevision: interactive.Revision,
	})
	if err != nil {
		t.Fatalf("create linked workload: %v", err)
	}
	intStored, _ := store.MCPClient(ctx, interactive.ID)
	account, _ := store.Account("team_notion")
	expires := time.Now().Add(time.Hour)

	for _, entry := range []struct {
		pendingID string
		alwID     string
		client    MCPClient
	}{
		{"pend-int", "alw-int", intStored},
		{"pend-wkl", "alw-wkl", workload},
	} {
		if err := store.LogPending(ctx, PendingCall{
			ID: entry.pendingID, TS: time.Now(), ExpiresAt: &expires,
			Connector: entry.client.Slug, Account: account.Name, Tool: "save_page",
			Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
			AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
			ID: entry.alwID, Connector: entry.client.Slug, EndpointKind: endpointKindClient,
			EndpointGeneration: entry.client.Epoch, Account: account.Name,
			AccountIncarnationID: account.IncarnationID, ConnectionNamespaceID: account.ConnectionNamespaceID,
			Tool: "save_page", GrantedAt: time.Now().UTC(), GrantedBy: "platform:usr_owner", GrantedVia: allowanceGrantedVia,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Unrelated pending call on another slug must remain untouched.
	if err := store.LogPending(ctx, PendingCall{
		ID: "pend-other", TS: time.Now(), ExpiresAt: &expires,
		Connector: "other-connector", Account: account.Name, Tool: "save_page",
		Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
		AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}); err != nil {
		t.Fatal(err)
	}

	// Revoke the interactive client: both it and its linked workload are cleaned up.
	revokeRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPost, "/api/mcp-clients/"+interactive.ID+"/revoke", `{"revision":`+jsonNumber(interactive.Revision)+`}`)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", revokeRec.Code, revokeRec.Body)
	}

	for _, id := range []string{"pend-int", "pend-wkl"} {
		call, found, err := store.ApprovalCall(ctx, id)
		if err != nil || !found || call.Status != ApprovalCancelled {
			t.Fatalf("call %s = %+v found=%v err=%v, want cancelled", id, call, found, err)
		}
	}
	if other, found, err := store.ApprovalCall(ctx, "pend-other"); err != nil || !found || other.Status != ApprovalPending {
		t.Fatalf("unrelated call = %+v found=%v err=%v, want pending", other, found, err)
	}
	if active, err := store.ApprovalAllowances(ctx); err != nil || len(active) != 0 {
		t.Fatalf("active allowances after revoke = %+v err=%v, want empty", active, err)
	}

	// Defense in depth: approving a stale parked call belonging to a revoked client
	// must cancel it and return ErrApprovalNotPending rather than approving it.
	if err := store.LogPending(ctx, PendingCall{
		ID: "pend-stale", TS: time.Now(), ExpiresAt: &expires,
		Connector: intStored.Slug, Account: account.Name, Tool: "save_page",
		Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
		AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}); err != nil {
		t.Fatal(err)
	}
	decided, err := gw.DecideWithMetadata(ctx, "pend-stale", ApprovalDecision{Status: ApprovalApproved, Actor: "usr_owner"})
	if !errors.Is(err, ErrApprovalNotPending) || decided.Status != ApprovalCancelled {
		t.Fatalf("stale revoked-client approval decision = %+v err=%v, want cancelled + ErrApprovalNotPending", decided, err)
	}
}

func TestMCPClientOAuthResetAndScopeUpdateCleanUpPendingAndAllowances(t *testing.T) {
	mux, store, _, key, now, team, private := hostedNamespaceConsole(t)
	ctx := context.Background()
	if err := store.SetSubjectAllowed(ctx, "usr_owner", true); err != nil {
		t.Fatal(err)
	}
	createRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPost, "/api/mcp-clients", `{"name":"Claude","subject":"usr_owner","connectionNamespaceIds":["`+team.ID+`"]}`)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", createRec.Code, createRec.Body)
	}
	var dto mcpClientDTO
	if err := json.Unmarshal(createRec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	account, _ := store.Account("team_notion")
	expires := time.Now().Add(time.Hour)

	seed := func(pendingID, alwID string) MCPClient {
		current, ok := store.MCPClient(ctx, dto.ID)
		if !ok {
			t.Fatal("client missing")
		}
		if err := store.LogPending(ctx, PendingCall{
			ID: pendingID, TS: time.Now(), ExpiresAt: &expires,
			Connector: current.Slug, Account: account.Name, Tool: "save_page",
			Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
			AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
			ID: alwID, Connector: current.Slug, EndpointKind: endpointKindClient,
			EndpointGeneration: current.Epoch, Account: account.Name,
			AccountIncarnationID: account.IncarnationID, ConnectionNamespaceID: account.ConnectionNamespaceID,
			Tool: "save_page", GrantedAt: time.Now().UTC(), GrantedBy: "platform:usr_owner", GrantedVia: allowanceGrantedVia,
		}); err != nil {
			t.Fatal(err)
		}
		return current
	}

	c1 := seed("pend-reset", "alw-reset")
	resetRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPost, "/api/mcp-clients/"+dto.ID+"/oauth-client/reset", `{"revision":`+jsonNumber(c1.Revision)+`}`)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("oauth reset = %d: %s", resetRec.Code, resetRec.Body)
	}
	if call, found, err := store.ApprovalCall(ctx, "pend-reset"); err != nil || !found || call.Status != ApprovalCancelled {
		t.Fatalf("pend-reset = %+v found=%v err=%v, want cancelled", call, found, err)
	}
	if active, err := store.ApprovalAllowances(ctx); err != nil || len(active) != 0 {
		t.Fatalf("allowances after oauth reset = %+v err=%v, want empty", active, err)
	}

	c2 := seed("pend-scope", "alw-scope")
	scopeRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPut, "/api/mcp-clients/"+dto.ID+"/namespaces", `{"revision":`+jsonNumber(c2.Revision)+`,"connectionNamespaceIds":["`+private.ID+`"]}`)
	if scopeRec.Code != http.StatusOK {
		t.Fatalf("scope update = %d: %s", scopeRec.Code, scopeRec.Body)
	}
	if call, found, err := store.ApprovalCall(ctx, "pend-scope"); err != nil || !found || call.Status != ApprovalCancelled {
		t.Fatalf("pend-scope = %+v found=%v err=%v, want cancelled", call, found, err)
	}
	if active, err := store.ApprovalAllowances(ctx); err != nil || len(active) != 0 {
		t.Fatalf("allowances after scope update = %+v err=%v, want empty", active, err)
	}
}

func TestMCPClientPatchAndProfileBindingEpochRotationsCleanUpLifecycle(t *testing.T) {
	mux, store, key, now, _ := newHostedControlConsole(t)
	ctx := context.Background()
	if err := store.SetSubjectAllowed(ctx, "usr_owner", true); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, Account{
		Name: "team_linear", Label: "Linear", Group: "Work",
		URL: "https://linear.example/mcp", AuthMode: "token", BearerToken: "tok",
		ConnectionScope: ConnectionScopeShared,
	}); err != nil {
		t.Fatal(err)
	}
	account, _ := store.Account("team_linear")
	created := decodeControlClient(t, controlRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPost, "/control/v1/mcp-clients", `{"name":"Desktop","subject":"usr_owner","connectionNamespaceIds":["`+account.ConnectionNamespaceID+`"]}`), http.StatusCreated)
	expires := time.Now().Add(time.Hour)
	seed := func(pendingID, alwID string) MCPClient {
		current, ok := store.MCPClient(ctx, created.ID)
		if !ok {
			t.Fatal("client missing")
		}
		if err := store.LogPending(ctx, PendingCall{
			ID: pendingID, TS: time.Now(), ExpiresAt: &expires,
			Connector: current.Slug, Account: account.Name, Tool: "save_issue",
			Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
			AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
			ID: alwID, Connector: current.Slug, EndpointKind: endpointKindClient,
			EndpointGeneration: current.Epoch, Account: account.Name,
			AccountIncarnationID: account.IncarnationID, ConnectionNamespaceID: account.ConnectionNamespaceID,
			Tool: "save_issue", GrantedAt: time.Now().UTC(), GrantedBy: "platform:usr_owner", GrantedVia: allowanceGrantedVia,
		}); err != nil {
			t.Fatal(err)
		}
		return current
	}
	assertCleaned := func(label, pendingID string) {
		t.Helper()
		if call, found, err := store.ApprovalCall(ctx, pendingID); err != nil || !found || call.Status != ApprovalCancelled {
			t.Fatalf("%s pending = %+v found=%v err=%v, want cancelled", label, call, found, err)
		}
		if active, err := store.ApprovalAllowances(ctx); err != nil || len(active) != 0 {
			t.Fatalf("%s allowances = %+v err=%v, want empty", label, active, err)
		}
	}

	// 1. Rename alone preserves in-flight approval and standing allowance.
	c0 := seed("pend-rename-keep", "alw-rename-keep")
	renameRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/mcp-clients/"+created.ID, `{"name":"Desktop Renamed","revision":`+jsonNumber(c0.Revision)+`}`)
	if renameRec.Code != http.StatusOK {
		t.Fatalf("rename = %d: %s", renameRec.Code, renameRec.Body)
	}
	if call, found, err := store.ApprovalCall(ctx, "pend-rename-keep"); err != nil || !found || call.Status != ApprovalPending {
		t.Fatalf("rename cancelled pending = %+v found=%v err=%v", call, found, err)
	}
	if active, err := store.ApprovalAllowances(ctx); err != nil || len(active) != 1 {
		t.Fatalf("rename revoked allowances = %+v err=%v", active, err)
	}

	// 2. Runtime attestor change rotates epoch and cleans up lifecycle.
	const testEd25519Key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	c1, _ := store.MCPClient(ctx, created.ID)
	attRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/mcp-clients/"+created.ID, `{"name":"Desktop Renamed","revision":`+jsonNumber(c1.Revision)+`,"runtimeAttestorPublicKey":"`+testEd25519Key+`"}`)
	if attRec.Code != http.StatusOK {
		t.Fatalf("attestor update = %d: %s", attRec.Code, attRec.Body)
	}
	assertCleaned("attestor update", "pend-rename-keep")

	// 3. Library projection change rotates epoch and cleans up lifecycle.
	c2 := seed("pend-proj", "alw-proj")
	projRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/mcp-clients/"+created.ID, `{"name":"Desktop Renamed","revision":`+jsonNumber(c2.Revision)+`,"libraryProjection":"private_outputs"}`)
	if projRec.Code != http.StatusOK {
		t.Fatalf("projection update = %d: %s", projRec.Code, projRec.Body)
	}
	assertCleaned("projection update", "pend-proj")

	// 4. Control profile-binding PUT rotates epoch and cleans up lifecycle.
	c3 := seed("pend-bind", "alw-bind")
	digestA := libraryDigest("policy A")
	bindRec := controlRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPut, "/control/v1/mcp-clients/"+created.ID+"/profile-binding", `{"revision":`+jsonNumber(c3.Revision)+`,"profileId":"aap_1","profileRevision":1,"policyDigest":"`+digestA+`"}`)
	if bindRec.Code != http.StatusOK {
		t.Fatalf("profile bind = %d: %s", bindRec.Code, bindRec.Body)
	}
	assertCleaned("profile bind", "pend-bind")

	// 5. Idempotent profile re-bind does not rotate epoch or clear state.
	c4 := seed("pend-bind-idem", "alw-bind-idem")
	idemRec := controlRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPut, "/control/v1/mcp-clients/"+created.ID+"/profile-binding", `{"revision":`+jsonNumber(c4.Revision)+`,"profileId":"aap_1","profileRevision":1,"policyDigest":"`+digestA+`"}`)
	if idemRec.Code != http.StatusOK {
		t.Fatalf("idempotent profile bind = %d: %s", idemRec.Code, idemRec.Body)
	}
	if call, found, err := store.ApprovalCall(ctx, "pend-bind-idem"); err != nil || !found || call.Status != ApprovalPending {
		t.Fatalf("idempotent bind cancelled pending = %+v found=%v err=%v", call, found, err)
	}
	if active, err := store.ApprovalAllowances(ctx); err != nil || len(active) != 1 {
		t.Fatalf("idempotent bind revoked allowances = %+v err=%v", active, err)
	}

	// 6. Control profile-binding DELETE rotates epoch and cleans up lifecycle.
	unbindRec := controlRequest(t, mux, key, now, "usr_owner", "owner", http.MethodDelete, "/control/v1/mcp-clients/"+created.ID+"/profile-binding", `{"revision":`+jsonNumber(c4.Revision)+`}`)
	if unbindRec.Code != http.StatusOK {
		t.Fatalf("profile unbind = %d: %s", unbindRec.Code, unbindRec.Body)
	}
	assertCleaned("profile unbind", "pend-bind-idem")
}

func TestMCPClientReplaceConsentCleansUpPendingAndAllowances(t *testing.T) {
	store, gw := newMCPClientGateway(t)
	ctx := context.Background()
	if err := store.SetSubjectAllowed(ctx, "usr_owner", true); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, Account{
		Name: "linear", Label: "Linear", Group: "Work",
		URL: "https://linear.example/mcp", AuthMode: "token", BearerToken: "tok",
		ConnectionScope: ConnectionScopeShared,
	}); err != nil {
		t.Fatal(err)
	}
	account, _ := store.Account("linear")
	client, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Desktop", Slug: "desktop", Subject: "usr_owner",
		ConnectionNamespaceIDs: []string{account.ConnectionNamespaceID},
	})
	if err != nil {
		t.Fatal(err)
	}
	bound, err := store.BindMCPClientOAuthClient(ctx, client.ID, "dcr-old", MCPClientPrecondition{ID: client.ID, Revision: client.Revision}, PlatformActor{UserID: "usr_owner", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.RefreshMCPClients(ctx); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	if err := store.LogPending(ctx, PendingCall{
		ID: "pend-replace", TS: time.Now(), ExpiresAt: &expires,
		Connector: bound.Slug, Account: account.Name, Tool: "save_issue",
		Status: ApprovalPending, AccountIncarnationID: account.IncarnationID,
		AccountRevision: account.Revision, ConnectionNamespaceID: account.ConnectionNamespaceID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID: "alw-replace", Connector: bound.Slug, EndpointKind: endpointKindClient,
		EndpointGeneration: bound.Epoch, Account: account.Name,
		AccountIncarnationID: account.IncarnationID, ConnectionNamespaceID: account.ConnectionNamespaceID,
		Tool: "save_issue", GrantedAt: time.Now().UTC(), GrantedBy: "platform:usr_owner", GrantedVia: allowanceGrantedVia,
	}); err != nil {
		t.Fatal(err)
	}

	if err := gw.ReplaceMCPConsent(ctx, "usr_owner", "owner", "dcr-new", "/mcp/clients/"+bound.Slug); err != nil {
		t.Fatalf("ReplaceMCPConsent: %v", err)
	}
	if call, found, err := store.ApprovalCall(ctx, "pend-replace"); err != nil || !found || call.Status != ApprovalCancelled {
		t.Fatalf("pend-replace = %+v found=%v err=%v, want cancelled", call, found, err)
	}
	if active, err := store.ApprovalAllowances(ctx); err != nil || len(active) != 0 {
		t.Fatalf("allowances after replace consent = %+v err=%v, want empty", active, err)
	}
}

func TestPgMCPClientLifecycleCleanup(t *testing.T) {
	store := newPgAllowanceStore(t)
	ctx := context.Background()
	suffix := newPgFixtureSuffix()[:10]
	accountName := "linear-alw_" + suffix
	slug := "pg-client-" + suffix
	t.Cleanup(func() {
		_, _ = store.pool.Exec(context.Background(), `DELETE FROM pending_calls WHERE connector=$1`, slug)
		_, _ = store.pool.Exec(context.Background(), `DELETE FROM narthex_mcp_clients WHERE slug=$1`, slug)
	})

	client, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Pg Client", Slug: slug, Subject: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	if err := store.LogPending(ctx, PendingCall{
		ID: "pend-pg-" + suffix, TS: time.Now(), ExpiresAt: &expires,
		Connector: client.Slug, Account: accountName, Tool: "save_page",
		Status: ApprovalPending, AccountIncarnationID: "inc-pg", AccountRevision: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID: "alw-pg-" + suffix, Connector: client.Slug, EndpointKind: endpointKindClient,
		EndpointGeneration: client.Epoch, Account: accountName,
		AccountIncarnationID: "inc-pg", Tool: "save_page",
		GrantedAt: time.Now().UTC(), GrantedBy: "platform:usr_owner", GrantedVia: allowanceGrantedVia,
	}); err != nil {
		t.Fatal(err)
	}
	gw := NewGateway(store, nil)
	if _, err := gw.CancelEndpointApprovals(ctx, client.Slug, "platform:usr_owner", "MCP client was revoked"); err != nil {
		t.Fatal(err)
	}
	if err := gw.revokeClientAllowances(ctx, client.Slug, ""); err != nil {
		t.Fatal(err)
	}
	if call, found, err := store.ApprovalCall(ctx, "pend-pg-"+suffix); err != nil || !found || call.Status != ApprovalCancelled {
		t.Fatalf("pg pending call = %+v found=%v err=%v, want cancelled", call, found, err)
	}
	if alw, found, err := store.ApprovalAllowance(ctx, "alw-pg-"+suffix); err != nil || !found || alw.RevokedAt == nil {
		t.Fatalf("pg allowance = %+v found=%v err=%v, want revoked", alw, found, err)
	}
}

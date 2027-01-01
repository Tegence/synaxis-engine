package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"narthex/backend/internal/upstreamoauth"
)

type memberCredHardeningStore interface {
	AccountStore
	ConnectionNamespaceStore
	MemberCredentialStore
	MemberCredentialCleaner
	PendingConnectStore
	PendingConnectCleaner
	ApprovalLifecycle
	ApprovalRetryStore
	callerAccountRetryWithdrawer
}

func TestFileStoreMemberCredentialsHardening(t *testing.T) {
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	testMemberCredentialsHardeningStore(t, store, "file")
}

func TestPgStoreMemberCredentialsHardening(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres integration test")
	}
	ctx := context.Background()
	store, err := NewPgStore(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPgStore: %v", err)
	}
	defer store.Close()
	cipher, err := NewCipher(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	store.SetCipher(cipher)
	suffix := "pg_" + newPgFixtureSuffix()
	// These rows are sealed with this test's key; left behind, they break the
	// encryption migration tests that share the database.
	defer store.pool.Exec(ctx, `DELETE FROM pending_calls WHERE connector=$1`, "conn_"+suffix)
	testMemberCredentialsHardeningStore(t, store, suffix)
}

func testMemberCredentialsHardeningStore(t *testing.T, store memberCredHardeningStore, suffix string) {
	t.Helper()
	ctx := context.Background()
	shared, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Shared " + suffix, CreatedBy: "usr_owner"})
	if err != nil {
		t.Fatal(err)
	}
	personalNS, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Alice " + suffix, OwnerSubject: "usr_alice", CreatedBy: "usr_alice"})
	if err != nil {
		t.Fatal(err)
	}
	name := "mc_hard_" + suffix
	otherName := "mc_other_" + suffix
	if err := store.Create(ctx, Account{
		Name: name, ConnectionNamespaceID: shared.ID, ConnectionScope: ConnectionScopeShared,
		URL: "https://tools.example/mcp", AuthMode: "token", BearerToken: "owner-token",
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, Account{
		Name: otherName, ConnectionNamespaceID: shared.ID, ConnectionScope: ConnectionScopeShared,
		URL: "https://other.example/mcp", AuthMode: "token", BearerToken: "owner-token", MemberCredentials: true,
	}); err != nil {
		t.Fatal(err)
	}
	acct, _ := store.Account(name)
	otherAcct, _ := store.Account(otherName)
	defer func() {
		if a, ok := store.Account(name); ok {
			_ = store.Delete(ctx, a.Name, a.IncarnationID, a.Revision)
		}
		if a, ok := store.Account(otherName); ok {
			_ = store.Delete(ctx, a.Name, a.IncarnationID, a.Revision)
		}
	}()

	// PutMemberCredential refuses an account not in member-credentials mode.
	if err := store.PutMemberCredential(ctx, MemberCredential{
		Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: "usr_alice", BearerToken: "should-fail",
	}); !errors.Is(err, ErrAccountIncarnation) {
		t.Fatalf("PutMemberCredential with MemberCredentials=false = %v; want ErrAccountIncarnation", err)
	}

	// Enable MemberCredentials and save two members' credentials.
	on := true
	acct, err = store.UpdateAccountPolicy(ctx, acct.Name, accountPolicyPrecondition(acct), AccountPolicyMutation{MemberCredentials: &on})
	if err != nil || !acct.MemberCredentials {
		t.Fatalf("enable MemberCredentials = %+v, %v", acct, err)
	}
	for _, subject := range []string{"usr_alice", "usr_bob"} {
		if err := store.PutMemberCredential(ctx, MemberCredential{
			Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: subject, BearerToken: subject + "-tok",
		}); err != nil {
			t.Fatalf("PutMemberCredential(%s): %v", subject, err)
		}
	}
	if err := store.PutMemberCredential(ctx, MemberCredential{
		Account: otherAcct.Name, IncarnationID: otherAcct.IncarnationID, Subject: "usr_alice", BearerToken: "alice-other",
	}); err != nil {
		t.Fatal(err)
	}

	// Moving a MemberCredentials account to personal scope is refused.
	if _, err := store.MoveAccountToConnectionNamespace(ctx, acct.Name, acct.IncarnationID, AccountConnectionAssignment{
		ConnectionNamespaceID: personalNS.ID, Scope: ConnectionScopePersonal, OwnerSubject: "usr_alice",
	}, acct.Revision); !errors.Is(err, ErrInvalidConnectionScope) {
		t.Fatalf("move member-credential account to personal = %v; want ErrInvalidConnectionScope", err)
	}

	// DeleteSubjectMemberCredentials removes Alice's credentials across accounts only.
	deleted, err := store.DeleteSubjectMemberCredentials(ctx, "usr_alice")
	if err != nil || deleted != 2 {
		t.Fatalf("DeleteSubjectMemberCredentials = %d, %v; want 2, nil", deleted, err)
	}
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_alice"); found {
		t.Fatal("alice credential survived DeleteSubjectMemberCredentials")
	}
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_bob"); !found {
		t.Fatal("bob credential was unexpectedly removed")
	}

	// Turning MemberCredentials OFF deletes all stored credentials atomically.
	off := false
	acct, err = store.UpdateAccountPolicy(ctx, acct.Name, accountPolicyPrecondition(acct), AccountPolicyMutation{MemberCredentials: &off})
	if err != nil || acct.MemberCredentials {
		t.Fatalf("disable MemberCredentials = %+v, %v", acct, err)
	}
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_bob"); found {
		t.Fatal("bob credential survived turning MemberCredentials off")
	}
	if err := store.PutMemberCredential(ctx, MemberCredential{
		Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: "usr_bob", BearerToken: "after-off",
	}); !errors.Is(err, ErrAccountIncarnation) {
		t.Fatalf("PutMemberCredential after disabling = %v; want ErrAccountIncarnation", err)
	}

	// Re-enabling MemberCredentials does not resurrect old credentials; cleaner sweeps by account.
	acct, err = store.UpdateAccountPolicy(ctx, acct.Name, accountPolicyPrecondition(acct), AccountPolicyMutation{MemberCredentials: &on})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutMemberCredential(ctx, MemberCredential{
		Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: "usr_bob", BearerToken: "fresh-bob",
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := store.DeleteAccountMemberCredentials(ctx, acct.Name); err != nil || n != 1 {
		t.Fatalf("DeleteAccountMemberCredentials = %d, %v; want 1, nil", n, err)
	}

	// WithdrawCallerAccountRetries withdraws only the targeted account's retries.
	past := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	exp := past.Add(10 * time.Second)
	for _, tc := range []struct {
		id, account string
		acct        Account
	}{
		{"retry_a_" + suffix, acct.Name, acct},
		{"retry_b_" + suffix, otherAcct.Name, otherAcct},
	} {
		if err := store.LogPending(ctx, PendingCall{
			ID: tc.id, TS: past, ExpiresAt: &exp, Connector: "conn_" + suffix,
			Account: tc.account, Tool: "save_issue", CallerSubject: "usr_alice",
			AccountIncarnationID: tc.acct.IncarnationID, AccountRevision: tc.acct.Revision,
			ConnectionNamespaceID: shared.ID, EndpointKind: endpointKindConnector, EndpointGeneration: "gen_1",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ExpirePending(ctx, tc.id, exp); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ApproveRetry(ctx, tc.id, "usr_owner", time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := store.WithdrawCallerAccountRetries(ctx, "usr_alice", acct.Name, time.Now().UTC()); err != nil || n != 1 {
		t.Fatalf("WithdrawCallerAccountRetries = %d, %v; want 1, nil", n, err)
	}
	if got, found, _ := store.ApprovalCall(ctx, "retry_a_"+suffix); !found || got.Retry.active(time.Now().UTC()) {
		t.Fatalf("target retry remained active: found=%v retry=%+v", found, got.Retry)
	}
	if got, found, _ := store.ApprovalCall(ctx, "retry_b_"+suffix); !found || !got.Retry.active(time.Now().UTC()) {
		t.Fatalf("unrelated account retry was withdrawn: found=%v retry=%+v", found, got.Retry)
	}

	// PendingConnectCleaner removes durable member connects without touching admin connects.
	future := time.Now().UTC().Add(10 * time.Minute)
	putPending := func(state, targetAcct, memberSubj string) {
		t.Helper()
		raw, err := json.Marshal(pendingConnectRecord{Name: targetAcct, MemberSubject: memberSubj, Created: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.PutPendingConnect(ctx, pendingConnectStateHash(state), raw, future); err != nil {
			t.Fatal(err)
		}
	}
	hasPending := func(state string) bool {
		t.Helper()
		_, found, err := store.TakePendingConnect(ctx, pendingConnectStateHash(state))
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	putPending("pc_alice_"+suffix, acct.Name, "usr_alice")
	putPending("pc_bob_"+suffix, acct.Name, "usr_bob")
	putPending("pc_admin_"+suffix, acct.Name, "")
	if n, err := deleteMemberPendingConnects(ctx, store, acct.Name, "usr_alice"); err != nil || n != 1 {
		t.Fatalf("deleteMemberPendingConnects(acct, alice) = %d, %v; want 1, nil", n, err)
	}
	if hasPending("pc_alice_" + suffix) {
		t.Fatal("alice pending connect survived member disconnect cleanup")
	}
	putPending("pc_alice_other_"+suffix, otherAcct.Name, "usr_alice")
	if n, err := deleteMemberPendingConnects(ctx, store, "", "usr_alice"); err != nil || n != 1 {
		t.Fatalf("deleteMemberPendingConnects(all, alice) = %d, %v; want 1, nil", n, err)
	}
	if hasPending("pc_alice_other_" + suffix) {
		t.Fatal("alice pending connect on other account survived offboarding sweep")
	}
	if n, err := deleteMemberPendingConnects(ctx, store, acct.Name, ""); err != nil || n != 1 {
		t.Fatalf("deleteMemberPendingConnects(acct, all) = %d, %v; want 1, nil", n, err)
	}
	if hasPending("pc_bob_" + suffix) {
		t.Fatal("bob pending connect survived disabling memberCredentials")
	}
	if !hasPending("pc_admin_" + suffix) {
		t.Fatal("non-member pending connect was deleted by member cleanup")
	}
}

func TestMemberCredentialDisconnectSerializesWithRefresh(t *testing.T) {
	ctx := context.Background()
	mux, store, gateway, key, now, _, private := hostedNamespaceConsole(t)
	if err := store.Create(ctx, Account{
		Name: "team_oauth", Label: "Notion", ConnectionNamespaceID: private.ID,
		ConnectionScope: ConnectionScopeShared, URL: "https://notion.example/mcp",
		AuthMode: "oauth", ClientID: "cid", AccessToken: "owner-access", RefreshToken: "owner-refresh",
		TokenEndpoint: "https://notion.example/token", MemberCredentials: true,
	}); err != nil {
		t.Fatal(err)
	}
	acct, _ := store.Account("team_oauth")
	if _, err := store.CreateMCPClient(ctx, MCPClient{Name: "Alice", Subject: "usr_alice", CreatedBy: "usr_owner", ConnectionNamespaceIDs: []string{private.ID}}); err != nil {
		t.Fatal(err)
	}
	if err := gateway.PutMemberCredentialLocked(ctx, MemberCredential{
		Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: "usr_alice",
		AccessToken: "alice-old", RefreshToken: "alice-refresh",
	}); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	gateway.refreshTokens = func(context.Context, *upstreamoauth.Metadata, string, string, string) (*upstreamoauth.Tokens, error) {
		close(entered)
		<-release
		return &upstreamoauth.Tokens{AccessToken: "alice-refreshed", RefreshToken: "alice-refresh-2"}, nil
	}
	refreshDone := make(chan error, 1)
	go func() {
		refreshDone <- gateway.refreshAccount(ctx, acct.Name, acct.IncarnationID, "usr_alice")
	}()
	<-entered

	deleteDone := make(chan int, 1)
	go func() {
		resp := hostedNamespaceRequest(t, mux, key, now, "usr_alice", "operator", http.MethodDelete, "/api/member-credentials/team_oauth", "")
		deleteDone <- resp.Code
	}()

	// Let disconnect block on the refresh lock before releasing the refresh.
	time.Sleep(40 * time.Millisecond)
	close(release)
	if err := <-refreshDone; err != nil {
		t.Fatalf("refreshAccount: %v", err)
	}
	if code := <-deleteDone; code != http.StatusNoContent {
		t.Fatalf("disconnect status = %d; want 204", code)
	}
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_alice"); found {
		t.Fatal("in-flight refresh resurrected a disconnected member credential")
	}
}

func TestMemberCredentialDisconnectAndToggleCleanup(t *testing.T) {
	ctx := context.Background()
	mux, store, gateway, key, now, _, private := hostedNamespaceConsole(t)
	gateway.mcp = server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true))
	gateway.listTools = func(_ context.Context, account Account) ([]mcp.Tool, error) {
		return []mcp.Tool{mcp.NewTool(account.Name + "__search")}, nil
	}
	if err := store.Create(ctx, Account{
		Name: "team_tok", Label: "Linear", ConnectionNamespaceID: private.ID,
		ConnectionScope: ConnectionScopeShared, URL: "https://linear.example/mcp",
		AuthMode: "token", BearerToken: "owner-token", MemberCredentials: true,
	}); err != nil {
		t.Fatal(err)
	}
	acct, _ := store.Account("team_tok")
	client, err := store.CreateMCPClient(ctx, MCPClient{Name: "Alice CLI", Subject: "usr_alice", CreatedBy: "usr_owner", ConnectionNamespaceIDs: []string{private.ID}})
	if err != nil {
		t.Fatal(err)
	}
	bobClient, err := store.CreateMCPClient(ctx, MCPClient{Name: "Bob CLI", Subject: "usr_bob", CreatedBy: "usr_owner", ConnectionNamespaceIDs: []string{private.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.PutMemberCredentialLocked(ctx, MemberCredential{
		Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: "usr_alice", BearerToken: "alice-pat",
	}); err != nil {
		t.Fatal(err)
	}
	if err := gateway.PutMemberCredentialLocked(ctx, MemberCredential{
		Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: "usr_bob", BearerToken: "bob-pat",
	}); err != nil {
		t.Fatal(err)
	}
	// Seed a pending approval, a standing allowance, and a retry approval for Alice.
	parked := PendingCall{
		ID: "ap_mc_1", TS: time.Now().UTC(), Connector: client.Slug,
		Account: acct.Name, Tool: "save_issue", CallerSubject: "usr_alice",
		AccountIncarnationID: acct.IncarnationID, AccountRevision: acct.Revision,
		ConnectionNamespaceID: private.ID, EndpointKind: endpointKindClient, EndpointGeneration: client.Epoch,
	}
	if err := store.LogPending(ctx, parked); err != nil {
		t.Fatal(err)
	}
	if !gateway.pendingCallBindingLive(ctx, parked) {
		t.Fatal("pendingCallBindingLive should be true while member credential exists")
	}
	alw, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID: "alw_mc_1", Connector: client.Slug, EndpointKind: endpointKindClient, EndpointGeneration: client.Epoch,
		Account: acct.Name, AccountIncarnationID: acct.IncarnationID, ConnectionNamespaceID: private.ID,
		Tool: "save_issue", GrantedAt: time.Now().UTC(), GrantedBy: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state := gateway.allowanceState(ctx, alw); state != allowanceStateStale {
		t.Fatalf("direct client allowanceState on member-credential account = %v; want allowanceStateStale", state)
	}
	past := time.Now().UTC().Add(-time.Minute)
	exp := past.Add(10 * time.Second)
	if err := store.LogPending(ctx, PendingCall{
		ID: "ap_mc_retry", TS: past, ExpiresAt: &exp, Connector: client.Slug,
		Account: acct.Name, Tool: "delete_issue", CallerSubject: "usr_alice",
		AccountIncarnationID: acct.IncarnationID, AccountRevision: acct.Revision,
		ConnectionNamespaceID: private.ID, EndpointKind: endpointKindClient, EndpointGeneration: client.Epoch,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExpirePending(ctx, "ap_mc_retry", exp); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ApproveRetry(ctx, "ap_mc_retry", "usr_owner", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	// GET sets Cache-Control: no-store and populates enriched metadata without leaking secrets.
	listResp := hostedNamespaceRequest(t, mux, key, now, "usr_alice", "operator", http.MethodGet, "/api/member-credentials", "")
	if listResp.Code != http.StatusOK || listResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("list = %d cache=%q body=%s", listResp.Code, listResp.Header().Get("Cache-Control"), listResp.Body.String())
	}
	if strings.Contains(listResp.Body.String(), "alice-pat") || strings.Contains(listResp.Body.String(), "owner-token") {
		t.Fatalf("list leaked token material: %s", listResp.Body.String())
	}
	var list []memberCredentialDTO
	if err := json.Unmarshal(listResp.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0].AccountRevision != acct.Revision || list[0].CanManage {
		t.Fatalf("unexpected DTO: %+v err=%v", list, err)
	}

	// Stale expectedRevision returns 409 on PUT /token, POST /connect, and DELETE (JSON body, never query string).
	if resp := hostedNamespaceRequest(t, mux, key, now, "usr_alice", "operator", http.MethodPut, "/api/member-credentials/team_tok/token", `{"token":"new","expectedRevision":999}`); resp.Code != http.StatusConflict {
		t.Fatalf("stale PUT = %d %s; want 409", resp.Code, resp.Body.String())
	}
	if resp := hostedNamespaceRequest(t, mux, key, now, "usr_alice", "operator", http.MethodPost, "/api/member-credentials/team_tok/connect", `{"expectedRevision":999}`); resp.Code != http.StatusConflict || resp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("stale POST connect = %d cache=%q %s; want 409 no-store", resp.Code, resp.Header().Get("Cache-Control"), resp.Body.String())
	}
	if resp := hostedNamespaceRequest(t, mux, key, now, "usr_alice", "operator", http.MethodPost, "/api/member-credentials/team_tok/connect", `{"expectedRevision":1}`); resp.Code != http.StatusBadRequest || resp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("token POST connect = %d cache=%q %s; want 400 no-store", resp.Code, resp.Header().Get("Cache-Control"), resp.Body.String())
	}
	if resp := hostedNamespaceRequest(t, mux, key, now, "usr_alice", "operator", http.MethodDelete, "/api/member-credentials/team_tok", `{"expectedRevision":999}`); resp.Code != http.StatusConflict {
		t.Fatalf("stale DELETE = %d %s; want 409", resp.Code, resp.Body.String())
	}

	// Disconnect with current revision cleans up approval, allowance, retry, and binding.
	delResp := hostedNamespaceRequest(t, mux, key, now, "usr_alice", "operator", http.MethodDelete, "/api/member-credentials/team_tok", `{"expectedRevision":1}`)
	if delResp.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d %s; want 204", delResp.Code, delResp.Body.String())
	}
	if gateway.pendingCallBindingLive(ctx, parked) {
		t.Fatal("pendingCallBindingLive stayed true after disconnect")
	}
	if got, found, _ := store.ApprovalCall(ctx, parked.ID); !found || got.Status != ApprovalCancelled {
		t.Fatalf("parked approval = %+v found=%v; want cancelled", got, found)
	}
	if got, found, _ := store.ApprovalAllowance(ctx, alw.ID); !found || got.RevokedAt == nil {
		t.Fatalf("allowance survived disconnect: %+v found=%v", got, found)
	}
	if got, found, _ := store.ApprovalCall(ctx, "ap_mc_retry"); !found || got.Retry.active(time.Now().UTC()) {
		t.Fatalf("retry approval survived disconnect: %+v found=%v", got, found)
	}
	// Bob's credential stays untouched.
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_bob"); !found {
		t.Fatal("bob's credential was removed when alice disconnected")
	}

	// Turning MemberCredentials OFF via PATCH deletes Bob's credential, revokes client allowances,
	// and drops durable pending member OAuth connects. Also confirm out-of-band credential removal
	// makes a client standing allowance fail closed immediately.
	bobAlw, err := store.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID: "alw_mc_bob", Connector: bobClient.Slug, EndpointKind: endpointKindClient, EndpointGeneration: bobClient.Epoch,
		Account: acct.Name, AccountIncarnationID: acct.IncarnationID, ConnectionNamespaceID: private.ID,
		Tool: "create_issue", GrantedAt: time.Now().UTC(), GrantedBy: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	if state := gateway.allowanceState(ctx, bobAlw); state != allowanceStateStale {
		t.Fatalf("direct client bob allowanceState before disconnect = %v; want allowanceStateStale", state)
	}
	if err := store.DeleteMemberCredential(ctx, acct.Name, "usr_bob"); err != nil {
		t.Fatal(err)
	}
	if state := gateway.allowanceState(ctx, bobAlw); state != allowanceStateStale {
		t.Fatalf("bob allowanceState after out-of-band credential delete = %v; want allowanceStateStale", state)
	}
	if err := gateway.PutMemberCredentialLocked(ctx, MemberCredential{
		Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: "usr_bob", BearerToken: "bob-pat-restored",
	}); err != nil {
		t.Fatal(err)
	}
	bobPendRaw, err := json.Marshal(pendingConnectRecord{Name: acct.Name, MemberSubject: "usr_bob", Created: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutPendingConnect(ctx, pendingConnectStateHash("bob_toggle_pend"), bobPendRaw, time.Now().UTC().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	offResp := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/servers/team_tok", `{"memberCredentials":false}`)
	if offResp.Code != http.StatusOK {
		t.Fatalf("disable memberCredentials = %d %s", offResp.Code, offResp.Body.String())
	}
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_bob"); found {
		t.Fatal("bob credential survived turning memberCredentials off")
	}
	if _, found, _ := store.TakePendingConnect(ctx, pendingConnectStateHash("bob_toggle_pend")); found {
		t.Fatal("bob pending connect survived turning memberCredentials off")
	}
	if got, found, _ := store.ApprovalAllowance(ctx, bobAlw.ID); !found || got.RevokedAt == nil {
		t.Fatalf("client allowance survived turning memberCredentials off: %+v found=%v", got, found)
	}

	// Moving a MemberCredentials account to personal scope via PATCH returns 400.
	onResp := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/servers/team_tok", `{"memberCredentials":true}`)
	if onResp.Code != http.StatusOK {
		t.Fatalf("re-enable memberCredentials = %d %s", onResp.Code, onResp.Body.String())
	}
	moveResp := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/servers/team_tok", `{"connectionScope":"personal","ownerSubject":"usr_owner"}`)
	if moveResp.Code != http.StatusBadRequest {
		t.Fatalf("move to personal = %d %s; want 400", moveResp.Code, moveResp.Body.String())
	}

	// Disabled subject cleanup deletes stored member credentials and withdraws active retries.
	acct, _ = store.Account(acct.Name)
	if err := gateway.PutMemberCredentialLocked(ctx, MemberCredential{
		Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: "usr_bob", BearerToken: "bob-pat-2",
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.LogPending(ctx, PendingCall{
		ID: "ap_bob_retry", TS: past, ExpiresAt: &exp, Connector: client.Slug,
		Account: acct.Name, Tool: "save_issue", CallerSubject: "usr_bob",
		AccountIncarnationID: acct.IncarnationID, AccountRevision: acct.Revision,
		ConnectionNamespaceID: private.ID, EndpointKind: endpointKindClient, EndpointGeneration: client.Epoch,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExpirePending(ctx, "ap_bob_retry", exp); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ApproveRetry(ctx, "ap_bob_retry", "usr_owner", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	bobOffboardPend, err := json.Marshal(pendingConnectRecord{Name: acct.Name, MemberSubject: "usr_bob", Created: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutPendingConnect(ctx, pendingConnectStateHash("bob_offboard_pend"), bobOffboardPend, time.Now().UTC().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	gateway.cleanupDisabledSubjectAccess(ctx, "usr_bob", "platform", "member departed")
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_bob"); found {
		t.Fatal("disabled member credential was retained")
	}
	if _, found, _ := store.TakePendingConnect(ctx, pendingConnectStateHash("bob_offboard_pend")); found {
		t.Fatal("disabled member pending connect was retained")
	}
	if got, found, _ := store.ApprovalCall(ctx, "ap_bob_retry"); !found || got.Retry.active(time.Now().UTC()) {
		t.Fatalf("disabled member retry survived cleanup: %+v found=%v", got, found)
	}
}

func TestFinishConnectRejectsDisabledMemberCredentialsAndSetsFlag(t *testing.T) {
	ctx := context.Background()
	store, gateway := newMCPClientGateway(t)
	if err := store.Create(ctx, Account{
		Name: "team_oauth_fc", URL: "https://notion.example/mcp", AuthMode: "oauth",
		ClientID: "cid", AccessToken: "owner-access", RefreshToken: "owner-refresh", MemberCredentials: false,
	}); err != nil {
		t.Fatal(err)
	}
	acct, _ := store.Account("team_oauth_fc")
	connector := NewConnector(store, gateway)
	connector.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
		return &upstreamoauth.Tokens{AccessToken: "alice-access", RefreshToken: "alice-refresh"}, nil
	}
	if err := connector.putPending(ctx, "st_disabled", &pendingConnect{
		name: acct.Name, url: acct.URL, clientID: "cid", meta: &upstreamoauth.Metadata{},
		created: time.Now(), memberSubject: "usr_alice", incarnationID: acct.IncarnationID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := connector.FinishConnectResult(ctx, "st_disabled", "code"); !errors.Is(err, ErrConnectAccountReplaced) {
		t.Fatalf("FinishConnectResult with MemberCredentials=false = %v; want ErrConnectAccountReplaced", err)
	}

	on := true
	if _, err := store.UpdateAccountPolicy(ctx, acct.Name, accountPolicyPrecondition(acct), AccountPolicyMutation{MemberCredentials: &on}); err != nil {
		t.Fatal(err)
	}
	if err := connector.putPending(ctx, "st_ok", &pendingConnect{
		name: acct.Name, url: acct.URL, clientID: "cid", meta: &upstreamoauth.Metadata{},
		created: time.Now(), memberSubject: "usr_alice", incarnationID: acct.IncarnationID,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := connector.FinishConnectResult(ctx, "st_ok", "code")
	if err != nil || !res.MemberCredential {
		t.Fatalf("FinishConnectResult = %+v, %v; want MemberCredential=true", res, err)
	}

	// CancelMemberPendingConnects is safe on nil receiver and clears both in-memory and durable entries.
	var nilConnector *Connector
	nilConnector.CancelMemberPendingConnects(ctx, acct.Name, "usr_alice")

	if err := connector.putPending(ctx, "dur_alice", &pendingConnect{
		name: acct.Name, url: acct.URL, clientID: "cid", meta: &upstreamoauth.Metadata{},
		created: time.Now(), memberSubject: "usr_alice", incarnationID: acct.IncarnationID,
	}); err != nil {
		t.Fatal(err)
	}
	if err := connector.putPending(ctx, "dur_bob", &pendingConnect{
		name: acct.Name, url: acct.URL, clientID: "cid", meta: &upstreamoauth.Metadata{},
		created: time.Now(), memberSubject: "usr_bob", incarnationID: acct.IncarnationID,
	}); err != nil {
		t.Fatal(err)
	}
	connector.pend["mem_a"] = &pendingConnect{name: acct.Name, memberSubject: "usr_alice", created: time.Now()}
	connector.pend["mem_b"] = &pendingConnect{name: acct.Name, memberSubject: "usr_bob", created: time.Now()}
	connector.CancelMemberPendingConnects(ctx, acct.Name, "usr_alice")
	if _, ok := connector.pend["mem_a"]; ok {
		t.Fatal("CancelMemberPendingConnects left alice's pending connect")
	}
	if _, ok := connector.pend["mem_b"]; !ok {
		t.Fatal("CancelMemberPendingConnects removed bob's pending connect")
	}
	if _, err := connector.takePending(ctx, "dur_alice"); !errors.Is(err, errPendingConnectUnknown) {
		t.Fatalf("durable alice pending connect survived CancelMemberPendingConnects: %v", err)
	}
	if _, err := connector.takePending(ctx, "dur_bob"); err != nil {
		t.Fatalf("durable bob pending connect was removed: %v", err)
	}
}

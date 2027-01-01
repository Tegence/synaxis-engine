package engine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A call an approval stopped may be replayed only by someone who could have
// decided that approval; owning the call row is not enough.
func TestReplayOfApprovalStoppedCallRequiresApprovalAuthority(t *testing.T) {
	mux, store, _, key, now, _, _ := hostedNamespaceConsole(t)
	logRow := func(account, caller, decision string) int64 {
		source, _ := store.Account(account)
		store.LogCall(CallRecord{
			CallerSubject: caller, AccountIncarnationID: source.IncarnationID,
			Account: account, Tool: "save_page", Args: `{"title":"x"}`, Decision: decision,
		})
		var newest int64
		for _, row := range callRows(t, store, "save_page") {
			newest = max(newest, row.ID)
		}
		if newest == 0 {
			t.Fatal("logged row missing")
		}
		return newest
	}
	replay := func(actor, role string, id int64) int {
		path := fmt.Sprintf("/api/logs/%d/replay", id)
		body := []byte(`{"force":true}`)
		claims := actorClaimsForTest(now, http.MethodPost, path, body)
		claims.UserID, claims.Role = actor, role
		r := actorRequest(http.MethodPost, path, body, signActorAssertionForTest(t, key, claims))
		r.Header.Set("Authorization", "Bearer machine-token")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}

	denied := logRow("private_notion", "usr_alice", ApprovalDenied)
	if code := replay("usr_alice", "operator", denied); code != http.StatusForbidden {
		t.Fatalf("operator without approval authority replayed a denied call: %d", code)
	}
	// Hosted replay is already limited to the call's own caller; an
	// administrator replaying their own stopped call keeps that ability.
	adminDenied := logRow("private_notion", "usr_admin", ApprovalDenied)
	if code := replay("usr_admin", "admin", adminDenied); code == http.StatusForbidden {
		t.Fatal("administrator must keep replay authority over their own denied call")
	}

	managed := logRow("team_notion", "usr_operator", ApprovalExpired)
	if code := replay("usr_operator", "operator", managed); code == http.StatusForbidden {
		t.Fatal("folder manager must be able to replay an expired call on a connection they manage")
	}

	ordinary := logRow("private_notion", "usr_alice", "")
	if code := replay("usr_alice", "operator", ordinary); code == http.StatusForbidden {
		t.Fatal("ordinary (never-gated) rows keep the existing owner replay behavior")
	}

	// The same call once the tool needs approval, although it did not then.
	if err := store.SetToolOverride(t.Context(), "private_notion", "save_page", ToolOverride{Description: "Save a page", GovernancePreset: GovernancePresetSafeWrite}); err != nil {
		t.Fatal(err)
	}
	if code := replay("usr_alice", "operator", ordinary); code != http.StatusForbidden {
		t.Fatalf("operator replayed a tool that needs approval now: %d", code)
	}
	adminOrdinary := logRow("private_notion", "usr_admin", "")
	if code := replay("usr_admin", "admin", adminOrdinary); code == http.StatusForbidden {
		t.Fatal("administrator must keep replay authority over a tool that needs approval now")
	}
}

// A connector can require approval for a tool whose own policy does not.
func TestApprovalRequiredNowFollowsTheConnector(t *testing.T) {
	_, store, gw, _, _, _, _ := hostedNamespaceConsole(t)
	if err := store.UpsertConnector(t.Context(), VirtualConnector{
		Slug: "docs", Label: "Docs",
		Tools:    map[string][]string{"team_notion": {"save_page", "get_page"}},
		Approval: map[string][]string{"team_notion": {"save_page"}},
	}); err != nil {
		t.Fatal(err)
	}
	call := CallRecord{Account: "team_notion", Tool: "save_page", Connector: "docs", EndpointKind: endpointKindConnector}
	if !gw.approvalRequiredNow(t.Context(), call) {
		t.Fatal("the connector requires approval for this tool")
	}
	call.Tool = "get_page"
	if gw.approvalRequiredNow(t.Context(), call) {
		t.Fatal("the connector does not require approval for this tool")
	}
	call.Tool, call.Connector, call.EndpointKind = "save_page", "", ""
	if gw.approvalRequiredNow(t.Context(), call) {
		t.Fatal("the rule belongs to the connector, not the main endpoint")
	}
}

func TestApprovalBlockedDecisions(t *testing.T) {
	for decision, want := range map[string]bool{
		"": false, "approved": false, "replay": false, allowanceDecisionAllowed: false, "assist": false,
		ApprovalDenied: true, ApprovalExpired: true, ApprovalCancelled: true,
		"unavailable": true, "connection ownership changed": true, "endpoint access changed": true,
	} {
		if got := approvalBlocked(decision); got != want {
			t.Errorf("approvalBlocked(%q)=%v want %v", decision, got, want)
		}
	}
}

// Self-hosted consoles keep the documented ability to force-replay a call an
// approval stopped (gateway_approvals.go: "a denied/expired call is
// replayable (with force) later").
func TestSelfHostedConsoleCanForceReplayApprovalStoppedCall(t *testing.T) {
	mux, tok, g, fs, saves := newRecorderConsole(t)
	g.SetRecordPayloads(true)
	callMainTool(t, g, "linear__save_issue", map[string]any{"k": "v"})
	orig := callRows(t, fs, "save_issue")[0]
	orig.Decision, orig.Args, orig.ID = ApprovalDenied, `{"k":"v"}`, 0
	fs.LogCall(orig)
	var denied int64
	for _, row := range callRows(t, fs, "save_issue") {
		if row.Decision == ApprovalDenied {
			denied = max(denied, row.ID)
		}
	}
	before := atomic.LoadInt32(saves)
	rec, _ := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/replay", denied), `{"force":true}`)
	if rec.Code != http.StatusOK || atomic.LoadInt32(saves) != before+1 {
		t.Fatalf("self-hosted forced replay of a denied row = %d %s", rec.Code, rec.Body)
	}
}

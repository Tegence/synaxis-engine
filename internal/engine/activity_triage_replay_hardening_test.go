package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestFlaggedTriageRejectsAlreadyTriagedAndConcurrentOverwrite(t *testing.T) {
	mux, tok, g, fs, _ := newRecorderConsole(t)
	fs.LogCall(CallRecord{Account: "linear", Tool: "get_issue", OK: true, Guard: "flagged:injection"})
	id := callRows(t, fs, "get_issue")[0].ID

	rec, got := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", id), `{"action":"block"}`)
	if rec.Code != http.StatusOK || got["triage"] != "blocked" {
		t.Fatalf("first triage = %d %v, want 200 blocked", rec.Code, got)
	}
	rec, got = doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", id), `{"action":"false_positive"}`)
	if rec.Code != http.StatusConflict || got["code"] != "already_triaged" || got["triage"] != "blocked" {
		t.Fatalf("second triage = %d %v, want 409 already_triaged", rec.Code, got)
	}
	if saved := detail(t, fs, id); saved.Triage != "blocked" {
		t.Fatalf("stored triage overwritten: %+v", saved)
	}

	// Concurrent triage race: exactly one caller wins, all others receive 409.
	fs.LogCall(CallRecord{Account: "linear", Tool: "save_issue", OK: true, Guard: "flagged:injection"})
	raceID := callRows(t, fs, "save_issue")[0].ID
	const callers = 8
	var okCount, conflictCount int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		action := "false_positive"
		if i%2 == 0 {
			action = "block"
		}
		go func(act string) {
			defer wg.Done()
			<-start
			resp, _ := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", raceID), fmt.Sprintf(`{"action":%q}`, act))
			switch resp.Code {
			case http.StatusOK:
				atomic.AddInt32(&okCount, 1)
			case http.StatusConflict:
				atomic.AddInt32(&conflictCount, 1)
			default:
				t.Errorf("concurrent triage (%s) = %d %s", act, resp.Code, resp.Body.String())
			}
		}(action)
	}
	close(start)
	wg.Wait()
	if okCount != 1 || conflictCount != callers-1 {
		t.Fatalf("concurrent triage counts ok=%d conflict=%d, want 1 and %d", okCount, conflictCount, callers-1)
	}
	// Ensure the gateway state stays readable and consistent.
	if _, found := g.store.Account("linear"); !found {
		t.Fatal("account linear vanished")
	}
}

func TestFlaggedTriageRejectsReplacedAccountIncarnation(t *testing.T) {
	mux, tok, g, fs, _ := newRecorderConsole(t)
	ctx := context.Background()
	if err := g.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work", Tools: map[string][]string{"linear": {"get_issue"}},
	}); err != nil {
		t.Fatalf("upsert connector: %v", err)
	}
	vc, _ := fs.VirtualConnector(ctx, "work")
	oldAcc, _ := fs.Account("linear")
	fs.LogCall(CallRecord{
		Account:              "linear",
		AccountIncarnationID: oldAcc.IncarnationID,
		AccountOwnerSubject:  oldAcc.OwnerSubject,
		Connector:            "work",
		EndpointKind:         endpointKindConnector,
		EndpointGeneration:   vc.Epoch,
		Tool:                 "get_issue",
		OK:                   true,
		Guard:                "flagged:injection",
	})
	id := callRows(t, fs, "get_issue")[0].ID

	// Recreate the account with the same name and a fresh IncarnationID.
	if err := fs.Delete(ctx, oldAcc.Name, oldAcc.IncarnationID, oldAcc.Revision); err != nil {
		t.Fatalf("delete old account: %v", err)
	}
	if err := fs.Upsert(ctx, Account{Name: "linear", URL: oldAcc.URL, AuthMode: "token", BearerToken: "new-t"}); err != nil {
		t.Fatalf("recreate account: %v", err)
	}

	for _, action := range []string{"block", "require_approval"} {
		rec, got := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", id), fmt.Sprintf(`{"action":%q}`, action))
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s on replaced incarnation = %d %v, want 409", action, rec.Code, got)
		}
	}
	newAcc, _ := fs.Account("linear")
	if toSet(newAcc.DisabledTools)["get_issue"] {
		t.Fatalf("new account incarnation was modified: %+v", newAcc.DisabledTools)
	}
	afterVC, _ := fs.VirtualConnector(ctx, "work")
	if toSet(afterVC.Approval["linear"])["get_issue"] {
		t.Fatalf("connector approval mutated on stale incarnation: %+v", afterVC.Approval)
	}
}

func TestFlaggedTriageRequireApprovalChecksGenerationKindAndRevision(t *testing.T) {
	mux, tok, g, fs, _ := newRecorderConsole(t)
	ctx := context.Background()
	if err := g.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work", Tools: map[string][]string{"linear": {"get_issue"}},
	}); err != nil {
		t.Fatalf("upsert connector: %v", err)
	}
	oldVC, _ := fs.VirtualConnector(ctx, "work")
	acc, _ := fs.Account("linear")

	// Namespace-kind call cannot mutate curated link approval policy.
	fs.LogCall(CallRecord{
		Account: "linear", AccountIncarnationID: acc.IncarnationID,
		Connector: "work", EndpointKind: endpointKindNamespace, EndpointGeneration: oldVC.Epoch,
		Tool: "get_issue", OK: true, Guard: "flagged:injection",
	})
	nsCallID := callRows(t, fs, "get_issue")[0].ID
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", nsCallID), `{"action":"require_approval"}`); rec.Code != http.StatusConflict {
		t.Fatalf("namespace-kind require_approval = %d, want 409", rec.Code)
	}

	// Replace connector with a new epoch generation.
	fs.LogCall(CallRecord{
		Account: "linear", AccountIncarnationID: acc.IncarnationID,
		Connector: "work", EndpointKind: endpointKindConnector, EndpointGeneration: oldVC.Epoch,
		Tool: "get_issue", OK: true, Guard: "flagged:injection",
	})
	staleGenID := callRows(t, fs, "get_issue")[0].ID
	if err := g.DeleteConnector(ctx, "work"); err != nil {
		t.Fatalf("delete connector: %v", err)
	}
	if err := g.UpsertConnector(ctx, VirtualConnector{
		Slug: "work", Label: "Work Replaced", Tools: map[string][]string{"linear": {"get_issue"}},
	}); err != nil {
		t.Fatalf("recreate connector: %v", err)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", staleGenID), `{"action":"require_approval"}`); rec.Code != http.StatusConflict {
		t.Fatalf("replaced-generation require_approval = %d, want 409", rec.Code)
	}
	newVC, _ := fs.VirtualConnector(ctx, "work")
	if toSet(newVC.Approval["linear"])["get_issue"] {
		t.Fatalf("new connector generation mutated: %+v", newVC.Approval)
	}

	// Stale revision on RequireConnectorToolApproval must fail BEFORE revoking active allowances.
	if _, err := fs.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID: "alw_keep", Connector: "work", EndpointKind: endpointKindConnector, EndpointGeneration: newVC.Epoch,
		Account: "linear", AccountIncarnationID: acc.IncarnationID, Tool: "get_issue", GrantedAt: time.Now(),
	}); err != nil {
		t.Fatalf("grant allowance: %v", err)
	}
	stalePre := ConnectorPrecondition{Generation: newVC.Epoch, Revision: connectorRevision(newVC) + 99}
	if _, err := g.RequireConnectorToolApproval(ctx, "work", "linear", "get_issue", stalePre); !errors.Is(err, ErrConnectorRevision) {
		t.Fatalf("stale RequireConnectorToolApproval err = %v, want ErrConnectorRevision", err)
	}
	active, _ := fs.ApprovalAllowances(ctx)
	if len(active) != 1 || active[0].ID != "alw_keep" {
		t.Fatalf("active allowance revoked on stale revision: %+v", active)
	}
}

func TestReplayBlocksMutatingToolOnReadOnlyAccountOrPreset(t *testing.T) {
	t.Run("read-only account", func(t *testing.T) {
		g, fs, saves := newRecorderGateway(t)
		g.SetRecordPayloads(true)
		callMainTool(t, g, "linear__save_issue", map[string]any{"k": "v"})
		origID := callRows(t, fs, "save_issue")[0].ID

		acc, _ := fs.Account("linear")
		acc.ReadOnly = true
		if err := fs.Upsert(context.Background(), acc); err != nil {
			t.Fatalf("set read-only: %v", err)
		}
		if _, err := g.Replay(context.Background(), origID, true); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Fatalf("replay on read-only account = %v, want read-only refusal", err)
		}
		if atomic.LoadInt32(saves) != 1 {
			t.Fatalf("mutating replay dispatched on read-only account, saves=%d", atomic.LoadInt32(saves))
		}
	})

	t.Run("read-only governance preset", func(t *testing.T) {
		g, fs, saves := newRecorderGateway(t)
		g.SetRecordPayloads(true)
		callMainTool(t, g, "linear__save_issue", map[string]any{"k": "v"})
		origID := callRows(t, fs, "save_issue")[0].ID

		acc, _ := fs.Account("linear")
		acc.ToolOverrides = map[string]ToolOverride{"save_issue": {GovernancePreset: GovernancePresetReadOnly}}
		if err := fs.Upsert(context.Background(), acc); err != nil {
			t.Fatalf("set override: %v", err)
		}
		if _, err := g.Replay(context.Background(), origID, true); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Fatalf("replay on read-only preset = %v, want read-only refusal", err)
		}
		if atomic.LoadInt32(saves) != 1 {
			t.Fatalf("mutating replay dispatched on read-only preset, saves=%d", atomic.LoadInt32(saves))
		}
	})
}

func TestTriageAndReplaySetPrivateFlagForPersonalAccounts(t *testing.T) {
	mux, store, _, key, now, _, _ := hostedNamespaceConsole(t)
	privateSource, _ := store.Account("private_notion")
	privateSource.ConnectionScope = ConnectionScopePersonal
	privateSource.OwnerSubject = "usr_alice"
	if err := store.Upsert(context.Background(), privateSource); err != nil {
		t.Fatalf("mark private_notion personal: %v", err)
	}
	privateSource, _ = store.Account("private_notion")
	sharedSource, _ := store.Account("team_notion")

	store.LogCall(CallRecord{
		Account: privateSource.Name, AccountIncarnationID: privateSource.IncarnationID, AccountOwnerSubject: privateSource.OwnerSubject,
		CallerSubject: privateSource.OwnerSubject, Tool: "secret_read", Guard: "flagged:injection",
	})
	privateTriageID := callRows(t, store, "secret_read")[0].ID

	store.LogCall(CallRecord{
		Account: sharedSource.Name, AccountIncarnationID: sharedSource.IncarnationID, AccountOwnerSubject: sharedSource.OwnerSubject,
		CallerSubject: "usr_admin", Tool: "shared_read", Guard: "flagged:injection",
	})
	sharedTriageID := callRows(t, store, "shared_read")[0].ID

	post := func(actor, role, path, body string) *httptest.ResponseRecorder {
		claims := actorClaimsForTest(now, http.MethodPost, path, []byte(body))
		claims.UserID, claims.Role = actor, role
		r := actorRequest(http.MethodPost, path, []byte(body), signActorAssertionForTest(t, key, claims))
		r.Header.Set("Authorization", "Bearer machine-token")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	privResp := post("usr_alice", "operator", fmt.Sprintf("/api/logs/%d/triage", privateTriageID), `{"action":"false_positive"}`)
	if privResp.Code != http.StatusOK {
		t.Fatalf("private triage = %d %s", privResp.Code, privResp.Body.String())
	}
	var privMap map[string]any
	_ = json.Unmarshal(privResp.Body.Bytes(), &privMap)
	if privMap["private"] != true {
		t.Fatalf("private triage missing private=true: %v", privMap)
	}

	sharedResp := post("usr_admin", "admin", fmt.Sprintf("/api/logs/%d/triage", sharedTriageID), `{"action":"false_positive"}`)
	if sharedResp.Code != http.StatusOK {
		t.Fatalf("shared triage = %d %s", sharedResp.Code, sharedResp.Body.String())
	}
	var sharedMap map[string]any
	_ = json.Unmarshal(sharedResp.Body.Bytes(), &sharedMap)
	if private, present := sharedMap["private"]; !present || private != false {
		t.Fatalf("shared triage must say private=false: %v", sharedMap)
	}

	// Verify callRecordIsPrivate helper reflects personal account state for replay responses too.
	c := &ConsoleAPI{store: store}
	if private := c.callRecordIsPrivate(CallRecord{Account: privateSource.Name}); private == nil || !*private {
		t.Fatal("expected personal account call to be marked private")
	}
	if private := c.callRecordIsPrivate(CallRecord{Account: sharedSource.Name}); private == nil || *private {
		t.Fatal("expected shared account call not to be marked private")
	}
	// Nothing says whose a deleted connection's old row was, so nothing is claimed.
	if private := c.callRecordIsPrivate(CallRecord{Account: "gone"}); private != nil {
		t.Fatalf("a deleted connection's row claims private=%t", *private)
	}
	if private := c.callRecordIsPrivate(CallRecord{Account: "gone", AccountIncarnationID: "accti_shared"}); private == nil || *private {
		t.Fatal("a deleted shared connection's bound row must stay shared")
	}
}

// The block is saved before the tools are listed again, so a provider that is
// offline must not turn a decision that holds into an error.
func TestFlaggedTriageBlockSavedWhileTheProviderIsOffline(t *testing.T) {
	mux, tok, g, fs, _ := newRecorderConsole(t)
	fs.LogCall(CallRecord{Account: "linear", Tool: "get_issue", OK: true, Guard: "flagged:injection"})
	id := callRows(t, fs, "get_issue")[0].ID
	live := g.mcp.ListTools()["linear__get_issue"].Handler
	g.listTools = func(context.Context, Account) ([]mcp.Tool, error) {
		return nil, errors.New("dial tcp: secret-upstream-detail")
	}

	rec, got := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", id), `{"action":"block"}`)
	notLive, _ := got["notLive"].(map[string]any)
	if rec.Code != http.StatusOK || got["triage"] != "blocked" || got["private"] != false || notLive["error"] == "" || notLive["code"] == nil {
		t.Fatalf("block while offline = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "secret-upstream-detail") {
		t.Fatalf("the answer carries the provider's error: %s", rec.Body)
	}
	if account, _ := fs.Account("linear"); !toSet(account.DisabledTools)["get_issue"] || detail(t, fs, id).Triage != "blocked" {
		t.Fatalf("block was not saved whole: %+v", account.DisabledTools)
	}
	// The registration left behind refuses calls until the tools are listed.
	if result, err := live(t.Context(), mcp.CallToolRequest{}); err != nil || !result.IsError {
		t.Fatalf("blocked tool still dispatched: %+v err=%v", result, err)
	}
}

// Two Engines share one store. While this one blocks the tool, the other
// records its own decision for the same call.
func TestFlaggedTriageKeepsAPolicyAnotherEngineRacedWith(t *testing.T) {
	for _, test := range []struct {
		other, stored string
		status        int
	}{
		{"false_positive", "blocked", http.StatusOK},
		{"approval_required", "blocked", http.StatusOK},
		{"blocked", "blocked", http.StatusConflict}, // that Engine's answer is the one to log
	} {
		t.Run(test.other, func(t *testing.T) {
			mux, tok, g, fs, _ := newRecorderConsole(t)
			fs.LogCall(CallRecord{Account: "linear", Tool: "get_issue", OK: true, Guard: "flagged:injection"})
			id := callRows(t, fs, "get_issue")[0].ID
			g.listTools = func(ctx context.Context, _ Account) ([]mcp.Tool, error) {
				if err := fs.SetCallTriageIfUntriaged(ctx, id, test.other); err != nil {
					t.Error(err)
				}
				return []mcp.Tool{mcp.NewTool("linear__save_issue")}, nil
			}
			rec, got := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", id), `{"action":"block"}`)
			if rec.Code != test.status || (test.status == http.StatusOK && got["triage"] != "blocked") {
				t.Fatalf("block = %d %s", rec.Code, rec.Body)
			}
			if saved := detail(t, fs, id).Triage; saved != test.stored {
				t.Fatalf("stored triage = %q, want %q", saved, test.stored)
			}
		})
	}
}

func TestOperatorReplayPreservesCallerSubjectAndCompactCallRecordPrefix(t *testing.T) {
	g, fs, _ := newRecorderGateway(t)
	verifier, key, now := newActorVerifier(t)
	api := NewConsoleAPI(
		fs,
		g,
		nil,
		"local-password",
		"local-secret",
		"https://engine.example",
		"https://app.example",
		"",
		WithAdminToken("machine-token"),
		WithLocalAdminAuth(false),
		WithPlatformActorVerifier(verifier),
	)
	mux := http.NewServeMux()
	api.Routes(mux)

	acc, found := fs.Account("linear")
	if !found {
		t.Fatal("missing linear account")
	}
	orig, err := fs.RecordCall(t.Context(), CallRecord{
		Account:              "linear",
		AccountIncarnationID: acc.IncarnationID,
		AccountOwnerSubject:  acc.OwnerSubject,
		CallerSubject:        "usr_operator",
		Tool:                 "get_issue",
		OK:                   true,
		Args:                 `{"id":"PLAT-1"}`,
		Result:               `{"ok":true}`,
	})
	if err != nil {
		t.Fatal(err)
	}

	signed := func(method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		claims := actorClaimsForTest(now, method, path, body)
		claims.UserID, claims.Role, claims.WorkSubjects = "usr_operator", "operator", "usr_operator"
		r := actorRequest(method, path, body, signActorAssertionForTest(t, key, claims))
		r.Header.Set("Authorization", "Bearer machine-token")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	replayPath := fmt.Sprintf("/api/logs/%d/replay", orig.ID)
	rec := signed(http.MethodPost, replayPath, []byte(`{"force":false}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("operator replay = %d %s", rec.Code, rec.Body.String())
	}
	var replayed CallRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &replayed); err != nil {
		t.Fatal(err)
	}
	if replayed.ID < 1 || replayed.Decision != "replay" {
		t.Fatalf("unexpected replay record: %+v", replayed)
	}
	stored, found, err := fs.CallDetail(t.Context(), replayed.ID)
	if err != nil || !found || stored.CallerSubject != "usr_operator" {
		t.Fatalf("stored replay caller subject = %q (found=%v err=%v), want usr_operator", stored.CallerSubject, found, err)
	}

	// Operator can see the replay in /api/logs, /api/activity/calls, /api/activity/summary, and /api/logs/{id}.
	logsRec := signed(http.MethodGet, "/api/logs", nil)
	if logsRec.Code != http.StatusOK || !strings.Contains(logsRec.Body.String(), fmt.Sprintf(`"id":%d`, replayed.ID)) {
		t.Fatalf("operator /api/logs missing replay %d: %d %s", replayed.ID, logsRec.Code, logsRec.Body.String())
	}
	searchRec := signed(http.MethodGet, "/api/activity/calls", nil)
	if searchRec.Code != http.StatusOK || !strings.Contains(searchRec.Body.String(), fmt.Sprintf(`"id":%d`, replayed.ID)) {
		t.Fatalf("operator /api/activity/calls missing replay %d: %d %s", replayed.ID, searchRec.Code, searchRec.Body.String())
	}
	summaryRec := signed(http.MethodGet, "/api/activity/summary", nil)
	if summaryRec.Code != http.StatusOK || !strings.Contains(summaryRec.Body.String(), `"calls":2`) {
		t.Fatalf("operator /api/activity/summary = %d %s, want calls:2", summaryRec.Code, summaryRec.Body.String())
	}
	detailRec := signed(http.MethodGet, fmt.Sprintf("/api/logs/%d", replayed.ID), nil)
	if detailRec.Code != http.StatusOK {
		t.Fatalf("operator GET replay detail = %d %s, want 200", detailRec.Code, detailRec.Body.String())
	}

	// Compact metadata serializes before 32 KiB args/result so bounded audit capture retains private/triage.
	priv := false
	large := CallRecord{
		ID:      99,
		TS:      now,
		Account: "linear",
		Tool:    "get_issue",
		OK:      true,
		Triage:  "blocked",
		Private: &priv,
		Args:    strings.Repeat("a", maxPayloadBytes),
		Result:  strings.Repeat("b", maxPayloadBytes),
	}
	raw, err := json.Marshal(large)
	if err != nil {
		t.Fatal(err)
	}
	prefix := string(raw)
	if len(prefix) > 1024 {
		prefix = prefix[:1024]
	}
	for _, want := range []string{`"account":"linear"`, `"tool":"get_issue"`, `"ok":true`, `"triage":"blocked"`, `"private":false`} {
		if !strings.Contains(prefix, want) {
			t.Fatalf("compact prefix missing %s: %s", want, prefix)
		}
	}
}

func TestActivityLogEndpointsRejectSubstringGuardAndNonPositiveIDs(t *testing.T) {
	mux, tok, _, fs, _ := newRecorderConsole(t)
	fs.LogCall(CallRecord{Account: "linear", Tool: "get_issue", OK: true, Guard: "not_flagged:injection_test"})
	id := callRows(t, fs, "get_issue")[0].ID

	rec, _ := doJSON(t, mux, tok, http.MethodPost, fmt.Sprintf("/api/logs/%d/triage", id), `{"action":"false_positive"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("substring guard triage = %d %s, want 400", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/logs/0", ""},
		{http.MethodGet, "/api/logs/-1", ""},
		{http.MethodPost, "/api/logs/0/replay", `{}`},
		{http.MethodPost, "/api/logs/-1/replay", `{}`},
		{http.MethodPost, "/api/logs/0/triage", `{"action":"false_positive"}`},
		{http.MethodPost, "/api/logs/-1/triage", `{"action":"false_positive"}`},
	} {
		resp, _ := doJSON(t, mux, tok, tc.method, tc.path, tc.body)
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("%s %s = %d %s, want 400", tc.method, tc.path, resp.Code, resp.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/logs", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(logsBeforeTSHeader, time.Now().UTC().Format(time.RFC3339))
	req.Header.Set(logsBeforeIDHeader, "0")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("GET /api/logs before_id=0 = %d %s, want 400", w.Code, w.Body.String())
	}
}

package engine

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
)

// doHTML issues a request against mux with no bearer token — the one-time
// decide link is deliberately unauthenticated (see console_decide.go) — and
// returns the raw response.
func doHTML(t *testing.T, mux *http.ServeMux, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestOneTimeDecideGetRendersPendingForm(t *testing.T) {
	mux, _, g := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})
	seedPending(t, g, "dec1", "eng", "linear", "save_issue")

	rec := doHTML(t, mux, http.MethodGet, "/a/dec1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /a/dec1 = %d, body %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "save_issue") || !strings.Contains(body, "linear") {
		t.Fatalf("decide page missing tool/account context: %s", body)
	}
	if !strings.Contains(body, `action="/a/dec1/approve"`) || !strings.Contains(body, `action="/a/dec1/deny"`) {
		t.Fatalf("decide page missing approve/deny forms: %s", body)
	}

	// The "prk_"-prefixed id (what decide_url actually carries) resolves to
	// the exact same row.
	rec = doHTML(t, mux, http.MethodGet, "/a/prk_dec1", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "save_issue") {
		t.Fatalf("GET /a/prk_dec1 = %d, body %s", rec.Code, rec.Body)
	}
}

func TestOneTimeDecideApproveCommitsAndConfirms(t *testing.T) {
	mux, tok, g := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})
	seedPending(t, g, "dec2", "eng", "linear", "save_issue")

	rec := doHTML(t, mux, http.MethodPost, "/a/dec2/approve", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST approve = %d, body %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "Already approved") {
		t.Fatalf("approve confirmation missing: %s", rec.Body)
	}

	// The authenticated console sees the exact same durable decision.
	rec2, _ := doJSON(t, mux, tok, http.MethodGet, "/api/approvals", "")
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"status":"approved"`) {
		t.Fatalf("GET /api/approvals after one-time approve = %d, body %s", rec2.Code, rec2.Body)
	}

	// A second click is idempotent — still 200, still "already approved",
	// and does not flip to denied.
	rec = doHTML(t, mux, http.MethodPost, "/a/dec2/approve", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Already approved") {
		t.Fatalf("idempotent re-approve = %d, body %s", rec.Code, rec.Body)
	}

	// A contradictory decision after the fact is reported, not silently
	// applied — the row stays approved.
	rec = doHTML(t, mux, http.MethodPost, "/a/dec2/deny", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Already approved") {
		t.Fatalf("deny-after-approve = %d, body %s, want it to report the existing approval", rec.Code, rec.Body)
	}
}

func TestOneTimeDecideDeny(t *testing.T) {
	mux, _, g := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})
	seedPending(t, g, "dec3", "eng", "linear", "save_issue")

	rec := doHTML(t, mux, http.MethodPost, "/a/dec3/deny", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Already denied") {
		t.Fatalf("POST deny = %d, body %s", rec.Code, rec.Body)
	}
}

func TestOneTimeDecideUnknownID(t *testing.T) {
	mux, _, _ := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})

	rec := doHTML(t, mux, http.MethodGet, "/a/ghost", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET unknown id = %d, want 404", rec.Code)
	}
	rec = doHTML(t, mux, http.MethodPost, "/a/ghost/approve", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST unknown id = %d, want 404", rec.Code)
	}
}

func TestOneTimeDecideWrongMethod(t *testing.T) {
	mux, _, g := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})
	seedPending(t, g, "dec4", "eng", "linear", "save_issue")

	if rec := doHTML(t, mux, http.MethodPost, "/a/dec4", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /a/{id} = %d, want 405", rec.Code)
	}
	if rec := doHTML(t, mux, http.MethodGet, "/a/dec4/approve", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /a/{id}/approve = %d, want 405", rec.Code)
	}
}

// TestOneTimeDecide501WithoutApprovalLog mirrors
// TestApprovalAPI501WithoutApprovalLog for the unauthenticated decide
// actions: a store without the ApprovalLog facet must fail closed, not
// silently 404 (which would be indistinguishable from "no such link").
func TestOneTimeDecide501WithoutApprovalLog(t *testing.T) {
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("file store: %v", err)
	}
	g := NewGateway(accountsOnly{fs}, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	api := NewConsoleAPI(accountsOnly{fs}, g, nil, "pw", "test-secret", "https://engine.example", "http://localhost:3000", "")
	mux := http.NewServeMux()
	api.Routes(mux)

	rec := doHTML(t, mux, http.MethodPost, "/a/x/approve", "")
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("POST /a/x/approve without ApprovalLog = %d, want 501", rec.Code)
	}
}

func TestOneTimeDecideIntentParamNeverMutates(t *testing.T) {
	mux, tok, g := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})
	seedPending(t, g, "intent1", "eng", "linear", "save_issue")

	rec := doHTML(t, mux, http.MethodGet, "/a/prk_intent1?intent=approve", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Confirm approval") {
		t.Fatalf("GET ?intent=approve = %d, body %s", rec.Code, rec.Body)
	}
	rec = doHTML(t, mux, http.MethodGet, "/a/prk_intent1?intent=deny", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Confirm denial") {
		t.Fatalf("GET ?intent=deny = %d, body %s", rec.Code, rec.Body)
	}
	// GET with intent must leave the call pending so email prefetchers cannot decide it.
	rec2, _ := doJSON(t, mux, tok, http.MethodGet, "/api/approvals", "")
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"status":"pending"`) {
		t.Fatalf("GET ?intent mutated pending state: %d %s", rec2.Code, rec2.Body)
	}
}

func TestOneTimeDecideRejectsPersonalAccountApprovals(t *testing.T) {
	mux, _, g := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})
	account, ok := g.store.Account("linear")
	if !ok {
		t.Fatal("missing linear account")
	}
	account.ConnectionScope = ConnectionScopePersonal
	account.OwnerSubject = "usr_owner"
	if err := g.store.Upsert(t.Context(), account); err != nil {
		t.Fatalf("upsert personal account: %v", err)
	}
	seedPending(t, g, "pers1", "eng", "linear", "save_issue")

	if rec := doHTML(t, mux, http.MethodGet, "/a/prk_pers1", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /a/prk_pers1 for personal account = %d, want 404", rec.Code)
	}
	if rec := doHTML(t, mux, http.MethodPost, "/a/prk_pers1/approve", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("POST /a/prk_pers1/approve for personal account = %d, want 404", rec.Code)
	}
	p, found, err := g.ApprovalByID(t.Context(), "pers1")
	if err != nil || !found || p.Status != ApprovalPending {
		t.Fatalf("personal approval mutated via one-time link: found=%v err=%v status=%q", found, err, p.Status)
	}
}

func TestOneTimeDecideSecurityHeadersAndCSRFGuard(t *testing.T) {
	mux, _, g := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})
	expires := time.Now().UTC().Add(3 * time.Minute)
	if err := g.store.(ApprovalLog).LogPending(t.Context(), PendingCall{
		ID: "sec1", TS: time.Now().UTC(), ExpiresAt: &expires, Connector: "eng", Account: "linear", Tool: "save_issue", Status: ApprovalPending, Kind: "write",
	}); err != nil {
		t.Fatal(err)
	}

	rec := doHTML(t, mux, http.MethodGet, "/a/prk_sec1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body)
	}
	for header, want := range map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("%s = %q, want %q", header, got, want)
		}
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<details><summary>How one-time approval links work</summary>") || !strings.Contains(body, "UTC") {
		t.Fatalf("decide page missing disclosure or UTC expiry: %s", body)
	}

	// Cross-site POST must be refused without mutating state.
	req := httptest.NewRequest(http.MethodPost, "/a/sec1/approve", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	crossRec := httptest.NewRecorder()
	mux.ServeHTTP(crossRec, req)
	if crossRec.Code != http.StatusForbidden || !strings.Contains(crossRec.Body.String(), "Cross-site request blocked") {
		t.Fatalf("cross-site POST = %d %s", crossRec.Code, crossRec.Body)
	}
	p, found, err := g.ApprovalByID(t.Context(), "sec1")
	if err != nil || !found || p.Status != ApprovalPending {
		t.Fatalf("cross-site POST mutated approval: found=%v err=%v status=%q", found, err, p.Status)
	}

	// Same-origin POST succeeds.
	sameReq := httptest.NewRequest(http.MethodPost, "/a/sec1/approve", nil)
	sameReq.Header.Set("Sec-Fetch-Site", "same-origin")
	sameRec := httptest.NewRecorder()
	mux.ServeHTTP(sameRec, sameReq)
	if sameRec.Code != http.StatusOK || !strings.Contains(sameRec.Body.String(), "Already approved") {
		t.Fatalf("same-origin POST = %d %s", sameRec.Code, sameRec.Body)
	}
}

func TestOneTimeDecideRefusesApprovalOfHeldTool(t *testing.T) {
	mux, _, g := newConnectorConsole(t, map[string][]string{"linear": {"save_issue"}})
	account, _ := g.store.Account("linear")
	reviews, ok := g.store.(ToolReviewStore)
	if !ok {
		t.Fatal("store lacks ToolReviewStore")
	}
	now := time.Now().UTC()
	if _, err := reviews.ObserveTools(t.Context(), account.Name, account.IncarnationID, map[string]ToolDefinition{
		"save_issue": {Description: "old", Digests: ToolDefinitionDigests{Description: "old"}},
	}, now); err != nil {
		t.Fatal(err)
	}
	hold := true
	if _, err := reviews.DecideToolReview(t.Context(), account.Name, account.IncarnationID, ToolReviewDecision{Hold: &hold, At: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := reviews.ObserveTools(t.Context(), account.Name, account.IncarnationID, map[string]ToolDefinition{
		"save_issue": {Description: "new", Digests: ToolDefinitionDigests{Description: "new"}},
	}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	seedPending(t, g, "held1", "eng", "linear", "save_issue")

	// GET renders deny-only review warning.
	getRec := doHTML(t, mux, http.MethodGet, "/a/prk_held1", "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET held = %d %s", getRec.Code, getRec.Body)
	}
	body := getRec.Body.String()
	if !strings.Contains(body, "Tool changed — review required") || strings.Contains(body, `action="/a/held1/approve"`) || !strings.Contains(body, `action="/a/held1/deny"`) {
		t.Fatalf("GET held page = %s", body)
	}

	// POST approve refuses with 409 and cancels the parked call.
	appRec := doHTML(t, mux, http.MethodPost, "/a/held1/approve", "")
	if appRec.Code != http.StatusConflict || !strings.Contains(appRec.Body.String(), "Tool changed — review required") {
		t.Fatalf("POST approve held = %d %s", appRec.Code, appRec.Body)
	}
	p, found, err := g.ApprovalByID(t.Context(), "held1")
	if err != nil || !found || p.Status != ApprovalCancelled {
		t.Fatalf("held approval after approve attempt = %+v found=%v err=%v", p, found, err)
	}

	// POST deny is still allowed on a held tool.
	seedPending(t, g, "held2", "eng", "linear", "save_issue")
	denyRec := doHTML(t, mux, http.MethodPost, "/a/held2/deny", "")
	if denyRec.Code != http.StatusOK || !strings.Contains(denyRec.Body.String(), "Already denied") {
		t.Fatalf("POST deny held = %d %s", denyRec.Code, denyRec.Body)
	}
}

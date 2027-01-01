package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func TestGatewayRejectsCallerDelegatedSharedEndpoints(t *testing.T) {
	ctx := context.Background()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("file store: %v", err)
	}
	if err := store.Create(ctx, Account{Name: "plain", URL: "https://plain.example/mcp", AuthMode: "token", BearerToken: "t"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, Account{
		Name: "delegated", URL: "https://praxis.example/api/v1/mcp", AuthMode: "token", BearerToken: "t", CallerDelegated: true,
		ClientID: "client_test", ClientSecret: "secret_0123456789abcdef0123456789abcdef",
		TokenEndpoint: "https://praxis.example/api/v1/mcp/token", Resource: "https://praxis.example/api/v1/mcp",
	}); err != nil {
		t.Fatal(err)
	}
	gw := NewGateway(store, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))

	if _, err := gw.CreateConnector(ctx, VirtualConnector{Slug: "bad-c", Label: "Bad", Epoch: "e1", Tools: map[string][]string{"delegated": {"read"}}}); !errors.Is(err, ErrCallerDelegatedAccountExposure) {
		t.Fatalf("CreateConnector(tools) = %v, want ErrCallerDelegatedAccountExposure", err)
	}
	if _, err := gw.CreateConnector(ctx, VirtualConnector{Slug: "bad-c2", Label: "Bad", Epoch: "e1", Approval: map[string][]string{"delegated": {"read"}}}); !errors.Is(err, ErrCallerDelegatedAccountExposure) {
		t.Fatalf("CreateConnector(approval) = %v, want ErrCallerDelegatedAccountExposure", err)
	}
	if err := gw.UpsertConnector(ctx, VirtualConnector{Slug: "bad-c3", Label: "Bad", Epoch: "e1", Tools: map[string][]string{"delegated": {"read"}}}); !errors.Is(err, ErrCallerDelegatedAccountExposure) {
		t.Fatalf("UpsertConnector = %v, want ErrCallerDelegatedAccountExposure", err)
	}
	created, err := gw.CreateConnector(ctx, VirtualConnector{Slug: "good-c", Label: "Good", Epoch: "e1", Tools: map[string][]string{"plain": {"read"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.UpdateConnector(ctx, VirtualConnector{
		Slug:  created.Slug,
		Label: "Good",
		Tools: map[string][]string{"plain": {"read"}, "delegated": {"read"}},
	}, &ConnectorPrecondition{Generation: created.Epoch, Revision: created.Revision}); !errors.Is(err, ErrCallerDelegatedAccountExposure) {
		t.Fatalf("UpdateConnector = %v, want ErrCallerDelegatedAccountExposure", err)
	}

	if _, err := gw.CreateNamespace(ctx, Namespace{Slug: "bad-ns", Label: "Bad", Epoch: "e1", Accounts: []string{"delegated"}}); !errors.Is(err, ErrCallerDelegatedAccountExposure) {
		t.Fatalf("CreateNamespace = %v, want ErrCallerDelegatedAccountExposure", err)
	}
	ns, err := gw.CreateNamespace(ctx, Namespace{Slug: "good-ns", Label: "Good", Epoch: "e1", Accounts: []string{"plain"}})
	if err != nil {
		t.Fatal(err)
	}
	pre := NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision}
	if _, err := gw.UpdateNamespace(ctx, Namespace{Slug: ns.Slug, Label: "Good", Accounts: []string{"plain", "delegated"}}, pre); !errors.Is(err, ErrCallerDelegatedAccountExposure) {
		t.Fatalf("UpdateNamespace = %v, want ErrCallerDelegatedAccountExposure", err)
	}
	if _, err := gw.AddNamespaceAccount(ctx, ns.Slug, "delegated", pre); !errors.Is(err, ErrCallerDelegatedAccountExposure) {
		t.Fatalf("AddNamespaceAccount = %v, want ErrCallerDelegatedAccountExposure", err)
	}
}

func TestNamespaceConsoleErrorStatusAndCodeMapping(t *testing.T) {
	ctx := context.Background()
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []Account{
		{Name: "plain", URL: "https://plain.example/mcp", AuthMode: "token", BearerToken: "t"},
		{Name: "mine", URL: "https://mine.example/mcp", AuthMode: "token", BearerToken: "t", ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_a"},
		{
			Name: "delegated", URL: "https://praxis.example/api/v1/mcp", AuthMode: "token", BearerToken: "t", CallerDelegated: true,
			ClientID: "client_test", ClientSecret: "secret_0123456789abcdef0123456789abcdef",
			TokenEndpoint: "https://praxis.example/api/v1/mcp/token", Resource: "https://praxis.example/api/v1/mcp",
		},
	} {
		if err := fs.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	gw := NewGateway(fs, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	api := NewConsoleAPI(fs, gw, nil, "pw", "test-secret", "https://engine.example", "http://localhost:3000", "")
	mux := http.NewServeMux()
	api.Routes(mux)
	tok := api.signToken()

	// Personal and caller-delegated exposure on POST /api/endpoints must return 409 (not 502) and NO endpoint_changed code.
	for _, tc := range []struct {
		name string
		acct string
	}{
		{"personal", "mine"},
		{"caller_delegated", "delegated"},
	} {
		rec, got := doJSON(t, mux, tok, http.MethodPost, "/api/endpoints", `{"label":"Team","slug":"team-`+tc.name+`","members":["`+tc.acct+`"]}`)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s POST /api/endpoints = %d (%s), want 409", tc.name, rec.Code, rec.Body.String())
		}
		if got["code"] == "endpoint_changed" {
			t.Fatalf("%s exposure wrongly carried code=endpoint_changed: %v", tc.name, got)
		}
	}

	// Create valid bundle, then verify PUT/add-account return 409 without endpoint_changed for exposure
	// and 409 WITH code=endpoint_changed for missing/stale preconditions.
	rec, created := doJSON(t, mux, tok, http.MethodPost, "/api/endpoints", `{"label":"Team","slug":"team_ok","members":["plain"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create valid bundle = %d (%s)", rec.Code, rec.Body.String())
	}
	gen := created["generation"].(string)
	rev := int(created["revision"].(float64))

	rec, got := doJSON(t, mux, tok, http.MethodPut, "/api/endpoints/team_ok/accounts/delegated", `{"generation":"`+gen+`","revision":1}`)
	if rec.Code != http.StatusConflict || got["code"] == "endpoint_changed" {
		t.Fatalf("add delegated account = %d %v, want 409 without endpoint_changed", rec.Code, got)
	}
	rec, got = doJSON(t, mux, tok, http.MethodPut, "/api/endpoints/team_ok", `{"label":"Team","members":["plain","mine"],"generation":"`+gen+`","revision":1}`)
	if rec.Code != http.StatusConflict || got["code"] == "endpoint_changed" {
		t.Fatalf("update with personal account = %d %v, want 409 without endpoint_changed", rec.Code, got)
	}
	rec, got = doJSON(t, mux, tok, http.MethodPut, "/api/endpoints/team_ok", `{"label":"Team v2"}`)
	if rec.Code != http.StatusConflict || got["code"] != "endpoint_changed" {
		t.Fatalf("missing precondition = %d %v, want 409 code=endpoint_changed", rec.Code, got)
	}
	rec, got = doJSON(t, mux, tok, http.MethodPut, "/api/endpoints/team_ok", `{"label":"Team v2","generation":"`+gen+`","revision":99}`)
	if rec.Code != http.StatusConflict || got["code"] != "endpoint_changed" || rev != 1 {
		t.Fatalf("stale precondition = %d %v, want 409 code=endpoint_changed", rec.Code, got)
	}
}

func TestEndpointValidationAndCanonicalization(t *testing.T) {
	mux, tok, _ := newConnectorConsole(t, map[string][]string{"linear": {"get_issue", "save_issue"}})

	longLabel := strings.Repeat("a", maxEndpointLabelRunes+1)
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"`+longLabel+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("long connector label = %d, want 400", rec.Code)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"Bad\u202eName"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bidi connector label = %d, want 400", rec.Code)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"Bad","slug":"`+strings.Repeat("a", maxEndpointSlugBytes+1)+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("long explicit slug = %d, want 400", rec.Code)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"Bad","tools":{"linear":["  "]}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("blank tool name = %d, want 400", rec.Code)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"Bad","tools":{"linear":["ok\u0000name"]}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("control char tool name = %d, want 400", rec.Code)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"Bad","approval":{"ghost":["t"]}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown approval account = %d, want 400", rec.Code)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/endpoints", `{"label":"`+longLabel+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("long bundle label = %d, want 400", rec.Code)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/endpoints", `{"label":"Bad\nName"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("multiline bundle label = %d, want 400", rec.Code)
	}
	if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/endpoints", `{"label":"Bad","slug":"`+strings.Repeat("b", maxEndpointSlugBytes+1)+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("long explicit bundle slug = %d, want 400", rec.Code)
	}

	// Long valid label derives a slug clamped to <= 64 chars with no trailing underscore.
	derivedLabel := strings.Repeat("word ", 20) + "end"
	rec, got := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"`+derivedLabel+`","tools":{"linear":["get_issue","get_issue"," save_issue "]}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("derived connector create = %d (%s)", rec.Code, rec.Body.String())
	}
	slug := got["slug"].(string)
	if len(slug) == 0 || len(slug) > maxEndpointSlugBytes || strings.HasSuffix(slug, "_") {
		t.Fatalf("derived slug = %q (len=%d), want 1..%d without trailing _", slug, len(slug), maxEndpointSlugBytes)
	}
	toolsRaw, _ := json.Marshal(got["tools"])
	if string(toolsRaw) != `{"linear":["get_issue","save_issue"]}` {
		t.Fatalf("canonicalized tools = %s, want deduplicated/trimmed slice", toolsRaw)
	}

	// Duplicate redact patterns are deduplicated while preserving order.
	rec, got = doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"Dedup","redact":["foo","bar","foo"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("dedup redact create = %d (%s)", rec.Code, rec.Body.String())
	}
	redactRaw, _ := json.Marshal(got["redact"])
	if string(redactRaw) != `["foo","bar"]` {
		t.Fatalf("canonicalized redact = %s, want [\"foo\",\"bar\"]", redactRaw)
	}
}

func seedActiveEndpointRetry(t *testing.T, gw *Gateway, store *FileStore, slug, kind, gen, accountName, tool string, now time.Time) string {
	t.Helper()
	ctx := context.Background()
	account, ok := store.Account(accountName)
	if !ok {
		t.Fatalf("missing account %s", accountName)
	}
	id := "retry-" + newApprovalID()
	exp := now.Add(-30 * time.Minute)
	p := PendingCall{
		ID:                    id,
		TS:                    now.Add(-time.Hour),
		ExpiresAt:             &exp,
		Connector:             slug,
		EndpointKind:          kind,
		EndpointGeneration:    gen,
		Account:               account.Name,
		AccountIncarnationID:  account.IncarnationID,
		AccountRevision:       account.Revision,
		ConnectionNamespaceID: account.ConnectionNamespaceID,
		CallerSubject:         "usr_caller",
		Tool:                  tool,
		Args:                  map[string]any{"id": "1"},
		Status:                ApprovalPending,
	}
	if err := store.LogPending(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExpirePending(ctx, id, exp); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ApproveRetry(ctx, id, "platform:usr_admin", now.Add(-10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, found, err := store.ApprovalCall(ctx, id)
	if err != nil || !found || !got.Retry.active(now) {
		t.Fatalf("seed retry %s not active: found=%v err=%v retry=%+v", id, found, err, got.Retry)
	}
	_ = gw
	return id
}

func assertRetryInactive(t *testing.T, store *FileStore, id string, now time.Time) {
	t.Helper()
	got, found, err := store.ApprovalCall(context.Background(), id)
	if err != nil || !found {
		t.Fatalf("ApprovalCall(%s): found=%v err=%v", id, found, err)
	}
	if got.Retry.active(now) {
		t.Fatalf("retry %s is still active after endpoint mutation: %+v", id, got.Retry)
	}
}

func assertRetryActive(t *testing.T, store *FileStore, id string, now time.Time) {
	t.Helper()
	got, found, err := store.ApprovalCall(context.Background(), id)
	if err != nil || !found {
		t.Fatalf("ApprovalCall(%s): found=%v err=%v", id, found, err)
	}
	if !got.Retry.active(now) {
		t.Fatalf("unrelated retry %s was wrongly withdrawn: %+v", id, got.Retry)
	}
}

func TestEndpointMutationsWithdrawRetryApprovals(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"linear", "slack"} {
		if err := fs.Upsert(ctx, Account{Name: name, URL: "https://" + name + ".example/mcp", AuthMode: "token", BearerToken: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	gw := NewGateway(fs, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	gw.listTools = func(_ context.Context, a Account) ([]mcp.Tool, error) {
		return []mcp.Tool{
			mcp.NewTool(a.Name + "__get_issue"),
			mcp.NewTool(a.Name + "__save_issue"),
		}, nil
	}
	gw.Aggregate(ctx)

	// 1. Connector tool removal withdraws that tool's retry approval and leaves sibling tools alone.
	vc, err := gw.CreateConnector(ctx, VirtualConnector{
		Slug:     "work",
		Label:    "Work",
		Tools:    map[string][]string{"linear": {"get_issue", "save_issue"}},
		Approval: map[string][]string{"linear": {"save_issue"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	removedRetry := seedActiveEndpointRetry(t, gw, fs, vc.Slug, endpointKindConnector, vc.Epoch, "linear", "save_issue", now)
	keptRetry := seedActiveEndpointRetry(t, gw, fs, vc.Slug, endpointKindConnector, vc.Epoch, "linear", "get_issue", now)

	vc, err = gw.UpdateConnector(ctx, VirtualConnector{
		Slug:     vc.Slug,
		Label:    vc.Label,
		Tools:    map[string][]string{"linear": {"get_issue"}},
		Approval: map[string][]string{},
	}, &ConnectorPrecondition{Generation: vc.Epoch, Revision: vc.Revision})
	if err != nil {
		t.Fatal(err)
	}
	assertRetryInactive(t, fs, removedRetry, now)
	assertRetryActive(t, fs, keptRetry, now)

	// 2. RequireConnectorToolApproval withdraws that tool's retry approval.
	vc, err = gw.RequireConnectorToolApproval(ctx, vc.Slug, "linear", "get_issue", ConnectorPrecondition{Generation: vc.Epoch, Revision: vc.Revision})
	if err != nil {
		t.Fatal(err)
	}
	assertRetryInactive(t, fs, keptRetry, now)

	// 3. Connector token rotation and deletion withdraw remaining retry approvals.
	rotateRetry := seedActiveEndpointRetry(t, gw, fs, vc.Slug, endpointKindConnector, vc.Epoch, "linear", "get_issue", now)
	vc, err = gw.RotateConnectorTokens(ctx, vc.Slug, ConnectorPrecondition{Generation: vc.Epoch, Revision: vc.Revision})
	if err != nil {
		t.Fatal(err)
	}
	assertRetryInactive(t, fs, rotateRetry, now)

	deleteRetry := seedActiveEndpointRetry(t, gw, fs, vc.Slug, endpointKindConnector, vc.Epoch, "linear", "get_issue", now)
	if err := gw.DeleteConnectorWithPrecondition(ctx, vc.Slug, ConnectorPrecondition{Generation: vc.Epoch, Revision: vc.Revision}); err != nil {
		t.Fatal(err)
	}
	assertRetryInactive(t, fs, deleteRetry, now)

	// 4. Namespace connection removal, token rotation, and deletion withdraw retry approvals.
	ns, err := gw.CreateNamespace(ctx, Namespace{Slug: "bundle", Label: "Bundle", Accounts: []string{"linear", "slack"}})
	if err != nil {
		t.Fatal(err)
	}
	nsLinear := seedActiveEndpointRetry(t, gw, fs, ns.Slug, endpointKindNamespace, ns.Epoch, "linear", "save_issue", now)
	nsSlack := seedActiveEndpointRetry(t, gw, fs, ns.Slug, endpointKindNamespace, ns.Epoch, "slack", "save_issue", now)
	ns, err = gw.UpdateNamespace(ctx, Namespace{Slug: ns.Slug, Label: ns.Label, Accounts: []string{"slack"}}, NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision})
	if err != nil {
		t.Fatal(err)
	}
	assertRetryInactive(t, fs, nsLinear, now)
	assertRetryActive(t, fs, nsSlack, now)

	ns, err = gw.AddNamespaceAccount(ctx, ns.Slug, "linear", NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision})
	if err != nil {
		t.Fatal(err)
	}
	nsLinear2 := seedActiveEndpointRetry(t, gw, fs, ns.Slug, endpointKindNamespace, ns.Epoch, "linear", "save_issue", now)
	ns, err = gw.RemoveNamespaceAccount(ctx, ns.Slug, "linear", NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision})
	if err != nil {
		t.Fatal(err)
	}
	assertRetryInactive(t, fs, nsLinear2, now)
	assertRetryActive(t, fs, nsSlack, now)

	ns, err = gw.RotateNamespaceTokens(ctx, ns.Slug, NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision})
	if err != nil {
		t.Fatal(err)
	}
	assertRetryInactive(t, fs, nsSlack, now)

	nsDel := seedActiveEndpointRetry(t, gw, fs, ns.Slug, endpointKindNamespace, ns.Epoch, "slack", "save_issue", now)
	if err := gw.DeleteNamespace(ctx, ns.Slug, NamespacePrecondition{Generation: ns.Epoch, Revision: ns.Revision}); err != nil {
		t.Fatal(err)
	}
	assertRetryInactive(t, fs, nsDel, now)
}

func TestConnectorPreconditionAndNoOpPreserveAllowances(t *testing.T) {
	ctx := context.Background()
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Create(ctx, Account{Name: "linear", URL: "https://linear.example/mcp", AuthMode: "token", BearerToken: "t"}); err != nil {
		t.Fatal(err)
	}
	if err := fs.Create(ctx, Account{Name: "mine", URL: "https://mine.example/mcp", AuthMode: "token", BearerToken: "t", ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_a"}); err != nil {
		t.Fatal(err)
	}
	gw := NewGateway(fs, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	vc, err := gw.CreateConnector(ctx, VirtualConnector{
		Slug:     "ops",
		Label:    "Ops",
		Tools:    map[string][]string{"linear": {"get_issue", "save_issue"}},
		Approval: map[string][]string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	linearAcct, ok := fs.Account("linear")
	if !ok {
		t.Fatal("linear account missing")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	alw := ApprovalAllowance{
		ID:                    "alw-ops-1",
		Connector:             vc.Slug,
		EndpointKind:          endpointKindConnector,
		EndpointGeneration:    vc.Epoch,
		Account:               linearAcct.Name,
		AccountIncarnationID:  linearAcct.IncarnationID,
		ConnectionNamespaceID: linearAcct.ConnectionNamespaceID,
		Tool:                  "save_issue",
		GrantedBy:             "platform:usr_owner",
		GrantedVia:            allowanceGrantedVia,
		SourceApprovalID:      "src-ops-1",
		GrantedAt:             now,
	}
	if _, err := fs.GrantApprovalAllowance(ctx, alw); err != nil {
		t.Fatal(err)
	}
	retryID := seedActiveEndpointRetry(t, gw, fs, vc.Slug, endpointKindConnector, vc.Epoch, "linear", "save_issue", now)

	// Zero revision or empty generation must fail before revoking standing allowances.
	if _, err := gw.RequireConnectorToolApproval(ctx, vc.Slug, "linear", "save_issue", ConnectorPrecondition{Generation: vc.Epoch, Revision: 0}); !errors.Is(err, ErrConnectorRevision) {
		t.Fatalf("RequireConnectorToolApproval(rev=0) = %v, want ErrConnectorRevision", err)
	}
	if _, err := gw.RequireConnectorToolApproval(ctx, vc.Slug, "linear", "save_issue", ConnectorPrecondition{Generation: "", Revision: vc.Revision}); !errors.Is(err, ErrEndpointGeneration) {
		t.Fatalf("RequireConnectorToolApproval(empty gen) = %v, want ErrEndpointGeneration", err)
	}
	// UpdateConnector with stale precondition must fail before revoking standing allowances.
	if _, err := gw.UpdateConnector(ctx, VirtualConnector{
		Slug:     vc.Slug,
		Label:    vc.Label,
		Tools:    map[string][]string{"linear": {"get_issue"}},
		Approval: map[string][]string{},
	}, &ConnectorPrecondition{Generation: vc.Epoch, Revision: vc.Revision + 5}); !errors.Is(err, ErrConnectorRevision) {
		t.Fatalf("stale UpdateConnector = %v, want ErrConnectorRevision", err)
	}
	// No-op UpdateConnector must not revoke allowances or bump revision.
	same, err := gw.UpdateConnector(ctx, vc, &ConnectorPrecondition{Generation: vc.Epoch, Revision: vc.Revision})
	if err != nil {
		t.Fatalf("no-op UpdateConnector: %v", err)
	}
	if same.Revision != vc.Revision {
		t.Fatalf("no-op UpdateConnector bumped revision: got %d, want %d", same.Revision, vc.Revision)
	}

	gotAlw, found, err := fs.ApprovalAllowance(ctx, alw.ID)
	if err != nil || !found {
		t.Fatalf("ApprovalAllowance = (%+v, %v, %v)", gotAlw, found, err)
	}
	if gotAlw.RevokedAt != nil {
		t.Fatalf("standing allowance was prematurely revoked: %+v", gotAlw)
	}
	assertRetryActive(t, fs, retryID, now)

	// Enabling ask-first once revokes the allowance and bumps revision.
	gated, err := gw.RequireConnectorToolApproval(ctx, vc.Slug, "linear", "save_issue", ConnectorPrecondition{Generation: vc.Epoch, Revision: vc.Revision})
	if err != nil {
		t.Fatalf("RequireConnectorToolApproval: %v", err)
	}
	if gated.Revision != vc.Revision+1 {
		t.Fatalf("gated revision = %d, want %d", gated.Revision, vc.Revision+1)
	}
	revokedAlw, found, err := fs.ApprovalAllowance(ctx, alw.ID)
	if err != nil || !found || revokedAlw.RevokedAt == nil {
		t.Fatalf("expected allowance to be revoked after RequireConnectorToolApproval: (%+v, %v, %v)", revokedAlw, found, err)
	}
	assertRetryInactive(t, fs, retryID, now)

	// Calling RequireConnectorToolApproval again for an already-gated tool still
	// revokes any stray standing allowance without bumping connector revision.
	strayAlw := ApprovalAllowance{
		ID:                    "alw-ops-stray",
		Connector:             gated.Slug,
		EndpointKind:          endpointKindConnector,
		EndpointGeneration:    gated.Epoch,
		Account:               linearAcct.Name,
		AccountIncarnationID:  linearAcct.IncarnationID,
		ConnectionNamespaceID: linearAcct.ConnectionNamespaceID,
		Tool:                  "save_issue",
		GrantedBy:             "platform:usr_owner",
		GrantedVia:            allowanceGrantedVia,
		SourceApprovalID:      "src-ops-stray",
		GrantedAt:             now,
	}
	if _, err := fs.GrantApprovalAllowance(ctx, strayAlw); err != nil {
		t.Fatal(err)
	}
	again, err := gw.RequireConnectorToolApproval(ctx, gated.Slug, "linear", "save_issue", ConnectorPrecondition{Generation: gated.Epoch, Revision: gated.Revision})
	if err != nil {
		t.Fatalf("idempotent RequireConnectorToolApproval: %v", err)
	}
	if again.Revision != gated.Revision {
		t.Fatalf("idempotent RequireConnectorToolApproval bumped revision: got %d, want %d", again.Revision, gated.Revision)
	}
	gotStray, found, err := fs.ApprovalAllowance(ctx, strayAlw.ID)
	if err != nil || !found || gotStray.RevokedAt == nil {
		t.Fatalf("expected stray allowance to be revoked on RequireConnectorToolApproval: (%+v, %v, %v)", gotStray, found, err)
	}

	// FileStore.UpdateConnector must return not-found/precondition errors before personal-account exposure.
	personalTools := map[string][]string{"mine": {"search"}}
	if _, err := fs.UpdateConnector(ctx, VirtualConnector{Slug: "missing", Label: "Missing", Tools: personalTools}, nil); !errors.Is(err, ErrConnectorNotFound) {
		t.Fatalf("FileStore.UpdateConnector(missing) = %v, want ErrConnectorNotFound", err)
	}
	stalePre := ConnectorPrecondition{Generation: gated.Epoch, Revision: gated.Revision + 9}
	if _, err := fs.UpdateConnector(ctx, VirtualConnector{Slug: gated.Slug, Label: "Ops", Tools: personalTools}, &stalePre); !errors.Is(err, ErrConnectorRevision) {
		t.Fatalf("FileStore.UpdateConnector(stale rev) = %v, want ErrConnectorRevision", err)
	}
	badGen := ConnectorPrecondition{Generation: "wrong-gen", Revision: gated.Revision}
	if _, err := fs.UpdateConnector(ctx, VirtualConnector{Slug: gated.Slug, Label: "Ops", Tools: personalTools}, &badGen); !errors.Is(err, ErrEndpointGeneration) {
		t.Fatalf("FileStore.UpdateConnector(wrong gen) = %v, want ErrEndpointGeneration", err)
	}
	okPre := ConnectorPrecondition{Generation: gated.Epoch, Revision: gated.Revision}
	if _, err := fs.UpdateConnector(ctx, VirtualConnector{Slug: gated.Slug, Label: "Ops", Tools: personalTools}, &okPre); !errors.Is(err, ErrPersonalAccountExposure) {
		t.Fatalf("FileStore.UpdateConnector(valid pre, personal) = %v, want ErrPersonalAccountExposure", err)
	}
}

func TestRedactPatternControlValidationAndIdempotentBundleRemoval(t *testing.T) {
	mux, tok, _ := newConnectorConsole(t, map[string][]string{"linear": {"get_issue"}})

	// Create a valid connector first for PUT testing.
	rec, created := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", `{"label":"Safe","slug":"safe_link","tools":{"linear":["get_issue"]}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/connectors = %d: %s", rec.Code, rec.Body)
	}
	gen := created["generation"].(string)
	rev := int64(created["revision"].(float64))

	badPatterns := []string{
		`foo\u0000bar`,
		`foo\nbar`,
		`foo\u202ebar`,
		`foo\u200bbar`,
	}
	for _, pat := range badPatterns {
		body := `{"label":"Bad","redact":["` + pat + `"]}`
		if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/connectors", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/connectors (%s) = %d: %s, want 400", pat, rec.Code, rec.Body)
		}
		putBody := `{"label":"Safe","generation":"` + gen + `","revision":1,"redact":["` + pat + `"]}`
		if rec, _ := doJSON(t, mux, tok, http.MethodPut, "/api/connectors/safe_link", putBody); rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT /api/connectors/safe_link (%s) = %d: %s, want 400", pat, rec.Code, rec.Body)
		}
		guardBody := `{"input":"hello","redact":["` + pat + `"]}`
		if rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/guardrails/test", guardBody); rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/guardrails/test (%s) = %d: %s, want 400", pat, rec.Code, rec.Body)
		}
	}

	// Standard RE2 escape sequences (\n, \d+) remain accepted.
	if rec, _ := doJSON(t, mux, tok, http.MethodPut, "/api/connectors/safe_link", `{"label":"Safe","generation":"`+gen+`","revision":`+strconv.FormatInt(rev, 10)+`,"redact":["tok_\\d+\\n?"]}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT valid RE2 escape = %d: %s, want 200", rec.Code, rec.Body)
	}

	// DELETE /api/endpoints/{slug}/accounts/absent is idempotent (200 OK, no revision bump).
	rec, bundle := doJSON(t, mux, tok, http.MethodPost, "/api/endpoints", `{"label":"Bundle","slug":"idemp_bundle","members":["linear"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/endpoints = %d: %s", rec.Code, rec.Body)
	}
	bGen := bundle["generation"].(string)
	bRev := bundle["revision"].(float64)
	rec, after := doJSON(t, mux, tok, http.MethodDelete, "/api/endpoints/idemp_bundle/accounts/absent", `{"generation":"`+bGen+`","revision":1}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE absent account = %d: %s, want 200", rec.Code, rec.Body)
	}
	if after["revision"].(float64) != bRev {
		t.Fatalf("DELETE absent account bumped revision: got %v, want %v", after["revision"], bRev)
	}
}

package engine

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A run asks which of its agent's connections work before it starts, so the
// agent can say why a tool is missing instead of acting as if it never had it.
func TestControlV1ClientConnections(t *testing.T) {
	h := newWorkloadConsole(t)
	ctx := t.Context()
	add := func(account Account) Account {
		t.Helper()
		account.URL = "https://" + account.Name + ".example/mcp"
		if err := h.store.Create(ctx, account); err != nil {
			t.Fatal(err)
		}
		stored, _ := h.store.Account(account.Name)
		return stored
	}
	working := add(Account{Name: "team_crm", Label: "CRM", AuthMode: "token", BearerToken: "s", ConnectionNamespaceID: h.team.ID, ConnectionScope: ConnectionScopeShared})
	expired := add(Account{Name: "team_erp", Label: "Mill ERP", AuthMode: "oauth", AccessToken: "old", RefreshToken: "old", ConnectionNamespaceID: h.team.ID, ConnectionScope: ConnectionScopeShared})
	add(Account{Name: "team_new", Label: "New", AuthMode: "oauth", ConnectionNamespaceID: h.team.ID, ConnectionScope: ConnectionScopeShared})
	add(Account{Name: "ops_bank", Label: "Bank", AuthMode: "oauth", ConnectionNamespaceID: h.ops.ID, ConnectionScope: ConnectionScopeShared})
	h.gateway.recordHealth(working, AccountHealth{UUID: working.Name, Status: healthStatusOK}, time.Now(), false)
	h.gateway.recordHealth(expired, AccountHealth{UUID: expired.Name, Status: healthStatusAuthExpired}, time.Now(), false)

	client := decodeControlClient(t, h.control("usr_owner", "owner", http.MethodPost, "/control/v1/mcp-clients",
		`{"name":"Orders","slug":"orders","subject":"agt_orders","kind":"workload","connectionNamespaceIds":["`+h.team.ID+`"]}`), http.StatusCreated)
	path := "/control/v1/mcp-clients/" + client.ID + "/connections"
	read := func() map[string]controlClientConnectionDTO {
		t.Helper()
		response := h.control(platformServiceActorID, "service", http.MethodGet, path, "")
		if response.Code != http.StatusOK {
			t.Fatalf("connections=%d body=%s", response.Code, response.Body)
		}
		if strings.Contains(response.Body.String(), "example/mcp") || strings.Contains(response.Body.String(), "token") {
			t.Fatalf("connections expose an address or credential: %s", response.Body)
		}
		var body struct {
			Connections []controlClientConnectionDTO `json:"connections"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		out := map[string]controlClientConnectionDTO{}
		for _, connection := range body.Connections {
			out[connection.ID] = connection
		}
		return out
	}
	got := read()
	for id, want := range map[string]string{
		"team_crm": healthStatusOK, "team_erp": healthStatusAuthExpired,
		"team_new": healthStatusNeedsAuth, "team_notion": healthStatusOK,
	} {
		if got[id].Status != want {
			t.Errorf("%s = %q, want %q", id, got[id].Status, want)
		}
	}
	if len(got) != 4 || got["team_erp"].Name != "Mill ERP" || got["team_notion"].Name != "team_notion" {
		t.Fatalf("connections = %+v", got)
	}

	// Signing in again changes the credentials, so the old failure is no
	// longer an answer.
	if _, err := h.store.CompleteOAuth(ctx, OAuthCompletionPrecondition{
		IncarnationID: expired.IncarnationID, URL: expired.URL, ConnectionNamespaceID: expired.ConnectionNamespaceID, ConnectionScope: expired.ConnectionScope,
	}, Account{Name: expired.Name, AccessToken: "new", RefreshToken: "new"}); err != nil {
		t.Fatal(err)
	}
	if got := read(); got["team_erp"].Status != clientConnectionStatusUnknown {
		t.Fatalf("after a new sign-in = %+v", got["team_erp"])
	}

	// A connection reached only through a grant counts too.
	bank, _ := h.store.Account("ops_bank")
	if _, err := h.store.CreateConnectionGrant(ctx, ConnectionGrant{
		Name: "Bank", ConnectionID: bank.Name, IncarnationID: bank.IncarnationID, SourceRevision: bank.Revision,
		CreatedBy: "usr_owner", RecipientKind: "subject", RecipientRef: "agt_orders", RecipientSubjects: []string{"agt_orders"},
		Tools: []string{"list"}, ExpiresAt: time.Now().Add(time.Hour),
	}, AccountPolicyPrecondition{IncarnationID: bank.IncarnationID, Revision: bank.Revision, ConnectionNamespaceID: bank.ConnectionNamespaceID, ConnectionScope: bank.ConnectionScope}); err != nil {
		t.Fatal(err)
	}
	if got := read(); got["ops_bank"].Status != healthStatusNeedsAuth {
		t.Fatalf("granted connection = %+v", got["ops_bank"])
	}

	for _, role := range []string{"operator", "viewer"} {
		expectControlProblem(t, h.control("usr_operator", role, http.MethodGet, path, ""), http.StatusForbidden, controlCodeForbidden)
	}
	expectControlProblem(t, h.control(platformServiceActorID, "service", http.MethodGet, "/control/v1/mcp-clients/mcpcli_missing/connections", ""), http.StatusNotFound, controlCodeNotFound)
}

// tools/list tells a workload client which of its connections this Engine could
// not list, and nobody else.
func TestWorkloadToolListNamesMissingConnections(t *testing.T) {
	h := newWorkloadConsole(t)
	ctx := t.Context()
	for _, account := range []Account{
		{Name: "team_erp", Label: "Mill ERP", AuthMode: "token", BearerToken: "s"},
		{Name: "team_new", Label: "Never signed in", AuthMode: "oauth"},
	} {
		account.URL, account.ConnectionNamespaceID, account.ConnectionScope = "https://"+account.Name+".example/mcp", h.team.ID, ConnectionScopeShared
		if err := h.store.Create(ctx, account); err != nil {
			t.Fatal(err)
		}
	}
	erp, _ := h.store.Account("team_erp")
	h.gateway.recordHealth(erp, AccountHealth{UUID: erp.Name, Status: healthStatusUnreachable}, time.Now(), false)
	missing := func(kind MCPClientKind) string {
		t.Helper()
		client := MCPClient{ID: "mcpcli_" + string(kind), Name: "Orders", Slug: "orders-" + string(kind), Subject: "agt_orders", Kind: kind, Status: MCPClientStatusActive, Epoch: "e", Revision: 1, ConnectionNamespaceIDs: []string{h.team.ID}}
		accounts, err := h.gateway.listAccounts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.gateway.buildMCPClient(client, accounts); err != nil {
			t.Fatal(err)
		}
		reply, err := json.Marshal(h.gateway.clientEndpoints[client.Slug].mcp.HandleMessage(ctx, json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Result struct {
				Meta map[string]json.RawMessage `json:"_meta"`
			} `json:"result"`
		}
		if err := json.Unmarshal(reply, &body); err != nil {
			t.Fatal(err)
		}
		return string(body.Result.Meta[missingConnectionsMetaKey])
	}
	if got := missing(MCPClientKindWorkload); !strings.Contains(got, `{"name":"Mill ERP","status":"unreachable"}`) || strings.Contains(got, "Never signed in") {
		t.Fatalf("missing = %s", got)
	}
	if got := missing(MCPClientKindInteractive); got != "" {
		t.Fatalf("an interactive client is told %s", got)
	}
	// Once its tools are listed, there is nothing to say about it.
	h.gateway.mu.Lock()
	h.gateway.projectedIncarnations[erp.Name] = erp.IncarnationID
	h.gateway.mu.Unlock()
	if got := missing(MCPClientKindWorkload); strings.Contains(got, "Mill ERP") {
		t.Fatalf("missing after listing = %s", got)
	}
}

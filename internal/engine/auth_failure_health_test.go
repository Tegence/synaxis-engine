package engine

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
)

// A provider that refuses a tool call for want of a sign-in is checked at
// once: the next sweep is up to half an hour away, and an agent would go on
// guessing until then.
func TestRefusedToolCallChecksTheConnection(t *testing.T) {
	useLoopbackUpstreamTransport(t)
	var mu sync.Mutex
	valid := "secret"
	mock := newMockUpstream(t, &valid, &mu)
	defer mock.Close()

	h := newWorkloadConsole(t)
	h.gateway.listTools = nil // ask the provider
	if err := h.store.Create(t.Context(), Account{Name: "team_erp", URL: mock.URL, AuthMode: "token", BearerToken: "secret", ConnectionNamespaceID: h.team.ID, ConnectionScope: ConnectionScopeShared}); err != nil {
		t.Fatal(err)
	}
	account, _ := h.store.Account("team_erp")
	if _, err := h.gateway.AddAccount(t.Context(), account.Name); err != nil {
		t.Fatal(err)
	}
	status := func() string {
		row, _ := h.gateway.cachedHealth(account)
		return row.row.Status
	}
	if got := status(); got != healthStatusOK {
		t.Fatalf("a new connection = %q", got)
	}
	call := func() error {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel() // the caller leaves as soon as it has its answer
		_, err := h.gateway.accountToolHandler(account, h.gateway.upstreamFor(account), "search")(ctx, mcp.CallToolRequest{})
		return err
	}
	if err := call(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	valid = "another"
	mu.Unlock()
	if call() == nil {
		t.Fatal("the provider accepted a revoked token")
	}
	for deadline := time.Now().Add(5 * time.Second); status() != healthStatusAuthExpired; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("after a refused call = %q", status())
		}
	}
}

// An Engine that starts while a sign-in has ended offers no tools of that
// connection, and says why from its first answer.
func TestStartupRecordsARefusedSignIn(t *testing.T) {
	useLoopbackUpstreamTransport(t)
	var mu sync.Mutex
	valid := "another"
	mock := newMockUpstream(t, &valid, &mu)
	defer mock.Close()
	store, gateway := newMCPClientGateway(t)
	gateway.listTools = nil
	for name, url := range map[string]string{"team_erp": mock.URL, "team_down": "http://127.0.0.1:1/mcp"} {
		if err := store.Create(t.Context(), Account{Name: name, URL: url, AuthMode: "token", BearerToken: "secret"}); err != nil {
			t.Fatal(err)
		}
	}
	gateway.Aggregate(t.Context())
	refused, _ := store.Account("team_erp")
	if row, ok := gateway.cachedHealth(refused); !ok || row.row.Status != healthStatusAuthExpired {
		t.Fatalf("refused sign-in = %+v, %v", row.row, ok)
	}
	down, _ := store.Account("team_down")
	if row, ok := gateway.cachedHealth(down); ok {
		t.Fatalf("an unreachable provider was recorded at startup: %+v", row.row)
	}
}

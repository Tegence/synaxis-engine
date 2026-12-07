package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// assertMCPClientMetadataDocumentBindingContract pins first-wins binding for
// a Client ID Metadata Document URL on every store. The URL names an
// application, not one install, so several endpoints may bind it; a DCR ID
// still binds one endpoint only; an endpoint bound to one app still refuses
// another without an explicit replace.
func assertMCPClientMetadataDocumentBindingContract(t *testing.T, store MCPClientStore, suffix string) []string {
	t.Helper()
	ctx := context.Background()
	alice := PlatformActor{UserID: "usr_cimd_alice_" + suffix, Role: "operator"}
	bob := PlatformActor{UserID: "usr_cimd_bob_" + suffix, Role: "operator"}
	create := func(name string, actor PlatformActor) MCPClient {
		t.Helper()
		client, err := store.CreateMCPClient(ctx, MCPClient{Name: name + " " + suffix, Subject: actor.UserID, CreatedBy: actor.UserID})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	at := func(client MCPClient) MCPClientPrecondition {
		return MCPClientPrecondition{ID: client.ID, Revision: client.Revision}
	}
	cimd := "https://agent.example/" + suffix + "/client.json"
	dcr := "mcp_v1.cimd-contract-" + suffix

	aliceClient := create("CIMD Alice", alice)
	bobClient := create("CIMD Bob", bob)
	aliceBound, err := store.BindMCPClientOAuthClient(ctx, aliceClient.ID, cimd, at(aliceClient), alice)
	if err != nil {
		t.Fatalf("first CIMD bind: %v", err)
	}
	bobBound, err := store.BindMCPClientOAuthClient(ctx, bobClient.ID, cimd, at(bobClient), bob)
	if err != nil {
		t.Fatalf("second endpoint binding the same CIMD URL: %v", err)
	}
	// Re-authorizing the same app (a reinstall keeps its URL) is a no-op.
	again, err := store.BindMCPClientOAuthClient(ctx, aliceClient.ID, cimd, at(aliceBound), alice)
	if err != nil || again.Epoch != aliceBound.Epoch || again.Revision != aliceBound.Revision {
		t.Fatalf("re-binding the same CIMD URL = %+v, %v; want unchanged", again, err)
	}
	// First wins: another app needs the explicit replace.
	if _, err := store.BindMCPClientOAuthClient(ctx, aliceClient.ID, dcr, at(aliceBound), alice); !errors.Is(err, ErrMCPClientOAuthBinding) {
		t.Fatalf("binding a different app over a CIMD binding = %v, want binding conflict", err)
	}
	replaced, err := store.ReplaceMCPClientOAuthClient(ctx, aliceClient.ID, dcr, at(aliceBound), alice)
	if err != nil || replaced.OAuthClientID != dcr || replaced.Epoch == aliceBound.Epoch {
		t.Fatalf("replace CIMD with DCR = %+v, %v", replaced, err)
	}
	// A DCR ID remains unique to one endpoint, even through replace.
	if _, err := store.ReplaceMCPClientOAuthClient(ctx, bobClient.ID, dcr, at(bobBound), bob); !errors.Is(err, ErrMCPClientOAuthBinding) {
		t.Fatalf("replace onto a DCR ID another endpoint holds = %v, want binding conflict", err)
	}
	// Replacing back onto a CIMD URL another endpoint also holds is allowed.
	back, err := store.ReplaceMCPClientOAuthClient(ctx, aliceClient.ID, cimd, at(replaced), alice)
	if err != nil || back.OAuthClientID != cimd {
		t.Fatalf("replace back onto a shared CIMD URL = %+v, %v", back, err)
	}
	if current, ok := store.ActiveMCPClient(ctx, bobClient.ID); !ok || current.OAuthClientID != cimd || current.Epoch != bobBound.Epoch {
		t.Fatalf("the other endpoint's binding changed: %+v", current)
	}
	return []string{aliceClient.ID, bobClient.ID}
}

func TestFileStoreMCPClientMetadataDocumentBinding(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	store, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	ids := assertMCPClientMetadataDocumentBindingContract(t, store, "file")
	ctx := context.Background()
	before := map[string]MCPClient{}
	for _, id := range ids {
		client, _ := store.ActiveMCPClient(ctx, id)
		before[id] = client
	}
	// Two endpoints sharing one CIMD URL must survive a restart unchanged.
	reloaded, err := LoadFileStore(path)
	if err != nil {
		t.Fatalf("reload with a shared CIMD binding: %v", err)
	}
	for _, id := range ids {
		client, ok := reloaded.ActiveMCPClient(ctx, id)
		if !ok || client.OAuthClientID != before[id].OAuthClientID || client.Epoch != before[id].Epoch {
			t.Fatalf("reloaded %s = %+v ok=%v; before %+v", id, client, ok, before[id])
		}
	}
}

func TestPgStoreMCPClientMetadataDocumentBinding(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres MCP client integration test")
	}
	ctx := context.Background()
	store, err := NewPgStore(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPgStore: %v", err)
	}
	defer store.Close()
	ids := assertMCPClientMetadataDocumentBindingContract(t, store, newPgFixtureSuffix())
	for _, id := range ids {
		_, _ = store.pool.Exec(ctx, `DELETE FROM narthex_mcp_clients WHERE id=$1`, id)
	}
	// The unique index exempts CIMD URLs only, and a restart keeps it so.
	if _, err := store.pool.Exec(ctx, mcpClientsSchema); err != nil {
		t.Fatalf("re-run MCP client schema: %v", err)
	}
	var def string
	if err := store.pool.QueryRow(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema() AND indexname='narthex_mcp_clients_oauth_client_id_unique'`).Scan(&def); err != nil {
		t.Fatalf("load OAuth client ID index: %v", err)
	}
	if !strings.Contains(def, "UNIQUE") || !strings.Contains(def, "https://") {
		t.Fatalf("OAuth client ID index = %q", def)
	}
}

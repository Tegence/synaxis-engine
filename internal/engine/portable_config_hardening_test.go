package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func TestPortableConfigExportExcludesPersonalAndCallerDelegatedAccounts(t *testing.T) {
	mux, tok, g := newConnectorConsole(t, map[string][]string{"shared": {"search"}})
	ctx := context.Background()

	personalNS, err := g.store.(ConnectionNamespaceStore).CreateConnectionNamespace(ctx, ConnectionNamespace{
		Label:        "Alice Private",
		OwnerSubject: "usr_alice",
		CreatedBy:    "usr_alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.store.Create(ctx, Account{
		Name:                  "alice_mail",
		Label:                 "Alice Mail",
		URL:                   "https://alice-mail.example/mcp",
		AuthMode:              "token",
		BearerToken:           "alice-secret",
		ConnectionNamespaceID: personalNS.ID,
		ConnectionScope:       ConnectionScopePersonal,
		OwnerSubject:          "usr_alice",
	}); err != nil {
		t.Fatal(err)
	}
	if err := g.store.Create(ctx, Account{
		Name:            "delegated_svc",
		Label:           "Delegated Service",
		URL:             "https://delegated.example/mcp",
		AuthMode:        "token",
		BearerToken:     "listing-secret",
		CallerDelegated: true,
		ClientID:        "client_1",
		ClientSecret:    "secret_1",
		TokenEndpoint:   "https://delegated.example/token",
		Resource:        "https://delegated.example/mcp",
	}); err != nil {
		t.Fatal(err)
	}

	rec, got := doJSON(t, mux, tok, http.MethodGet, "/api/config", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/config = %d: %s", rec.Code, rec.Body)
	}
	accounts, ok := got["accounts"].([]any)
	if !ok {
		t.Fatalf("accounts missing from export: %v", got)
	}
	if len(accounts) != 1 {
		t.Fatalf("exported %d accounts (%v), want 1 (shared only)", len(accounts), accounts)
	}
	exported := accounts[0].(map[string]any)
	if exported["name"] != "shared" {
		t.Fatalf("exported account = %v, want shared", exported["name"])
	}
	if strings.Contains(rec.Body.String(), "alice_mail") || strings.Contains(rec.Body.String(), "delegated_svc") {
		t.Fatalf("export leaked non-portable accounts: %s", rec.Body.String())
	}
}

func TestPortableConfigImportRejectsPersonalAccountAndPreValidatesEndpoints(t *testing.T) {
	t.Run("rejects importing over a personal account without mutating earlier accounts", func(t *testing.T) {
		mux, tok, g := newConnectorConsole(t, map[string][]string{"shared": {"search"}})
		ctx := context.Background()
		personalNS, err := g.store.(ConnectionNamespaceStore).CreateConnectionNamespace(ctx, ConnectionNamespace{
			Label: "Alice Private", OwnerSubject: "usr_alice", CreatedBy: "usr_alice",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := g.store.Create(ctx, Account{
			Name: "alice_mail", Label: "Alice Mail", URL: "https://alice.example/mcp",
			AuthMode: "token", BearerToken: "secret",
			ConnectionNamespaceID: personalNS.ID, ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_alice",
		}); err != nil {
			t.Fatal(err)
		}
		sharedBefore, _ := g.store.Account("shared")
		sharedBefore.URL = "https://shared.example/mcp"
		sharedBefore.Label = "Shared"
		if err := g.store.Upsert(ctx, sharedBefore); err != nil {
			t.Fatal(err)
		}
		sharedBefore, _ = g.store.Account("shared")

		payload := `{
			"version": 1,
			"accounts": [
				{"name": "shared", "displayName": "Mutated Shared", "url": "` + sharedBefore.URL + `", "readOnly": true},
				{"name": "alice_mail", "displayName": "Overwritten", "url": "https://alice.example/mcp", "readOnly": false}
			],
			"connectors": []
		}`
		rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/config/import", payload)
		if rec.Code != http.StatusConflict {
			t.Fatalf("import over personal account = %d: %s, want 409", rec.Code, rec.Body)
		}
		sharedAfter, _ := g.store.Account("shared")
		if sharedAfter.Label != sharedBefore.Label || sharedAfter.Revision != sharedBefore.Revision {
			t.Fatalf("rejected import mutated shared account: before=%+v after=%+v", sharedBefore, sharedAfter)
		}
		aliceAfter, _ := g.store.Account("alice_mail")
		if aliceAfter.Label != "Alice Mail" {
			t.Fatalf("rejected import mutated personal account: %+v", aliceAfter)
		}
	})

	t.Run("rejects personal account in namespace and connector before any writes", func(t *testing.T) {
		mux, tok, g := newConnectorConsole(t, map[string][]string{"shared": {"search"}})
		ctx := context.Background()
		personalNS, err := g.store.(ConnectionNamespaceStore).CreateConnectionNamespace(ctx, ConnectionNamespace{
			Label: "Alice Private", OwnerSubject: "usr_alice", CreatedBy: "usr_alice",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := g.store.Create(ctx, Account{
			Name: "alice_mail", Label: "Alice Mail", URL: "https://alice.example/mcp",
			AuthMode: "token", BearerToken: "secret",
			ConnectionNamespaceID: personalNS.ID, ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_alice",
		}); err != nil {
			t.Fatal(err)
		}
		sharedBefore, _ := g.store.Account("shared")
		sharedBefore.URL = "https://shared.example/mcp"
		sharedBefore.Label = "Shared"
		if err := g.store.Upsert(ctx, sharedBefore); err != nil {
			t.Fatal(err)
		}
		sharedBefore, _ = g.store.Account("shared")

		nsPayload := `{
			"version": 1,
			"accounts": [{"name": "shared", "displayName": "Mutated", "url": "` + sharedBefore.URL + `", "readOnly": true}],
			"namespaces": [{"slug": "team-bundle", "label": "Team Bundle", "members": ["shared", "alice_mail"]}],
			"connectors": []
		}`
		rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/config/import", nsPayload)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("namespace personal ref = %d: %s, want 400", rec.Code, rec.Body)
		}
		connPayload := `{
			"version": 1,
			"accounts": [{"name": "shared", "displayName": "Mutated", "url": "` + sharedBefore.URL + `", "readOnly": true}],
			"connectors": [{"slug": "team-curated", "label": "Team Curated", "tools": {"alice_mail": ["read"]}}]
		}`
		rec, _ = doJSON(t, mux, tok, http.MethodPost, "/api/config/import", connPayload)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("connector personal ref = %d: %s, want 400", rec.Code, rec.Body)
		}
		sharedAfter, _ := g.store.Account("shared")
		if sharedAfter.Label != sharedBefore.Label || sharedAfter.Revision != sharedBefore.Revision {
			t.Fatalf("pre-validation failure still mutated shared account: before=%+v after=%+v", sharedBefore, sharedAfter)
		}
	})

	t.Run("rejects caller-delegated account referenced by connector tools before any writes", func(t *testing.T) {
		mux, tok, g := newConnectorConsole(t, map[string][]string{"shared": {"search"}})
		ctx := context.Background()
		if err := g.store.Create(ctx, Account{
			Name: "delegated_svc", Label: "Delegated", URL: "https://delegated.example/mcp",
			AuthMode: "token", BearerToken: "listing-secret", CallerDelegated: true,
			ClientID: "c1", ClientSecret: "s1", TokenEndpoint: "https://delegated.example/token", Resource: "https://delegated.example/mcp",
		}); err != nil {
			t.Fatal(err)
		}
		sharedBefore, _ := g.store.Account("shared")
		sharedBefore.URL = "https://shared.example/mcp"
		sharedBefore.Label = "Shared"
		if err := g.store.Upsert(ctx, sharedBefore); err != nil {
			t.Fatal(err)
		}
		sharedBefore, _ = g.store.Account("shared")
		payload := `{
			"version": 1,
			"accounts": [{"name": "shared", "displayName": "Mutated", "url": "` + sharedBefore.URL + `", "readOnly": true}],
			"connectors": [{"slug": "team-curated", "label": "Team Curated", "tools": {"delegated_svc": ["read"]}}]
		}`
		rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/config/import", payload)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("connector delegated ref = %d: %s, want 400", rec.Code, rec.Body)
		}
		sharedAfter, _ := g.store.Account("shared")
		if sharedAfter.Label != sharedBefore.Label || sharedAfter.Revision != sharedBefore.Revision {
			t.Fatalf("pre-validation failure mutated shared account: %+v", sharedAfter)
		}
	})
}

func TestPortableConfigImportBumpsRevisionCancelsApprovalsRevokesAllowancesAndInvalidatesRetries(t *testing.T) {
	mux, tok, g := newConnectorConsole(t, map[string][]string{"linear": {"get_issue", "save_issue", "delete_issue"}})
	ctx := context.Background()
	fs := g.store.(*FileStore)
	seed, _ := fs.Account("linear")
	seed.URL = "https://mcp.linear.app/mcp"
	seed.Label = "Linear"
	if seed.ConnectionNamespaceID == "" {
		ns, err := fs.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Default"})
		if err != nil {
			t.Fatal(err)
		}
		seed.ConnectionNamespaceID = ns.ID
		seed.ConnectionScope = ConnectionScopeShared
	}
	if err := fs.Upsert(ctx, seed); err != nil {
		t.Fatal(err)
	}
	seed, _ = fs.Account("linear")
	if err := g.UpsertConnector(ctx, VirtualConnector{
		Slug:     "work",
		Label:    "Work",
		Tools:    map[string][]string{"linear": {"get_issue", "save_issue", "delete_issue"}},
		Approval: map[string][]string{"linear": {"save_issue", "delete_issue"}},
	}); err != nil {
		t.Fatal(err)
	}
	vc, _ := fs.VirtualConnector(ctx, "work")
	if seed.Revision < 1 {
		seed.Revision = 1
	}

	now := time.Now().UTC()
	exp := now.Add(time.Hour)
	pendingCall := PendingCall{
		ID:                    "pend-cfg-1",
		TS:                    now,
		ExpiresAt:             &exp,
		Connector:             vc.Slug,
		EndpointKind:          endpointKindConnector,
		EndpointGeneration:    vc.Epoch,
		Account:               seed.Name,
		AccountIncarnationID:  seed.IncarnationID,
		AccountRevision:       seed.Revision,
		ConnectionNamespaceID: seed.ConnectionNamespaceID,
		Tool:                  "save_issue",
		Status:                ApprovalPending,
	}
	if err := fs.LogPending(ctx, pendingCall); err != nil {
		t.Fatal(err)
	}
	expiredCall := PendingCall{
		ID:                    "exp-cfg-1",
		TS:                    now.Add(-5 * time.Minute),
		ExpiresAt:             &now,
		Connector:             vc.Slug,
		EndpointKind:          endpointKindConnector,
		EndpointGeneration:    vc.Epoch,
		Account:               seed.Name,
		AccountIncarnationID:  seed.IncarnationID,
		AccountRevision:       seed.Revision,
		ConnectionNamespaceID: seed.ConnectionNamespaceID,
		Tool:                  "save_issue",
		Args:                  map[string]any{"id": "ISS-1"},
		Status:                ApprovalPending,
	}
	if err := fs.LogPending(ctx, expiredCall); err != nil {
		t.Fatal(err)
	}
	expiredCall, err := fs.ExpirePending(ctx, expiredCall.ID, now.Add(time.Second))
	if err != nil {
		t.Fatalf("ExpirePending: %v", err)
	}
	if _, _, err := fs.ApproveRetry(ctx, expiredCall.ID, "usr_owner", now.Add(time.Second)); err != nil {
		t.Fatalf("ApproveRetry: %v", err)
	}

	saveAllowance, err := fs.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID:                    "alw-save-cfg",
		Connector:             vc.Slug,
		EndpointKind:          endpointKindConnector,
		EndpointGeneration:    vc.Epoch,
		Account:               seed.Name,
		AccountIncarnationID:  seed.IncarnationID,
		ConnectionNamespaceID: seed.ConnectionNamespaceID,
		Tool:                  "save_issue",
		GrantedAt:             now,
		GrantedBy:             "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	getAllowance, err := fs.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID:                    "alw-get-cfg",
		Connector:             vc.Slug,
		EndpointKind:          endpointKindConnector,
		EndpointGeneration:    vc.Epoch,
		Account:               seed.Name,
		AccountIncarnationID:  seed.IncarnationID,
		ConnectionNamespaceID: seed.ConnectionNamespaceID,
		Tool:                  "get_issue",
		GrantedAt:             now,
		GrantedBy:             "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	deleteAllowance, err := fs.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID:                    "alw-del-cfg",
		Connector:             vc.Slug,
		EndpointKind:          endpointKindConnector,
		EndpointGeneration:    vc.Epoch,
		Account:               seed.Name,
		AccountIncarnationID:  seed.IncarnationID,
		ConnectionNamespaceID: seed.ConnectionNamespaceID,
		Tool:                  "delete_issue",
		GrantedAt:             now,
		GrantedBy:             "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(portableConfig{
		Version: 1,
		Accounts: []portableAccount{{
			Name:          seed.Name,
			DisplayName:   "Linear ReadOnly",
			URL:           seed.URL,
			ReadOnly:      true,
			DisabledTools: []string{"delete_issue"},
			ToolOverrides: map[string]ToolOverride{
				"save_issue": {Alias: "update_issue", Description: "Updated description"},
			},
		}},
		Connectors: []portableConnector{},
	})
	rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/config/import", string(payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/config/import = %d: %s", rec.Code, rec.Body)
	}

	after, _ := fs.Account(seed.Name)
	if after.Revision <= seed.Revision {
		t.Fatalf("account revision did not advance: before=%d after=%d", seed.Revision, after.Revision)
	}
	gotPending, found, err := fs.ApprovalCall(ctx, pendingCall.ID)
	if err != nil || !found || gotPending.Status != ApprovalCancelled || gotPending.DecisionNote != "connection switched to read-only" {
		t.Fatalf("pending call after import = %+v found=%v err=%v", gotPending, found, err)
	}

	activeAllowances, err := fs.ApprovalAllowances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	activeIDs := map[string]bool{}
	for _, a := range activeAllowances {
		activeIDs[a.ID] = true
	}
	if activeIDs[saveAllowance.ID] {
		t.Fatalf("save_issue allowance survived read-only + override change")
	}
	if activeIDs[deleteAllowance.ID] {
		t.Fatalf("delete_issue allowance survived tool disable")
	}
	if !activeIDs[getAllowance.ID] {
		t.Fatalf("unaffected read-only get_issue allowance was unexpectedly revoked")
	}

	// Previously approved retry captured the old AccountRevision and must fail closed.
	probe := expiredCall
	probe.Status = ApprovalPending
	if g.pendingCallBindingLive(ctx, probe) {
		t.Fatal("stale retry call binding stayed live after portable config import")
	}
}

func TestPortableConfigImportRevokesAllowancesForRemovedConnectorToolsAndBundleAccounts(t *testing.T) {
	mux, tok, g := newConnectorConsole(t, map[string][]string{
		"linear": {"get_issue", "save_issue"},
		"notion": {"search"},
	})
	ctx := context.Background()
	fs := g.store.(*FileStore)
	linear, _ := fs.Account("linear")
	notion, _ := fs.Account("notion")
	nsOwner, err := fs.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Default"})
	if err != nil {
		t.Fatal(err)
	}
	for _, acct := range []*Account{&linear, &notion} {
		acct.ConnectionNamespaceID = nsOwner.ID
		acct.ConnectionScope = ConnectionScopeShared
		if err := fs.Upsert(ctx, *acct); err != nil {
			t.Fatal(err)
		}
	}
	linear, _ = fs.Account("linear")
	notion, _ = fs.Account("notion")
	now := time.Now().UTC()

	if err := g.UpsertConnector(ctx, VirtualConnector{
		Slug:     "work",
		Label:    "Work",
		Tools:    map[string][]string{"linear": {"get_issue", "save_issue"}},
		Approval: map[string][]string{"linear": {"save_issue"}},
	}); err != nil {
		t.Fatal(err)
	}
	vc, _ := fs.VirtualConnector(ctx, "work")
	connSaveAlw, err := fs.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID:                    "alw-conn-rm",
		Connector:             vc.Slug,
		EndpointKind:          endpointKindConnector,
		EndpointGeneration:    vc.Epoch,
		Account:               linear.Name,
		AccountIncarnationID:  linear.IncarnationID,
		ConnectionNamespaceID: linear.ConnectionNamespaceID,
		Tool:                  "get_issue",
		GrantedAt:             now,
		GrantedBy:             "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	connKeepAlw, err := fs.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID:                    "alw-conn-keep",
		Connector:             vc.Slug,
		EndpointKind:          endpointKindConnector,
		EndpointGeneration:    vc.Epoch,
		Account:               linear.Name,
		AccountIncarnationID:  linear.IncarnationID,
		ConnectionNamespaceID: linear.ConnectionNamespaceID,
		Tool:                  "save_issue",
		GrantedAt:             now,
		GrantedBy:             "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}

	ns, err := g.CreateNamespace(ctx, Namespace{
		Slug:     "team_bundle",
		Label:    "Team Bundle",
		Accounts: []string{"linear", "notion"},
	})
	if err != nil {
		t.Fatal(err)
	}
	bundleRemovedAlw, err := fs.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID:                    "alw-bundle-rm",
		Connector:             ns.Slug,
		EndpointKind:          endpointKindNamespace,
		EndpointGeneration:    ns.Epoch,
		Account:               notion.Name,
		AccountIncarnationID:  notion.IncarnationID,
		ConnectionNamespaceID: notion.ConnectionNamespaceID,
		Tool:                  "search",
		GrantedAt:             now,
		GrantedBy:             "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	bundleKeptAlw, err := fs.GrantApprovalAllowance(ctx, ApprovalAllowance{
		ID:                    "alw-bundle-keep",
		Connector:             ns.Slug,
		EndpointKind:          endpointKindNamespace,
		EndpointGeneration:    ns.Epoch,
		Account:               linear.Name,
		AccountIncarnationID:  linear.IncarnationID,
		ConnectionNamespaceID: linear.ConnectionNamespaceID,
		Tool:                  "get_issue",
		GrantedAt:             now,
		GrantedBy:             "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(portableConfig{
		Version:  1,
		Accounts: []portableAccount{},
		Connectors: []portableConnector{{
			Slug:     "work",
			Label:    "Work",
			Tools:    map[string][]string{"linear": {"save_issue"}},
			Approval: map[string][]string{"linear": {"save_issue"}},
		}},
		Namespaces: []portableNamespace{{
			Slug:    "team_bundle",
			Label:   "Team Bundle",
			Members: []string{"linear"},
		}},
	})
	rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/config/import", string(payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/config/import = %d: %s", rec.Code, rec.Body)
	}

	active, err := fs.ApprovalAllowances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	activeIDs := map[string]bool{}
	for _, a := range active {
		activeIDs[a.ID] = true
	}
	if activeIDs[connSaveAlw.ID] {
		t.Fatal("allowance for removed connector tool survived UpdateConnector")
	}
	if !activeIDs[connKeepAlw.ID] {
		t.Fatal("allowance for kept connector tool was unexpectedly revoked")
	}
	if activeIDs[bundleRemovedAlw.ID] {
		t.Fatal("allowance for removed bundle account survived UpdateNamespace")
	}
	if !activeIDs[bundleKeptAlw.ID] {
		t.Fatal("allowance for kept bundle account was unexpectedly revoked")
	}

	// Deleting the bundle revokes the remaining bundle allowance.
	updatedNS, _ := fs.Namespace(ctx, "team_bundle")
	if err := g.DeleteNamespace(ctx, "team_bundle", NamespacePrecondition{Generation: updatedNS.Epoch, Revision: updatedNS.Revision}); err != nil {
		t.Fatalf("DeleteNamespace: %v", err)
	}
	active, err = fs.ApprovalAllowances(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range active {
		if a.ID == bundleKeptAlw.ID {
			t.Fatal("bundle allowance survived DeleteNamespace")
		}
	}
}

func TestPortableConfigImportValidationHardening(t *testing.T) {
	mux, tok, g := newConnectorConsole(t, map[string][]string{"linear": {"get_issue"}})
	seed, _ := g.store.Account("linear")
	seed.Label = "Linear"
	seed.URL = "https://mcp.linear.app/mcp"
	if err := g.store.Upsert(context.Background(), seed); err != nil {
		t.Fatal(err)
	}
	seed, _ = g.store.Account("linear")
	longDesc := strings.Repeat("a", 8001)

	cases := []struct {
		name    string
		payload portableConfig
	}{
		{
			name: "description over 8000 bytes",
			payload: portableConfig{
				Version: 1,
				Accounts: []portableAccount{{
					Name: "linear", DisplayName: "Linear", URL: seed.URL,
					ToolOverrides: map[string]ToolOverride{"get_issue": {Description: longDesc}},
				}},
				Connectors: []portableConnector{},
			},
		},
		{
			name: "empty disabled tool",
			payload: portableConfig{
				Version: 1,
				Accounts: []portableAccount{{
					Name: "linear", DisplayName: "Linear", URL: seed.URL,
					DisabledTools: []string{"  "},
				}},
				Connectors: []portableConnector{},
			},
		},
		{
			name: "empty override tool key",
			payload: portableConfig{
				Version: 1,
				Accounts: []portableAccount{{
					Name: "linear", DisplayName: "Linear", URL: seed.URL,
					ToolOverrides: map[string]ToolOverride{"   ": {Alias: "ok"}},
				}},
				Connectors: []portableConnector{},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.payload)
			rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/config/import", string(raw))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s = %d: %s, want 400", tc.name, rec.Code, rec.Body)
			}
		})
	}

	// No-op import keeps Revision unchanged.
	noop, _ := json.Marshal(portableConfig{
		Version: 1,
		Accounts: []portableAccount{{
			Name: seed.Name, DisplayName: seed.Label, URL: seed.URL,
			ReadOnly: seed.ReadOnly, DisabledTools: seed.DisabledTools, ToolOverrides: seed.ToolOverrides,
		}},
		Connectors: []portableConnector{},
	})
	g.listTools = func(context.Context, Account) ([]mcp.Tool, error) {
		return []mcp.Tool{{Name: "get_issue"}}, nil
	}
	rec, _ := doJSON(t, mux, tok, http.MethodPost, "/api/config/import", string(noop))
	if rec.Code != http.StatusOK {
		t.Fatalf("noop import = %d: %s", rec.Code, rec.Body)
	}
	after, _ := g.store.Account("linear")
	if after.Revision != seed.Revision {
		t.Fatalf("noop import bumped revision: before=%d after=%d", seed.Revision, after.Revision)
	}
	// Suppress unused import notice if server changes later.
	_ = server.NewMCPServer
}

func TestPgStorePortableConfigHardening(t *testing.T) {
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

	suffix := newPgFixtureSuffix()
	sharedNS, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Shared " + suffix, CreatedBy: "usr_owner"})
	if err != nil {
		t.Fatal(err)
	}
	personalNS, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Personal " + suffix, OwnerSubject: "usr_alice", CreatedBy: "usr_alice"})
	if err != nil {
		t.Fatal(err)
	}
	sharedName := "pc_shared_" + suffix
	personalName := "pc_personal_" + suffix
	if err := store.Create(ctx, Account{
		Name: sharedName, Label: "Shared", URL: "https://shared.example/mcp",
		AuthMode: "token", BearerToken: "tok", ConnectionNamespaceID: sharedNS.ID, ConnectionScope: ConnectionScopeShared,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, Account{
		Name: personalName, Label: "Personal", URL: "https://personal.example/mcp",
		AuthMode: "token", BearerToken: "tok", ConnectionNamespaceID: personalNS.ID, ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_alice",
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if a, ok := store.Account(sharedName); ok {
			_ = store.Delete(ctx, a.Name, a.IncarnationID, a.Revision)
		}
		if a, ok := store.Account(personalName); ok {
			_ = store.Delete(ctx, a.Name, a.IncarnationID, a.Revision)
		}
	}()

	// Personal account must be rejected.
	if _, err := store.UpdatePortableAccountConfig(ctx, personalName, PortableAccountConfig{
		Label: "Hijack", URL: "https://personal.example/mcp",
	}); !errors.Is(err, ErrPersonalAccountExposure) {
		t.Fatalf("personal UpdatePortableAccountConfig = %v, want ErrPersonalAccountExposure", err)
	}

	before, _ := store.Account(sharedName)
	noop, err := store.UpdatePortableAccountConfig(ctx, sharedName, PortableAccountConfig{
		Label: before.Label, URL: before.URL, ReadOnly: before.ReadOnly,
		DisabledTools: before.DisabledTools, ToolOverrides: before.ToolOverrides,
	})
	if err != nil || noop.Revision != before.Revision {
		t.Fatalf("noop UpdatePortableAccountConfig = %+v err=%v, want rev=%d", noop, err, before.Revision)
	}

	changed, err := store.UpdatePortableAccountConfig(ctx, sharedName, PortableAccountConfig{
		Label: "Updated", URL: before.URL, ReadOnly: true,
		DisabledTools: []string{"delete_all"},
	})
	if err != nil || changed.Revision != before.Revision+1 {
		t.Fatalf("changed UpdatePortableAccountConfig = %+v err=%v, want rev=%d", changed, err, before.Revision+1)
	}
}

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFileStoreSetSubjectAllowedRevokesSharedNamespaceManagersOnly(t *testing.T) {
	ctx := context.Background()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}

	shared, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		Label:     "Engineering",
		CreatedBy: "usr_owner",
		ManagerGrants: []ConnectionNamespaceManagerGrant{
			{Subject: "usr_operator"},
			{Subject: "usr_peer"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	personal, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		Label:        "Personal",
		OwnerSubject: "usr_operator",
		CreatedBy:    "usr_operator",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Disabling the subject revokes shared namespace grants, bumps revision,
	// and leaves the personal namespace untouched.
	revoked, err := store.SetSubjectAllowedDetailed(ctx, "usr_operator", false)
	if err != nil {
		t.Fatalf("SetSubjectAllowedDetailed(false): %v", err)
	}
	if len(revoked) != 1 || revoked[0].ID != shared.ID || revoked[0].BeforeRevision != shared.Revision || revoked[0].AfterRevision != shared.Revision+1 {
		t.Fatalf("revoked = %+v; want [{ID:%s BeforeRevision:%d AfterRevision:%d}]", revoked, shared.ID, shared.Revision, shared.Revision+1)
	}
	afterShared, ok := store.ConnectionNamespace(ctx, shared.ID)
	if !ok {
		t.Fatal("shared namespace disappeared")
	}
	if afterShared.Revision != shared.Revision+1 {
		t.Fatalf("shared revision = %d; want %d", afterShared.Revision, shared.Revision+1)
	}
	if slices.ContainsFunc(afterShared.ManagerGrants, func(g ConnectionNamespaceManagerGrant) bool { return g.Subject == "usr_operator" }) {
		t.Fatalf("shared managers still contain usr_operator: %+v", afterShared.ManagerGrants)
	}
	if !slices.ContainsFunc(afterShared.ManagerGrants, func(g ConnectionNamespaceManagerGrant) bool { return g.Subject == "usr_peer" }) {
		t.Fatalf("shared managers dropped unrelated peer: %+v", afterShared.ManagerGrants)
	}

	afterPersonal, ok := store.ConnectionNamespace(ctx, personal.ID)
	if !ok {
		t.Fatal("personal namespace disappeared")
	}
	if afterPersonal.Revision != personal.Revision {
		t.Fatalf("personal revision changed = %d; want %d", afterPersonal.Revision, personal.Revision)
	}
	if !sameManagerGrants(afterPersonal.ManagerGrants, []ConnectionNamespaceManagerGrant{{Subject: "usr_operator"}}) {
		t.Fatalf("personal managers changed: %+v", afterPersonal.ManagerGrants)
	}

	// Calling SetSubjectAllowed(false) again still clears any grant that was
	// added while the subject was already disabled.
	if _, err := store.SetConnectionNamespaceManagers(ctx, shared.ID, []ConnectionNamespaceManagerGrant{
		{Subject: "usr_operator"},
		{Subject: "usr_peer"},
	}, ConnectionNamespacePrecondition{ID: shared.ID, Revision: afterShared.Revision}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSubjectAllowed(ctx, "usr_operator", false); err != nil {
		t.Fatalf("second SetSubjectAllowed(false): %v", err)
	}
	recleared, ok := store.ConnectionNamespace(ctx, shared.ID)
	if !ok {
		t.Fatal("shared namespace missing after second disable")
	}
	if slices.ContainsFunc(recleared.ManagerGrants, func(g ConnectionNamespaceManagerGrant) bool { return g.Subject == "usr_operator" }) {
		t.Fatalf("second disable kept usr_operator: %+v", recleared.ManagerGrants)
	}

	// Re-enabling must never resurrect prior shared namespace management grants.
	if err := store.SetSubjectAllowed(ctx, "usr_operator", true); err != nil {
		t.Fatalf("SetSubjectAllowed(true): %v", err)
	}
	reallowed, ok := store.ConnectionNamespace(ctx, shared.ID)
	if !ok {
		t.Fatal("shared namespace missing after re-enable")
	}
	if slices.ContainsFunc(reallowed.ManagerGrants, func(g ConnectionNamespaceManagerGrant) bool { return g.Subject == "usr_operator" }) {
		t.Fatalf("re-enable resurrected usr_operator: %+v", reallowed.ManagerGrants)
	}
}

func TestConnectionNamespaceValidationInUseAndScopeHeaders(t *testing.T) {
	mux, store, _, key, now, team, _ := hostedNamespaceConsole(t)
	ctx := context.Background()

	// Invalid labels on create return 400 validation_failed (not 502).
	for _, label := range []string{
		"!!!",
		strings.Repeat("a", maxConnectionNamespaceLabelRunes+1),
		"Bad\nName",
		"Bad\u202eName",
	} {
		body, _ := json.Marshal(map[string]string{"label": label, "scope": "shared"})
		rec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPost, "/api/connection-namespaces", string(body))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST label %q = %d; want 400: %s", label, rec.Code, rec.Body)
		}
		var payload map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload["code"] != controlCodeValidationFailed {
			t.Fatalf("POST label %q payload = %s; want code=%s", label, rec.Body, controlCodeValidationFailed)
		}
	}

	// Invalid label on update returns 400 validation_failed.
	updateBody, _ := json.Marshal(map[string]any{"label": "Bad\u200bLabel", "revision": team.Revision})
	rec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/connection-namespaces/"+team.ID, string(updateBody))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PATCH invalid label = %d; want 400: %s", rec.Code, rec.Body)
	}
	var errPayload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &errPayload); err != nil || errPayload["code"] != controlCodeValidationFailed {
		t.Fatalf("PATCH invalid label payload = %s", rec.Body)
	}

	// Invalid account displayName returns 400 validation_failed.
	for _, name := range []string{
		strings.Repeat("b", maxAccountDisplayNameRunes+1),
		"Linear\tOps",
		"Linear\u202eOps",
	} {
		body, _ := json.Marshal(map[string]any{"displayName": name})
		rec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/servers/team_notion", string(body))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PATCH displayName %q = %d; want 400: %s", name, rec.Code, rec.Body)
		}
		errPayload = nil
		if err := json.Unmarshal(rec.Body.Bytes(), &errPayload); err != nil || errPayload["code"] != controlCodeValidationFailed {
			t.Fatalf("PATCH displayName %q payload = %s", name, rec.Body)
		}
	}

	// Stale revision on server PATCH returns code=revision_mismatch.
	rec = hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodPatch, "/api/servers/team_notion", `{"displayName":"Updated","revision":999}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("PATCH stale revision = %d; want 409: %s", rec.Code, rec.Body)
	}
	errPayload = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &errPayload); err != nil || errPayload["code"] != controlCodeRevisionMismatch {
		t.Fatalf("PATCH stale revision payload = %s", rec.Body)
	}

	// Deleting a namespace owned by a connection returns namespace_has_connections.
	rec = hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodDelete, "/api/connection-namespaces/"+team.ID, fmt.Sprintf(`{"revision":%d}`, team.Revision))
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE with connection = %d; want 409: %s", rec.Code, rec.Body)
	}
	errPayload = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &errPayload); err != nil || errPayload["code"] != "namespace_has_connections" {
		t.Fatalf("DELETE with connection payload = %s; want code=namespace_has_connections", rec.Body)
	}

	// Empty namespace referenced by an active MCP client reports activeClientCount
	// and rejects delete with namespace_has_clients.
	emptyShared, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Client Bound", CreatedBy: "usr_owner"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Worker", Subject: "usr_owner", ConnectionNamespaceIDs: []string{emptyShared.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	listRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodGet, "/api/connection-namespaces", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET namespaces = %d: %s", listRec.Code, listRec.Body)
	}
	var listed []connectionNamespaceDTO
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	foundCount := -1
	for _, item := range listed {
		if item.ID == emptyShared.ID {
			foundCount = item.ActiveClientCount
			break
		}
	}
	if foundCount != 1 {
		t.Fatalf("activeClientCount = %d; want 1 in %+v", foundCount, listed)
	}

	getRec := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodGet, "/api/connection-namespaces/"+emptyShared.ID, "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET namespace = %d: %s", getRec.Code, getRec.Body)
	}
	var single connectionNamespaceDTO
	if err := json.Unmarshal(getRec.Body.Bytes(), &single); err != nil || single.ActiveClientCount != 1 {
		t.Fatalf("GET namespace dto = %+v err=%v; want ActiveClientCount=1", single, err)
	}

	rec = hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodDelete, "/api/connection-namespaces/"+emptyShared.ID, fmt.Sprintf(`{"revision":%d}`, emptyShared.Revision))
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE with active client = %d; want 409: %s", rec.Code, rec.Body)
	}
	errPayload = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &errPayload); err != nil || errPayload["code"] != "namespace_has_clients" {
		t.Fatalf("DELETE with active client payload = %s; want code=namespace_has_clients", rec.Body)
	}

	// Revoke the client, then delete shared and personal namespaces verifying scope header.
	if _, err := store.RevokeMCPClient(ctx, client.ID, "usr_owner", MCPClientPrecondition{ID: client.ID, Revision: client.Revision}); err != nil {
		t.Fatal(err)
	}
	delShared := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodDelete, "/api/connection-namespaces/"+emptyShared.ID, fmt.Sprintf(`{"revision":%d}`, emptyShared.Revision))
	if delShared.Code != http.StatusNoContent {
		t.Fatalf("DELETE shared = %d: %s", delShared.Code, delShared.Body)
	}
	if got := delShared.Header().Get("X-Synaxis-Connection-Group-Scope"); got != "shared" {
		t.Fatalf("DELETE shared scope header = %q; want shared", got)
	}

	personalNS, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		Label: "My Private Folder", OwnerSubject: "usr_owner", CreatedBy: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	delPersonal := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodDelete, "/api/connection-namespaces/"+personalNS.ID, fmt.Sprintf(`{"revision":%d}`, personalNS.Revision))
	if delPersonal.Code != http.StatusNoContent {
		t.Fatalf("DELETE personal = %d: %s", delPersonal.Code, delPersonal.Body)
	}
	if got := delPersonal.Header().Get("X-Synaxis-Connection-Group-Scope"); got != "personal" {
		t.Fatalf("DELETE personal scope header = %q; want personal", got)
	}
}

func TestPgConnectionNamespaceOffboardingAndInUseParity(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres connection namespace parity test")
	}
	ctx := context.Background()
	store, err := NewPgStore(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPgStore: %v", err)
	}
	defer store.Close()

	suffix := newPgFixtureSuffix()
	subject := "usr_pg_ns_off_" + suffix
	peer := "usr_pg_ns_peer_" + suffix
	var shared, personal ConnectionNamespace
	var clientID string
	defer func() {
		if clientID != "" {
			_, _ = store.pool.Exec(ctx, `DELETE FROM narthex_mcp_clients WHERE id=$1`, clientID)
		}
		if shared.ID != "" {
			_, _ = store.pool.Exec(ctx, `DELETE FROM narthex_connection_namespaces WHERE id=$1`, shared.ID)
		}
		if personal.ID != "" {
			_, _ = store.pool.Exec(ctx, `DELETE FROM narthex_connection_namespaces WHERE id=$1`, personal.ID)
		}
		_, _ = store.pool.Exec(ctx, `DELETE FROM narthex_subject_access WHERE subject=$1`, subject)
	}()

	shared, err = store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		Label:     "PG Offboard " + suffix,
		CreatedBy: "usr_pg_owner_" + suffix,
		ManagerGrants: []ConnectionNamespaceManagerGrant{
			{Subject: subject},
			{Subject: peer},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	personal, err = store.CreateConnectionNamespace(ctx, ConnectionNamespace{
		Label:        "PG Personal " + suffix,
		OwnerSubject: subject,
		CreatedBy:    subject,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.UpdateConnectionNamespace(ctx, ConnectionNamespace{
		ID: shared.ID, Label: "Bad\u202eName", ManagerGrants: shared.ManagerGrants,
	}, ConnectionNamespacePrecondition{ID: shared.ID, Revision: shared.Revision}); !errors.Is(err, ErrConnectionNamespaceInvalid) {
		t.Fatalf("UpdateConnectionNamespace invalid label = %v; want ErrConnectionNamespaceInvalid", err)
	}

	client, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "PG Client " + suffix, Subject: peer, ConnectionNamespaceIDs: []string{shared.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	clientID = client.ID

	if err := store.DeleteConnectionNamespace(ctx, shared.ID, ConnectionNamespacePrecondition{ID: shared.ID, Revision: shared.Revision}); !errors.Is(err, ErrConnectionNamespaceInUseByClients) || !errors.Is(err, ErrConnectionNamespaceInUse) {
		t.Fatalf("DeleteConnectionNamespace active client = %v; want ErrConnectionNamespaceInUseByClients", err)
	}

	if err := store.SetSubjectAllowed(ctx, subject, false); err != nil {
		t.Fatalf("SetSubjectAllowed(false): %v", err)
	}
	afterShared, ok := store.ConnectionNamespace(ctx, shared.ID)
	if !ok {
		t.Fatal("shared namespace missing")
	}
	if afterShared.Revision != shared.Revision+1 {
		t.Fatalf("shared revision = %d; want %d", afterShared.Revision, shared.Revision+1)
	}
	if slices.ContainsFunc(afterShared.ManagerGrants, func(g ConnectionNamespaceManagerGrant) bool { return g.Subject == subject }) {
		t.Fatalf("shared managers still contain %s: %+v", subject, afterShared.ManagerGrants)
	}
	if !slices.ContainsFunc(afterShared.ManagerGrants, func(g ConnectionNamespaceManagerGrant) bool { return g.Subject == peer }) {
		t.Fatalf("shared managers dropped peer %s: %+v", peer, afterShared.ManagerGrants)
	}
	afterPersonal, ok := store.ConnectionNamespace(ctx, personal.ID)
	if !ok || afterPersonal.Revision != personal.Revision || !sameManagerGrants(afterPersonal.ManagerGrants, []ConnectionNamespaceManagerGrant{{Subject: subject}}) {
		t.Fatalf("personal namespace changed unexpectedly: ok=%v ns=%+v", ok, afterPersonal)
	}
}

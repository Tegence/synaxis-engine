package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
)

func TestPersonalWorkloadServiceBoundaryAndSnapshot(t *testing.T) {
	h := newWorkloadConsole(t)
	ctx := context.Background()
	body := `{"name":"Personal helper","slug":"personal-helper","subject":"agt_personal","kind":"workload"}`
	client := decodeControlClient(t, h.control(platformServiceActorID, "service", http.MethodPost, "/control/v1/workload-clients", body), http.StatusCreated)
	if r := h.control(platformServiceActorID, "service", http.MethodPost, "/control/v1/workload-clients", `{"name":"Interactive backdoor","kind":"interactive"}`); r.Code != http.StatusForbidden {
		t.Fatalf("interactive service create=%d %s", r.Code, r.Body)
	}
	if r := h.control("usr_operator", "operator", http.MethodPost, "/control/v1/workload-clients", body); r.Code != http.StatusForbidden {
		t.Fatalf("operator service create=%d", r.Code)
	}
	folder, err := h.store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Personal", OwnerSubject: "usr_owner", CreatedBy: "usr_owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.Create(ctx, Account{Name: "own_source", URL: "https://personal.example/mcp", ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_owner", ConnectionNamespaceID: folder.ID}); err != nil {
		t.Fatal(err)
	}
	account, _ := h.store.Account("own_source")
	h.gateway.mu.Lock()
	h.gateway.cached[account.Name] = []cachedTool{{tool: mcp.NewTool(account.Name + "__get_item"), sourceName: "get_item", accountIncarnationID: account.IncarnationID, accountRevision: account.Revision, accountURL: account.URL}}
	h.gateway.mu.Unlock()
	path := "/control/v1/mcp-clients/" + client.ID + "/personal-connections"
	makeBody := func(owner string, ns []string, revision int64) string {
		raw, _ := json.Marshal(map[string]any{"ownerSubject": owner, "namespaceIds": ns, "scopeRevision": revision})
		return string(raw)
	}
	if r := h.control("usr_owner", "owner", http.MethodPut, path, makeBody("usr_owner", []string{folder.ID}, 1)); r.Code != http.StatusForbidden {
		t.Fatalf("human service impersonation=%d", r.Code)
	}
	if r := h.control(platformServiceActorID, "service", http.MethodPut, path, makeBody("usr_other", []string{folder.ID}, 1)); r.Code != http.StatusForbidden {
		t.Fatalf("foreign folder=%d %s", r.Code, r.Body)
	}
	if r := h.control(platformServiceActorID, "service", http.MethodPut, path, makeBody("usr_owner", []string{folder.ID}, 1)); r.Code != http.StatusOK {
		t.Fatalf("personal snapshot=%d %s", r.Code, r.Body)
	}
	grants, _ := h.store.ConnectionGrants(ctx)
	if len(grants) != 1 || !strings.HasPrefix(grants[0].ID, "cgr_self_") || !grants[0].RequireWriteApproval || grants[0].RecipientRef != client.Subject || len(grants[0].Tools) != 1 {
		t.Fatalf("snapshot=%+v", grants)
	}
	if !grants[0].PersonalWorkload || !grants[0].ExpiresAt.IsZero() || !connectionGrantAllows(grants[0], account, client.Subject, "get_item", time.Now().Add(2*365*24*time.Hour)) {
		t.Fatal("no-expiry personal agent gained a hidden annual source expiry")
	}
	expires := time.Now().UTC().Add(400 * 24 * time.Hour).Truncate(time.Second)
	renewed, _ := json.Marshal(map[string]any{"ownerSubject": "usr_owner", "namespaceIds": []string{folder.ID}, "scopeRevision": 2, "expiresAt": expires})
	if r := h.control(platformServiceActorID, "service", http.MethodPut, path, string(renewed)); r.Code != http.StatusOK {
		t.Fatalf("explicit personal expiry=%d %s", r.Code, r.Body)
	}
	grants, _ = h.store.ConnectionGrants(ctx)
	if len(grants) != 2 || grants[0].RevokedAt == nil || !grants[1].ExpiresAt.Equal(expires) || connectionGrantAllows(grants[1], account, client.Subject, "get_item", expires) {
		t.Fatalf("personal expiry did not replace old authority: %+v", grants)
	}
	if err := h.store.Create(ctx, Account{Name: "later_source", URL: "https://later.example/mcp", ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_owner", ConnectionNamespaceID: folder.ID}); err != nil {
		t.Fatal(err)
	}
	if grants, _ := h.store.ConnectionGrants(ctx); len(grants) != 2 {
		t.Fatal("folder auto expanded")
	}
	if r := h.control(platformServiceActorID, "service", http.MethodPut, path, makeBody("usr_owner", nil, 2)); r.Code != http.StatusOK {
		t.Fatalf("remove=%d %s", r.Code, r.Body)
	}
	grants, _ = h.store.ConnectionGrants(ctx)
	if grants[0].RevokedAt == nil || grants[1].RevokedAt == nil {
		t.Fatal("removed selection retained capability")
	}
	if r := h.control(platformServiceActorID, "service", http.MethodPut, "/control/v1/subjects/usr_owner/access", `{"allowed":false}`); r.Code != http.StatusOK {
		t.Fatalf("deny=%d %s", r.Code, r.Body)
	}
	if r := h.control(platformServiceActorID, "service", http.MethodPut, path, makeBody("usr_owner", []string{folder.ID}, 3)); r.Code != http.StatusForbidden {
		t.Fatalf("denied owner=%d", r.Code)
	}
	if r := h.control(platformServiceActorID, "service", http.MethodGet, "/control/v1/connection-grants", ""); r.Code != http.StatusOK {
		t.Fatalf("service list=%d", r.Code)
	}
}

type failingPersonalGrantCreateStore struct {
	*FileStore
	failOnCreate int
	creates      int
}

func (s *failingPersonalGrantCreateStore) CreateConnectionGrant(ctx context.Context, g ConnectionGrant, p AccountPolicyPrecondition) (ConnectionGrant, error) {
	s.creates++
	if s.creates == s.failOnCreate {
		return ConnectionGrant{}, ErrConnectionGrantRevision
	}
	return s.FileStore.CreateConnectionGrant(ctx, g, p)
}

func TestPersonalWorkloadValidationDelegatedAndRollback(t *testing.T) {
	h := newWorkloadConsole(t)
	ctx := context.Background()
	body := `{"name":"Personal helper","slug":"personal-helper","subject":"agt_personal","kind":"workload"}`
	client := decodeControlClient(t, h.control(platformServiceActorID, "service", http.MethodPost, "/control/v1/workload-clients", body), http.StatusCreated)
	path := "/control/v1/mcp-clients/" + client.ID + "/personal-connections"

	for _, bad := range []string{
		`{"ownerSubject":"usr_owner","connectionIds":["  "],"scopeRevision":1}`,
		`{"ownerSubject":"usr_owner","connectionIds":["bad/id"],"scopeRevision":1}`,
		`{"ownerSubject":"usr_owner","namespaceIds":["ns bad"],"scopeRevision":1}`,
		`{"ownerSubject":"usr_owner","namespaceIds":["ns?x"],"scopeRevision":1}`,
		`{"ownerSubject":"usr_owner","connectionIds":["` + strings.Repeat("a", 201) + `"],"scopeRevision":1}`,
	} {
		if r := h.control(platformServiceActorID, "service", http.MethodPut, path, bad); r.Code != http.StatusBadRequest {
			t.Fatalf("bad body %s => %d %s, want 400", bad, r.Code, r.Body)
		}
	}

	if err := h.store.Create(ctx, Account{Name: "delegated_src", URL: "https://delegated.example/mcp", ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_owner", CallerDelegated: true}); err != nil {
		t.Fatal(err)
	}
	if r := h.control(platformServiceActorID, "service", http.MethodPut, path, `{"ownerSubject":"usr_owner","connectionIds":["delegated_src"],"scopeRevision":1}`); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), controlCodeApprovalNotSupportedForDelegated) {
		t.Fatalf("caller-delegated account => %d %s, want 400 %s", r.Code, r.Body, controlCodeApprovalNotSupportedForDelegated)
	}

	for _, name := range []string{"src_a", "src_b", "src_c"} {
		if err := h.store.Create(ctx, Account{Name: name, URL: "https://" + name + ".example/mcp", ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_owner"}); err != nil {
			t.Fatal(err)
		}
		account, _ := h.store.Account(name)
		h.gateway.mu.Lock()
		h.gateway.cached[account.Name] = []cachedTool{{tool: mcp.NewTool(account.Name + "__get_item"), sourceName: "get_item", accountIncarnationID: account.IncarnationID, accountRevision: account.Revision, accountURL: account.URL}}
		h.gateway.mu.Unlock()
	}

	if r := h.control(platformServiceActorID, "service", http.MethodPut, path, `{"ownerSubject":"usr_owner","connectionIds":["src_a"],"scopeRevision":1}`); r.Code != http.StatusOK {
		t.Fatalf("seed src_a=%d %s", r.Code, r.Body)
	}
	origGrants, _ := h.store.ConnectionGrants(ctx)
	if len(origGrants) != 1 || origGrants[0].RevokedAt != nil {
		t.Fatalf("origGrants=%+v", origGrants)
	}
	origID := origGrants[0].ID

	// Fail on the second new grant during replacement (src_a -> src_b, src_c).
	// The first newly created grant must be rolled back, and src_a must stay active.
	wrapper := &failingPersonalGrantCreateStore{FileStore: h.store, failOnCreate: 2}
	verifier, _, _ := newActorVerifier(t)
	api := NewConsoleAPI(
		wrapper, h.gateway, nil, "local-password", "local-secret", "https://engine.example", "https://app.example", "",
		WithAdminToken("machine-token"), WithLocalAdminAuth(false), WithPlatformActorVerifier(verifier),
	)
	mux := http.NewServeMux()
	api.Routes(mux)
	rec := controlRequest(t, mux, h.key, h.now, platformServiceActorID, "service", http.MethodPut, path, `{"ownerSubject":"usr_owner","connectionIds":["src_b","src_c"],"scopeRevision":2}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("partial create failure => %d %s, want 409", rec.Code, rec.Body)
	}

	afterGrants, _ := h.store.ConnectionGrants(ctx)
	active := []ConnectionGrant{}
	for _, g := range afterGrants {
		if g.RevokedAt == nil {
			active = append(active, g)
		}
	}
	if len(active) != 1 || active[0].ID != origID {
		t.Fatalf("after rollback active=%+v, want only original %s", active, origID)
	}
	if len(afterGrants) != 2 {
		t.Fatalf("expected original active + 1 rolled-back grant, got %+v", afterGrants)
	}
}

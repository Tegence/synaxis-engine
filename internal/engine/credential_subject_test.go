package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"

	"narthex/backend/internal/upstreamoauth"
)

func TestFileStoreRecordsWhoGaveACredential(t *testing.T) {
	testStoreRecordsWhoGaveACredential(t, newLibraryFileStore(t))
}

func TestPgStoreRecordsWhoGaveACredential(t *testing.T) {
	testStoreRecordsWhoGaveACredential(t, newPgConnectionsStore(t))
}

// The record is written with the credential, by whichever way it came, and a
// later change that brings no credential leaves it alone.
func testStoreRecordsWhoGaveACredential(t *testing.T, store browserTestStore) {
	t.Helper()
	ctx := t.Context()
	account := linkedAccountFixture(t, store)
	expect := func(step, want string) {
		t.Helper()
		current, found := store.Account(account.Name)
		if !found || current.CredentialSubject != want {
			t.Fatalf("%s: credential of %q, want %q", step, current.CredentialSubject, want)
		}
		account = current
	}
	expect("a connection from before the record", "")
	if updated, err := store.SetBearerToken(ctx, account.Name, account.IncarnationID, "token", "usr_ada", account.Revision); err != nil || updated.CredentialSubject != "usr_ada" {
		t.Fatalf("token: %q %v", updated.CredentialSubject, err)
	}
	expect("a pasted token", "usr_ada")
	completion := Account{Name: account.Name, ClientID: "client", AccessToken: "access", RefreshToken: "refresh", CredentialSubject: "usr_ben"}
	if updated, err := store.CompleteOAuth(ctx, oauthCompletionPreconditionForAccount(account), completion); err != nil || updated.CredentialSubject != "usr_ben" {
		t.Fatalf("sign-in: %q %v", updated.CredentialSubject, err)
	}
	expect("a sign-in", "usr_ben")
	if err := store.UpdateTokens(ctx, account.Name, account.IncarnationID, "access-2", "refresh-2"); err != nil {
		t.Fatal(err)
	}
	expect("a refresh by the Engine", "usr_ben")
	renamed := account
	renamed.Label = "Renamed"
	if err := store.Upsert(ctx, renamed); err != nil {
		t.Fatal(err)
	}
	expect("a whole-row write", "usr_ben")
}

func TestFinishConnectRecordsWhoSignedIn(t *testing.T) {
	g := newConnectorTestGateway(t, map[string][]string{"notion": {}})
	account, _ := g.store.Account("notion")
	account.URL, account.AuthMode = "https://mcp.example/mcp", "oauth"
	if err := g.store.Upsert(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	account, _ = g.store.Account("notion")
	c := NewConnector(g.store, g)
	c.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
		return &upstreamoauth.Tokens{AccessToken: "access"}, nil
	}
	precondition := oauthCompletionPreconditionForAccount(account)
	for _, pending := range []pendingConnect{
		{actorSubject: "usr_ada"},
		{actorSubject: "usr_ben", targets: []pendingConnectTarget{{Name: account.Name, URL: account.URL, AccountPrecondition: precondition}}},
	} {
		pending.name, pending.url, pending.accountExisted, pending.accountPrecondition = account.Name, account.URL, true, precondition
		pending.meta, pending.created = &upstreamoauth.Metadata{TokenEndpoint: "https://auth.example/token"}, time.Now()
		if err := c.putPending(t.Context(), "state", &pending); err != nil {
			t.Fatal(err)
		}
		// The upstream is not real, so registering its tools may fail after
		// the credential is stored.
		_, _ = c.FinishConnectResult(t.Context(), "state", "code")
		if current, _ := g.store.Account(account.Name); current.CredentialSubject != pending.actorSubject || current.AccessToken != "access" {
			t.Fatalf("signed in by %q, want %q", current.CredentialSubject, pending.actorSubject)
		}
	}
}

func TestSubjectConnectionsNamesWhatRunsOnTheirSignIn(t *testing.T) {
	mux, store, _, key, now, team, private := hostedNamespaceConsole(t)
	ctx := t.Context()
	for _, account := range store.Accounts() {
		if err := store.Delete(ctx, account.Name, account.IncarnationID, account.Revision); err != nil {
			t.Fatal(err)
		}
	}
	add := func(a Account) {
		t.Helper()
		a.URL = "https://" + strings.ReplaceAll(a.Name, "_", "-") + ".example/mcp"
		if a.ConnectionNamespaceID == "" {
			a.ConnectionNamespaceID = team.ID
		}
		if err := store.Create(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	add(Account{Name: "slack", Label: "Slack", AuthMode: "oauth", AccessToken: "x", CredentialSubject: "usr_ada"})
	add(Account{Name: "crm", AuthMode: "token", BearerToken: "x", CredentialSubject: "usr_ada"})
	add(Account{Name: "signed_out", AuthMode: "oauth", CredentialSubject: "usr_ada"})
	add(Account{Name: "colleague", AuthMode: "oauth", RefreshToken: "x", CredentialSubject: "usr_ben"})
	add(Account{Name: "platform", AuthMode: "token", BearerToken: "x", CredentialSubject: platformServiceActorID})
	add(Account{Name: "old", AuthMode: "token", BearerToken: "x"})
	add(Account{Name: "own", AuthMode: "token", BearerToken: "x", CredentialSubject: "usr_ada", ConnectionScope: ConnectionScopePersonal, OwnerSubject: "usr_ada", ConnectionNamespaceID: private.ID})

	const path = "/control/v1/subjects/usr_ada/connections"
	for _, caller := range []struct{ user, role string }{{"usr_admin", "admin"}, {platformServiceActorID, "service"}} {
		response := hostedNamespaceRequest(t, mux, key, now, caller.user, caller.role, http.MethodGet, path, "")
		if got, want := strings.TrimSpace(response.Body.String()), `{"connections":[{"id":"slack","name":"Slack"},{"id":"crm","name":"crm"}],"unrecorded":1}`; response.Code != http.StatusOK || got != want {
			t.Fatalf("%s: %d %s, want %s", caller.role, response.Code, got, want)
		}
	}
	for _, refused := range []struct {
		user, role, method string
		status             int
	}{{"usr_operator", "operator", http.MethodGet, http.StatusForbidden}, {"usr_admin", "admin", http.MethodPost, http.StatusMethodNotAllowed}} {
		if response := hostedNamespaceRequest(t, mux, key, now, refused.user, refused.role, refused.method, path, ""); response.Code != refused.status {
			t.Fatalf("%s %s: %d, want %d", refused.role, refused.method, response.Code, refused.status)
		}
	}

	// The connection list says it to whoever may sign in to it again.
	signedInBy := func(user, role string) map[string]string {
		t.Helper()
		response := hostedNamespaceRequest(t, mux, key, now, user, role, http.MethodGet, "/api/servers", "")
		var servers []serverDTO
		if err := json.Unmarshal(response.Body.Bytes(), &servers); err != nil {
			t.Fatalf("%v in %s", err, response.Body)
		}
		people := map[string]string{}
		for _, server := range servers {
			if server.SignedInBy != "" {
				people[server.ToolPrefix] = server.SignedInBy
			}
		}
		return people
	}
	if people := signedInBy("usr_admin", "admin"); people["slack"] != "usr_ada" || people["colleague"] != "usr_ben" || people["platform"] != "" || people["signed_out"] != "" {
		t.Fatalf("an admin sees %v", people)
	}
	// usr_operator manages the Team folder; usr_other manages nothing.
	if people := signedInBy("usr_operator", "operator"); people["slack"] != "usr_ada" {
		t.Fatalf("a folder manager sees %v", people)
	}
	if people := signedInBy("usr_other", "operator"); len(people) != 0 {
		t.Fatalf("a member who manages nothing sees %v", people)
	}
}

func TestPastedTokenRecordsWhoPastedIt(t *testing.T) {
	mux, store, gw, key, now, team, _ := hostedNamespaceConsole(t)
	gw.listTools = func(context.Context, Account) ([]mcp.Tool, error) { return nil, nil }
	if err := store.Create(t.Context(), Account{Name: "crm", URL: "https://crm.example/mcp", AuthMode: "token", BearerToken: "old", CredentialSubject: "usr_ada", ConnectionNamespaceID: team.ID}); err != nil {
		t.Fatal(err)
	}
	if response := hostedNamespaceRequest(t, mux, key, now, "usr_admin", "admin", http.MethodPut, "/api/servers/crm/token", `{"token":"new"}`); response.Code != http.StatusOK {
		t.Fatalf("token: %d %s", response.Code, response.Body)
	}
	if current, _ := store.Account("crm"); current.BearerToken != "new" || current.CredentialSubject != "usr_admin" {
		t.Fatalf("the token is recorded as %q's", current.CredentialSubject)
	}
}

package engine

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"
)

type leavingTestStore interface {
	browserTestStore
	ConnectionGrantStore
	SubjectAccountEraser
	PutLinkedOAuthFlow(context.Context, LinkedOAuthFlow) error
}

func TestFileLeavingSubjectTakesTheirAccounts(t *testing.T) {
	testLeavingSubjectTakesTheirAccounts(t, newLibraryFileStore(t))
}

func TestPgLeavingSubjectTakesTheirAccounts(t *testing.T) {
	testLeavingSubjectTakesTheirAccounts(t, newPgConnectionsStore(t))
}

// A member who leaves takes every credential that was only theirs. The
// colleague's, and what the workspace shares, stay.
func testLeavingSubjectTakesTheirAccounts(t *testing.T, store leavingTestStore) {
	t.Helper()
	ctx, suffix := t.Context(), newPgFixtureSuffix()
	leaver, colleague := "usr_leaver_"+suffix, "usr_stays_"+suffix
	shared := linkedAccountFixture(t, store)
	provider := &fakeSignInBrowser{}
	service := &BrowserSignInService{provider: provider, flows: store, accounts: store, store: store}
	personal := map[string]Account{}
	for _, owner := range []string{leaver, colleague} {
		folder, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Folder " + owner, OwnerSubject: owner, CreatedBy: owner})
		if err != nil {
			t.Fatal(err)
		}
		name := "own_" + owner[4:]
		if pg, ok := store.(*PgStore); ok {
			t.Cleanup(func() {
				cleanupPgConnectionFixture(t, pg, name, folder.Label)
				for _, table := range []string{"narthex_linked_accounts", "narthex_website_accounts", "narthex_integration_accounts", "narthex_linked_oauth_flows", "narthex_browser_sign_ins"} {
					_, _ = pg.pool.Exec(context.Background(), `DELETE FROM `+table+` WHERE owner_subject=$1`, owner)
				}
				_, _ = pg.pool.Exec(context.Background(), `DELETE FROM narthex_subject_access WHERE subject=$1`, owner)
			})
		}
		if err := store.Create(ctx, Account{Name: name, URL: "https://mail.example/mcp", AuthMode: "token", BearerToken: "own-token",
			ConnectionScope: ConnectionScopePersonal, OwnerSubject: owner, ConnectionNamespaceID: folder.ID}); err != nil {
			t.Fatal(err)
		}
		personal[owner], _ = store.Account(name)
		linked := LinkedAccountRecord{ConnectionID: shared.Name, OwnerSubject: owner, DisplayName: "Linked", BearerToken: "linked-token"}
		if _, err := store.CreateLinkedAccount(ctx, linked, accountPolicyPrecondition(shared)); err != nil {
			t.Fatal(err)
		}
		for _, record := range []LinkedAccountRecord{websiteAccountFixture(owner), integrationTokenFixture(owner), integrationOAuthFixture(owner)} {
			if _, err := store.CreateLinkedAccount(ctx, record, AccountPolicyPrecondition{}); err != nil {
				t.Fatal(err)
			}
		}
		flow := LinkedOAuthFlow{StateHash: oauthLinkHash("state" + owner), ProofHash: oauthLinkHash("proof" + owner), Subject: owner, Provider: "linkedin",
			ConnectionID: shared.Name, Parent: accountPolicyPrecondition(shared), ExpiresAt: time.Now().Add(5 * time.Minute)}
		if err := store.PutLinkedOAuthFlow(ctx, flow); err != nil {
			t.Fatal(err)
		}
		if _, err := service.start(ctx, BrowserSignIn{OwnerSubject: owner, ConnectionID: shared.Name, Parent: accountPolicyPrecondition(shared), DisplayName: "Open", WebsiteURL: "https://www.linkedin.com/login"}); err != nil {
			t.Fatal(err)
		}
	}
	// A share that was ended still points at the personal connection.
	grant, err := store.CreateConnectionGrant(ctx, ConnectionGrant{Name: "Old share", ConnectionID: personal[leaver].Name, IncarnationID: personal[leaver].IncarnationID,
		SourceRevision: personal[leaver].Revision, OwnerSubject: leaver, CreatedBy: leaver, RecipientKind: "subject", RecipientRef: colleague,
		RecipientSubjects: []string{colleague}, Tools: []string{"read_mail"}, ExpiresAt: time.Now().Add(time.Hour), RequireWriteApproval: true}, accountPolicyPrecondition(personal[leaver]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeConnectionGrant(ctx, grant.ID, grant.Revision); err != nil {
		t.Fatal(err)
	}

	c := &ConsoleAPI{store: store, gw: NewGateway(store, nil), browserSignIn: service}
	for range 2 { // and again, as when an administrator tries a second time
		if err := c.eraseLeavingSubject(ctx, leaver, "platform:usr_admin"); err != nil {
			t.Fatal(err)
		}
	}

	left := func(owner string) (linked, folders int, own bool, signIns []string) {
		records, err := store.LinkedAccounts(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		namespaces, err := store.ConnectionNamespaces(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range namespaces {
			if n.OwnerSubject == owner {
				folders++
			}
		}
		flows, err := store.BrowserSignIns(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range flows {
			if f.OwnerSubject == owner {
				signIns = append(signIns, f.State)
			}
		}
		_, own = store.Account(personal[owner].Name)
		return len(records), folders, own, signIns
	}
	if linked, folders, own, signIns := left(leaver); linked != 0 || folders != 0 || own || !slices.Equal(signIns, []string{"cleanup"}) {
		t.Fatalf("left behind: %d linked accounts, %d folders, personal connection %v, sign-ins %v", linked, folders, own, signIns)
	}
	if linked, folders, own, signIns := left(colleague); linked != 4 || folders != 1 || !own || !slices.Equal(signIns, []string{"ready"}) {
		t.Fatalf("a colleague lost something: %d linked accounts, %d folders, personal connection %v, sign-ins %v", linked, folders, own, signIns)
	}
	if store.Token(shared.Name) != "legacy-credential" {
		t.Fatal("a shared connection lost its sign-in")
	}
	if pg, ok := store.(*PgStore); ok {
		var flows int
		if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM narthex_linked_oauth_flows WHERE owner_subject=$1`, leaver).Scan(&flows); err != nil || flows != 0 {
			t.Fatalf("an unfinished provider sign-in survived: %d %v", flows, err)
		}
	}
}

// Being denied is not leaving: a lower role can be raised again, and the
// person then finds their own connections as they were.
func TestSubjectAccessErasesOnlyForALeaver(t *testing.T) {
	mux, store, _, key, now, _, _ := hostedNamespaceConsole(t)
	ctx := t.Context()
	if _, err := store.CreateLinkedAccount(ctx, integrationTokenFixture("usr_ada"), AccountPolicyPrecondition{}); err != nil {
		t.Fatal(err)
	}
	put := func(body string) int {
		return hostedNamespaceRequest(t, mux, key, now, "usr_admin", "admin", http.MethodPut, "/control/v1/subjects/usr_ada/access", body).Code
	}
	count := func() int {
		records, err := store.LinkedAccounts(ctx, "usr_ada")
		if err != nil {
			t.Fatal(err)
		}
		return len(records)
	}
	if code := put(`{"allowed":true,"leaving":true}`); code != http.StatusBadRequest || count() != 1 {
		t.Fatalf("allowed and leaving = %d, %d accounts", code, count())
	}
	if code := put(`{"allowed":false}`); code != http.StatusOK || count() != 1 {
		t.Fatalf("denied = %d, %d accounts", code, count())
	}
	if code := put(`{"allowed":false,"leaving":true}`); code != http.StatusOK || count() != 0 {
		t.Fatalf("left = %d, %d accounts", code, count())
	}
}

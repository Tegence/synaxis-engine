package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func collaborationFixture(t *testing.T, library LibraryStore) (LibraryArtifact, LibraryArtifactVersion) {
	t.Helper()
	a, v, err := library.CreateLibraryArtifactWithInitialVersion(context.Background(), LibraryArtifact{Title: "Shared research", Origin: LibraryArtifactOriginHuman, CreatedBy: "usr_owner"}, LibraryArtifactVersion{Format: LibraryArtifactFormatMarkdown, Body: "# Research\nVersion one", CreatedBy: "usr_owner"})
	if err != nil {
		t.Fatal(err)
	}
	return a, v
}

func exerciseCollaboration(t *testing.T, library LibraryStore, store LibraryCollaborationStore) {
	t.Helper()
	ctx := context.Background()
	a, first := collaborationFixture(t, library)
	if pg, ok := library.(*PgStore); ok {
		t.Cleanup(func() {
			for _, query := range []string{
				`DELETE FROM narthex_library_artifact_versions WHERE artifact_id=$1`,
				`DELETE FROM narthex_library_artifacts WHERE id=$1`,
			} {
				if _, err := pg.pool.Exec(ctx, query, a.ID); err != nil {
					t.Errorf("clean up collaboration fixture: %v", err)
				}
			}
		})
	}
	admin := LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner", DisplayName: "Ada Lovelace"}
	call := func(actor LibraryCollaborationActor, req LibraryCollaborationRequest) (LibraryCollaborationResult, error) {
		req.ArtifactID = a.ID
		return store.Collaborate(ctx, actor, req)
	}
	grant, err := call(admin, LibraryCollaborationRequest{Operation: "grant", Kind: "guest", Label: "Design reviewer", Role: "view"})
	if err != nil {
		t.Fatal(err)
	}
	if len(grant.Token) != 43 {
		t.Fatal("missing one-time capability")
	}
	guest := LibraryCollaborationActor{Kind: "capability", Ref: grant.Grant.ID, Token: grant.Token}
	// Non-admins cannot update grants; upgrading the active guest grant in-place
	// preserves its capability token and lifts its role immediately.
	if _, err = call(guest, LibraryCollaborationRequest{Operation: "update_grant", GrantID: grant.Grant.ID, Role: "edit"}); !errors.Is(err, ErrCollaborationForbidden) {
		t.Fatal("guest updated own grant", err)
	}
	futureExpiry := time.Now().UTC().Add(48 * time.Hour)
	updatedGrant, err := call(admin, LibraryCollaborationRequest{Operation: "update_grant", GrantID: grant.Grant.ID, Role: "edit", ExpiresAt: &futureExpiry})
	if err != nil || updatedGrant.Grant == nil || updatedGrant.Grant.Role != "edit" || updatedGrant.Grant.ExpiresAt == nil {
		t.Fatalf("update_grant role+expiry=%+v err=%v", updatedGrant, err)
	}
	clearedExpiry, err := call(admin, LibraryCollaborationRequest{Operation: "update_grant", GrantID: grant.Grant.ID, ClearExpiry: true})
	if err != nil || clearedExpiry.Grant == nil || clearedExpiry.Grant.Role != "edit" || clearedExpiry.Grant.ExpiresAt != nil {
		t.Fatalf("update_grant clearExpiry=%+v err=%v", clearedExpiry, err)
	}
	read, err := call(guest, LibraryCollaborationRequest{Operation: "read"})
	if err != nil || read.Version.Body != first.Body || read.Role != "edit" || read.Version.CreatedBy != "" || read.ExpiresAt != nil {
		t.Fatalf("read=%+v err=%v", read, err)
	}
	if _, err = call(LibraryCollaborationActor{Kind: "capability", Ref: grant.Grant.ID, Token: strings.Repeat("x", 43)}, LibraryCollaborationRequest{Operation: "read"}); !errors.Is(err, ErrCollaborationUnavailable) {
		t.Fatal("wrong token read succeeded", err)
	}
	if _, err = call(guest, LibraryCollaborationRequest{Operation: "grants"}); !errors.Is(err, ErrCollaborationForbidden) {
		t.Fatal("guest listed grants", err)
	}
	if _, err = call(guest, LibraryCollaborationRequest{Operation: "grant", Kind: "guest", Label: "Escalation", Role: "edit"}); !errors.Is(err, ErrCollaborationForbidden) {
		t.Fatal("guest granted access", err)
	}
	comment := LibraryCollaborationRequest{Operation: "comment", RequestID: "comment-one", VersionID: first.ID, Quote: "Version one", Body: "Please include the support owner."}
	if _, err = call(guest, comment); err != nil {
		t.Fatal(err)
	}
	if result, err := call(guest, comment); err != nil || !result.Replayed {
		t.Fatal("comment retry duplicated", err)
	}
	read, _ = call(guest, LibraryCollaborationRequest{Operation: "read"})
	if len(read.Threads) != 1 || read.Threads[0].VersionID != first.ID || read.Threads[0].Comments[0].AuthorKind != "guest" {
		t.Fatalf("thread=%+v", read.Threads)
	}
	for _, req := range []LibraryCollaborationRequest{{Operation: "reply", RequestID: "reply-one", ThreadID: read.Threads[0].ID, Body: "Confirmed."}, {Operation: "resolve", RequestID: "resolve-one", ThreadID: read.Threads[0].ID, Resolved: true}} {
		if _, err = call(guest, req); err != nil {
			t.Fatal(err)
		}
	}
	edit := LibraryCollaborationRequest{Operation: "edit", RequestID: "edit-one", VersionID: first.ID, ExpectedDigest: first.Digest, Body: "# Research\nVersion two"}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := edit
			req.RequestID += string(rune('a' + i))
			_, err := call(guest, req)
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, ErrCollaborationConflict) {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("CAS success=%d conflict=%d", success, conflict)
	}
	versions, err := library.LibraryArtifactVersions(ctx, a.ID)
	if err != nil || len(versions) != 2 || versions[0].Body != first.Body || versions[1].RedactionStatus != LibraryRedactionPending || !strings.Contains(versions[1].Changelog, "Design reviewer") {
		t.Fatalf("immutable versions=%+v err=%v", versions, err)
	}
	for _, suffix := range []string{"a", "b"} {
		retry := edit
		retry.RequestID += suffix
		result, err := call(guest, retry)
		if err == nil && (!result.Replayed || result.Version.Version != 2) {
			t.Fatal("edit replay lost its saved version")
		}
		if err != nil && !errors.Is(err, ErrCollaborationConflict) {
			t.Fatal(err)
		}
	}
	read, _ = call(guest, LibraryCollaborationRequest{Operation: "read"})
	if read.Version.Version != 2 || read.Threads[0].Version != 1 || read.Threads[0].ResolvedAt == nil {
		t.Fatalf("live read=%+v", read)
	}
	// A grant covers the current and later versions, never what came before it.
	if len(read.Versions) != 0 {
		t.Fatalf("guest saw the version timeline=%+v", read.Versions)
	}
	if older, err := call(guest, LibraryCollaborationRequest{Operation: "version", VersionID: first.ID}); !errors.Is(err, ErrCollaborationForbidden) || older.Version != nil {
		t.Fatalf("guest read an older version=%+v err=%v", older, err)
	}
	read, err = call(admin, LibraryCollaborationRequest{Operation: "read"})
	if err != nil {
		t.Fatal(err)
	}
	if len(read.Versions) != 2 || read.Versions[0].Version != 2 || read.Versions[1].Version != 1 || read.Versions[1].ID != first.ID {
		t.Fatalf("version timeline=%+v", read.Versions)
	}
	older, err := call(admin, LibraryCollaborationRequest{Operation: "version", VersionID: first.ID})
	if err != nil || older.Version == nil || older.Version.ID != first.ID || older.Version.Body != first.Body || older.Version.CreatedBy != "" {
		t.Fatalf("version read=%+v err=%v", older, err)
	}
	if _, err = call(admin, LibraryCollaborationRequest{Operation: "version", VersionID: "missing_ver"}); !errors.Is(err, ErrCollaborationUnavailable) {
		t.Fatalf("missing version read err=%v", err)
	}
	// Admin actions attribute to DisplayName rather than opaque Ref.
	if _, err = call(admin, LibraryCollaborationRequest{Operation: "comment", RequestID: "admin-comment", VersionID: read.Version.ID, Body: "Owner note"}); err != nil {
		t.Fatal(err)
	}
	afterAdminComment, err := call(admin, LibraryCollaborationRequest{Operation: "read"})
	if err != nil || len(afterAdminComment.Threads) != 2 || afterAdminComment.Threads[1].Comments[0].Author != "Ada Lovelace" {
		t.Fatalf("admin display name attribution=%+v err=%v", afterAdminComment.Threads, err)
	}
	if _, err = call(admin, LibraryCollaborationRequest{Operation: "comment", RequestID: "null-quote", VersionID: read.Version.ID, Quote: "Version\x00two", Body: "Bad quote"}); !errors.Is(err, ErrCollaborationInvalid) {
		t.Fatalf("null byte quote accepted err=%v", err)
	}
	for _, tc := range []struct {
		id   string
		body string
	}{
		{id: "edit-empty", body: ""},
		{id: "edit-whitespace", body: "   \n\t  "},
		{id: "edit-null", body: "hello\x00world"},
	} {
		if _, err = call(admin, LibraryCollaborationRequest{Operation: "edit", RequestID: tc.id, VersionID: read.Version.ID, ExpectedDigest: read.Version.Digest, Body: tc.body}); !errors.Is(err, ErrCollaborationInvalid) {
			t.Fatalf("%s accepted err=%v, want ErrCollaborationInvalid", tc.id, err)
		}
	}
	afterBadEdit, err := call(admin, LibraryCollaborationRequest{Operation: "read"})
	if err != nil || afterBadEdit.Version == nil || afterBadEdit.Version.ID != read.Version.ID {
		t.Fatalf("rejected edit changed head version: %+v err=%v", afterBadEdit.Version, err)
	}
	subjectGrant, err := call(admin, LibraryCollaborationRequest{Operation: "grant", Kind: "subject", Recipient: "usr_commenter", Label: "Commenter", Role: "comment"})
	if err != nil {
		t.Fatal(err)
	}
	subject := LibraryCollaborationActor{Kind: "subject", Ref: "usr_commenter"}
	if _, err = call(subject, LibraryCollaborationRequest{Operation: "edit", RequestID: "forbidden-edit"}); !errors.Is(err, ErrCollaborationForbidden) {
		t.Fatal("commenter edited", err)
	}
	if _, err = call(subject, LibraryCollaborationRequest{Operation: "version", VersionID: first.ID}); !errors.Is(err, ErrCollaborationForbidden) {
		t.Fatal("member read an older version", err)
	}
	listed, err := store.CollaborationArtifacts(ctx, subject)
	if err != nil || len(listed) != 1 || listed[0].ArtifactID != a.ID {
		t.Fatalf("list=%+v err=%v", listed, err)
	}
	if pg, ok := store.(*PgStore); ok {
		var raw string
		if err = pg.pool.QueryRow(ctx, `SELECT state FROM narthex_library_collaborations WHERE artifact_id=$1`, a.ID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(raw, "Design reviewer") || strings.Contains(raw, "support owner") || strings.Contains(raw, grant.Token) {
			t.Fatal("sensitive collaboration state is plaintext")
		}
	}
	grants, _ := call(admin, LibraryCollaborationRequest{Operation: "grants"})
	raw, _ := json.Marshal(grants)
	if strings.Contains(string(raw), grant.Token) || strings.Contains(string(raw), "tokenHash") {
		t.Fatal("list exposed capability material")
	}
	if _, err = call(admin, LibraryCollaborationRequest{Operation: "revoke", GrantID: grant.Grant.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err = call(admin, LibraryCollaborationRequest{Operation: "update_grant", GrantID: grant.Grant.ID, Role: "view"}); !errors.Is(err, ErrCollaborationConflict) {
		t.Fatalf("updated revoked grant err=%v", err)
	}
	if _, err = call(admin, LibraryCollaborationRequest{Operation: "revoke", GrantID: subjectGrant.Grant.ID}); err != nil {
		t.Fatal(err)
	}
	if pg, ok := store.(*PgStore); ok {
		var count int
		if err = pg.pool.QueryRow(ctx, `SELECT count(*) FROM narthex_library_collaboration_principals WHERE artifact_id=$1 AND principal_hash=$2`, a.ID, collaborationPrincipal(subject)).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("revoked subject principal index remained count=%d", count)
		}
	}
	if _, err = call(guest, comment); !errors.Is(err, ErrCollaborationUnavailable) {
		t.Fatal("revoked retry succeeded", err)
	}
	if _, err = call(guest, LibraryCollaborationRequest{Operation: "read"}); !errors.Is(err, ErrCollaborationUnavailable) {
		t.Fatal("revoked read succeeded", err)
	}
}

func TestLibraryCollaborationFileContract(t *testing.T) {
	store := newLibraryFileStore(t)
	exerciseCollaboration(t, store, store)
}

func TestPgLibraryCollaborationContract(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL")
	}
	store, err := NewPgStore(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	// Register the pool first so fixture cleanup runs before it closes.
	t.Cleanup(store.Close)
	cipher, err := NewCipher(base64.RawStdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	store.SetCipher(cipher)
	exerciseCollaboration(t, store, store)
}

func TestLibraryCollaborationExpiryAndClientEpoch(t *testing.T) {
	now := time.Now().UTC()
	expiry := now
	state := libraryCollaborationState{Grants: []libraryCollaborationGrantRecord{{LibraryCollaborationGrant: LibraryCollaborationGrant{Kind: "subject", Recipient: "usr_member", Role: "edit", ExpiresAt: &expiry}}}}
	if _, _, _, ok := collaborationAccess(state, LibraryCollaborationActor{Kind: "subject", Ref: "usr_member"}, now); ok {
		t.Fatal("expiry boundary allowed")
	}
	store := newLibraryFileStore(t)
	client := newAuthoringLeaseMCPClient(t, store, "usr_agent")
	a, _ := collaborationFixture(t, store)
	admin := LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner"}
	_, err := store.Collaborate(context.Background(), admin, LibraryCollaborationRequest{Operation: "grant", ArtifactID: a.ID, Kind: "client", Recipient: client.ID, Label: "Local agent", Role: "edit"})
	if err != nil {
		t.Fatal(err)
	}
	actor := LibraryCollaborationActor{Kind: "client", Ref: client.ID, Subject: client.Subject, Epoch: client.Epoch}
	if _, err = store.Collaborate(context.Background(), actor, LibraryCollaborationRequest{Operation: "read", ArtifactID: a.ID}); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	durable, _ := store.mcpClientByIDLocked(client.ID)
	durable.Epoch = "rotated-epoch"
	store.mu.Unlock()
	if _, err = store.Collaborate(context.Background(), actor, LibraryCollaborationRequest{Operation: "read", ArtifactID: a.ID}); !errors.Is(err, ErrCollaborationUnavailable) {
		t.Fatal("stale endpoint accepted", err)
	}
	actor.Epoch = "rotated-epoch"
	if _, err = store.Collaborate(context.Background(), actor, LibraryCollaborationRequest{Operation: "read", ArtifactID: a.ID}); !errors.Is(err, ErrCollaborationUnavailable) {
		t.Fatal("new epoch inherited old grant", err)
	}
}

func TestLibraryCollaborationPersistenceAndRollback(t *testing.T) {
	store := newLibraryFileStore(t)
	a, v := collaborationFixture(t, store)
	admin := LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner"}
	ctx := context.Background()
	created, err := store.Collaborate(ctx, admin, LibraryCollaborationRequest{Operation: "grant", ArtifactID: a.ID, Kind: "guest", Label: "Saved guest", Role: "edit"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), created.Token) {
		t.Fatal("raw bearer persisted")
	}
	restarted, err := LoadFileStore(store.path)
	if err != nil {
		t.Fatal(err)
	}
	guest := LibraryCollaborationActor{Kind: "capability", Ref: created.Grant.ID, Token: created.Token}
	if _, err = restarted.Collaborate(ctx, guest, LibraryCollaborationRequest{Operation: "read", ArtifactID: a.ID}); err != nil {
		t.Fatal(err)
	}
	restarted.path = t.TempDir()
	if _, err = restarted.Collaborate(ctx, guest, LibraryCollaborationRequest{Operation: "edit", ArtifactID: a.ID, RequestID: "failed-write", VersionID: v.ID, ExpectedDigest: v.Digest, Body: "must not persist"}); err == nil {
		t.Fatal("failed disk write succeeded")
	}
	read, err := restarted.Collaborate(ctx, guest, LibraryCollaborationRequest{Operation: "read", ArtifactID: a.ID})
	if err != nil || read.Version.ID != v.ID {
		t.Fatal("failed save mutated state", err)
	}
}

func TestLibraryCollaborationReceiptRingEvictionAndGrantChurn(t *testing.T) {
	now := time.Now().UTC()
	artifact := LibraryArtifact{ID: "libart_ring", Title: "Busy doc"}
	v1 := LibraryArtifactVersion{ID: "libver_1", ArtifactID: artifact.ID, Version: 1, Format: LibraryArtifactFormatMarkdown, Body: "Body", Digest: "d1", CreatedAt: now}
	admin := LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner", DisplayName: "Owner"}
	state := libraryCollaborationState{
		Threads: []LibraryCollaborationThread{{ID: "th_1", VersionID: v1.ID, Version: 1}},
	}
	for i := 0; i < maxCollaborationReceipts; i++ {
		state.Receipts = append(state.Receipts, libraryCollaborationReceipt{Key: "old-" + string(rune('a'+(i%26))), Digest: "d"})
	}
	req := LibraryCollaborationRequest{Operation: "resolve", ArtifactID: artifact.ID, RequestID: "after-cap", ThreadID: "th_1", Resolved: true}
	if _, _, changed, err := applyCollaboration(&state, artifact, []LibraryArtifactVersion{v1}, admin, req, now); err != nil || !changed {
		t.Fatalf("receipt cap bricked collaboration: changed=%v err=%v", changed, err)
	}
	if len(state.Receipts) != maxCollaborationReceipts {
		t.Fatalf("receipts length=%d want %d", len(state.Receipts), maxCollaborationReceipts)
	}
	// Replay of the newly appended receipt still succeeds.
	replayed, _, changed, err := applyCollaboration(&state, artifact, []LibraryArtifactVersion{v1}, admin, req, now)
	if err != nil || changed || !replayed.Replayed {
		t.Fatalf("recent receipt replay failed: replayed=%+v changed=%v err=%v", replayed, changed, err)
	}

	// Revoked grants do not exhaust the active grant limit and prune once stored grants exceed cap.
	revokedAt := now.Add(-time.Minute)
	state.Grants = make([]libraryCollaborationGrantRecord, 0, maxCollaborationStoredGrants)
	for i := 0; i < maxCollaborationStoredGrants; i++ {
		state.Grants = append(state.Grants, libraryCollaborationGrantRecord{
			LibraryCollaborationGrant: LibraryCollaborationGrant{ID: "old", ArtifactID: artifact.ID, Kind: "guest", Label: "Old", Role: "view", RevokedAt: &revokedAt},
		})
	}
	created, _, changed, err := applyCollaboration(&state, artifact, []LibraryArtifactVersion{v1}, admin, LibraryCollaborationRequest{
		Operation: "grant", ArtifactID: artifact.ID, Kind: "guest", Label: "Fresh guest", Role: "comment",
	}, now)
	if err != nil || !changed || created.Grant == nil {
		t.Fatalf("grant after revoked churn failed: created=%+v changed=%v err=%v", created, changed, err)
	}
	if len(state.Grants) != maxCollaborationStoredGrants {
		t.Fatalf("stored grants=%d want %d", len(state.Grants), maxCollaborationStoredGrants)
	}
}

// Display names can change or repeat, so the record keeps stable actor IDs,
// and readers never see them.
func TestLibraryCollaborationRecordsStableActors(t *testing.T) {
	now := time.Now().UTC()
	artifact := LibraryArtifact{ID: "libart_actor", Title: "Doc"}
	versions := []LibraryArtifactVersion{{ID: "libver_1", ArtifactID: artifact.ID, Version: 1, Format: LibraryArtifactFormatMarkdown, Body: "Body", Digest: "d1", CreatedAt: now}}
	admin := LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner", DisplayName: "Sam"}
	state := libraryCollaborationState{}
	apply := func(req LibraryCollaborationRequest) LibraryCollaborationResult {
		t.Helper()
		result, _, _, err := applyCollaboration(&state, artifact, versions, admin, req, now)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	grant := apply(LibraryCollaborationRequest{Operation: "grant", Kind: "guest", Label: "Guest", Role: "view"}).Grant
	apply(LibraryCollaborationRequest{Operation: "update_grant", GrantID: grant.ID, Role: "edit"})
	apply(LibraryCollaborationRequest{Operation: "revoke", GrantID: grant.ID})
	if g := state.Grants[0]; g.CreatedBy != "usr_owner" || g.UpdatedBy != "usr_owner" || g.RevokedBy != "usr_owner" {
		t.Fatalf("grant actors=%q %q %q", g.CreatedBy, g.UpdatedBy, g.RevokedBy)
	}
	apply(LibraryCollaborationRequest{Operation: "comment", RequestID: "c1", VersionID: "libver_1", Body: "Note"})
	threadID := state.Threads[0].ID
	apply(LibraryCollaborationRequest{Operation: "resolve", RequestID: "r1", ThreadID: threadID, Resolved: true})
	if thread := state.Threads[0]; thread.Comments[0].AuthorRef != "usr_owner" || thread.ResolvedByRef != "usr_owner" || thread.Comments[0].Author != "Sam" || thread.ResolvedBy != "Sam" {
		t.Fatalf("thread actors=%+v", thread)
	}
	read, err := json.Marshal(apply(LibraryCollaborationRequest{Operation: "read"}))
	if err != nil || strings.Contains(string(read), "usr_owner") || state.Threads[0].Comments[0].AuthorRef != "usr_owner" {
		t.Fatalf("read exposed or erased actor IDs: %s err=%v", read, err)
	}
	apply(LibraryCollaborationRequest{Operation: "resolve", RequestID: "r2", ThreadID: threadID})
	if thread := state.Threads[0]; thread.ResolvedBy != "" || thread.ResolvedByRef != "" {
		t.Fatalf("reopened thread kept its resolver=%+v", thread)
	}
}

func TestFileStoreCollaborationArtifactsSortedOrder(t *testing.T) {
	store := newLibraryFileStore(t)
	ctx := context.Background()
	admin := LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner"}
	first, _ := collaborationFixture(t, store)
	second, _ := collaborationFixture(t, store)
	// Grant in reverse ID order to confirm deterministic ascending sort (PgStore parity).
	ids := []string{first.ID, second.ID}
	if ids[0] < ids[1] {
		ids[0], ids[1] = ids[1], ids[0]
	}
	for _, id := range ids {
		if _, err := store.Collaborate(ctx, admin, LibraryCollaborationRequest{
			Operation: "grant", ArtifactID: id, Kind: "subject", Recipient: "usr_sorted", Label: "Member", Role: "view",
		}); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := store.CollaborationArtifacts(ctx, LibraryCollaborationActor{Kind: "subject", Ref: "usr_sorted"})
	if err != nil || len(listed) != 2 || !(listed[0].ArtifactID < listed[1].ArtifactID) {
		t.Fatalf("unsorted CollaborationArtifacts=%+v err=%v", listed, err)
	}
}

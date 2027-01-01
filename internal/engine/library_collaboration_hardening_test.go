package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func exerciseCollaborationGrantCAS(t *testing.T, library LibraryStore, collab LibraryCollaborationStore) {
	t.Helper()
	ctx := context.Background()
	artifact, _ := collaborationFixture(t, library)
	if pg, ok := library.(*PgStore); ok {
		t.Cleanup(func() {
			for _, query := range []string{
				`DELETE FROM narthex_library_collaboration_principals WHERE artifact_id=$1`,
				`DELETE FROM narthex_library_collaborations WHERE artifact_id=$1`,
				`DELETE FROM narthex_library_artifact_versions WHERE artifact_id=$1`,
				`DELETE FROM narthex_library_artifacts WHERE id=$1`,
			} {
				_, _ = pg.pool.Exec(ctx, query, artifact.ID)
			}
		})
	}
	admin := LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner", DisplayName: "Ada"}
	created, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:  "grant",
		ArtifactID: artifact.ID,
		Kind:       "guest",
		Label:      "External reviewer",
		Role:       "view",
	})
	if err != nil || created.Grant == nil {
		t.Fatalf("grant err=%v grant=%+v", err, created.Grant)
	}
	if created.Grant.Revision != 1 {
		t.Fatalf("initial revision=%d, want 1", created.Grant.Revision)
	}

	// Negative expectedRevision is invalid.
	if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "update_grant",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		Role:             "comment",
		ExpectedRevision: -1,
	}); !errors.Is(err, ErrCollaborationInvalid) {
		t.Fatalf("negative expectedRevision update err=%v, want invalid", err)
	}
	if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "revoke",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		ExpectedRevision: -1,
	}); !errors.Is(err, ErrCollaborationInvalid) {
		t.Fatalf("negative expectedRevision revoke err=%v, want invalid", err)
	}

	// Stale expectedRevision fails with conflict.
	if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "update_grant",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		Role:             "comment",
		ExpectedRevision: 9,
	}); !errors.Is(err, ErrCollaborationConflict) {
		t.Fatalf("stale update_grant err=%v, want conflict", err)
	}

	// Matching expectedRevision succeeds and increments revision + UpdatedAt.
	updated, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "update_grant",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		Role:             "comment",
		ExpectedRevision: 1,
	})
	if err != nil || updated.Grant == nil || updated.Grant.Revision != 2 || updated.Grant.UpdatedAt == nil {
		t.Fatalf("update_grant rev1->rev2 err=%v grant=%+v", err, updated.Grant)
	}

	// Omitted expectedRevision (0) stays backwards-compatible.
	exp := time.Now().UTC().Add(24 * time.Hour)
	compat, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:  "update_grant",
		ArtifactID: artifact.ID,
		GrantID:    created.Grant.ID,
		ExpiresAt:  &exp,
	})
	if err != nil || compat.Grant == nil || compat.Grant.Revision != 3 {
		t.Fatalf("compat update_grant err=%v grant=%+v", err, compat.Grant)
	}

	// No-op update_grant returns Replayed without bumping revision, while a stale revision still conflicts.
	noopRole, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "update_grant",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		Role:             "comment",
		ExpectedRevision: 3,
	})
	if err != nil || !noopRole.Replayed || noopRole.Grant == nil || noopRole.Grant.Revision != 3 {
		t.Fatalf("no-op role update_grant=%+v err=%v, want replayed rev 3", noopRole, err)
	}
	noopExp, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "update_grant",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		ExpiresAt:        &exp,
		ExpectedRevision: 3,
	})
	if err != nil || !noopExp.Replayed || noopExp.Grant == nil || noopExp.Grant.Revision != 3 {
		t.Fatalf("no-op expiry update_grant=%+v err=%v, want replayed rev 3", noopExp, err)
	}
	if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "update_grant",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		Role:             "comment",
		ExpectedRevision: 2,
	}); !errors.Is(err, ErrCollaborationConflict) {
		t.Fatalf("stale no-op update_grant err=%v, want conflict", err)
	}

	// Control and bidi characters are rejected in grant labels, comments, quotes, and replies,
	// while valid multiline text and emoji ZWJ remain allowed.
	for _, badLabel := range []string{"Bad\nLabel", "Spoof\u202eName", "Ansi\x1b[31m"} {
		if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
			Operation:  "grant",
			ArtifactID: artifact.ID,
			Kind:       "guest",
			Label:      badLabel,
			Role:       "view",
		}); !errors.Is(err, ErrCollaborationInvalid) {
			t.Fatalf("grant bad label %q err=%v, want ErrCollaborationInvalid", badLabel, err)
		}
	}
	headRead, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{Operation: "read", ArtifactID: artifact.ID})
	if err != nil || headRead.Version == nil {
		t.Fatalf("read head err=%v", err)
	}
	for _, tc := range []struct {
		name string
		req  LibraryCollaborationRequest
	}{
		{name: "bidi comment", req: LibraryCollaborationRequest{Operation: "comment", RequestID: "bad-c-bidi", ArtifactID: artifact.ID, VersionID: headRead.Version.ID, Body: "Note\u202ehidden"}},
		{name: "bell comment", req: LibraryCollaborationRequest{Operation: "comment", RequestID: "bad-c-bell", ArtifactID: artifact.ID, VersionID: headRead.Version.ID, Body: "Bell\x07"}},
		{name: "bidi quote", req: LibraryCollaborationRequest{Operation: "comment", RequestID: "bad-q-bidi", ArtifactID: artifact.ID, VersionID: headRead.Version.ID, Quote: "Quote\u202e", Body: "Clean body"}},
	} {
		if _, err := collab.Collaborate(ctx, admin, tc.req); !errors.Is(err, ErrCollaborationInvalid) {
			t.Fatalf("%s err=%v, want ErrCollaborationInvalid", tc.name, err)
		}
	}
	if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:  "comment",
		RequestID:  "ok-zwj-multiline",
		ArtifactID: artifact.ID,
		VersionID:  headRead.Version.ID,
		Body:       "👩‍💻\nLine 2\tindented",
	}); err != nil {
		t.Fatalf("valid multiline ZWJ comment rejected: %v", err)
	}
	withThread, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{Operation: "read", ArtifactID: artifact.ID})
	if err != nil || len(withThread.Threads) == 0 {
		t.Fatalf("read threads err=%v threads=%+v", err, withThread.Threads)
	}
	if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:  "reply",
		RequestID:  "bad-r-bidi",
		ArtifactID: artifact.ID,
		ThreadID:   withThread.Threads[0].ID,
		Body:       "Reply\u2066",
	}); !errors.Is(err, ErrCollaborationInvalid) {
		t.Fatalf("bidi reply err=%v, want ErrCollaborationInvalid", err)
	}
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{raw: "Ada Lovelace", want: "Ada Lovelace"},
		{raw: "Spoof\u202eName", want: ""},
		{raw: "Bad\nName", want: ""},
		{raw: "Ansi\x1bName", want: ""},
	} {
		req := httptest.NewRequest("POST", "/", nil)
		req.Header.Set(controlActorLabelHeader, base64.RawURLEncoding.EncodeToString([]byte(tc.raw)))
		if got := controlActorDisplayName(req); got != tc.want {
			t.Fatalf("controlActorDisplayName(%q)=%q, want %q", tc.raw, got, tc.want)
		}
	}

	// Stale revoke fails with conflict.
	if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "revoke",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		ExpectedRevision: 2,
	}); !errors.Is(err, ErrCollaborationConflict) {
		t.Fatalf("stale revoke err=%v, want conflict", err)
	}

	// Matching revoke transitions to revoked and bumps revision to 4.
	revoked, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "revoke",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		ExpectedRevision: 3,
	})
	if err != nil || revoked.Grant == nil || revoked.Grant.RevokedAt == nil || revoked.Grant.Revision != 4 {
		t.Fatalf("revoke err=%v grant=%+v", err, revoked.Grant)
	}

	// Repeat revoke with matching revision is idempotent and reports Replayed.
	reRevoked, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "revoke",
		ArtifactID:       artifact.ID,
		GrantID:          created.Grant.ID,
		ExpectedRevision: 4,
	})
	if err != nil || !reRevoked.Replayed || reRevoked.Grant == nil || reRevoked.Grant.Revision != 4 {
		t.Fatalf("repeat revoke err=%v result=%+v", err, reRevoked)
	}

	// No-op clearExpiry when already nil returns Replayed without bumping revision.
	clearNoopGrant, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:  "grant",
		ArtifactID: artifact.ID,
		Kind:       "guest",
		Label:      "No-expiry guest",
		Role:       "view",
	})
	if err != nil || clearNoopGrant.Grant == nil {
		t.Fatalf("no-expiry grant err=%v", err)
	}
	noopClear, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "update_grant",
		ArtifactID:       artifact.ID,
		GrantID:          clearNoopGrant.Grant.ID,
		ClearExpiry:      true,
		ExpectedRevision: 1,
	})
	if err != nil || !noopClear.Replayed || noopClear.Grant == nil || noopClear.Grant.Revision != 1 {
		t.Fatalf("no-op clearExpiry=%+v err=%v, want replayed rev 1", noopClear, err)
	}

	// Legacy stored grant with Revision == 0 is reported as revision 1 and accepts expectedRevision=1.
	legacyID := "libcol_legacy_" + newEpoch()
	switch s := library.(type) {
	case *FileStore:
		s.mu.Lock()
		st := s.libraryCollaborations[artifact.ID]
		st.Grants = append(st.Grants, libraryCollaborationGrantRecord{
			LibraryCollaborationGrant: LibraryCollaborationGrant{
				ID: legacyID, ArtifactID: artifact.ID, Kind: "guest", Label: "Legacy", Role: "view", CreatedAt: time.Now().UTC(),
			},
			TokenHash: collaborationHash("legacy"),
			CreatedBy: "usr_owner",
		})
		s.mu.Unlock()
	case *PgStore:
		var sealed string
		if err := s.pool.QueryRow(ctx, `SELECT state FROM narthex_library_collaborations WHERE artifact_id=$1`, artifact.ID).Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		plain, err := s.dec(sealed)
		if err != nil {
			t.Fatal(err)
		}
		var st libraryCollaborationState
		if err := json.Unmarshal([]byte(plain), &st); err != nil {
			t.Fatal(err)
		}
		st.Grants = append(st.Grants, libraryCollaborationGrantRecord{
			LibraryCollaborationGrant: LibraryCollaborationGrant{
				ID: legacyID, ArtifactID: artifact.ID, Kind: "guest", Label: "Legacy", Role: "view", CreatedAt: time.Now().UTC(),
			},
			TokenHash: collaborationHash("legacy"),
			CreatedBy: "usr_owner",
		})
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := s.enc(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.pool.Exec(ctx, `UPDATE narthex_library_collaborations SET state=$2 WHERE artifact_id=$1`, artifact.ID, enc); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{Operation: "grants", ArtifactID: artifact.ID})
	if err != nil {
		t.Fatal(err)
	}
	foundLegacy := false
	for _, g := range listed.Grants {
		if g.ID == legacyID {
			foundLegacy = true
			if g.Revision != 1 {
				t.Fatalf("legacy grant reported revision=%d, want 1", g.Revision)
			}
		}
	}
	if !foundLegacy {
		t.Fatalf("legacy grant %s missing from grants list", legacyID)
	}
	legacyUpdated, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation:        "update_grant",
		ArtifactID:       artifact.ID,
		GrantID:          legacyID,
		Role:             "edit",
		ExpectedRevision: 1,
	})
	if err != nil || legacyUpdated.Grant == nil || legacyUpdated.Grant.Revision != 2 {
		t.Fatalf("legacy update_grant err=%v grant=%+v", err, legacyUpdated.Grant)
	}
}

func exerciseCollaborationClientLifecycleCleanup(
	t *testing.T,
	library LibraryStore,
	collab LibraryCollaborationStore,
	clients MCPClientStore,
) {
	t.Helper()
	ctx := context.Background()
	artifact, _ := collaborationFixture(t, library)
	admin := LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner", DisplayName: "Ada"}

	interactive, err := clients.CreateMCPClient(ctx, MCPClient{
		Name: "Interactive", Slug: "collab-int-" + newEpoch(), Subject: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	interactive, err = clients.BindMCPClientOAuthClient(ctx, interactive.ID, "oauth-int-"+newEpoch(), MCPClientPrecondition{ID: interactive.ID, Revision: interactive.Revision}, PlatformActor{UserID: "usr_owner", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	workload, err := clients.CreateMCPClient(ctx, MCPClient{
		Name: "Workload", Slug: "collab-wkl-" + newEpoch(), Subject: "agt_wkl",
		Kind: MCPClientKindWorkload, InteractiveClientID: interactive.ID, SourceRevision: interactive.Revision,
	})
	if err != nil {
		t.Fatal(err)
	}
	workload, err = clients.BindMCPClientWorkloadIdentity(ctx, workload.ID)
	if err != nil {
		t.Fatal(err)
	}
	resetTarget, err := clients.CreateMCPClient(ctx, MCPClient{
		Name: "Resettable", Slug: "collab-rst-" + newEpoch(), Subject: "usr_owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	resetTarget, err = clients.BindMCPClientOAuthClient(ctx, resetTarget.ID, "oauth-rst-"+newEpoch(), MCPClientPrecondition{ID: resetTarget.ID, Revision: resetTarget.Revision}, PlatformActor{UserID: "usr_owner", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}

	if pg, ok := library.(*PgStore); ok {
		t.Cleanup(func() {
			for _, query := range []string{
				`DELETE FROM narthex_library_collaboration_principals WHERE artifact_id=$1`,
				`DELETE FROM narthex_library_collaborations WHERE artifact_id=$1`,
				`DELETE FROM narthex_library_artifact_versions WHERE artifact_id=$1`,
				`DELETE FROM narthex_library_artifacts WHERE id=$1`,
			} {
				_, _ = pg.pool.Exec(ctx, query, artifact.ID)
			}
			for _, id := range []string{workload.ID, interactive.ID, resetTarget.ID} {
				_, _ = pg.pool.Exec(ctx, `DELETE FROM narthex_mcp_clients WHERE id=$1`, id)
			}
		})
	}

	grantClient := func(c MCPClient) LibraryCollaborationGrant {
		t.Helper()
		res, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
			Operation: "grant", ArtifactID: artifact.ID, Kind: "client", Recipient: c.ID, Label: c.Name, Role: "comment",
		})
		if err != nil || res.Grant == nil {
			t.Fatalf("grant client %s err=%v", c.ID, err)
		}
		return *res.Grant
	}
	intGrant := grantClient(interactive)
	wklGrant := grantClient(workload)
	rstGrant := grantClient(resetTarget)

	memberGrant, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation: "grant", ArtifactID: artifact.ID, Kind: "subject", Recipient: "usr_keep", Label: "Keep Member", Role: "view",
	})
	if err != nil || memberGrant.Grant == nil {
		t.Fatal(err)
	}
	guestGrant, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation: "grant", ArtifactID: artifact.ID, Kind: "guest", Label: "Keep Guest", Role: "view",
	})
	if err != nil || guestGrant.Grant == nil {
		t.Fatal(err)
	}

	// Resetting OAuth identity revokes that client's collaboration grant immediately.
	oldEpoch := resetTarget.Epoch
	if _, err := clients.ResetMCPClientOAuthClient(ctx, resetTarget.ID, MCPClientPrecondition{ID: resetTarget.ID, Revision: resetTarget.Revision}); err != nil {
		t.Fatalf("reset client: %v", err)
	}
	if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
		Operation: "update_grant", ArtifactID: artifact.ID, GrantID: rstGrant.ID, Role: "edit",
	}); !errors.Is(err, ErrCollaborationConflict) {
		t.Fatalf("update_grant after reset err=%v, want conflict", err)
	}
	if listed, err := collab.CollaborationArtifacts(ctx, LibraryCollaborationActor{Kind: "client", Ref: resetTarget.ID, Epoch: oldEpoch, Subject: resetTarget.Subject}); err != nil && !errors.Is(err, ErrCollaborationUnavailable) {
		t.Fatalf("old epoch list err=%v", err)
	} else if len(listed) != 0 {
		t.Fatalf("old epoch list=%+v, want empty", listed)
	}

	// Revoking the interactive client revokes both its grant and its linked workload grant.
	if _, err := clients.RevokeMCPClient(ctx, interactive.ID, "usr_owner", MCPClientPrecondition{ID: interactive.ID, Revision: interactive.Revision}); err != nil {
		t.Fatalf("revoke interactive client: %v", err)
	}
	for _, g := range []LibraryCollaborationGrant{intGrant, wklGrant, rstGrant} {
		if _, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{
			Operation: "update_grant", ArtifactID: artifact.ID, GrantID: g.ID, Role: "edit",
		}); !errors.Is(err, ErrCollaborationConflict) {
			t.Fatalf("update_grant on revoked client grant %s err=%v, want conflict", g.ID, err)
		}
	}

	grantsRes, err := collab.Collaborate(ctx, admin, LibraryCollaborationRequest{Operation: "grants", ArtifactID: artifact.ID})
	if err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]LibraryCollaborationGrant, len(grantsRes.Grants))
	for _, g := range grantsRes.Grants {
		byID[g.ID] = g
	}
	for _, g := range []LibraryCollaborationGrant{intGrant, wklGrant, rstGrant} {
		got := byID[g.ID]
		if got.RevokedAt == nil {
			t.Fatalf("client grant %s remained active after revoke/reset: %+v", g.ID, got)
		}
		if got.Revision != g.Revision+1 {
			t.Fatalf("client grant %s revision=%d, want %d", g.ID, got.Revision, g.Revision+1)
		}
	}
	if byID[memberGrant.Grant.ID].RevokedAt != nil || byID[guestGrant.Grant.ID].RevokedAt != nil {
		t.Fatalf("unrelated grants were revoked: member=%+v guest=%+v", byID[memberGrant.Grant.ID], byID[guestGrant.Grant.ID])
	}

	if pg, ok := library.(*PgStore); ok {
		hashes := clientCollaborationPrincipalHashes([]string{interactive.ID, workload.ID, resetTarget.ID})
		var remaining int
		if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM narthex_library_collaboration_principals WHERE artifact_id=$1 AND principal_hash = ANY($2)`, artifact.ID, hashes).Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if remaining != 0 {
			t.Fatalf("principal index rows remaining=%d, want 0", remaining)
		}
	}
}

func TestLibraryCollaborationGrantCASAndRevision(t *testing.T) {
	store := newLibraryFileStore(t)
	exerciseCollaborationGrantCAS(t, store, store)
}

func TestMCPClientRevokeAndResetRevokeCollaborationGrants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	exerciseCollaborationClientLifecycleCleanup(t, store, store, store)

	// Confirm revocations persisted across FileStore reload.
	reloaded, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.libraryArtifacts) != 1 {
		t.Fatalf("reloaded artifacts=%d, want 1", len(reloaded.libraryArtifacts))
	}
	artID := reloaded.libraryArtifacts[0].ID
	grants, err := reloaded.Collaborate(context.Background(), LibraryCollaborationActor{Kind: "admin", Ref: "usr_owner"}, LibraryCollaborationRequest{
		Operation: "grants", ArtifactID: artID,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range grants.Grants {
		if g.Kind == "client" && g.RevokedAt == nil {
			t.Fatalf("client grant %s resurrected after reload: %+v", g.ID, g)
		}
	}
}

func TestPgLibraryCollaborationLifecycleHardening(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL")
	}
	store, err := NewPgStore(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	cipher, err := NewCipher(base64.RawStdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	store.SetCipher(cipher)
	exerciseCollaborationGrantCAS(t, store, store)
	exerciseCollaborationClientLifecycleCleanup(t, store, store, store)
}

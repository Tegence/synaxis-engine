package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

func createMemoryTestClient(t *testing.T, store *FileStore, name, subject string) MCPClient {
	t.Helper()
	client, err := store.CreateMCPClient(context.Background(), MCPClient{Name: name, Subject: subject, CreatedBy: "owner"})
	if err != nil {
		t.Fatalf("CreateMCPClient(%s): %v", name, err)
	}
	return client
}

func libraryMemoryReviewForTest(versionID, state, trust string, expiresAt, reviewAfter time.Time, supersededBy, reviewedBy string, reviewedAt time.Time) LibraryMemoryReview {
	return LibraryMemoryReview{
		MemoryVersionID: versionID, State: state, Trust: trust,
		ExpiresAt: &expiresAt, ReviewAfter: &reviewAfter, SupersededByMemoryID: supersededBy,
		ReviewedBy: reviewedBy, ReviewedAt: reviewedAt,
	}
}

// A correction uses one persistable instant for its immutable version and head.
func assertLibraryMemoryVersionTimes(t *testing.T, store LibraryMemoryStore, memory LibraryMemory, version LibraryMemoryVersion, wantCreatedAt time.Time) {
	t.Helper()
	if !version.CreatedAt.Equal(wantCreatedAt) {
		t.Fatalf("version creation time=%s want=%s", version.CreatedAt.Format(time.RFC3339Nano), wantCreatedAt.Format(time.RFC3339Nano))
	}
	loadedVersion, found := store.LibraryMemoryVersion(context.Background(), memory.ID, version.ID)
	if !found || !loadedVersion.CreatedAt.Equal(version.CreatedAt) {
		t.Fatalf("version timestamp changed after persistence: returned=%s loaded=%s found=%t", version.CreatedAt.Format(time.RFC3339Nano), loadedVersion.CreatedAt.Format(time.RFC3339Nano), found)
	}
	loadedMemory, found := store.LibraryMemory(context.Background(), memory.ID)
	if !found || !loadedMemory.UpdatedAt.Equal(version.CreatedAt) || !memory.UpdatedAt.Equal(version.CreatedAt) {
		t.Fatalf("head timestamp differs from its version: returned=%s loaded=%s version=%s found=%t", memory.UpdatedAt.Format(time.RFC3339Nano), loadedMemory.UpdatedAt.Format(time.RFC3339Nano), version.CreatedAt.Format(time.RFC3339Nano), found)
	}
}

func createActiveMemoryForTest(t *testing.T, store LibraryMemoryStore, client MCPClient, kind, content string, expiresAt time.Time) (LibraryMemory, LibraryMemoryVersion) {
	t.Helper()
	memory, version, err := store.CreateLibraryMemoryWithInitialVersion(context.Background(), LibraryMemory{
		Kind: kind, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
		AgentSurfaceID: client.ID, CreatedBy: "owner", ExpiresAt: expiresAt,
	}, LibraryMemoryVersion{Content: content, CreatedBy: "owner"})
	if err != nil {
		t.Fatalf("CreateLibraryMemoryWithInitialVersion: %v", err)
	}
	memory, err = store.ReviewLibraryMemory(context.Background(), memory.ID, libraryMemoryReviewForTest(version.ID, LibraryMemoryStateActive, LibraryMemoryTrustHumanConfirmed, expiresAt, time.Time{}, "", "owner", time.Now().UTC()))
	if err != nil {
		t.Fatalf("ReviewLibraryMemory: %v", err)
	}
	return memory, version
}

func TestFileLibraryMemoryLifecycleIsolationGrantExpiryCorrectionAndForget(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/store.json"
	store, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	alice := createMemoryTestClient(t, store, "Alice memory", "usr_alice_memory")
	bob := createMemoryTestClient(t, store, "Bob memory", "usr_bob_memory")

	memory, first, err := store.CreateLibraryMCPClientMemoryProposal(ctx, alice, LibraryMemory{
		Kind: LibraryMemoryKindDecision,
	}, LibraryMemoryVersion{Content: "Use the versioned gateway contract.", CreatedAt: time.Date(2026, 8, 31, 10, 0, 0, 123456789, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	assertLibraryMemoryVersionTimes(t, store, memory, first, time.Date(2026, 8, 31, 10, 0, 0, 123456000, time.UTC))
	if memory.AgentSurfaceID != alice.ID || memory.CreatedBy != alice.Subject || memory.State != LibraryMemoryStateProposed || memory.Trust != LibraryMemoryTrustAgentObserved || first.CreatedBy != alice.Subject {
		t.Fatalf("proposal was not endpoint-derived: memory=%+v version=%+v", memory, first)
	}
	if got, err := store.LibraryMemoryRecallSelections(ctx, alice, time.Now().UTC()); err != nil || len(got) != 0 {
		t.Fatalf("proposed memory recalled: selections=%+v err=%v", got, err)
	}
	if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: memory.ID, MemoryVersionID: first.ID, MemoryVersionDigest: first.Digest, AgentSurfaceID: bob.ID, CreatedBy: "owner",
	}); !errors.Is(err, ErrLibraryMemoryGrantIneligible) {
		t.Fatalf("proposed memory grant error=%v, want %v", err, ErrLibraryMemoryGrantIneligible)
	}
	if _, err := store.ReviewLibraryMemory(ctx, memory.ID, libraryMemoryReviewForTest(first.ID, LibraryMemoryStateProposed, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, "", "owner", time.Now().UTC())); err == nil {
		t.Fatal("review restored a memory to proposed")
	}
	if _, err := store.ReviewLibraryMemory(ctx, memory.ID, libraryMemoryReviewForTest(first.ID, LibraryMemoryStateActive, LibraryMemoryTrustHostAttested, time.Time{}, time.Time{}, "", "owner", time.Now().UTC())); err == nil {
		t.Fatal("administrator review minted host_attested trust")
	}
	memory, err = store.ReviewLibraryMemory(ctx, memory.ID, libraryMemoryReviewForTest(first.ID, LibraryMemoryStateDisputed, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, "", "owner", time.Now().UTC()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: memory.ID, MemoryVersionID: first.ID, MemoryVersionDigest: first.Digest, AgentSurfaceID: bob.ID, CreatedBy: "owner",
	}); !errors.Is(err, ErrLibraryMemoryGrantIneligible) {
		t.Fatalf("disputed memory grant error=%v, want %v", err, ErrLibraryMemoryGrantIneligible)
	}
	memory, err = store.ReviewLibraryMemory(ctx, memory.ID, libraryMemoryReviewForTest(first.ID, LibraryMemoryStateActive, LibraryMemoryTrustWorkspaceApproved, time.Time{}, time.Time{}, "", "owner", time.Now().UTC()))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.LibraryMemoryRecallSelections(ctx, alice, time.Now().UTC()); err != nil || len(got) != 1 || got[0].Version.ID != first.ID || got[0].Access != LibraryMemoryAccessOwnSurface {
		t.Fatalf("owner recall=%+v err=%v", got, err)
	}
	if got, err := store.LibraryMemoryRecallSelections(ctx, bob, time.Now().UTC()); err != nil || len(got) != 0 {
		t.Fatalf("ungranted cross-surface recall=%+v err=%v", got, err)
	}
	if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: memory.ID, MemoryVersionID: first.ID, MemoryVersionDigest: first.Digest, AgentSurfaceID: alice.ID, CreatedBy: "owner",
	}); !errors.Is(err, ErrLibraryMemoryGrantOwner) {
		t.Fatalf("owner grant error=%v want %v", err, ErrLibraryMemoryGrantOwner)
	}
	grant, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: memory.ID, MemoryVersionID: first.ID, MemoryVersionDigest: first.Digest, AgentSurfaceID: bob.ID, CreatedBy: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.LibraryMemoryRecallSelections(ctx, bob, time.Now().UTC()); err != nil || len(got) != 1 || got[0].Version.ID != first.ID || got[0].Access != LibraryMemoryAccessGranted {
		t.Fatalf("granted recall=%+v err=%v", got, err)
	}

	correctionTime := time.Now().UTC().Truncate(time.Second).Add(123456789 * time.Nanosecond)
	corrected, second, err := store.CreateLibraryMemoryVersion(ctx, memory.ID, LibraryMemoryVersion{Content: "Use control contract v2.", CreatedAt: correctionTime}, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if corrected.State != LibraryMemoryStateProposed || corrected.Trust != LibraryMemoryTrustHumanConfirmed || second.Version != 2 {
		t.Fatalf("correction did not reset review: memory=%+v version=%+v", corrected, second)
	}
	reopened, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	assertLibraryMemoryVersionTimes(t, reopened, corrected, second, correctionTime.Add(-789*time.Nanosecond))
	grants, err := reopened.LibraryMemoryGrants(ctx, memory.ID)
	if err != nil || len(grants) != 1 || grants[0].ID != grant.ID || grants[0].RevokedBy != "owner" || !grants[0].RevokedAt.Equal(second.CreatedAt) {
		t.Fatalf("correction did not atomically preserve+revoke old grant: grants=%+v err=%v", grants, err)
	}
	for _, client := range []MCPClient{alice, bob} {
		if got, err := store.LibraryMemoryRecallSelections(ctx, client, time.Now().UTC()); err != nil || len(got) != 0 {
			t.Fatalf("proposed correction recalled by %s: %+v err=%v", client.ID, got, err)
		}
	}
	corrected, err = store.ReviewLibraryMemory(ctx, memory.ID, libraryMemoryReviewForTest(second.ID, LibraryMemoryStateActive, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, "", "owner", time.Now().UTC()))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := store.LibraryMemoryRecallSelections(ctx, alice, time.Now().UTC()); len(got) != 1 || got[0].Version.ID != second.ID {
		t.Fatalf("owner correction recall=%+v", got)
	}
	if got, _ := store.LibraryMemoryRecallSelections(ctx, bob, time.Now().UTC()); len(got) != 0 {
		t.Fatalf("v2 approval reactivated stale v1 grant: %+v", got)
	}
	if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: memory.ID, MemoryVersionID: first.ID, MemoryVersionDigest: first.Digest, AgentSurfaceID: bob.ID, CreatedBy: "owner",
	}); !errors.Is(err, ErrLibraryMemoryGrantIneligible) {
		t.Fatalf("non-current v1 grant error=%v, want %v", err, ErrLibraryMemoryGrantIneligible)
	}
	secondGrant, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: memory.ID, MemoryVersionID: second.ID, MemoryVersionDigest: second.Digest, AgentSurfaceID: bob.ID, CreatedBy: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := store.LibraryMemoryRecallSelections(ctx, bob, time.Now().UTC()); len(got) != 1 || got[0].Version.ID != second.ID {
		t.Fatalf("new current-head grant recall=%+v", got)
	}
	if _, err := store.RevokeLibraryMemoryGrant(ctx, memory.ID, secondGrant.ID, "owner", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReviewLibraryMemory(ctx, corrected.ID, libraryMemoryReviewForTest(second.ID, LibraryMemoryStateExpired, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, "", "owner", time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: memory.ID, MemoryVersionID: second.ID, MemoryVersionDigest: second.Digest, AgentSurfaceID: bob.ID, CreatedBy: "owner",
	}); !errors.Is(err, ErrLibraryMemoryGrantIneligible) {
		t.Fatalf("expired-state memory grant error=%v, want %v", err, ErrLibraryMemoryGrantIneligible)
	}

	past := time.Now().UTC().Add(-time.Minute)
	if _, err := store.ReviewLibraryMemory(ctx, corrected.ID, libraryMemoryReviewForTest(second.ID, LibraryMemoryStateActive, LibraryMemoryTrustHumanConfirmed, past, time.Time{}, "", "owner", time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: memory.ID, MemoryVersionID: second.ID, MemoryVersionDigest: second.Digest, AgentSurfaceID: bob.ID, CreatedBy: "owner",
	}); !errors.Is(err, ErrLibraryMemoryGrantIneligible) {
		t.Fatalf("effectively expired memory grant error=%v, want %v", err, ErrLibraryMemoryGrantIneligible)
	}
	if got, _ := store.LibraryMemoryRecallSelections(ctx, alice, time.Now().UTC()); len(got) != 0 {
		t.Fatalf("expired memory recalled=%+v", got)
	}
	if selection, found, err := store.LibraryMemoryReadSelection(ctx, alice, memory.ID, second.ID, time.Time{}); err != nil || found {
		t.Fatalf("zero-now exact read returned expired memory: selection=%+v found=%t err=%v", selection, found, err)
	}

	if err := store.ForgetLibraryMemory(ctx, memory.ID); err != nil {
		t.Fatal(err)
	}
	if _, found := store.LibraryMemory(ctx, memory.ID); found {
		t.Fatal("forgotten logical memory remains")
	}
	if _, err := store.LibraryMemoryVersions(ctx, memory.ID); !errors.Is(err, ErrLibraryMemoryNotFound) {
		t.Fatalf("forgotten versions error=%v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), first.Content) || strings.Contains(string(raw), second.Content) || strings.Contains(string(raw), first.ID) || strings.Contains(string(raw), grant.ID) || strings.Contains(string(raw), secondGrant.ID) {
		t.Fatalf("forgotten content/version/grant remains in FileStore: %s", raw)
	}
	reloaded, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if page, err := reloaded.LibraryConsoleMemoryPage(ctx, LibraryConsolePageCursor{}, 10); err != nil || len(page.Memories) != 0 {
		t.Fatalf("reloaded forgotten memories=%+v err=%v", page.Memories, err)
	}
}

func TestFileLibraryMemoryProposalEvidenceIsBoundToExactClientSurface(t *testing.T) {
	ctx := context.Background()
	store := newLibraryFileStore(t)
	alice := createMemoryTestClient(t, store, "Alice evidence", "usr_alice_evidence")
	bob := createMemoryTestClient(t, store, "Bob evidence", "usr_bob_evidence")

	run, artifact, artifactVersion, err := store.CreateLibraryMCPClientArtifactWithInitialVersion(ctx, alice, LibraryArtifact{
		Title: "Alice evidence", Origin: LibraryArtifactOriginAgentDirect,
	}, LibraryArtifactVersion{Format: LibraryArtifactFormatText, Body: "private evidence"})
	if err != nil {
		t.Fatal(err)
	}
	propose := func(client MCPClient, source LibraryMemoryVersion) error {
		source.Content = "Evidence-bound observation."
		_, _, err := store.CreateLibraryMCPClientMemoryProposal(ctx, client, LibraryMemory{Kind: LibraryMemoryKindFact}, source)
		return err
	}

	if err := propose(bob, LibraryMemoryVersion{SourceRunID: run.ID}); !errors.Is(err, ErrLibraryMemoryEvidenceUnavailable) {
		t.Fatalf("cross-surface run evidence error=%v, want generic unavailable", err)
	}
	if err := propose(alice, LibraryMemoryVersion{SourceRunID: run.ID}); err != nil {
		t.Fatalf("owner run evidence: %v", err)
	}
	nonDirectRun, err := store.CreateLibraryRun(ctx, LibraryRun{
		Origin: LibraryRunOriginHuman, ActorRef: alice.Subject, SurfaceRef: alice.ID, Status: "succeeded",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := propose(alice, LibraryMemoryVersion{SourceRunID: nonDirectRun.ID}); !errors.Is(err, ErrLibraryMemoryEvidenceUnavailable) {
		t.Fatalf("non-direct run evidence error=%v, want generic unavailable", err)
	}
	evidence := LibraryMemoryVersion{
		SourceArtifactID: artifact.ID, SourceArtifactVersionID: artifactVersion.ID, SourceDigest: artifactVersion.Digest,
	}
	if err := propose(bob, evidence); !errors.Is(err, ErrLibraryMemoryEvidenceUnavailable) {
		t.Fatalf("ungranted artifact evidence error=%v, want generic unavailable", err)
	}
	if err := propose(alice, evidence); err != nil {
		t.Fatalf("owner artifact evidence: %v", err)
	}
	grant, err := store.CreateLibraryArtifactGrant(ctx, LibraryArtifactGrant{
		ArtifactID: artifact.ID, ArtifactVersionID: artifactVersion.ID, ArtifactVersionDigest: artifactVersion.Digest,
		AgentSurfaceID: bob.ID, CreatedBy: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := propose(bob, evidence); err != nil {
		t.Fatalf("granted artifact evidence: %v", err)
	}
	if _, err := store.RevokeLibraryArtifactGrant(ctx, artifact.ID, grant.ID, "owner", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := propose(bob, evidence); !errors.Is(err, ErrLibraryMemoryEvidenceUnavailable) {
		t.Fatalf("revoked artifact evidence error=%v, want generic unavailable", err)
	}
	if err := propose(bob, LibraryMemoryVersion{
		SourceArtifactID: artifact.ID, SourceArtifactVersionID: artifactVersion.ID, SourceDigest: libraryDigest("wrong"),
	}); !errors.Is(err, ErrLibraryMemoryEvidenceUnavailable) {
		t.Fatalf("mismatched artifact evidence error=%v, want generic unavailable", err)
	}

	page, err := store.LibraryConsoleMemoryPage(ctx, LibraryConsolePageCursor{}, 10)
	if err != nil || len(page.Memories) != 3 {
		t.Fatalf("failed proposals mutated store: memories=%+v err=%v", page.Memories, err)
	}
}

func TestFileLibraryMemoryForgetExpiresIncomingSupersessionReferences(t *testing.T) {
	ctx := context.Background()
	store := newLibraryFileStore(t)
	client := createMemoryTestClient(t, store, "Supersession memory", "usr_supersession_memory")
	older, olderVersion := createActiveMemoryForTest(t, store, client, LibraryMemoryKindDecision, "Use the older design.", time.Time{})
	replacement, _ := createActiveMemoryForTest(t, store, client, LibraryMemoryKindDecision, "Use the replacement design.", time.Time{})
	proposed, _, err := store.CreateLibraryMemoryWithInitialVersion(ctx, LibraryMemory{
		Kind: LibraryMemoryKindDecision, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
		AgentSurfaceID: client.ID, CreatedBy: "owner",
	}, LibraryMemoryVersion{Content: "Still proposed.", CreatedBy: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	disputed, disputedVersion := createActiveMemoryForTest(t, store, client, LibraryMemoryKindDecision, "Disputed replacement.", time.Time{})
	if _, err := store.ReviewLibraryMemory(ctx, disputed.ID, libraryMemoryReviewForTest(disputedVersion.ID, LibraryMemoryStateDisputed, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, "", "owner", time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	expired, expiredVersion := createActiveMemoryForTest(t, store, client, LibraryMemoryKindDecision, "Expired replacement.", time.Time{})
	if _, err := store.ReviewLibraryMemory(ctx, expired.ID, libraryMemoryReviewForTest(expiredVersion.ID, LibraryMemoryStateExpired, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, "", "owner", time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	temporallyExpired, _ := createActiveMemoryForTest(t, store, client, LibraryMemoryKindDecision, "Stale replacement.", time.Now().UTC().Add(-time.Minute))
	superseded, supersededVersion := createActiveMemoryForTest(t, store, client, LibraryMemoryKindDecision, "Already superseded.", time.Time{})
	anchor, _ := createActiveMemoryForTest(t, store, client, LibraryMemoryKindDecision, "Anchor replacement.", time.Time{})
	if _, err := store.ReviewLibraryMemory(ctx, superseded.ID, libraryMemoryReviewForTest(supersededVersion.ID, LibraryMemoryStateSuperseded, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, anchor.ID, "owner", time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	for _, ineligible := range []LibraryMemory{proposed, disputed, expired, temporallyExpired, superseded} {
		if _, err := store.ReviewLibraryMemory(ctx, older.ID, libraryMemoryReviewForTest(olderVersion.ID, LibraryMemoryStateSuperseded, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, ineligible.ID, "owner", time.Now().UTC())); !errors.Is(err, ErrLibraryMemorySupersessionIneligible) {
			t.Fatalf("ineligible replacement state=%s id=%s error=%v", ineligible.State, ineligible.ID, err)
		}
	}

	older, err = store.ReviewLibraryMemory(ctx, older.ID, libraryMemoryReviewForTest(olderVersion.ID, LibraryMemoryStateSuperseded, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, replacement.ID, "owner", time.Now().UTC()))
	if err != nil || older.SupersededByMemoryID != replacement.ID {
		t.Fatalf("supersede memory=%+v err=%v", older, err)
	}
	if _, err := store.ReviewLibraryMemory(ctx, replacement.ID, libraryMemoryReviewForTest(replacement.CurrentVersionID, LibraryMemoryStateSuperseded, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, older.ID, "owner", time.Now().UTC())); !errors.Is(err, ErrLibraryMemorySupersessionIneligible) {
		t.Fatalf("sequential supersession cycle error=%v", err)
	}
	if err := store.ForgetLibraryMemory(ctx, replacement.ID); err != nil {
		t.Fatal(err)
	}
	older, found := store.LibraryMemory(ctx, older.ID)
	if !found || older.State != LibraryMemoryStateExpired || older.SupersededByMemoryID != "" {
		t.Fatalf("incoming supersession reference survived forget: memory=%+v found=%t", older, found)
	}
	if _, found := store.LibraryMemoryVersion(ctx, older.ID, olderVersion.ID); !found {
		t.Fatal("forget removed the referring memory's own immutable content")
	}
	selections, err := store.LibraryMemoryRecallSelections(ctx, client, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, selection := range selections {
		if selection.Memory.ID == older.ID {
			t.Fatalf("expired superseded referrer was recalled: selections=%+v", selections)
		}
	}
}

func TestFileLibraryConsoleMemoryPageStableKeyset(t *testing.T) {
	ctx := context.Background()
	store := newLibraryFileStore(t)
	client := createMemoryTestClient(t, store, "Paged memory", "usr_paged_memory")
	stamp := time.Date(2026, 8, 31, 9, 30, 0, 0, time.UTC)
	// Use the same ordering edge cases as the PostgreSQL parity regression.
	idSuffixes := []string{"a", "Z", "_", "A", "z", "-", "0", "9", "AA", "aA"}
	expected := make([]string, 0, len(idSuffixes))
	for _, idSuffix := range idSuffixes {
		memory, _, err := store.CreateLibraryMemoryWithInitialVersion(ctx, LibraryMemory{
			Kind: LibraryMemoryKindFact, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
			ID:             "libmem_page_" + idSuffix,
			AgentSurfaceID: client.ID, CreatedBy: "owner", CreatedAt: stamp,
		}, LibraryMemoryVersion{Content: "paged memory content", CreatedBy: "owner", CreatedAt: stamp})
		if err != nil {
			t.Fatal(err)
		}
		expected = append(expected, memory.ID)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(expected)))
	seen := make([]string, 0, len(expected))
	seenSet := make(map[string]struct{})
	var cursor LibraryConsolePageCursor
	for {
		page, err := store.LibraryConsoleMemoryPage(ctx, cursor, 2)
		if err != nil || len(page.Memories) > 2 {
			t.Fatalf("page=%+v err=%v", page, err)
		}
		for _, memory := range page.Memories {
			if _, duplicate := seenSet[memory.ID]; duplicate {
				t.Fatalf("duplicate memory across keyset pages: %s", memory.ID)
			}
			seenSet[memory.ID] = struct{}{}
			seen = append(seen, memory.ID)
			if memory.Preview != "paged memory content" {
				t.Fatalf("bounded page preview=%q", memory.Preview)
			}
		}
		if page.NextCursor.ID == "" {
			break
		}
		cursor = page.NextCursor
	}
	if len(seen) != len(expected) {
		t.Fatalf("paged IDs=%v want=%v", seen, expected)
	}
	for index := range expected {
		if seen[index] != expected[index] {
			t.Fatalf("paged IDs=%v want stable order=%v", seen, expected)
		}
	}
}

func TestLibraryMemoryRecallBundleBudgetDigestAndFailClosedAccess(t *testing.T) {
	now := time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC)
	client := MCPClient{ID: "mcpcl_memory_bundle", Subject: "usr_memory_bundle", Epoch: "epoch"}
	selection := func(id, content, trust string, updated time.Time) LibraryMemorySelection {
		version := LibraryMemoryVersion{ID: "libmemv_" + id, MemoryID: "libmem_" + id, Version: 1, Content: content, Digest: libraryDigest(content), CreatedAt: updated}
		return LibraryMemorySelection{Memory: LibraryMemory{
			ID: version.MemoryID, Kind: LibraryMemoryKindFact, State: LibraryMemoryStateActive, Trust: trust,
			AgentSurfaceID: client.ID, CurrentVersionID: version.ID, CurrentVersionDigest: version.Digest,
			CreatedAt: updated, UpdatedAt: updated,
		}, Version: version, Access: LibraryMemoryAccessOwnSurface}
	}
	large := selection("large", "target "+strings.Repeat("x", 3000), LibraryMemoryTrustWorkspaceApproved, now)
	small := selection("small", "target compact", LibraryMemoryTrustHumanConfirmed, now.Add(-time.Second))
	input := libraryMemoryRecallInput{Query: "target", Limit: 20, MaxBytes: 1024}
	bundle, err := buildLibraryMemoryRecallBundle(client, input, []LibraryMemorySelection{small, large}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !bundle.Truncated || len(bundle.Memories) != 1 || bundle.Memories[0].MemoryID != small.Memory.ID {
		t.Fatalf("budgeted bundle=%+v", bundle)
	}
	again, err := buildLibraryMemoryRecallBundle(client, input, []LibraryMemorySelection{large, small}, now)
	if err != nil || again.BundleDigest != bundle.BundleDigest {
		t.Fatalf("bundle digest is not deterministic: first=%q second=%q err=%v", bundle.BundleDigest, again.BundleDigest, err)
	}
	encoded, err := json.Marshal(bundle)
	if err != nil || len(encoded) > input.MaxBytes {
		t.Fatalf("bundle size=%d err=%v max=%d", len(encoded), err, input.MaxBytes)
	}
	invalid := small
	invalid.Access = "caller_claimed"
	if _, err := buildLibraryMemoryRecallBundle(client, libraryMemoryRecallInput{Limit: 5, MaxBytes: 4096}, []LibraryMemorySelection{invalid}, now); err == nil {
		t.Fatal("custom-store selection with unknown access mode was emitted")
	}
}

func TestMCPClientMemoryToolsAreSurfaceBoundAndAbsentFromRoot(t *testing.T) {
	ctx := context.Background()
	store, gateway := newMCPClientGateway(t)
	alice := createMemoryTestClient(t, store, "Alice MCP memory", "usr_alice_mcp_memory")
	bob := createMemoryTestClient(t, store, "Bob MCP memory", "usr_bob_mcp_memory")
	if err := gateway.RefreshMCPClients(ctx); err != nil {
		t.Fatal(err)
	}
	aliceMCP := clientLibraryServer(t, gateway, alice.Slug)
	for _, tool := range mcpClientMemoryToolNames {
		if _, found := aliceMCP.ListTools()[tool]; !found {
			t.Fatalf("client endpoint omitted %s", tool)
		}
		if _, found := gateway.mcp.ListTools()[tool]; found {
			t.Fatalf("root MCP exposed client-only %s", tool)
		}
	}
	proposedRaw := callLibraryTool(t, aliceMCP, "library_memory_propose", map[string]any{
		"kind": LibraryMemoryKindConstraint, "content": "Engine code remains tenant-blind.",
		"agentSurfaceId": bob.ID, "trust": LibraryMemoryTrustWorkspaceApproved,
	})
	if strings.Contains(proposedRaw, `"isError":true`) {
		t.Fatalf("proposal response=%s", proposedRaw)
	}
	var proposed struct {
		MemoryID        string `json:"memoryId"`
		MemoryVersionID string `json:"memoryVersionId"`
		State           string `json:"state"`
		Trust           string `json:"trust"`
	}
	if err := json.Unmarshal([]byte(libraryToolJSONText(t, proposedRaw)), &proposed); err != nil {
		t.Fatal(err)
	}
	memory, found := store.LibraryMemory(ctx, proposed.MemoryID)
	if !found || memory.AgentSurfaceID != alice.ID || memory.CreatedBy != alice.Subject || proposed.State != LibraryMemoryStateProposed || proposed.Trust != LibraryMemoryTrustAgentObserved {
		t.Fatalf("MCP proposal accepted caller identity/trust: memory=%+v response=%+v", memory, proposed)
	}
	if _, err := store.ReviewLibraryMemory(ctx, memory.ID, libraryMemoryReviewForTest(proposed.MemoryVersionID, LibraryMemoryStateActive, LibraryMemoryTrustHumanConfirmed, time.Time{}, time.Time{}, "", "owner", time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	recallRaw := callLibraryTool(t, aliceMCP, "library_memory_recall", map[string]any{"query": "tenant blind", "limit": 5, "maxBytes": 4096})
	if strings.Contains(recallRaw, `"isError":true`) {
		t.Fatalf("recall response=%s", recallRaw)
	}
	var bundle LibraryMemoryRecallBundle
	if err := json.Unmarshal([]byte(libraryToolJSONText(t, recallRaw)), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Contract != libraryMemoryContract || bundle.AgentSurface.ID != alice.ID || len(bundle.Memories) != 1 || bundle.Memories[0].MemoryID != memory.ID || bundle.BundleDigest == "" || bundle.ConflictPolicy != libraryMemoryConflictPolicy {
		t.Fatalf("recall bundle=%+v", bundle)
	}
	bobMCP := clientLibraryServer(t, gateway, bob.Slug)
	if got := callLibraryTool(t, bobMCP, "library_memory_recall", map[string]any{"query": "tenant"}); strings.Contains(got, memory.ID) || strings.Contains(got, "tenant-blind") {
		t.Fatalf("other surface recalled private memory: %s", got)
	}
	_, evidenceArtifact, evidenceVersion, err := store.CreateLibraryMCPClientArtifactWithInitialVersion(ctx, alice, LibraryArtifact{
		Title: "Alice-only memory evidence", Origin: LibraryArtifactOriginAgentDirect,
	}, LibraryArtifactVersion{Format: LibraryArtifactFormatText, Body: "private source"})
	if err != nil {
		t.Fatal(err)
	}
	deniedEvidence := callLibraryTool(t, bobMCP, "library_memory_propose", map[string]any{
		"kind": LibraryMemoryKindFact, "content": "I should not be able to cite this.",
		"sourceArtifactId": evidenceArtifact.ID, "sourceArtifactVersionId": evidenceVersion.ID, "sourceDigest": evidenceVersion.Digest,
	})
	if !strings.Contains(deniedEvidence, "memory evidence is unavailable") || strings.Contains(deniedEvidence, "artifact not found") {
		t.Fatalf("cross-surface proposal leaked evidence lookup details: %s", deniedEvidence)
	}
	read := callLibraryTool(t, aliceMCP, "library_memory_read", map[string]any{"memoryId": memory.ID, "memoryVersionId": proposed.MemoryVersionID})
	if !strings.Contains(read, "tenant-blind") || !strings.Contains(read, libraryMemoryAuthorityNotice) {
		t.Fatalf("exact memory read=%s", read)
	}
	if got := callLibraryTool(t, aliceMCP, "library_memory_read", map[string]any{"memoryId": memory.ID, "memoryVersionId": "libmemv_wrong"}); !strings.Contains(got, "memory not found") {
		t.Fatalf("non-exact memory read=%s", got)
	}
}

type libraryMemoryNoPrereadStore struct {
	*FileStore
	memoryReads int
}

func (s *libraryMemoryNoPrereadStore) LibraryMemory(ctx context.Context, id string) (LibraryMemory, bool) {
	s.memoryReads++
	return s.FileStore.LibraryMemory(ctx, id)
}

func TestLibraryMemoryReviewOmissionPreservesTransactionalFreshnessWithoutPreread(t *testing.T) {
	ctx := context.Background()
	fileStore := newLibraryFileStore(t)
	store := &libraryMemoryNoPrereadStore{FileStore: fileStore}
	api := NewConsoleAPI(store, nil, nil, "pw", "memory-review-secret", "https://engine.example", "https://console.example", "")
	mux := http.NewServeMux()
	api.Routes(mux)
	client := createMemoryTestClient(t, fileStore, "Freshness memory", "usr_freshness_memory")
	initialExpiry := time.Now().UTC().Add(time.Hour)
	memory, version := createActiveMemoryForTest(t, fileStore, client, LibraryMemoryKindFact, "Freshness must not be lost.", initialExpiry)
	updatedExpiry := time.Now().UTC().Add(3 * time.Hour).Truncate(time.Second)
	updatedReviewAfter := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	if _, err := fileStore.ReviewLibraryMemory(ctx, memory.ID, libraryMemoryReviewForTest(version.ID, LibraryMemoryStateDisputed, LibraryMemoryTrustHumanConfirmed, updatedExpiry, updatedReviewAfter, "", "interleaving-reviewer", time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	store.memoryReads = 0
	body, _ := json.Marshal(map[string]any{
		"memoryVersionId": version.ID, "state": LibraryMemoryStateActive, "trust": LibraryMemoryTrustHumanConfirmed,
	})
	recorder, response := doJSON(t, mux, api.signToken(), http.MethodPost, "/api/library/memories/"+memory.ID+"/review", string(body))
	if recorder.Code != http.StatusOK || store.memoryReads != 0 {
		t.Fatalf("review status=%d prereads=%d body=%s", recorder.Code, store.memoryReads, recorder.Body)
	}
	if response["expiresAt"] != updatedExpiry.Format(time.RFC3339) || response["reviewAfter"] != updatedReviewAfter.Format(time.RFC3339) {
		t.Fatalf("omitted freshness overwrote interleaved values: response=%v", response)
	}
}

func TestLibraryMemoryConsoleReviewFreshnessPreviewPaginationAndForget(t *testing.T) {
	ctx := context.Background()
	mux, token, store := newLibraryConsole(t)
	client := createMemoryTestClient(t, store, "Console memory", "usr_console_memory")
	expiresAt := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	reviewAfter := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	content := strings.Repeat("é", 170)
	body, _ := json.Marshal(map[string]any{
		"kind": LibraryMemoryKindPreference, "content": content, "agentSurfaceId": client.ID,
		"expiresAt": expiresAt, "reviewAfter": reviewAfter,
	})
	createdRecorder, created := doJSON(t, mux, token, http.MethodPost, "/api/library/memories", string(body))
	if createdRecorder.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", createdRecorder.Code, createdRecorder.Body)
	}
	if got := createdRecorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("private memory response Cache-Control=%q, want no-store", got)
	}
	memoryMap := created["memory"].(map[string]any)
	versionMap := created["version"].(map[string]any)
	memoryID, versionID := memoryMap["id"].(string), versionMap["id"].(string)
	listRecorder, rows := doLibraryConsoleList(t, mux, token, "/api/library/memories", map[string]string{libraryConsolePageLimitHeader: "1"})
	if listRecorder.Code != http.StatusOK || len(rows) != 1 {
		t.Fatalf("memory list status=%d rows=%v body=%s", listRecorder.Code, rows, listRecorder.Body)
	}
	preview, _ := rows[0]["preview"].(string)
	if got := []rune(preview); len(got) != 161 || got[160] != '…' {
		t.Fatalf("UTF-8 preview=%q runes=%d", preview, len(got))
	}
	for _, invalid := range []map[string]any{
		{"memoryVersionId": versionID, "state": LibraryMemoryStateProposed, "trust": LibraryMemoryTrustHumanConfirmed},
		{"memoryVersionId": versionID, "state": LibraryMemoryStateActive, "trust": LibraryMemoryTrustHostAttested},
		{"memoryVersionId": versionID, "state": LibraryMemoryStateActive, "trust": LibraryMemoryTrustAgentObserved},
	} {
		invalidBody, _ := json.Marshal(invalid)
		recorder, _ := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memoryID+"/review", string(invalidBody))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("invalid review %v status=%d body=%s", invalid, recorder.Code, recorder.Body)
		}
	}
	reviewBody, _ := json.Marshal(map[string]any{"memoryVersionId": versionID, "state": LibraryMemoryStateActive, "trust": LibraryMemoryTrustWorkspaceApproved})
	reviewRecorder, reviewed := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memoryID+"/review", string(reviewBody))
	if reviewRecorder.Code != http.StatusOK || reviewed["expiresAt"] != expiresAt.Format(time.RFC3339) || reviewed["reviewAfter"] != reviewAfter.Format(time.RFC3339) {
		t.Fatalf("review did not preserve freshness: status=%d response=%v", reviewRecorder.Code, reviewed)
	}
	correctRecorder, corrected := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memoryID+"/versions", `{"content":"corrected preference"}`)
	if correctRecorder.Code != http.StatusCreated || corrected["memory"].(map[string]any)["state"] != LibraryMemoryStateProposed {
		t.Fatalf("correction status=%d response=%v", correctRecorder.Code, corrected)
	}
	staleRecorder, _ := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memoryID+"/review", string(reviewBody))
	if staleRecorder.Code != http.StatusConflict {
		t.Fatalf("stale review status=%d body=%s", staleRecorder.Code, staleRecorder.Body)
	}
	forgetRecorder, _ := doJSON(t, mux, token, http.MethodDelete, "/api/library/memories/"+memoryID, "")
	if forgetRecorder.Code != http.StatusNoContent {
		t.Fatalf("forget status=%d body=%s", forgetRecorder.Code, forgetRecorder.Body)
	}
	detailRecorder, _ := doJSON(t, mux, token, http.MethodGet, "/api/library/memories/"+memoryID, "")
	if detailRecorder.Code != http.StatusNotFound {
		t.Fatalf("forgotten detail status=%d body=%s", detailRecorder.Code, detailRecorder.Body)
	}
	if _, err := store.LibraryMemoryVersions(ctx, memoryID); !errors.Is(err, ErrLibraryMemoryNotFound) {
		t.Fatalf("forgotten console memory versions error=%v", err)
	}
}

func TestLibraryMemoryConsoleFilterHeaderAndReviewCountAcrossPages(t *testing.T) {
	ctx := context.Background()
	mux, token, store := newLibraryConsole(t)
	client := createMemoryTestClient(t, store, "Filtered memory", "usr_filtered_memory")
	now := time.Now().UTC().Truncate(time.Microsecond)
	futureExpiry := now.Add(24 * time.Hour)
	pastExpiry := now.Add(-10 * time.Minute)
	pastReview := now.Add(-5 * time.Minute)
	futureReview := now.Add(12 * time.Hour)

	createAt := func(id, content string, ts time.Time) (LibraryMemory, LibraryMemoryVersion) {
		t.Helper()
		mem, ver, err := store.CreateLibraryMemoryWithInitialVersion(ctx, LibraryMemory{
			ID: id, Kind: LibraryMemoryKindFact, State: LibraryMemoryStateProposed,
			Trust: LibraryMemoryTrustHumanConfirmed, AgentSurfaceID: client.ID,
			CreatedBy: "owner", CreatedAt: ts,
		}, LibraryMemoryVersion{Content: content, CreatedBy: "owner", CreatedAt: ts})
		if err != nil {
			t.Fatal(err)
		}
		return mem, ver
	}

	// Place review-needed memories at older timestamps so they sit past page 1
	// when unfiltered limit=2 is requested.
	proposedMem, _ := createAt("libmem_f_proposed", "Older proposed memory", now.Add(-60*time.Minute))
	disputedMem, disputedVer := createAt("libmem_f_disputed", "Older disputed memory", now.Add(-50*time.Minute))
	if _, err := store.ReviewLibraryMemory(ctx, disputedMem.ID, LibraryMemoryReview{
		MemoryVersionID: disputedVer.ID, State: LibraryMemoryStateDisputed, Trust: LibraryMemoryTrustHumanConfirmed,
		ReviewedBy: "owner", ReviewedAt: now.Add(-49 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	reviewDueMem, reviewDueVer := createAt("libmem_f_due", "Active memory with overdue review", now.Add(-45*time.Minute))
	if _, err := store.ReviewLibraryMemory(ctx, reviewDueMem.ID, LibraryMemoryReview{
		MemoryVersionID: reviewDueVer.ID, State: LibraryMemoryStateActive, Trust: LibraryMemoryTrustWorkspaceApproved,
		ReviewAfter: &pastReview, ExpiresAt: &futureExpiry, ReviewedBy: "owner", ReviewedAt: now.Add(-44 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	expiredMem, expiredVer := createAt("libmem_f_expired", "Explicitly expired", now.Add(-40*time.Minute))
	if _, err := store.ReviewLibraryMemory(ctx, expiredMem.ID, LibraryMemoryReview{
		MemoryVersionID: expiredVer.ID, State: LibraryMemoryStateExpired, Trust: LibraryMemoryTrustHumanConfirmed,
		ReviewedBy: "owner", ReviewedAt: now.Add(-39 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	elapsedActiveMem, elapsedActiveVer := createAt("libmem_f_elapsed", "Clock-expired active", now.Add(-35*time.Minute))
	if _, err := store.ReviewLibraryMemory(ctx, elapsedActiveMem.ID, LibraryMemoryReview{
		MemoryVersionID: elapsedActiveVer.ID, State: LibraryMemoryStateActive, Trust: LibraryMemoryTrustHumanConfirmed,
		ExpiresAt: &pastExpiry, ReviewedBy: "owner", ReviewedAt: now.Add(-34 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	activeNewest1, activeNewest1Ver := createAt("libmem_f_active1", "Newest active 1", now.Add(-10*time.Minute))
	if _, err := store.ReviewLibraryMemory(ctx, activeNewest1.ID, LibraryMemoryReview{
		MemoryVersionID: activeNewest1Ver.ID, State: LibraryMemoryStateActive, Trust: LibraryMemoryTrustWorkspaceApproved,
		ReviewAfter: &futureReview, ExpiresAt: &futureExpiry, ReviewedBy: "owner", ReviewedAt: now.Add(-9 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	activeNewest2, activeNewest2Ver := createAt("libmem_f_active2", "Newest active 2", now.Add(-5*time.Minute))
	if _, err := store.ReviewLibraryMemory(ctx, activeNewest2.ID, LibraryMemoryReview{
		MemoryVersionID: activeNewest2Ver.ID, State: LibraryMemoryStateActive, Trust: LibraryMemoryTrustWorkspaceApproved,
		ReviewedBy: "owner", ReviewedAt: now.Add(-4 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	supersededMem, supersededVer := createAt("libmem_f_superseded", "Superseded memory", now.Add(-3*time.Minute))
	if _, err := store.ReviewLibraryMemory(ctx, supersededMem.ID, LibraryMemoryReview{
		MemoryVersionID: supersededVer.ID, State: LibraryMemoryStateSuperseded, Trust: LibraryMemoryTrustHumanConfirmed,
		SupersededByMemoryID: activeNewest2.ID, ReviewedBy: "owner", ReviewedAt: now.Add(-2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Unfiltered page of size 1 still reports the exact store-wide review count (3).
	recAll, rowsAll := doLibraryConsoleList(t, mux, token, "/api/library/memories", map[string]string{
		libraryConsolePageLimitHeader: "1",
	})
	if recAll.Code != http.StatusOK || len(rowsAll) != 1 {
		t.Fatalf("unfiltered status=%d rows=%v", recAll.Code, rowsAll)
	}
	if got := recAll.Header().Get(libraryConsolePageReviewCountHeader); got != "3" {
		t.Fatalf("unfiltered review count=%q, want 3", got)
	}
	if !strings.Contains(strings.Join(recAll.Header().Values("Vary"), ","), libraryConsolePageFilterHeader) {
		t.Fatalf("Vary missing %s: %v", libraryConsolePageFilterHeader, recAll.Header().Values("Vary"))
	}

	// Paginate filter=review with limit=2 across all pages.
	collectFilter := func(filter string) ([]string, string) {
		t.Helper()
		var ids []string
		cursor := ""
		reviewCount := ""
		for pageNum := 0; pageNum < 20; pageNum++ {
			headers := map[string]string{
				libraryConsolePageLimitHeader:  "2",
				libraryConsolePageFilterHeader: filter,
			}
			if cursor != "" {
				headers[libraryConsolePageCursorHeader] = cursor
			}
			rec, rows := doLibraryConsoleList(t, mux, token, "/api/library/memories", headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("filter=%s page=%d status=%d body=%s", filter, pageNum, rec.Code, rec.Body)
			}
			reviewCount = rec.Header().Get(libraryConsolePageReviewCountHeader)
			for _, row := range rows {
				ids = append(ids, row["id"].(string))
			}
			cursor = rec.Header().Get(libraryConsolePageNextCursorHeader)
			if cursor == "" {
				break
			}
		}
		return ids, reviewCount
	}

	reviewIDs, reviewCount := collectFilter("review")
	wantReview := []string{reviewDueMem.ID, disputedMem.ID, proposedMem.ID}
	if reviewCount != "3" || strings.Join(reviewIDs, ",") != strings.Join(wantReview, ",") {
		t.Fatalf("filter=review ids=%v count=%q, want ids=%v count=3", reviewIDs, reviewCount, wantReview)
	}

	activeIDs, activeReviewCount := collectFilter("active")
	wantActive := []string{activeNewest2.ID, activeNewest1.ID, reviewDueMem.ID}
	if activeReviewCount != "3" || strings.Join(activeIDs, ",") != strings.Join(wantActive, ",") {
		t.Fatalf("filter=active ids=%v count=%q, want ids=%v count=3", activeIDs, activeReviewCount, wantActive)
	}

	historyIDs, historyReviewCount := collectFilter("history")
	wantHistory := []string{supersededMem.ID, elapsedActiveMem.ID, expiredMem.ID}
	if historyReviewCount != "3" || strings.Join(historyIDs, ",") != strings.Join(wantHistory, ",") {
		t.Fatalf("filter=history ids=%v count=%q, want ids=%v count=3", historyIDs, historyReviewCount, wantHistory)
	}

	// Reject invalid filter header values.
	for _, bad := range []string{"unknown", "all", " review"} {
		rec, _ := doLibraryConsoleList(t, mux, token, "/api/library/memories", map[string]string{
			libraryConsolePageFilterHeader: bad,
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid filter %q status=%d, want 400", bad, rec.Code)
		}
	}

	// CORS exposes both new headers.
	optReq := httptest.NewRequest(http.MethodOptions, "/api/library/memories", nil)
	optRec := httptest.NewRecorder()
	mux.ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusNoContent ||
		!strings.Contains(optRec.Header().Get("Access-Control-Allow-Headers"), libraryConsolePageFilterHeader) ||
		!strings.Contains(optRec.Header().Get("Access-Control-Expose-Headers"), libraryConsolePageReviewCountHeader) {
		t.Fatalf("CORS headers allow=%q expose=%q", optRec.Header().Get("Access-Control-Allow-Headers"), optRec.Header().Get("Access-Control-Expose-Headers"))
	}
}

func TestLibraryMemoryConsoleReviewClearFreshnessAndRejectExpiredActivation(t *testing.T) {
	ctx := context.Background()
	mux, token, store := newLibraryConsole(t)
	client := createMemoryTestClient(t, store, "Freshness clear", "usr_freshness_clear")
	now := time.Now().UTC().Truncate(time.Microsecond)
	pastReview := now.Add(-15 * time.Minute)
	pastExpiry := now.Add(-5 * time.Minute)

	dueMem, dueVer, err := store.CreateLibraryMemoryWithInitialVersion(ctx, LibraryMemory{
		Kind: LibraryMemoryKindDecision, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
		AgentSurfaceID: client.ID, CreatedBy: "owner",
	}, LibraryMemoryVersion{Content: "Confirm overdue review cleanly.", CreatedBy: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReviewLibraryMemory(ctx, dueMem.ID, LibraryMemoryReview{
		MemoryVersionID: dueVer.ID, State: LibraryMemoryStateActive, Trust: LibraryMemoryTrustWorkspaceApproved,
		ReviewAfter: &pastReview, ReviewedBy: "owner", ReviewedAt: now.Add(-20 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Contradictory flags are rejected.
	badBody, _ := json.Marshal(map[string]any{
		"memoryVersionId":  dueVer.ID,
		"state":            LibraryMemoryStateActive,
		"trust":            LibraryMemoryTrustWorkspaceApproved,
		"reviewAfter":      now.Add(time.Hour),
		"clearReviewAfter": true,
	})
	if rec, _ := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+dueMem.ID+"/review", string(badBody)); rec.Code != http.StatusBadRequest {
		t.Fatalf("contradictory reviewAfter status=%d body=%s", rec.Code, rec.Body)
	}

	// Past reviewAfter on activation is rejected.
	pastReviewBody, _ := json.Marshal(map[string]any{
		"memoryVersionId": dueVer.ID,
		"state":           LibraryMemoryStateActive,
		"trust":           LibraryMemoryTrustWorkspaceApproved,
		"reviewAfter":     pastReview,
	})
	if rec, _ := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+dueMem.ID+"/review", string(pastReviewBody)); rec.Code != http.StatusBadRequest {
		t.Fatalf("past reviewAfter status=%d body=%s", rec.Code, rec.Body)
	}

	// Clearing reviewAfter resolves the review-due state and drops review count to 0.
	clearBody, _ := json.Marshal(map[string]any{
		"memoryVersionId":  dueVer.ID,
		"state":            LibraryMemoryStateActive,
		"trust":            LibraryMemoryTrustWorkspaceApproved,
		"clearReviewAfter": true,
	})
	rec, reviewed := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+dueMem.ID+"/review", string(clearBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("clearReviewAfter status=%d body=%s", rec.Code, rec.Body)
	}
	if _, hasReviewAfter := reviewed["reviewAfter"]; hasReviewAfter {
		t.Fatalf("reviewAfter was not cleared: %v", reviewed)
	}
	listRec, reviewRows := doLibraryConsoleList(t, mux, token, "/api/library/memories", map[string]string{
		libraryConsolePageFilterHeader: "review",
	})
	if listRec.Code != http.StatusOK || len(reviewRows) != 0 || listRec.Header().Get(libraryConsolePageReviewCountHeader) != "0" {
		t.Fatalf("cleared review-due still in review queue: status=%d rows=%v count=%q", listRec.Code, reviewRows, listRec.Header().Get(libraryConsolePageReviewCountHeader))
	}

	// An already-expired memory cannot be approved without clearing or extending expiresAt.
	expiredMem, expiredVer, err := store.CreateLibraryMemoryWithInitialVersion(ctx, LibraryMemory{
		Kind: LibraryMemoryKindFact, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
		AgentSurfaceID: client.ID, CreatedBy: "owner", ExpiresAt: pastExpiry,
	}, LibraryMemoryVersion{Content: "Already expired memory.", CreatedBy: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	approveExpiredBody, _ := json.Marshal(map[string]any{
		"memoryVersionId": expiredVer.ID,
		"state":           LibraryMemoryStateActive,
		"trust":           LibraryMemoryTrustWorkspaceApproved,
	})
	if rec, _ := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+expiredMem.ID+"/review", string(approveExpiredBody)); rec.Code != http.StatusBadRequest {
		t.Fatalf("activating expired memory without clearing expiresAt status=%d body=%s", rec.Code, rec.Body)
	}
	clearExpiryBody, _ := json.Marshal(map[string]any{
		"memoryVersionId": expiredVer.ID,
		"state":           LibraryMemoryStateActive,
		"trust":           LibraryMemoryTrustWorkspaceApproved,
		"clearExpiresAt":  true,
	})
	clearRec, cleared := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+expiredMem.ID+"/review", string(clearExpiryBody))
	if clearRec.Code != http.StatusOK {
		t.Fatalf("activating with clearExpiresAt status=%d body=%s", clearRec.Code, clearRec.Body)
	}
	if _, hasExpires := cleared["expiresAt"]; hasExpires {
		t.Fatalf("expiresAt was not cleared: %v", cleared)
	}
}

// checkLibraryMemoryStaleReview is the shared store contract: a decision taken
// from a stale card must not reverse one recorded since it was read.
func checkLibraryMemoryStaleReview(t *testing.T, store LibraryMemoryStore, clientID string) {
	t.Helper()
	ctx := context.Background()
	memory, version, err := store.CreateLibraryMemoryWithInitialVersion(ctx, LibraryMemory{
		Kind: LibraryMemoryKindFact, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
		AgentSurfaceID: clientID, CreatedBy: "owner",
	}, LibraryMemoryVersion{Content: "Two admins read this.", CreatedBy: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	seen := memory.UpdatedAt
	review := LibraryMemoryReview{
		MemoryVersionID: version.ID, ExpectedUpdatedAt: &seen, State: LibraryMemoryStateDisputed,
		Trust: LibraryMemoryTrustHumanConfirmed, ReviewedBy: "first", ReviewedAt: seen.Add(time.Second),
	}
	if _, err := store.ReviewLibraryMemory(ctx, memory.ID, review); err != nil {
		t.Fatalf("first decision: %v", err)
	}
	review.State, review.ReviewedBy = LibraryMemoryStateActive, "second"
	if _, err := store.ReviewLibraryMemory(ctx, memory.ID, review); !errors.Is(err, ErrLibraryMemoryVersionConflict) {
		t.Fatalf("stale decision error = %v, want a conflict", err)
	}
	if stored, _ := store.LibraryMemory(ctx, memory.ID); stored.State != LibraryMemoryStateDisputed || stored.ReviewedBy != "first" {
		t.Fatalf("stale decision changed the memory: %+v", stored)
	}
	// Older callers send no precondition and keep working.
	review.ExpectedUpdatedAt = nil
	if _, err := store.ReviewLibraryMemory(ctx, memory.ID, review); err != nil {
		t.Fatalf("decision without a precondition: %v", err)
	}
}

func TestFileLibraryMemoryStaleReviewConflicts(t *testing.T) {
	store, err := LoadFileStore(t.TempDir() + "/store.json")
	if err != nil {
		t.Fatal(err)
	}
	client := createMemoryTestClient(t, store, "Stale review", "usr_stale_review")
	checkLibraryMemoryStaleReview(t, store, client.ID)
}

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestFileLibraryMemoryNonActiveReviewRevokesLiveGrants(t *testing.T) {
	ctx := context.Background()
	store := newLibraryFileStore(t)
	owner := createMemoryTestClient(t, store, "Owner", "usr_owner_mem_lc")
	recipient := createMemoryTestClient(t, store, "Recipient", "usr_recipient_mem_lc")

	for _, nextState := range []string{
		LibraryMemoryStateDisputed,
		LibraryMemoryStateExpired,
		LibraryMemoryStateSuperseded,
	} {
		t.Run(nextState, func(t *testing.T) {
			memory, version := createActiveMemoryForTest(t, store, owner, LibraryMemoryKindDecision, "Follow "+nextState+" rule.", time.Time{})
			var replacementID string
			if nextState == LibraryMemoryStateSuperseded {
				replacement, _ := createActiveMemoryForTest(t, store, owner, LibraryMemoryKindDecision, "Replacement rule.", time.Time{})
				replacementID = replacement.ID
			}
			grant, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
				MemoryID: memory.ID, MemoryVersionID: version.ID, MemoryVersionDigest: version.Digest,
				AgentSurfaceID: recipient.ID, CreatedBy: "usr_owner",
			})
			if err != nil {
				t.Fatalf("grant: %v", err)
			}
			reviewed, err := store.ReviewLibraryMemory(ctx, memory.ID, LibraryMemoryReview{
				MemoryVersionID: version.ID, State: nextState, Trust: LibraryMemoryTrustHumanConfirmed,
				SupersededByMemoryID: replacementID, ReviewedBy: "usr_reviewer", ReviewedAt: time.Now().UTC(),
			})
			if err != nil {
				t.Fatalf("review %s: %v", nextState, err)
			}
			if reviewed.State != nextState {
				t.Fatalf("state=%q, want %q", reviewed.State, nextState)
			}
			grants, err := store.LibraryMemoryGrants(ctx, memory.ID)
			if err != nil || len(grants) != 1 || grants[0].ID != grant.ID || grants[0].RevokedAt.IsZero() || grants[0].RevokedBy != "usr_reviewer" {
				t.Fatalf("expected grant revoked by %s review, got grants=%+v err=%v", nextState, grants, err)
			}
			// Re-approving the same version must NOT resurrect the revoked grant.
			if _, err := store.ReviewLibraryMemory(ctx, memory.ID, LibraryMemoryReview{
				MemoryVersionID: version.ID, State: LibraryMemoryStateActive, Trust: LibraryMemoryTrustWorkspaceApproved,
				ReviewedBy: "usr_reviewer", ReviewedAt: time.Now().UTC().Add(time.Second),
			}); err != nil {
				t.Fatalf("re-approve: %v", err)
			}
			recalled, err := store.LibraryMemoryRecallSelections(ctx, recipient, time.Now().UTC().Add(2*time.Second))
			if err != nil {
				t.Fatalf("recall recipient: %v", err)
			}
			for _, item := range recalled {
				if item.Memory.ID == memory.ID {
					t.Fatalf("revoked grant resurrected after re-approval: %+v", item)
				}
			}
		})
	}
}

func TestFileLibraryMemoryRevokingClientRevokesLinkedGrants(t *testing.T) {
	ctx := context.Background()
	store := newLibraryFileStore(t)
	owner := createMemoryTestClient(t, store, "Owner", "usr_owner_revoke")
	interactive := createMemoryTestClient(t, store, "Desktop", "usr_desk_revoke")
	workload, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Linked Workload", Slug: "linked-workload", Subject: "agt_linked_revoke",
		Kind: MCPClientKindWorkload, InteractiveClientID: interactive.ID, SourceRevision: interactive.Revision,
	})
	if err != nil {
		t.Fatalf("create workload: %v", err)
	}
	memory, version := createActiveMemoryForTest(t, store, owner, LibraryMemoryKindConstraint, "Shared with desktop and workload.", time.Time{})
	for _, target := range []MCPClient{interactive, workload} {
		if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
			MemoryID: memory.ID, MemoryVersionID: version.ID, MemoryVersionDigest: version.Digest,
			AgentSurfaceID: target.ID, CreatedBy: "usr_owner",
		}); err != nil {
			t.Fatalf("grant %s: %v", target.ID, err)
		}
	}
	if _, err := store.RevokeMCPClient(ctx, interactive.ID, "usr_admin", MCPClientPrecondition{ID: interactive.ID, Revision: interactive.Revision}); err != nil {
		t.Fatalf("revoke interactive: %v", err)
	}
	grants, err := store.LibraryMemoryGrants(ctx, memory.ID)
	if err != nil || len(grants) != 2 {
		t.Fatalf("grants=%+v err=%v", grants, err)
	}
	for _, g := range grants {
		if g.RevokedAt.IsZero() || g.RevokedBy != "usr_admin" {
			t.Fatalf("grant %s for surface %s was not revoked on client revoke: %+v", g.ID, g.AgentSurfaceID, g)
		}
	}
}

func TestLibraryMemoryConsoleCASAndTransitionIdempotency(t *testing.T) {
	mux, token, store := newLibraryConsole(t)
	owner := createMemoryTestClient(t, store, "Console Owner", "usr_cas_owner")
	recipient := createMemoryTestClient(t, store, "Console Recipient", "usr_cas_recipient")

	createBody, _ := json.Marshal(map[string]any{
		"kind": LibraryMemoryKindFact, "content": "Initial private sentinel memory body.", "agentSurfaceId": owner.ID,
	})
	rec, created := doJSON(t, mux, token, http.MethodPost, "/api/library/memories", string(createBody))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	mem := created["memory"].(map[string]any)
	ver := created["version"].(map[string]any)
	memID := mem["id"].(string)
	verID := ver["id"].(string)
	updatedAt := mem["updatedAt"].(string)

	// Stale expectedVersionId and stale expectedUpdatedAt must reject version creation with 409.
	staleTime := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	for _, body := range []map[string]any{
		{"content": "Conflict by version.", "expectedVersionId": "memv_stale"},
		{"content": "Conflict by time.", "expectedUpdatedAt": staleTime},
	} {
		raw, _ := json.Marshal(body)
		r, _ := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memID+"/versions", string(raw))
		if r.Code != http.StatusConflict {
			t.Fatalf("POST versions with %v = %d %s, want 409", body, r.Code, r.Body)
		}
	}

	// Matching CAS creates v2 cleanly.
	okBody, _ := json.Marshal(map[string]any{
		"content": "Updated v2.", "expectedVersionId": verID, "expectedUpdatedAt": updatedAt,
	})
	rec, corrected := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memID+"/versions", string(okBody))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST versions matching CAS = %d %s, want 201", rec.Code, rec.Body)
	}
	mem2 := corrected["memory"].(map[string]any)
	ver2ID := corrected["version"].(map[string]any)["id"].(string)
	updatedAt2 := mem2["updatedAt"].(string)

	// Approve v2 and share with recipient.
	approveBody, _ := json.Marshal(map[string]any{
		"memoryVersionId": ver2ID, "expectedUpdatedAt": updatedAt2,
		"state": LibraryMemoryStateActive, "trust": LibraryMemoryTrustWorkspaceApproved,
	})
	rec, approved := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memID+"/review", string(approveBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	updatedAt3 := approved["updatedAt"].(string)
	grantBody, _ := json.Marshal(map[string]any{
		"memoryVersionId": ver2ID, "agentSurfaceId": recipient.ID,
	})
	rec, grantResp := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memID+"/grants", string(grantBody))
	if rec.Code != http.StatusCreated {
		t.Fatalf("grant = %d %s", rec.Code, rec.Body)
	}
	grantID := grantResp["id"].(string)

	// Revoke returns transitioned=true once and transitioned=false on retry.
	rec, revoke1 := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memID+"/grants/"+grantID+"/revoke", `{}`)
	if rec.Code != http.StatusOK || revoke1["transitioned"] != true {
		t.Fatalf("first revoke = %d %v, want 200 transitioned=true", rec.Code, revoke1)
	}
	rec, revoke2 := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+memID+"/grants/"+grantID+"/revoke", `{}`)
	if rec.Code != http.StatusOK || revoke2["transitioned"] != false {
		t.Fatalf("retry revoke = %d %v, want 200 transitioned=false", rec.Code, revoke2)
	}

	// DELETE rejects stale CAS without deleting, and malformed JSON with 400.
	if r, _ := doJSON(t, mux, token, http.MethodDelete, "/api/library/memories/"+memID, `{bad`); r.Code != http.StatusBadRequest {
		t.Fatalf("malformed DELETE = %d %s, want 400", r.Code, r.Body)
	}
	staleDel, _ := json.Marshal(map[string]any{"expectedVersionId": verID})
	if r, _ := doJSON(t, mux, token, http.MethodDelete, "/api/library/memories/"+memID, string(staleDel)); r.Code != http.StatusConflict {
		t.Fatalf("stale DELETE = %d %s, want 409", r.Code, r.Body)
	}
	if _, found := store.LibraryMemory(context.Background(), memID); !found {
		t.Fatal("stale DELETE removed the memory")
	}

	// Matching DELETE returns 204 with non-sensitive metadata headers and empty body.
	matchDel, _ := json.Marshal(map[string]any{"expectedVersionId": ver2ID, "expectedUpdatedAt": updatedAt3})
	delRec, _ := doJSON(t, mux, token, http.MethodDelete, "/api/library/memories/"+memID, string(matchDel))
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("matching DELETE = %d %s, want 204", delRec.Code, delRec.Body)
	}
	if delRec.Header().Get(libraryMemoryKindHeader) != LibraryMemoryKindFact ||
		delRec.Header().Get(libraryMemorySurfaceHeader) != owner.ID {
		t.Fatalf("DELETE headers = kind:%q surface:%q", delRec.Header().Get(libraryMemoryKindHeader), delRec.Header().Get(libraryMemorySurfaceHeader))
	}
	if strings.Contains(delRec.Body.String(), "sentinel") || delRec.Body.Len() != 0 {
		t.Fatalf("DELETE body must be empty, got %q", delRec.Body.String())
	}

	// Bodyless DELETE remains compatible.
	mem2Create, _, err := store.CreateLibraryMemoryWithInitialVersion(context.Background(), LibraryMemory{
		Kind: LibraryMemoryKindLesson, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
		AgentSurfaceID: owner.ID, CreatedBy: "usr_owner",
	}, LibraryMemoryVersion{Content: "Second card.", CreatedBy: "usr_owner"})
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := doJSON(t, mux, token, http.MethodDelete, "/api/library/memories/"+mem2Create.ID, ""); r.Code != http.StatusNoContent {
		t.Fatalf("bodyless DELETE = %d %s, want 204", r.Code, r.Body)
	}
	if _, err := store.forgetLibraryMemoryCAS(context.Background(), mem2Create.ID, LibraryMemoryPrecondition{}); !errors.Is(err, ErrLibraryMemoryNotFound) {
		t.Fatalf("forget missing err=%v, want ErrLibraryMemoryNotFound", err)
	}
}

func TestFileLibraryMemoryRevokingOwnerStopsRecallSharesAndActivation(t *testing.T) {
	ctx := context.Background()
	store := newLibraryFileStore(t)
	owner := createMemoryTestClient(t, store, "Owner Surface", "usr_owner_rev")
	recipient := createMemoryTestClient(t, store, "Recipient Surface", "usr_recipient_rev")
	otherOwner := createMemoryTestClient(t, store, "Other Owner", "usr_other_owner_rev")
	workload, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Owner Linked Workload", Slug: "owner-linked-workload", Subject: "agt_owner_linked_rev",
		Kind: MCPClientKindWorkload, InteractiveClientID: owner.ID, SourceRevision: owner.Revision,
	})
	if err != nil {
		t.Fatalf("create owner workload: %v", err)
	}

	activeMem, activeVer := createActiveMemoryForTest(t, store, owner, LibraryMemoryKindDecision, "Owner shared decision.", time.Time{})
	workloadMem, workloadVer := createActiveMemoryForTest(t, store, workload, LibraryMemoryKindFact, "Workload shared fact.", time.Time{})
	proposedMem, proposedVer := createProposedMemoryForTest(t, store, owner, "Pending owner proposal.")
	candidateMem, candidateVer := createProposedMemoryForTest(t, store, otherOwner, "Other owner candidate.")

	for _, pair := range []struct {
		mem LibraryMemory
		ver LibraryMemoryVersion
	}{{activeMem, activeVer}, {workloadMem, workloadVer}} {
		if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
			MemoryID: pair.mem.ID, MemoryVersionID: pair.ver.ID, MemoryVersionDigest: pair.ver.Digest,
			AgentSurfaceID: recipient.ID, CreatedBy: "usr_owner",
		}); err != nil {
			t.Fatalf("grant %s: %v", pair.mem.ID, err)
		}
	}

	// Revoking the owning client cascades to its linked workload and revokes shares on both owned memories.
	if _, err := store.RevokeMCPClient(ctx, owner.ID, "usr_admin", MCPClientPrecondition{ID: owner.ID, Revision: owner.Revision}); err != nil {
		t.Fatalf("revoke owner: %v", err)
	}
	for _, memID := range []string{activeMem.ID, workloadMem.ID} {
		grants, err := store.LibraryMemoryGrants(ctx, memID)
		if err != nil || len(grants) != 1 || grants[0].RevokedAt.IsZero() || grants[0].RevokedBy != "usr_admin" {
			t.Fatalf("memory %s grants after owner revoke = %+v err=%v", memID, grants, err)
		}
	}
	if recalled, err := store.LibraryMemoryRecallSelections(ctx, recipient, time.Now().UTC()); err != nil || len(recalled) != 0 {
		t.Fatalf("recipient recalled revoked owner's memories: %+v err=%v", recalled, err)
	}
	if sel, found, err := store.LibraryMemoryReadSelection(ctx, recipient, activeMem.ID, activeVer.ID, time.Now().UTC()); err != nil || found {
		t.Fatalf("recipient read revoked owner's memory: sel=%+v found=%t err=%v", sel, found, err)
	}
	if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: activeMem.ID, MemoryVersionID: activeVer.ID, MemoryVersionDigest: activeVer.Digest,
		AgentSurfaceID: recipient.ID, CreatedBy: "usr_owner",
	}); !errors.Is(err, ErrMCPClientRevoked) {
		t.Fatalf("grant on revoked owner's memory err=%v, want ErrMCPClientRevoked", err)
	}
	if _, err := store.ReviewLibraryMemory(ctx, proposedMem.ID, LibraryMemoryReview{
		MemoryVersionID: proposedVer.ID, State: LibraryMemoryStateActive, Trust: LibraryMemoryTrustWorkspaceApproved,
		ReviewedBy: "usr_admin", ReviewedAt: time.Now().UTC(),
	}); !errors.Is(err, ErrMCPClientRevoked) {
		t.Fatalf("activate revoked owner's memory err=%v, want ErrMCPClientRevoked", err)
	}
	if _, err := store.ReviewLibraryMemory(ctx, candidateMem.ID, LibraryMemoryReview{
		MemoryVersionID: candidateVer.ID, State: LibraryMemoryStateSuperseded, Trust: LibraryMemoryTrustWorkspaceApproved,
		SupersededByMemoryID: activeMem.ID, ReviewedBy: "usr_admin", ReviewedAt: time.Now().UTC(),
	}); !errors.Is(err, ErrLibraryMemorySupersessionIneligible) {
		t.Fatalf("supersede onto revoked owner's memory err=%v, want ErrLibraryMemorySupersessionIneligible", err)
	}
}

func TestFileLibraryMemoryFreshnessOrderingAndCorrectionClearsElapsed(t *testing.T) {
	ctx := context.Background()
	mux, token, store := newLibraryConsole(t)
	owner := createMemoryTestClient(t, store, "Freshness Owner", "usr_fresh_owner")
	now := time.Now().UTC().Truncate(time.Microsecond)

	// Console create rejects reviewAfter >= expiresAt.
	for _, tc := range []struct {
		name        string
		reviewAfter time.Time
		expiresAt   time.Time
	}{
		{"equal", now.Add(2 * time.Hour), now.Add(2 * time.Hour)},
		{"after", now.Add(3 * time.Hour), now.Add(2 * time.Hour)},
	} {
		raw, _ := json.Marshal(map[string]any{
			"kind": LibraryMemoryKindFact, "content": "Bad ordering.", "agentSurfaceId": owner.ID,
			"reviewAfter": tc.reviewAfter, "expiresAt": tc.expiresAt,
		})
		if rec, _ := doJSON(t, mux, token, http.MethodPost, "/api/library/memories", string(raw)); rec.Code != http.StatusBadRequest {
			t.Fatalf("console create %s = %d %s, want 400", tc.name, rec.Code, rec.Body)
		}
	}

	// Console review activation rejects reviewAfter >= expiresAt.
	mem, ver := createProposedMemoryForTest(t, store, owner, "Ordered review test.")
	badReview, _ := json.Marshal(map[string]any{
		"memoryVersionId": ver.ID, "state": LibraryMemoryStateActive, "trust": LibraryMemoryTrustWorkspaceApproved,
		"reviewAfter": now.Add(4 * time.Hour), "expiresAt": now.Add(2 * time.Hour),
	})
	if rec, _ := doJSON(t, mux, token, http.MethodPost, "/api/library/memories/"+mem.ID+"/review", string(badReview)); rec.Code != http.StatusBadRequest {
		t.Fatalf("console review bad ordering = %d %s, want 400", rec.Code, rec.Body)
	}

	// MCP library_memory_propose rejects reviewAfter >= expiresAt.
	mcpErr := validateNewLibraryMemoryFreshness(now, ptrTime(now.Add(2*time.Hour)), ptrTime(now.Add(2*time.Hour)))
	if mcpErr == nil {
		t.Fatal("expected freshness error when reviewAfter == expiresAt")
	}

	// Trailing JSON garbage on DELETE returns 400 without deleting.
	if r, _ := doJSON(t, mux, token, http.MethodDelete, "/api/library/memories/"+mem.ID, `{} trailing`); r.Code != http.StatusBadRequest {
		t.Fatalf("trailing DELETE JSON = %d %s, want 400", r.Code, r.Body)
	}
	if _, found := store.LibraryMemory(ctx, mem.ID); !found {
		t.Fatal("trailing DELETE removed the memory")
	}

	// Editing a memory clears elapsed expiresAt/reviewAfter while preserving future timestamps.
	elapsedExpiry := now.Add(-10 * time.Minute)
	elapsedReview := now.Add(-20 * time.Minute)
	elapsedMem, _, err := store.CreateLibraryMemoryWithInitialVersion(ctx, LibraryMemory{
		Kind: LibraryMemoryKindFact, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
		AgentSurfaceID: owner.ID, CreatedBy: "usr_owner", ExpiresAt: elapsedExpiry, ReviewAfter: elapsedReview,
	}, LibraryMemoryVersion{Content: "Elapsed timestamps.", CreatedBy: "usr_owner"})
	if err != nil {
		t.Fatal(err)
	}
	correctedElapsed, _, err := store.createLibraryMemoryVersionCAS(ctx, elapsedMem.ID, LibraryMemoryVersion{Content: "Corrected elapsed."}, "usr_owner", LibraryMemoryPrecondition{})
	if err != nil {
		t.Fatal(err)
	}
	if !correctedElapsed.ExpiresAt.IsZero() || !correctedElapsed.ReviewAfter.IsZero() {
		t.Fatalf("expected elapsed timestamps cleared on correction, got expiresAt=%v reviewAfter=%v", correctedElapsed.ExpiresAt, correctedElapsed.ReviewAfter)
	}

	futureExpiry := now.Add(48 * time.Hour)
	futureReview := now.Add(24 * time.Hour)
	futureMem, _, err := store.CreateLibraryMemoryWithInitialVersion(ctx, LibraryMemory{
		Kind: LibraryMemoryKindFact, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
		AgentSurfaceID: owner.ID, CreatedBy: "usr_owner", ExpiresAt: futureExpiry, ReviewAfter: futureReview,
	}, LibraryMemoryVersion{Content: "Future timestamps.", CreatedBy: "usr_owner"})
	if err != nil {
		t.Fatal(err)
	}
	correctedFuture, _, err := store.createLibraryMemoryVersionCAS(ctx, futureMem.ID, LibraryMemoryVersion{Content: "Corrected future."}, "usr_owner", LibraryMemoryPrecondition{})
	if err != nil {
		t.Fatal(err)
	}
	if !correctedFuture.ExpiresAt.Equal(futureExpiry) || !correctedFuture.ReviewAfter.Equal(futureReview) {
		t.Fatalf("expected future timestamps preserved on correction, got expiresAt=%v reviewAfter=%v", correctedFuture.ExpiresAt, correctedFuture.ReviewAfter)
	}
}

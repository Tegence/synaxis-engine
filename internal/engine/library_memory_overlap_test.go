package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func createProposedMemoryForTest(t *testing.T, store LibraryMemoryStore, client MCPClient, content string) (LibraryMemory, LibraryMemoryVersion) {
	t.Helper()
	memory, version, err := store.CreateLibraryMemoryWithInitialVersion(context.Background(), LibraryMemory{
		Kind: LibraryMemoryKindFact, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
		AgentSurfaceID: client.ID, CreatedBy: "owner",
	}, LibraryMemoryVersion{Content: content, CreatedBy: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	return memory, version
}

func replacementReviewForTest(version LibraryMemoryVersion, old LibraryMemory, oldVersion LibraryMemoryVersion) LibraryMemoryReview {
	return LibraryMemoryReview{
		MemoryVersionID: version.ID, State: LibraryMemoryStateActive, Trust: LibraryMemoryTrustWorkspaceApproved,
		ReviewedBy: "admin", ReviewedAt: time.Now().UTC(), RequireFutureActivation: true,
		Replaces: []LibraryMemoryReplacement{{MemoryID: old.ID, MemoryVersionID: oldVersion.ID, ExpectedUpdatedAt: old.UpdatedAt}},
	}
}

// checkLibraryMemoryReplacement is the shared store contract: approving a
// memory and replacing others is one change, held to the same agent and to the
// exact memories the reviewer read.
func checkLibraryMemoryReplacement(t *testing.T, store LibraryMemoryStore, client, other MCPClient) {
	t.Helper()
	ctx := context.Background()
	now := func() time.Time { return time.Now().UTC() }

	first, firstVersion := createActiveMemoryForTest(t, store, client, LibraryMemoryKindFact, "Digest goes out weekly with three updates", time.Time{})
	second, secondVersion := createActiveMemoryForTest(t, store, client, LibraryMemoryKindFact, "Digest goes out every week", time.Time{})
	foreign, foreignVersion := createActiveMemoryForTest(t, store, other, LibraryMemoryKindFact, "Digest goes out weekly with three updates", time.Time{})
	_, _ = createActiveMemoryForTest(t, store, client, LibraryMemoryKindFact, "Already over", now().Add(-time.Hour))
	if _, err := store.CreateLibraryMemoryGrant(ctx, LibraryMemoryGrant{
		MemoryID: first.ID, MemoryVersionID: firstVersion.ID, MemoryVersionDigest: firstVersion.Digest, AgentSurfaceID: other.ID, CreatedBy: "owner",
	}); err != nil {
		t.Fatal(err)
	}

	set, err := store.LibraryMemoryActiveForSurface(ctx, client.ID, 10, now())
	if err != nil || !set.Complete || len(set.Items) != 2 {
		t.Fatalf("active set = %+v, err = %v; want this agent's two active memories", set, err)
	}
	for _, item := range set.Items {
		want, grants := secondVersion, 0
		if item.Memory.ID == first.ID {
			want, grants = firstVersion, 1
		}
		if item.Version.ID != want.ID || item.Version.Content != want.Content || item.LiveGrants != grants {
			t.Fatalf("active item = %+v, want version %s and %d grants", item, want.ID, grants)
		}
	}
	if set, err := store.LibraryMemoryActiveForSurface(ctx, client.ID, 1, now()); err != nil || set.Complete || len(set.Items) != 1 || set.Items[0].Memory.ID != second.ID {
		t.Fatalf("bounded active set = %+v, err = %v; want only the newest, marked incomplete", set, err)
	}

	proposal, version := createProposedMemoryForTest(t, store, client, "Digest goes out weekly with five updates")
	unchanged := func(reason string) {
		t.Helper()
		if got, _ := store.LibraryMemory(ctx, proposal.ID); got.State != LibraryMemoryStateProposed {
			t.Fatalf("%s: the proposal became %s", reason, got.State)
		}
		for _, memory := range []LibraryMemory{first, second, foreign} {
			if got, _ := store.LibraryMemory(ctx, memory.ID); got.State != LibraryMemoryStateActive || !got.UpdatedAt.Equal(memory.UpdatedAt) {
				t.Fatalf("%s: an active memory changed: %+v", reason, got)
			}
		}
	}

	review := replacementReviewForTest(version, foreign, foreignVersion)
	if _, err := store.ReviewLibraryMemory(ctx, proposal.ID, review); !errors.Is(err, ErrLibraryMemoryReplacedChanged) {
		t.Fatalf("replacing another agent's memory error = %v", err)
	}
	unchanged("another agent's memory")

	// The first target is fine and the second is stale: neither is replaced.
	review = replacementReviewForTest(version, first, firstVersion)
	review.Replaces = append(review.Replaces, LibraryMemoryReplacement{MemoryID: second.ID, MemoryVersionID: secondVersion.ID, ExpectedUpdatedAt: second.UpdatedAt.Add(-time.Second)})
	if _, err := store.ReviewLibraryMemory(ctx, proposal.ID, review); !errors.Is(err, ErrLibraryMemoryReplacedChanged) {
		t.Fatalf("stale replacement error = %v", err)
	}
	unchanged("stale replacement")
	review.Replaces[1] = LibraryMemoryReplacement{MemoryID: "libmem_missing", MemoryVersionID: "libmemv_missing", ExpectedUpdatedAt: second.UpdatedAt}
	if _, err := store.ReviewLibraryMemory(ctx, proposal.ID, review); !errors.Is(err, ErrLibraryMemoryReplacedChanged) {
		t.Fatalf("missing replacement error = %v", err)
	}
	unchanged("missing replacement")

	for name, broken := range map[string]func(*LibraryMemoryReview){
		"itself":          func(r *LibraryMemoryReview) { r.Replaces[1].MemoryID = proposal.ID },
		"repeated":        func(r *LibraryMemoryReview) { r.Replaces[1] = r.Replaces[0] },
		"not an approval": func(r *LibraryMemoryReview) { r.State = LibraryMemoryStateDisputed },
		"too many": func(r *LibraryMemoryReview) {
			r.Replaces = make([]LibraryMemoryReplacement, libraryMemoryReplacesMax+1)
		},
	} {
		attempt := review
		attempt.Replaces = append([]LibraryMemoryReplacement(nil), review.Replaces...)
		broken(&attempt)
		var invalid *libraryMemoryRequestError
		if _, err := store.ReviewLibraryMemory(ctx, proposal.ID, attempt); !errors.As(err, &invalid) {
			t.Fatalf("%s: error = %v, want a request error", name, err)
		}
		unchanged(name)
	}

	review.Replaces[1] = LibraryMemoryReplacement{MemoryID: second.ID, MemoryVersionID: secondVersion.ID, ExpectedUpdatedAt: second.UpdatedAt}
	approved, err := store.ReviewLibraryMemory(ctx, proposal.ID, review)
	if err != nil || approved.State != LibraryMemoryStateActive {
		t.Fatalf("approve and replace = %+v, %v", approved, err)
	}
	for _, id := range []string{first.ID, second.ID} {
		old, _ := store.LibraryMemory(ctx, id)
		if old.State != LibraryMemoryStateSuperseded || old.SupersededByMemoryID != proposal.ID || old.ReviewedBy != "admin" || !old.UpdatedAt.Equal(approved.UpdatedAt) {
			t.Fatalf("replaced memory = %+v", old)
		}
	}
	selections, err := store.LibraryMemoryRecallSelections(ctx, client, now())
	if err != nil || len(selections) != 1 || selections[0].Memory.ID != proposal.ID {
		t.Fatalf("recall after replacing = %+v, %v; want only the new statement", selections, err)
	}
	if selections, err := store.LibraryMemoryRecallSelections(ctx, other, now()); err != nil || len(selections) != 1 || selections[0].Memory.ID != foreign.ID {
		t.Fatalf("the other agent recalls %+v, %v; want only its own", selections, err)
	}
	grants, err := store.LibraryMemoryGrants(ctx, first.ID)
	if err != nil || len(grants) != 1 || grants[0].RevokedAt.IsZero() || grants[0].RevokedBy != "admin" {
		t.Fatalf("replaced memory grants = %+v, err = %v; want its share revoked", grants, err)
	}
}

func TestFileLibraryMemoryReplacementIsAtomic(t *testing.T) {
	path := t.TempDir() + "/store.json"
	store, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	client := createMemoryTestClient(t, store, "Replace one", "usr_replace_one")
	other := createMemoryTestClient(t, store, "Replace two", "usr_replace_two")
	checkLibraryMemoryReplacement(t, store, client, other)
	reloaded, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	selections, err := reloaded.LibraryMemoryRecallSelections(context.Background(), client, time.Now().UTC())
	if err != nil || len(selections) != 1 {
		t.Fatalf("recall after a restart = %+v, %v", selections, err)
	}
}

func TestFileLibraryMemoryReplacementRollsBackWhenItCannotBeSaved(t *testing.T) {
	dir := t.TempDir() + "/state"
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := LoadFileStore(dir + "/store.json")
	if err != nil {
		t.Fatal(err)
	}
	client := createMemoryTestClient(t, store, "Unsaved", "usr_unsaved")
	old, oldVersion := createActiveMemoryForTest(t, store, client, LibraryMemoryKindFact, "Old statement", time.Time{})
	proposal, version := createProposedMemoryForTest(t, store, client, "New statement")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReviewLibraryMemory(context.Background(), proposal.ID, replacementReviewForTest(version, old, oldVersion)); err == nil {
		t.Fatal("a review that could not be saved reported success")
	}
	if got, _ := store.LibraryMemory(context.Background(), old.ID); got != old {
		t.Fatalf("replaced memory after a failed save = %+v, want %+v", got, old)
	}
	if got, _ := store.LibraryMemory(context.Background(), proposal.ID); got.State != LibraryMemoryStateProposed {
		t.Fatalf("reviewed memory after a failed save = %+v", got)
	}
}

func TestLibraryMemoryOverlapComparesWordsNotMeaning(t *testing.T) {
	for _, tc := range []struct{ name, left, right, want string }{
		{"case and spacing", "Deploy on  Tuesdays.", "deploy on tuesdays", libraryMemoryOverlapSame},
		{"one word changed", "Customers prefer a weekly digest with three useful updates.", "Customers prefer a weekly digest with five useful updates.", libraryMemoryOverlapSimilar},
		{"plural", "Deploys need two approvals", "A deploy needs two approvals", libraryMemoryOverlapSimilar},
		{"contained in a longer one", "Invoices need purchase order numbers", "Invoices need purchase order numbers, sent through the vendor portal before the monthly finance cutoff, or suppliers wait another cycle", libraryMemoryOverlapSimilar},
		{"same words, other order", "Alpha replaces Beta", "Beta replaces Alpha", libraryMemoryOverlapSimilar},
		{"a different sign is not the same", "Refund below $50", "Refund below 50", libraryMemoryOverlapSimilar},
		{"only common words", "It is not for the team to use this", "This is for us and it is not to use", ""},
		{"one shared word", "Deploys happen on Tuesday", "Deploys pause at night", ""},
		{"unrelated", "Customers prefer weekly digests", "Production data is read-only", ""},
		{"no words at all", "???", "!!!", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := comparableLibraryMemory(tc.left), comparableLibraryMemory(tc.right)
			if got, _ := libraryMemoryOverlap(left, right); got != tc.want {
				t.Errorf("overlap = %q, want %q", got, tc.want)
			}
			if got, _ := libraryMemoryOverlap(right, left); got != tc.want {
				t.Errorf("reversed overlap = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLibraryMemoryConsoleShowsOverlapsAndReplaces(t *testing.T) {
	mux, token, store := newLibraryConsole(t)
	client := createMemoryTestClient(t, store, "Overlaps", "usr_overlaps")
	other := createMemoryTestClient(t, store, "Elsewhere", "usr_elsewhere")
	const statement = "Customers prefer a weekly digest with %s useful updates"
	long := strings.Repeat("padding ", 40)
	old, _ := createActiveMemoryForTest(t, store, client, LibraryMemoryKindFact, fmt.Sprintf(statement, "three"), time.Time{})
	same, _ := createActiveMemoryForTest(t, store, client, LibraryMemoryKindFact, fmt.Sprintf(statement, "FIVE")+".", time.Time{})
	createActiveMemoryForTest(t, store, client, LibraryMemoryKindFact, "Production data is read-only", time.Time{})
	createActiveMemoryForTest(t, store, client, LibraryMemoryKindFact, long+"quarterly board pack closes Friday", time.Time{})
	createActiveMemoryForTest(t, store, other, LibraryMemoryKindFact, fmt.Sprintf(statement, "five"), time.Time{})
	proposal, version := createProposedMemoryForTest(t, store, client, fmt.Sprintf(statement, "five"))
	// The overlap is past the preview, so only the full statement shows it.
	beyond, _ := createProposedMemoryForTest(t, store, client, long+"quarterly board pack closes Monday")
	fresh, _ := createProposedMemoryForTest(t, store, client, "Suppliers invoice in euros")

	_, rows := doLibraryConsoleList(t, mux, token, "/api/library/memories", map[string]string{libraryConsolePageFilterHeader: "review"})
	counts := map[string]any{}
	for _, row := range rows {
		counts[row["id"].(string)] = row["overlaps"]
	}
	if counts[proposal.ID] != float64(2) || counts[beyond.ID] != float64(1) || counts[fresh.ID] != float64(0) {
		t.Fatalf("overlap counts = %v", counts)
	}
	_, rows = doLibraryConsoleList(t, mux, token, "/api/library/memories", nil)
	for _, row := range rows {
		if _, present := row["overlaps"]; present {
			t.Fatalf("an unfiltered row claims overlaps: %v", row)
		}
		if _, leaked := row["content"]; leaked {
			t.Fatalf("a list row carries the statement: %v", row)
		}
	}

	path := "/api/library/memories/" + proposal.ID
	recorder, body := doJSON(t, mux, token, http.MethodGet, path+"/overlaps", "")
	if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "no-store" || body["memoryVersionId"] != version.ID || body["total"] != float64(2) || body["complete"] != true {
		t.Fatalf("overlaps status=%d body=%s", recorder.Code, recorder.Body)
	}
	matches := body["matches"].([]any)
	first, second := matches[0].(map[string]any), matches[1].(map[string]any)
	if first["overlap"] != "same" || first["memory"].(map[string]any)["id"] != same.ID || second["overlap"] != "similar" || second["content"] != fmt.Sprintf(statement, "three") {
		t.Fatalf("matches = %v, want the same wording first", matches)
	}
	if recorder, _ := doJSON(t, mux, token, http.MethodPost, path+"/overlaps", "{}"); recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST overlaps status = %d", recorder.Code)
	}
	if recorder, _ := doJSON(t, mux, token, http.MethodGet, "/api/library/memories/libmem_missing/overlaps", ""); recorder.Code != http.StatusNotFound {
		t.Fatalf("missing memory overlaps status = %d", recorder.Code)
	}
	if recorder, _ := doJSON(t, mux, "", http.MethodGet, path+"/overlaps", ""); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("overlaps without a token status = %d", recorder.Code)
	}

	review := func(updatedAt any) string {
		target := map[string]any{"memoryId": old.ID, "memoryVersionId": old.CurrentVersionID}
		if updatedAt != nil {
			target["expectedUpdatedAt"] = updatedAt
		}
		raw, _ := json.Marshal(map[string]any{
			"memoryVersionId": version.ID, "state": "active", "trust": "workspace_approved", "replaces": []any{target},
		})
		return string(raw)
	}
	if recorder, _ := doJSON(t, mux, token, http.MethodPost, path+"/review", review(nil)); recorder.Code != http.StatusBadRequest {
		t.Fatalf("unpinned replacement status = %d", recorder.Code)
	}
	if recorder, _ := doJSON(t, mux, token, http.MethodPost, path+"/review", review(old.UpdatedAt.Add(-time.Minute))); recorder.Code != http.StatusConflict {
		t.Fatalf("stale replacement status = %d", recorder.Code)
	}
	if recorder, body := doJSON(t, mux, token, http.MethodPost, path+"/review", review(old.UpdatedAt)); recorder.Code != http.StatusOK || body["state"] != "active" || fmt.Sprint(body["replaced"]) != "["+old.ID+"]" {
		t.Fatalf("replace status=%d body=%s", recorder.Code, recorder.Body)
	}
	if stored, _ := store.LibraryMemory(context.Background(), old.ID); stored.State != LibraryMemoryStateSuperseded {
		t.Fatalf("old memory = %+v", stored)
	}
}

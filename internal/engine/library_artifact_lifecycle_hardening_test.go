package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"testing"
)

func testArtifactPNGPayload(t *testing.T, fill color.RGBA) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	for y := 0; y < 2; y++ {
		for x := 0; x < 2; x++ {
			img.Set(x, y, fill)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestFileLibraryArtifactRevokingClientRevokesLinkedGrants(t *testing.T) {
	ctx := context.Background()
	store := newLibraryFileStore(t)
	interactive, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Desktop Artifact", Slug: "desktop-artifact", Subject: "usr_desk_art",
		Kind: MCPClientKindInteractive,
	})
	if err != nil {
		t.Fatalf("create interactive: %v", err)
	}
	workload, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Workload Artifact", Slug: "workload-artifact", Subject: "agt_work_art",
		Kind: MCPClientKindWorkload, InteractiveClientID: interactive.ID, SourceRevision: interactive.Revision,
	})
	if err != nil {
		t.Fatalf("create workload: %v", err)
	}
	unrelated, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Unrelated Artifact", Slug: "unrelated-artifact", Subject: "usr_other_art",
		Kind: MCPClientKindInteractive,
	})
	if err != nil {
		t.Fatalf("create unrelated: %v", err)
	}
	artifact, version, err := store.CreateLibraryArtifactWithInitialVersion(ctx, LibraryArtifact{
		Title: "Lifecycle Artifact", Origin: LibraryArtifactOriginHuman, CreatedBy: "usr_owner",
	}, LibraryArtifactVersion{
		Format: LibraryArtifactFormatMarkdown, Body: "# Lifecycle\nInitial body.", CreatedBy: "usr_owner",
	})
	if err != nil {
		t.Fatalf("create artifact: %v", err)
	}
	for _, target := range []MCPClient{interactive, workload, unrelated} {
		if _, err := store.CreateLibraryArtifactGrant(ctx, LibraryArtifactGrant{
			ArtifactID: artifact.ID, ArtifactVersionID: version.ID, ArtifactVersionDigest: version.Digest,
			AgentSurfaceID: target.ID, CreatedBy: "usr_owner",
		}); err != nil {
			t.Fatalf("grant %s: %v", target.ID, err)
		}
	}
	if _, err := store.RevokeMCPClient(ctx, interactive.ID, "usr_admin", MCPClientPrecondition{ID: interactive.ID, Revision: interactive.Revision}); err != nil {
		t.Fatalf("revoke interactive: %v", err)
	}
	grants, err := store.LibraryArtifactGrants(ctx, artifact.ID)
	if err != nil || len(grants) != 3 {
		t.Fatalf("grants=%+v err=%v", grants, err)
	}
	for _, g := range grants {
		switch g.AgentSurfaceID {
		case interactive.ID, workload.ID:
			if g.RevokedAt.IsZero() || g.RevokedBy != "usr_admin" {
				t.Fatalf("expected grant for %s revoked by usr_admin, got %+v", g.AgentSurfaceID, g)
			}
			if _, live := store.ActiveLibraryArtifactGrant(ctx, artifact.ID, g.AgentSurfaceID); live {
				t.Fatalf("revoked client %s still has active artifact grant", g.AgentSurfaceID)
			}
		case unrelated.ID:
			if !g.RevokedAt.IsZero() {
				t.Fatalf("unrelated client grant was revoked: %+v", g)
			}
			if _, live := store.ActiveLibraryArtifactGrant(ctx, artifact.ID, g.AgentSurfaceID); !live {
				t.Fatalf("unrelated client lost active artifact grant")
			}
		}
	}
}

func TestConsoleLibraryArtifactVersionAndReviewCAS(t *testing.T) {
	ctx := context.Background()
	mux, token, store := newLibraryConsole(t)

	// Text artifact version CAS + review CAS.
	artifact, v1, err := store.CreateLibraryArtifactWithInitialVersion(ctx, LibraryArtifact{
		Title: "CAS Doc", Origin: LibraryArtifactOriginHuman, CreatedBy: "usr_owner",
	}, LibraryArtifactVersion{
		Format: LibraryArtifactFormatMarkdown, Body: "v1 body", CreatedBy: "usr_owner",
	})
	if err != nil {
		t.Fatalf("create artifact: %v", err)
	}

	post := func(path string, payload any) (int, string) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		rec, _ := doJSON(t, mux, token, http.MethodPost, path, string(raw))
		return rec.Code, rec.Body.String()
	}

	// Matching expectedLatestVersionId succeeds.
	code, body := post("/api/library/artifacts/"+artifact.ID+"/versions", map[string]any{
		"format":                  LibraryArtifactFormatMarkdown,
		"body":                    "v2 body",
		"expectedLatestVersionId": v1.ID,
	})
	if code != http.StatusCreated {
		t.Fatalf("v2 CAS status=%d body=%s", code, body)
	}
	var v2 LibraryArtifactVersion
	if err := json.Unmarshal([]byte(body), &v2); err != nil {
		t.Fatal(err)
	}

	// Stale expectedLatestVersionId returns 409.
	if code, body := post("/api/library/artifacts/"+artifact.ID+"/versions", map[string]any{
		"format":                  LibraryArtifactFormatMarkdown,
		"body":                    "v3 stale",
		"expectedLatestVersionId": v1.ID,
	}); code != http.StatusConflict {
		t.Fatalf("stale version status=%d body=%s", code, body)
	}

	// Omitted expectedLatestVersionId stays backwards-compatible.
	code, body = post("/api/library/artifacts/"+artifact.ID+"/versions", map[string]any{
		"format": LibraryArtifactFormatMarkdown,
		"body":   "v3 compat",
	})
	if code != http.StatusCreated {
		t.Fatalf("compat version status=%d body=%s", code, body)
	}
	var v3 LibraryArtifactVersion
	if err := json.Unmarshal([]byte(body), &v3); err != nil {
		t.Fatal(err)
	}

	// Review rejects invalid expectedRedactionStatus with 400.
	if code, body := post("/api/library/artifacts/"+artifact.ID+"/review", map[string]any{
		"artifactVersionId":       v3.ID,
		"status":                  LibraryRedactionApproved,
		"expectedRedactionStatus": "bogus",
	}); code != http.StatusBadRequest {
		t.Fatalf("bad expectedRedactionStatus status=%d body=%s", code, body)
	}

	// Review rejects stale expectedLatestVersionId with 409.
	if code, body := post("/api/library/artifacts/"+artifact.ID+"/review", map[string]any{
		"artifactVersionId":       v2.ID,
		"status":                  LibraryRedactionApproved,
		"expectedLatestVersionId": v2.ID,
	}); code != http.StatusConflict {
		t.Fatalf("stale review head status=%d body=%s", code, body)
	}

	// Review succeeds when expectedLatestVersionId and expectedRedactionStatus match.
	if code, body := post("/api/library/artifacts/"+artifact.ID+"/review", map[string]any{
		"artifactVersionId":       v3.ID,
		"status":                  LibraryRedactionApproved,
		"expectedLatestVersionId": v3.ID,
		"expectedRedactionStatus": LibraryRedactionPending,
	}); code != http.StatusOK {
		t.Fatalf("ok review status=%d body=%s", code, body)
	}

	// Review rejects stale expectedRedactionStatus with 409.
	if code, body := post("/api/library/artifacts/"+artifact.ID+"/review", map[string]any{
		"artifactVersionId":       v3.ID,
		"status":                  LibraryRedactionRejected,
		"expectedLatestVersionId": v3.ID,
		"expectedRedactionStatus": LibraryRedactionPending,
	}); code != http.StatusConflict {
		t.Fatalf("stale review status=%d body=%s", code, body)
	}

	// Review without CAS fields stays backwards-compatible.
	if code, body := post("/api/library/artifacts/"+artifact.ID+"/review", map[string]any{
		"artifactVersionId": v3.ID,
		"status":            LibraryRedactionRejected,
	}); code != http.StatusOK {
		t.Fatalf("compat review status=%d body=%s", code, body)
	}

	// Image artifact version CAS.
	imgPayload1 := testArtifactPNGPayload(t, color.RGBA{R: 10, G: 20, B: 30, A: 255})
	imgPayload2 := testArtifactPNGPayload(t, color.RGBA{R: 40, G: 50, B: 60, A: 255})
	code, body = post("/api/library/artifacts", map[string]any{
		"title":      "CAS Image",
		"mimeType":   "image/png",
		"dataBase64": imgPayload1,
		"altText":    "first",
	})
	if code != http.StatusCreated {
		t.Fatalf("image create status=%d body=%s", code, body)
	}
	var imgEnv struct {
		Artifact LibraryArtifact        `json:"artifact"`
		Version  LibraryArtifactVersion `json:"version"`
	}
	if err := json.Unmarshal([]byte(body), &imgEnv); err != nil {
		t.Fatal(err)
	}
	if code, body := post("/api/library/artifacts/"+imgEnv.Artifact.ID+"/versions", map[string]any{
		"mimeType":                "image/png",
		"dataBase64":              imgPayload2,
		"altText":                 "second",
		"expectedLatestVersionId": imgEnv.Version.ID,
	}); code != http.StatusCreated {
		t.Fatalf("image v2 CAS status=%d body=%s", code, body)
	}
	if code, body := post("/api/library/artifacts/"+imgEnv.Artifact.ID+"/versions", map[string]any{
		"mimeType":                "image/png",
		"dataBase64":              imgPayload1,
		"altText":                 "stale",
		"expectedLatestVersionId": imgEnv.Version.ID,
	}); code != http.StatusConflict {
		t.Fatalf("image stale CAS status=%d body=%s", code, body)
	}

	// Ensure ErrLibraryArtifactVersionConflict is returned directly by FileStore.
	if _, err := store.createLibraryArtifactVersionCAS(ctx, LibraryArtifactVersion{
		ArtifactID: artifact.ID, Format: LibraryArtifactFormatMarkdown, Body: "nope", CreatedBy: "usr_owner",
	}, v1.ID); !errors.Is(err, ErrLibraryArtifactVersionConflict) {
		t.Fatalf("expected ErrLibraryArtifactVersionConflict, got %v", err)
	}
}

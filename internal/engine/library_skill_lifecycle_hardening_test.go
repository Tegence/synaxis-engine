package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFileLibrarySkillRevokingClientCleansBindingsAndLeases(t *testing.T) {
	ctx := context.Background()
	store := newLibraryFileStore(t)
	if err := ReconcileBuiltInLibrary(ctx, store); err != nil {
		t.Fatalf("ReconcileBuiltInLibrary: %v", err)
	}
	interactive, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Desktop Skill", Slug: "desktop-skill", Subject: "usr_desk_sk",
		Kind: MCPClientKindInteractive,
	})
	if err != nil {
		t.Fatalf("create interactive: %v", err)
	}
	interactive, err = store.BindMCPClientOAuthClient(ctx, interactive.ID, "oauth-"+interactive.ID, MCPClientPrecondition{
		ID: interactive.ID, Revision: interactive.Revision,
	}, PlatformActor{UserID: interactive.Subject, Role: "operator"})
	if err != nil {
		t.Fatalf("bind interactive oauth: %v", err)
	}
	workload, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Workload Skill", Slug: "workload-skill", Subject: "agt_work_sk",
		Kind: MCPClientKindWorkload, InteractiveClientID: interactive.ID, SourceRevision: interactive.Revision,
	})
	if err != nil {
		t.Fatalf("create workload: %v", err)
	}
	unrelated, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Unrelated Skill", Slug: "unrelated-skill", Subject: "usr_other_sk",
		Kind: MCPClientKindInteractive,
	})
	if err != nil {
		t.Fatalf("create unrelated: %v", err)
	}
	skill, version, err := store.CreateLibrarySkillWithInitialVersion(ctx, LibrarySkill{
		Slug: "lifecycle-skill", Name: "Lifecycle Skill", Description: "Original guidance", CreatedBy: "usr_owner",
	}, LibrarySkillVersion{
		Content: "# Lifecycle Skill\n\nFollow steps carefully.", CreatedBy: "usr_owner",
	})
	if err != nil {
		t.Fatalf("create skill: %v", err)
	}
	for _, target := range []MCPClient{interactive, workload, unrelated} {
		if _, err := store.UpsertLibrarySkillBinding(ctx, LibrarySkillBinding{
			SkillID: skill.ID, ScopeKind: LibraryScopeAgentSurface, ScopeID: target.ID,
			Mode: LibraryBindingModePin, PinnedVersionID: version.ID, CreatedBy: "usr_owner",
		}); err != nil {
			t.Fatalf("bind %s: %v", target.ID, err)
		}
	}
	beforeGen := store.librarySkillBindingGenerationLocked(skill.ID)
	lease, err := store.GrantMCPClientSkillAuthoringLease(ctx, interactive.ID, MCPClientPrecondition{
		ID: interactive.ID, Revision: interactive.Revision,
	}, "usr_owner")
	if err != nil {
		t.Fatalf("grant authoring lease: %v", err)
	}
	if lease.RevokedAt != nil {
		t.Fatalf("expected active lease before revocation: %+v", lease)
	}
	if _, err := store.RevokeMCPClient(ctx, interactive.ID, "usr_admin", MCPClientPrecondition{
		ID: interactive.ID, Revision: interactive.Revision,
	}); err != nil {
		t.Fatalf("revoke interactive: %v", err)
	}
	afterGen := store.librarySkillBindingGenerationLocked(skill.ID)
	if afterGen <= beforeGen {
		t.Fatalf("expected binding generation bump: before=%d after=%d", beforeGen, afterGen)
	}
	bindings, err := store.LibrarySkillBindings(ctx, skill.ID)
	if err != nil {
		t.Fatalf("list bindings: %v", err)
	}
	if len(bindings) != 1 || bindings[0].ScopeID != unrelated.ID {
		t.Fatalf("expected only unrelated binding to survive, got %+v", bindings)
	}
	builtInBindings, err := store.LibrarySkillBindings(ctx, usingSynaxisSkillID)
	if err != nil {
		t.Fatalf("list built-in bindings: %v", err)
	}
	foundRevokedBuiltIn := false
	for _, b := range builtInBindings {
		if b.ScopeID == interactive.ID {
			foundRevokedBuiltIn = true
		}
	}
	if !foundRevokedBuiltIn {
		t.Fatalf("expected built-in Using Synaxis binding to remain for revoked client: %+v", builtInBindings)
	}
	gotLease, found, err := store.MCPClientSkillAuthoringLease(ctx, interactive.ID)
	if err != nil || !found {
		t.Fatalf("read lease: found=%t err=%v", found, err)
	}
	if gotLease.RevokedAt == nil || gotLease.RevokedBy != "usr_admin" || gotLease.Status != LibraryMCPClientSkillAuthoringLeaseStatusRevoked {
		t.Fatalf("expected revoked lease by usr_admin, got %+v", gotLease)
	}
	for _, target := range []MCPClient{interactive, workload} {
		if _, err := store.UpsertLibrarySkillBinding(ctx, LibrarySkillBinding{
			SkillID: skill.ID, ScopeKind: LibraryScopeAgentSurface, ScopeID: target.ID,
			Mode: LibraryBindingModePin, PinnedVersionID: version.ID, CreatedBy: "usr_owner",
		}); !errors.Is(err, ErrMCPClientRevoked) {
			t.Fatalf("binding revoked client %s error=%v, want %v", target.ID, err, ErrMCPClientRevoked)
		}
	}
}

func TestConsoleLibrarySkillVersionAndDescriptionCAS(t *testing.T) {
	ctx := context.Background()
	mux, token, store := newLibraryConsole(t)

	revokedClient, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Revoked Bind Target", Slug: "revoked-bind-target", Subject: "usr_revoked_bind",
		Kind: MCPClientKindInteractive,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	if _, err := store.RevokeMCPClient(ctx, revokedClient.ID, "usr_owner", MCPClientPrecondition{
		ID: revokedClient.ID, Revision: revokedClient.Revision,
	}); err != nil {
		t.Fatalf("revoke client: %v", err)
	}

	skill, v1, err := store.CreateLibrarySkillWithInitialVersion(ctx, LibrarySkill{
		Slug: "cas-skill", Name: "CAS Skill", Description: "Initial description", CreatedBy: "usr_owner",
	}, LibrarySkillVersion{
		Content: "# CAS Skill\n\nVersion one instructions.", CreatedBy: "usr_owner",
	})
	if err != nil {
		t.Fatalf("create skill: %v", err)
	}

	req := func(method, path string, payload any) (int, string) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		rec, _ := doJSON(t, mux, token, method, path, string(raw))
		return rec.Code, rec.Body.String()
	}

	// Revoked client binding rejected with 409.
	if code, body := req(http.MethodPost, "/api/library/skills/"+skill.ID+"/bindings", map[string]any{
		"scopeKind":       LibraryScopeAgentSurface,
		"scopeId":         revokedClient.ID,
		"mode":            LibraryBindingModePin,
		"pinnedVersionId": v1.ID,
	}); code != http.StatusConflict {
		t.Fatalf("revoked client binding status=%d body=%s", code, body)
	}

	// Plain version CAS match succeeds.
	code, body := req(http.MethodPost, "/api/library/skills/"+skill.ID+"/versions", map[string]any{
		"content":                 "# CAS Skill\n\nVersion two instructions.",
		"expectedLatestVersionId": v1.ID,
	})
	if code != http.StatusCreated {
		t.Fatalf("plain v2 CAS status=%d body=%s", code, body)
	}
	var v2 LibrarySkillVersion
	if err := json.Unmarshal([]byte(body), &v2); err != nil {
		t.Fatal(err)
	}

	// Plain version CAS stale returns 409.
	if code, body := req(http.MethodPost, "/api/library/skills/"+skill.ID+"/versions", map[string]any{
		"content":                 "# CAS Skill\n\nStale write.",
		"expectedLatestVersionId": v1.ID,
	}); code != http.StatusConflict {
		t.Fatalf("stale plain version status=%d body=%s", code, body)
	}

	// Omitted CAS stays backwards-compatible.
	code, body = req(http.MethodPost, "/api/library/skills/"+skill.ID+"/versions", map[string]any{
		"content": "# CAS Skill\n\nVersion three compat.",
	})
	if code != http.StatusCreated {
		t.Fatalf("compat v3 status=%d body=%s", code, body)
	}
	var v3 LibrarySkillVersion
	if err := json.Unmarshal([]byte(body), &v3); err != nil {
		t.Fatal(err)
	}

	// Bundle version CAS match succeeds, stale returns 409.
	bundleContentV4 := testSkillBundleFrontMatter(skill.Name, skill.Description, "# CAS Skill\n\nVersion four bundle.")
	code, body = req(http.MethodPost, "/api/library/skills/"+skill.ID+"/versions", map[string]any{
		"content":                 bundleContentV4,
		"expectedLatestVersionId": v3.ID,
		"files": []map[string]any{
			{"path": "references/guide.md", "encoding": "utf8", "content": "# Guide\nRead this."},
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("bundle v4 CAS status=%d body=%s", code, body)
	}
	staleBundleContent := testSkillBundleFrontMatter(skill.Name, skill.Description, "# CAS Skill\n\nStale bundle.")
	if code, body := req(http.MethodPost, "/api/library/skills/"+skill.ID+"/versions", map[string]any{
		"content":                 staleBundleContent,
		"expectedLatestVersionId": v3.ID,
		"files": []map[string]any{
			{"path": "references/guide.md", "encoding": "utf8", "content": "# Guide\nStale."},
		},
	}); code != http.StatusConflict {
		t.Fatalf("stale bundle version status=%d body=%s", code, body)
	}

	// Description PATCH CAS invalid timestamp returns 400.
	if code, body := req(http.MethodPatch, "/api/library/skills/"+skill.ID, map[string]any{
		"description":       "Bad timestamp",
		"expectedUpdatedAt": "not-a-timestamp",
	}); code != http.StatusBadRequest {
		t.Fatalf("bad expectedUpdatedAt status=%d body=%s", code, body)
	}

	// Description PATCH CAS match succeeds; stale returns 409; omitted succeeds.
	currentSkill, found := store.LibrarySkill(ctx, skill.ID)
	if !found {
		t.Fatal("skill missing")
	}
	staleStamp := currentSkill.UpdatedAt.UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	if code, body := req(http.MethodPatch, "/api/library/skills/"+skill.ID, map[string]any{
		"description":       "Stale description",
		"expectedUpdatedAt": staleStamp,
	}); code != http.StatusConflict {
		t.Fatalf("stale description status=%d body=%s", code, body)
	}
	code, body = req(http.MethodPatch, "/api/library/skills/"+skill.ID, map[string]any{
		"description":       "Updated description",
		"expectedUpdatedAt": currentSkill.UpdatedAt.UTC().Format(time.RFC3339Nano),
	})
	if code != http.StatusOK {
		t.Fatalf("matching description CAS status=%d body=%s", code, body)
	}
	if code, body := req(http.MethodPatch, "/api/library/skills/"+skill.ID, map[string]any{
		"description": "Compat description",
	}); code != http.StatusOK {
		t.Fatalf("omitted description CAS status=%d body=%s", code, body)
	}
}

func TestFileLibrarySkillPrivateIsolationAndConsoleHeaders(t *testing.T) {
	ctx := context.Background()
	mux, token, store := newLibraryConsole(t)

	owner := "usr_private_owner"
	agentSubject := "agt_private_agent"
	client, err := store.CreateMCPClient(ctx, MCPClient{
		Name: "Owner Agent", Slug: "owner-agent", Subject: agentSubject, CreatedBy: owner,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	// Create a private personal skill via MemberLibrarySkills.
	created, err := store.MemberLibrarySkills(ctx, LibraryMemberSkillRequest{
		Subject: owner, SubjectIDs: []string{owner, agentSubject},
		Operation: "create", Name: "Personal Secret", Instructions: "Secret instructions v1",
	})
	if err != nil {
		t.Fatalf("create private skill: %v", err)
	}
	privateID := created.Skill.ID
	privateV1 := created.Versions[0].ID
	bound, err := store.MemberLibrarySkills(ctx, LibraryMemberSkillRequest{
		Subject: owner, SubjectIDs: []string{owner, agentSubject},
		Operation: "bind", SkillID: privateID, AgentSurfaceID: client.ID, VersionID: privateV1,
	})
	if err != nil {
		t.Fatalf("bind private skill: %v", err)
	}
	privateBindingID := bound.Skill.Bindings[0].ID

	// Create a normal workspace skill with a bundle file to test list + digest headers.
	wsDesc := "Use when testing wire headers."
	wsContent := testSkillBundleFrontMatter("Workspace Skill", wsDesc, "# Workspace Skill\n\nBody.")
	_, wsBundle, err := normalizeLibrarySkillBundle(wsContent, []LibrarySkillFileContent{
		{Path: "references/guide.md", Data: []byte("# Guide\nHello world.")},
	})
	if err != nil {
		t.Fatalf("normalize bundle: %v", err)
	}
	wsSkill, wsVer, err := store.CreateLibrarySkillWithInitialBundle(ctx, LibrarySkill{
		Slug: "workspace-skill", Name: "Workspace Skill", Description: wsDesc, CreatedBy: "usr_owner",
	}, LibrarySkillVersion{Content: wsContent, CreatedBy: "usr_owner"}, wsBundle)
	if err != nil {
		t.Fatalf("create workspace skill: %v", err)
	}

	// Store-level isolation checks.
	page, err := store.LibraryConsoleSkillPage(ctx, LibraryConsolePageCursor{}, 50)
	if err != nil {
		t.Fatalf("LibraryConsoleSkillPage: %v", err)
	}
	sawWS := false
	for _, entry := range page.Skills {
		if entry.Skill.ID == privateID {
			t.Fatalf("private skill %s leaked into LibraryConsoleSkillPage", privateID)
		}
		if entry.Skill.ID == wsSkill.ID {
			sawWS = true
		}
	}
	if !sawWS {
		t.Fatalf("expected workspace skill %s in LibraryConsoleSkillPage", wsSkill.ID)
	}
	if _, err := store.CreateLibrarySkillVersion(ctx, LibrarySkillVersion{SkillID: privateID, Content: "override"}); !errors.Is(err, ErrLibraryMemberSkillAccess) {
		t.Fatalf("CreateLibrarySkillVersion private err=%v, want ErrLibraryMemberSkillAccess", err)
	}
	_, dummyBundle, err := normalizeLibrarySkillBundle(testSkillBundleFrontMatter("Personal Secret", "desc", "override"), []LibrarySkillFileContent{
		{Path: "references/x.md", Data: []byte("x")},
	})
	if err != nil {
		t.Fatalf("normalize dummy bundle: %v", err)
	}
	if _, err := store.CreateLibrarySkillBundleVersion(ctx, LibrarySkillVersion{SkillID: privateID, Content: testSkillBundleFrontMatter("Personal Secret", "desc", "override")}, dummyBundle); !errors.Is(err, ErrLibraryMemberSkillAccess) {
		t.Fatalf("CreateLibrarySkillBundleVersion private err=%v, want ErrLibraryMemberSkillAccess", err)
	}
	if _, err := store.UpdateLibrarySkillDescription(ctx, privateID, "hijack"); !errors.Is(err, ErrLibraryMemberSkillAccess) {
		t.Fatalf("UpdateLibrarySkillDescription private err=%v, want ErrLibraryMemberSkillAccess", err)
	}
	if err := store.DeleteLibrarySkillBinding(ctx, privateID, privateBindingID); !errors.Is(err, ErrLibraryMemberSkillAccess) {
		t.Fatalf("DeleteLibrarySkillBinding private err=%v, want ErrLibraryMemberSkillAccess", err)
	}
	if _, err := store.CreateLibrarySkillEvaluation(ctx, LibrarySkillEvaluation{
		SkillID: privateID, SkillVersionID: privateV1, Evaluator: "admin", Score: 10, Passed: false,
	}); !errors.Is(err, ErrLibraryMemberSkillAccess) {
		t.Fatalf("CreateLibrarySkillEvaluation private err=%v, want ErrLibraryMemberSkillAccess", err)
	}

	// Console HTTP non-disclosure across all workspace skill endpoints.
	listRec, _ := doJSON(t, mux, token, http.MethodGet, "/api/library/skills", "")
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), privateID) || !strings.Contains(listRec.Body.String(), wsSkill.ID) {
		t.Fatalf("GET /api/library/skills status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	hiddenCases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/library/skills/" + privateID, ""},
		{http.MethodPatch, "/api/library/skills/" + privateID, `{"description":"hijack"}`},
		{http.MethodGet, "/api/library/skills/" + privateID + "/versions", ""},
		{http.MethodPost, "/api/library/skills/" + privateID + "/versions", `{"content":"hijack"}`},
		{http.MethodGet, "/api/library/skills/" + privateID + "/evidence", ""},
		{http.MethodGet, "/api/library/skills/" + privateID + "/bindings", ""},
		{http.MethodPost, "/api/library/skills/" + privateID + "/bindings", `{"scopeKind":"workspace","scopeId":"ws","mode":"track"}`},
		{http.MethodDelete, "/api/library/skills/" + privateID + "/bindings/" + privateBindingID, ""},
		{http.MethodGet, "/api/library/skills/" + privateID + "/evaluations", ""},
		{http.MethodPost, "/api/library/skills/" + privateID + "/evaluations", `{"skillVersionId":"` + privateV1 + `","evaluator":"admin","score":10,"passed":false}`},
		{http.MethodGet, "/api/library/skills/" + privateID + "/versions/" + privateV1 + "/files/SKILL.md", ""},
		{http.MethodGet, "/api/library/skills/" + privateID + "/versions/" + privateV1 + "/bundle", ""},
	}
	for _, tc := range hiddenCases {
		rec, _ := doJSON(t, mux, token, tc.method, tc.path, tc.body)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s status=%d body=%s, want 404", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "Secret instructions") {
			t.Fatalf("%s %s leaked private content", tc.method, tc.path)
		}
	}

	// Owner's MemberLibrarySkills access still works (version + unbind).
	updated, err := store.MemberLibrarySkills(ctx, LibraryMemberSkillRequest{
		Subject: owner, SubjectIDs: []string{owner, agentSubject},
		Operation: "version", SkillID: privateID, BaseVersionID: privateV1, Instructions: "Secret instructions v2",
	})
	if err != nil || len(updated.Versions) != 2 {
		t.Fatalf("member version append failed: %v %+v", err, updated)
	}
	if _, err := store.MemberLibrarySkills(ctx, LibraryMemberSkillRequest{
		Subject: owner, SubjectIDs: []string{owner, agentSubject},
		Operation: "unbind", SkillID: privateID, AgentSurfaceID: client.ID, BindingID: privateBindingID,
	}); err != nil {
		t.Fatalf("member unbind failed: %v", err)
	}

	// Wire-header integrity: inspect rec.Result().Header (the immutable post-WriteHeader snapshot).
	fileRec, _ := doJSON(t, mux, token, http.MethodGet, "/api/library/skills/"+wsSkill.ID+"/versions/"+wsVer.ID+"/files/references/guide.md", "")
	if fileRec.Code != http.StatusOK {
		t.Fatalf("file download status=%d body=%s", fileRec.Code, fileRec.Body.String())
	}
	wantFileDigest := librarySkillFileDigest([]byte("# Guide\nHello world."))
	if got := fileRec.Result().Header.Get("X-Synaxis-File-Digest"); got != wantFileDigest {
		t.Fatalf("Result().Header X-Synaxis-File-Digest=%q, want %q", got, wantFileDigest)
	}
	bundleRec, _ := doJSON(t, mux, token, http.MethodGet, "/api/library/skills/"+wsSkill.ID+"/versions/"+wsVer.ID+"/bundle", "")
	if bundleRec.Code != http.StatusOK {
		t.Fatalf("bundle download status=%d body=%s", bundleRec.Code, bundleRec.Body.String())
	}
	if got := bundleRec.Result().Header.Get("X-Synaxis-Manifest-Digest"); got != wsVer.ManifestDigest {
		t.Fatalf("Result().Header X-Synaxis-Manifest-Digest=%q, want %q", got, wsVer.ManifestDigest)
	}
}

func TestLibrarySkillValidationRejectsBidiAndControls(t *testing.T) {
	if _, err := normalizeLibrarySkillPath("references/guide\u202emd"); err == nil {
		t.Fatal("expected bidi override in bundle path to be rejected")
	}
	if _, err := normalizeLibrarySkillPath("references/guide\u0085.md"); err == nil {
		t.Fatal("expected C1 control in bundle path to be rejected")
	}
	if err := validateLibrarySkill(LibrarySkill{Slug: "safe-slug", Name: "Bad\u202eName"}); err == nil {
		t.Fatal("expected bidi override in skill name to be rejected")
	}
	if err := validateLibrarySkill(LibrarySkill{Slug: "safe-slug", Name: "Safe", Description: "Bad\x07desc"}); err == nil {
		t.Fatal("expected control char in skill description to be rejected")
	}
	if err := validateLibrarySkillNameUpdate("Bad\tName"); err == nil {
		t.Fatal("expected tab control in name update to be rejected")
	}
	if err := validateLibrarySkillDescriptionUpdate("Bad\u202edesc"); err == nil {
		t.Fatal("expected bidi override in description update to be rejected")
	}
	if err := validateLibrarySkillVersion(LibrarySkillVersion{SkillID: "libsk_1", Content: "hello\x00world"}); err == nil {
		t.Fatal("expected NUL byte in skill content to be rejected")
	}
	if err := validateLibraryChangelog("log\u202eentry"); err == nil {
		t.Fatal("expected bidi override in changelog to be rejected")
	}
	if err := validateLibraryBinding(LibrarySkillBinding{
		SkillID: "libsk_1", ScopeKind: LibraryScopeAgentSurface, ScopeID: "mcpcli_\u202e1", Mode: LibraryBindingModeTrack,
	}); err == nil {
		t.Fatal("expected bidi override in binding scopeId to be rejected")
	}
	if err := validateLibraryEvaluation(LibrarySkillEvaluation{
		SkillID: "libsk_1", SkillVersionID: "libskv_1", Evaluator: "QA\u202e", Score: 90, Passed: true,
	}); err == nil {
		t.Fatal("expected bidi override in evaluation evaluator to be rejected")
	}
	if err := validateLibraryEvaluation(LibrarySkillEvaluation{
		SkillID: "libsk_1", SkillVersionID: "libskv_1", Evaluator: "QA", Summary: "ok\x00bad", Score: 90, Passed: true,
	}); err == nil {
		t.Fatal("expected NUL byte in evaluation summary to be rejected")
	}
}

func TestPgLibrarySkillPrivateIsolationAndEvaluation(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL required")
	}
	ctx := context.Background()
	store, err := NewPgStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)

	suffix := newEpoch()
	owner := "usr_pg_priv_" + suffix
	agentSubject := "agt_pg_priv_" + suffix
	client, err := store.CreateMCPClient(ctx, MCPClient{Name: "PG Owner " + suffix, Subject: agentSubject, CreatedBy: owner})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := store.MemberLibrarySkills(ctx, LibraryMemberSkillRequest{
		Subject: owner, SubjectIDs: []string{owner, agentSubject},
		Operation: "create", Name: "PG Private " + suffix, Instructions: "PG secret v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	privateID := priv.Skill.ID
	privateV1 := priv.Versions[0].ID
	bound, err := store.MemberLibrarySkills(ctx, LibraryMemberSkillRequest{
		Subject: owner, SubjectIDs: []string{owner, agentSubject},
		Operation: "bind", SkillID: privateID, AgentSurfaceID: client.ID, VersionID: privateV1,
	})
	if err != nil {
		t.Fatal(err)
	}
	privateBindingID := bound.Skill.Bindings[0].ID

	wsSkill, wsV1, err := store.CreateLibrarySkillWithInitialVersion(ctx, LibrarySkill{
		Slug: "pg-ws-" + strings.ReplaceAll(strings.ToLower(suffix), "_", "-"), Name: "PG Workspace " + suffix, CreatedBy: "usr_admin",
	}, LibrarySkillVersion{Content: "# PG Workspace\nBody.", CreatedBy: "usr_admin"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range []string{privateID, wsSkill.ID} {
			for _, q := range []string{
				`DELETE FROM narthex_library_skill_evaluations WHERE skill_id=$1`,
				`DELETE FROM narthex_library_skill_bindings WHERE skill_id=$1`,
				`DELETE FROM narthex_library_skill_binding_generations WHERE skill_id=$1`,
				`DELETE FROM narthex_library_skill_versions WHERE skill_id=$1`,
				`DELETE FROM narthex_library_skills WHERE id=$1`,
			} {
				_, _ = store.pool.Exec(ctx, q, id)
			}
		}
		_, _ = store.pool.Exec(ctx, `DELETE FROM narthex_mcp_clients WHERE id=$1`, client.ID)
	})

	page, err := store.LibraryConsoleSkillPage(ctx, LibraryConsolePageCursor{}, libraryConsolePageMax)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range page.Skills {
		if entry.Skill.ID == privateID {
			t.Fatalf("private skill %s leaked into PgStore LibraryConsoleSkillPage", privateID)
		}
	}
	if _, err := store.CreateLibrarySkillVersion(ctx, LibrarySkillVersion{SkillID: privateID, Content: "x"}); !errors.Is(err, ErrLibraryMemberSkillAccess) {
		t.Fatalf("PgStore CreateLibrarySkillVersion private err=%v", err)
	}
	if _, err := store.UpdateLibrarySkillDescription(ctx, privateID, "x"); !errors.Is(err, ErrLibraryMemberSkillAccess) {
		t.Fatalf("PgStore UpdateLibrarySkillDescription private err=%v", err)
	}
	if err := store.DeleteLibrarySkillBinding(ctx, privateID, privateBindingID); !errors.Is(err, ErrLibraryMemberSkillAccess) {
		t.Fatalf("PgStore DeleteLibrarySkillBinding private err=%v", err)
	}
	if _, err := store.CreateLibrarySkillEvaluation(ctx, LibrarySkillEvaluation{
		SkillID: privateID, SkillVersionID: privateV1, Evaluator: "admin", Score: 50, Passed: true,
	}); !errors.Is(err, ErrLibraryMemberSkillAccess) {
		t.Fatalf("PgStore CreateLibrarySkillEvaluation private err=%v", err)
	}
	// Workspace skill evaluation still succeeds inside transaction.
	if _, err := store.CreateLibrarySkillEvaluation(ctx, LibrarySkillEvaluation{
		SkillID: wsSkill.ID, SkillVersionID: wsV1.ID, Evaluator: "QA", Score: 95, Passed: true, Summary: "Verified",
	}); err != nil {
		t.Fatalf("PgStore workspace evaluation failed: %v", err)
	}
}

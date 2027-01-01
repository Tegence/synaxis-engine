package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
)

type sharedSkillTestStore interface {
	memberSkillTestStore
	AccountStore
	LibrarySkillGrantStore
}

func TestFilePrivateSkillSharingLifecycle(t *testing.T) {
	testPrivateSkillSharingLifecycle(t, newLibraryFileStore(t))
}
func TestPgPrivateSkillSharingLifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL required")
	}
	s, err := NewPgStore(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	s.SetCipher(testCipher(t, 173))
	testPrivateSkillSharingLifecycle(t, s)
}
func testPrivateSkillSharingLifecycle(t *testing.T, s sharedSkillTestStore) {
	t.Helper()
	ctx := context.Background()
	suffix := newEpoch()
	owner := "usr_owner_" + suffix
	member := "usr_member_" + suffix
	agent := "agt_member_" + suffix
	client, err := s.CreateMCPClient(ctx, MCPClient{Name: "Shared private skill " + suffix, Subject: agent, CreatedBy: member})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := s.CreateMCPClient(ctx, MCPClient{Name: "Unshared private skill " + suffix, Subject: "agt_foreign_" + suffix, CreatedBy: "usr_foreign_" + suffix})
	if err != nil {
		t.Fatal(err)
	}
	own := LibraryMemberSkillRequest{Operation: "create", Subject: owner, SubjectIDs: []string{owner}, Name: "Private shared procedure", Instructions: "shared-private-instructions-" + suffix}
	made, err := s.MemberLibrarySkills(ctx, own)
	if err != nil {
		t.Fatal(err)
	}
	id := made.Skill.ID
	v1 := made.Versions[0].ID
	marker := made.Versions[0].Instructions
	t.Cleanup(func() {
		if pg, ok := s.(*PgStore); ok {
			for _, q := range []string{`DELETE FROM narthex_library_skill_bindings WHERE skill_id=$1`, `DELETE FROM narthex_library_skill_binding_generations WHERE skill_id=$1`, `DELETE FROM narthex_library_skill_versions WHERE skill_id=$1`, `DELETE FROM narthex_library_skills WHERE id=$1`} {
				if _, err := pg.pool.Exec(ctx, q, id); err != nil {
					t.Errorf("cleanup: %v", err)
				}
			}
			if _, err := pg.pool.Exec(ctx, `DELETE FROM narthex_mcp_clients WHERE id=ANY($1)`, []string{client.ID, foreign.ID}); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
	own.SkillID = id
	own.Operation = "version"
	own.BaseVersionID = v1
	own.Instructions = "never-shared-private-version-" + suffix
	privateDescription := "never-shared-private-description-" + suffix
	own.Description = &privateDescription
	second, err := s.MemberLibrarySkills(ctx, own)
	if err != nil {
		t.Fatal(err)
	}
	v2 := second.Skill.LatestVersion.ID
	memberReq := LibraryMemberSkillRequest{Subject: member, SubjectIDs: []string{member, agent}, Operation: "get", SkillID: id}
	if _, err := s.MemberLibrarySkills(ctx, memberReq); !errors.Is(err, ErrLibrarySkillNotFound) {
		t.Fatalf("unshared read: %v", err)
	}
	gateway := NewGateway(s, server.NewMCPServer("private-share-test", "1.0.0", server.WithToolCapabilities(true)))
	if err := gateway.RefreshMCPClients(ctx); err != nil {
		t.Fatal(err)
	}
	mcp := clientLibraryServer(t, gateway, client.Slug)
	foreignMCP := clientLibraryServer(t, gateway, foreign.Slug)
	checks := []struct {
		tool string
		args map[string]any
	}{{"library_skill_list", nil}, {"library_skill_read", map[string]any{"skillId": id}}, {"library_skill_file_read", map[string]any{"skillId": id, "versionId": v1, "path": "SKILL.md"}}, {"library_skill_resolve", nil}, {"library_skill_activation", map[string]any{"contractVersion": LibrarySkillActivationContractVersionV2}}}
	assertRuntime := func(allowed bool) {
		t.Helper()
		for _, check := range checks {
			got := callLibraryTool(t, mcp, check.tool, check.args)
			if strings.Contains(got, privateDescription) {
				t.Fatalf("private description leaked through %s: %s", check.tool, got)
			}
			if allowed {
				want := marker
				if check.tool == "library_skill_list" {
					want = id
				}
				if !strings.Contains(got, want) || strings.Contains(got, v2) || strings.Contains(got, own.Instructions) {
					t.Fatalf("shared %s: %s", check.tool, got)
				}
			} else if strings.Contains(got, id) || strings.Contains(got, marker) || strings.Contains(got, v1) {
				t.Fatalf("revoked %s leaks: %s", check.tool, got)
			}
			other := callLibraryTool(t, foreignMCP, check.tool, check.args)
			if strings.Contains(other, id) || strings.Contains(other, marker) {
				t.Fatalf("unshared %s leaks: %s", check.tool, other)
			}
		}
	}
	for _, kind := range []string{"subject", "team"} {
		t.Run(kind, func(t *testing.T) {
			share := own
			share.Operation = "share"
			share.VersionID = v1
			share.RecipientKind = kind
			share.RecipientRef = "recipient_" + suffix
			share.RecipientSubjects = []string{member, agent}
			if kind == "team" {
				share.RecipientSubjects = []string{}
			}
			granted, err := s.MemberLibrarySkills(ctx, share)
			if err != nil || granted.Share == nil {
				t.Fatalf("share: %+v %v", granted, err)
			}
			grant := *granted.Share
			if kind == "team" {
				if _, err := s.MemberLibrarySkills(ctx, memberReq); !errors.Is(err, ErrLibrarySkillNotFound) {
					t.Fatalf("empty team read: %v", err)
				}
				populated, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "set-recipients", GrantID: grant.ID, Revision: grant.Revision, RecipientSubjects: []string{member, agent}})
				if err != nil {
					t.Fatal(err)
				}
				grant = *populated.Share
				share.RecipientSubjects = []string{member, agent}
			}
			got, err := s.MemberLibrarySkills(ctx, memberReq)
			if err != nil || got.Skill == nil || got.Skill.Access != "shared" || got.Skill.Description != "" || got.Skill.CanEdit || got.Skill.CanShare || !got.Skill.CanAssign || len(got.Versions) != 1 || got.Versions[0].ID != v1 {
				t.Fatalf("recipient projection: %+v %v", got, err)
			}
			for _, operation := range []string{"share", "shares", "version", "revoke-share"} {
				r := memberReq
				r.Operation = operation
				r.VersionID = v1
				r.BaseVersionID = v1
				r.GrantID = grant.ID
				r.Revision = grant.Revision
				r.Instructions = "overwrite"
				if _, err := s.MemberLibrarySkills(ctx, r); !errors.Is(err, ErrLibrarySkillNotFound) {
					t.Fatalf("recipient %s allowed: %v", operation, err)
				}
			}
			bind := memberReq
			bind.Operation = "bind"
			bind.VersionID = v2
			bind.AgentSurfaceID = client.ID
			if _, err := s.MemberLibrarySkills(ctx, bind); !errors.Is(err, ErrLibrarySkillNotFound) {
				t.Fatalf("unshared version bind: %v", err)
			}
			bind.VersionID = v1
			bound, err := s.MemberLibrarySkills(ctx, bind)
			if err != nil || len(bound.Skill.Bindings) != 1 || bound.Skill.Bindings[0].Managed {
				t.Fatalf("recipient bind: %+v %v", bound, err)
			}
			checks[3].args = map[string]any{"explicitBindingId": bound.Skill.Bindings[0].ID}
			assertRuntime(true)
			if _, err := s.UpsertLibrarySkillBinding(ctx, LibrarySkillBinding{SkillID: id, ScopeKind: LibraryScopeAgentSurface, ScopeID: foreign.ID, Mode: LibraryBindingModePin, PinnedVersionID: v1, SharedGrantID: grant.ID}); !errors.Is(err, ErrLibraryMemberSkillAccess) {
				t.Fatalf("generic binding bypass: %v", err)
			}
			revoke := own
			revoke.Operation = "revoke-share"
			revoke.GrantID = grant.ID
			revoke.Revision = grant.Revision
			if _, err := s.MemberLibrarySkills(ctx, revoke); err != nil {
				t.Fatal(err)
			}
			if _, err := s.MemberLibrarySkills(ctx, memberReq); !errors.Is(err, ErrLibrarySkillNotFound) {
				t.Fatalf("revoked saved ID: %v", err)
			}
			assertRuntime(false)
			granted, err = s.MemberLibrarySkills(ctx, share)
			if err != nil {
				t.Fatal(err)
			}
			grant = *granted.Share
			assertRuntime(false) // A fresh grant does not revive a previous assignment.
			if _, err := s.MemberLibrarySkills(ctx, bind); err != nil {
				t.Fatal(err)
			}
			assertRuntime(true)
			removed, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "set-recipients", GrantID: grant.ID, Revision: grant.Revision, RecipientSubjects: []string{}})
			if err != nil {
				t.Fatal(err)
			}
			assertRuntime(false)
			_, err = s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "set-recipients", GrantID: grant.ID, Revision: removed.Share.Revision, RecipientSubjects: []string{member, agent}})
			if err != nil {
				t.Fatal(err)
			}
			assertRuntime(false)
			if _, err := s.MemberLibrarySkills(ctx, bind); err != nil {
				t.Fatal(err)
			}
			// Remove the team recipient first: later offboarding must still prevent
			// an old grant from being restored when that subject joins again.
			latest, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "list"})
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range latest.Shares {
				if g.ID == grant.ID {
					if _, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "set-recipients", GrantID: g.ID, Revision: g.Revision, RecipientSubjects: []string{}}); err != nil {
						t.Fatal(err)
					}
				}
			}

			if _, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "end-subject", Subject: agent}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "end-subject", Subject: member}); err != nil {
				t.Fatal(err)
			}
			ended, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "list"})
			if err != nil {
				t.Fatal(err)
			}
			revision := int64(0)
			for _, g := range ended.Shares {
				if g.ID == grant.ID {
					revision = g.Revision
				}
			}
			if _, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "set-recipients", GrantID: grant.ID, Revision: revision, RecipientSubjects: []string{member, agent}}); err != nil {
				t.Fatal(err)
			}
			assertRuntime(false)
			if _, err := s.MemberLibrarySkills(ctx, memberReq); !errors.Is(err, ErrLibrarySkillNotFound) {
				t.Fatalf("offboarded subject restored by reconciliation: %v", err)
			}
		})
	}
	// Binding and revocation serialize on the same skill. A racing assignment
	// must not commit durable access after the revoke has completed.
	for attempt := 0; attempt < 4; attempt++ {
		share := own
		share.Operation = "share"
		share.VersionID = v1
		share.RecipientKind = "subject"
		share.RecipientRef = member
		share.RecipientSubjects = []string{member, agent}
		result, err := s.MemberLibrarySkills(ctx, share)
		if err != nil {
			t.Fatal(err)
		}
		bind := memberReq
		bind.Operation = "bind"
		bind.VersionID = v1
		bind.AgentSurfaceID = client.ID
		revoke := own
		revoke.Operation = "revoke-share"
		revoke.GrantID = result.Share.ID
		revoke.Revision = result.Share.Revision
		var wg sync.WaitGroup
		wg.Add(2)
		errorsCh := make(chan error, 2)
		go func() {
			defer wg.Done()
			_, err := s.MemberLibrarySkills(ctx, bind)
			if err != nil && !errors.Is(err, ErrLibrarySkillNotFound) {
				errorsCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			_, err := s.MemberLibrarySkills(ctx, revoke)
			if err != nil {
				errorsCh <- err
			}
		}()
		wg.Wait()
		close(errorsCh)
		for err := range errorsCh {
			t.Fatal(err)
		}
		assertRuntime(false)
		if _, err := s.MemberLibrarySkills(ctx, memberReq); !errors.Is(err, ErrLibrarySkillNotFound) {
			t.Fatalf("concurrent revoke retained skill: %v", err)
		}
	}
	// Expiry is checked on the retained handler, even without a grant mutation.
	expiry := time.Now().UTC().Add(time.Second)
	share := own
	share.Operation = "share"
	share.VersionID = v1
	share.RecipientKind = "subject"
	share.RecipientRef = member
	share.RecipientSubjects = []string{member, agent}
	share.ExpiresAt = &expiry
	expiring, err := s.MemberLibrarySkills(ctx, share)
	if err != nil {
		t.Fatal(err)
	}
	bind := memberReq
	bind.Operation = "bind"
	bind.VersionID = v1
	bind.AgentSurfaceID = client.ID
	bound, err := s.MemberLibrarySkills(ctx, bind)
	if err != nil {
		t.Fatal(err)
	}
	checks[3].args = map[string]any{"explicitBindingId": bound.Skill.Bindings[0].ID}
	assertRuntime(true)
	if pg, ok := s.(*PgStore); ok {
		var payload string
		if err := pg.pool.QueryRow(ctx, `SELECT payload FROM narthex_library_skill_grants WHERE id=$1`, expiring.Share.ID).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{owner, member, agent} {
			if strings.Contains(payload, secret) {
				t.Fatal("skill recipient metadata stored unencrypted")
			}
		}
	}
	time.Sleep(time.Until(expiry.Add(10 * time.Millisecond)))
	assertRuntime(false)
	if _, err := s.MemberLibrarySkills(ctx, memberReq); !errors.Is(err, ErrLibrarySkillNotFound) {
		t.Fatalf("expired saved ID: %v", err)
	}
	// Running LibrarySkillGrants for an unrelated subject must prune wall-clock
	// expired shared bindings and advance the binding generation on both stores.
	var genBefore int64
	if pg, ok := s.(*PgStore); ok {
		if err := pg.pool.QueryRow(ctx, `SELECT generation FROM narthex_library_skill_binding_generations WHERE skill_id=$1`, id).Scan(&genBefore); err != nil {
			t.Fatal(err)
		}
	} else if fs, ok := s.(*FileStore); ok {
		fs.mu.Lock()
		genBefore = fs.librarySkillBindingGenerations[id]
		fs.mu.Unlock()
	}
	if _, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "end-subject", Subject: "usr_unrelated_" + suffix}); err != nil {
		t.Fatal(err)
	}
	remainingBindings, err := s.LibrarySkillBindings(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range remainingBindings {
		if b.SharedGrantID == expiring.Share.ID {
			t.Fatalf("expired shared binding survived LibrarySkillGrants: %+v", b)
		}
	}
	var genAfter int64
	if pg, ok := s.(*PgStore); ok {
		if err := pg.pool.QueryRow(ctx, `SELECT generation FROM narthex_library_skill_binding_generations WHERE skill_id=$1`, id).Scan(&genAfter); err != nil {
			t.Fatal(err)
		}
	} else if fs, ok := s.(*FileStore); ok {
		fs.mu.Lock()
		genAfter = fs.librarySkillBindingGenerations[id]
		fs.mu.Unlock()
	}
	if genAfter <= genBefore {
		t.Fatalf("binding generation did not advance after pruning expired grant binding: before=%d after=%d", genBefore, genAfter)
	}
	// Ending the source owner's access revokes every recipient's existing share.
	share.ExpiresAt = nil
	if _, err := s.MemberLibrarySkills(ctx, share); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MemberLibrarySkills(ctx, bind); err != nil {
		t.Fatal(err)
	}
	assertRuntime(true)
	if _, err := s.LibrarySkillGrants(ctx, LibrarySkillGrantRequest{Operation: "end-subject", Subject: owner}); err != nil {
		t.Fatal(err)
	}
	assertRuntime(false)
	if _, err := s.MemberLibrarySkills(ctx, memberReq); !errors.Is(err, ErrLibrarySkillNotFound) {
		t.Fatalf("source owner revoked: %v", err)
	}
}
func TestSkillGrantExpiryAndExactBinding(t *testing.T) {
	now := time.Now().UTC()
	future := now.Add(time.Hour)
	past := now.Add(-time.Second)
	g := LibrarySkillGrant{ID: "grant", SkillID: "skill", VersionID: "v1", RecipientSubjects: []string{"agent"}, ExpiresAt: &future}
	b := LibrarySkillBinding{SharedGrantID: "grant", SkillID: "skill", ScopeKind: LibraryScopeAgentSurface, ScopeID: "client", Mode: LibraryBindingModePin, PinnedVersionID: "v1"}
	clients := []MCPClient{{ID: "client", Subject: "agent", Status: MCPClientStatusActive}}
	if !skillBindingGrantAllowed(b, []LibrarySkillGrant{g}, clients, now) {
		t.Fatal("active share denied")
	}
	g.ExpiresAt = &past
	if skillBindingGrantAllowed(b, []LibrarySkillGrant{g}, clients, now) {
		t.Fatal("expired share allowed")
	}
	g.ExpiresAt = nil
	b.Mode = LibraryBindingModeTrack
	if skillBindingGrantAllowed(b, []LibrarySkillGrant{g}, clients, now) {
		t.Fatal("shared version tracks private head")
	}
}

func TestControlSkillGrantsRequiresUnscopedServiceActor(t *testing.T) {
	mux, _, key, now, _ := newHostedControlConsole(t)
	path := "/control/v1/library/skill-grants"
	for _, actor := range []struct{ user, role string }{{"usr_member", "operator"}, {"usr_owner", "owner"}} {
		response := controlLibraryRequest(t, mux, key, now, actor.user, actor.role, "POST", path, `{"operation":"list"}`, "")
		if response.Code != 403 {
			t.Fatalf("%s status=%d %s", actor.role, response.Code, response.Body)
		}
	}
	response := controlLibraryRequest(t, mux, key, now, platformServiceActorID, "service", "POST", path, `{"operation":"list"}`, "")
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"grants":[]`) {
		t.Fatalf("service status=%d %s", response.Code, response.Body)
	}
	scoped := controlLibraryRequest(t, mux, key, now, platformServiceActorID, "service", "POST", path, `{"operation":"list"}`, "usr_member")
	if scoped.Code != 400 {
		t.Fatalf("scoped service status=%d %s", scoped.Code, scoped.Body)
	}
}

func TestControlMemberSkillsDuplicateShareReturnsAlreadyExists(t *testing.T) {
	mux, _, key, now, _ := newHostedControlConsole(t)
	path := "/control/v1/library/member-skills"
	createRes := controlLibraryRequest(t, mux, key, now, platformServiceActorID, "service", "POST", path, `{"operation":"create","subjectIds":["usr_owner"],"name":"Shared skill","instructions":"hello"}`, "usr_owner")
	if createRes.Code != http.StatusOK {
		t.Fatalf("create status=%d %s", createRes.Code, createRes.Body)
	}
	var created LibraryMemberSkillResponse
	if err := json.Unmarshal(createRes.Body.Bytes(), &created); err != nil || created.Skill == nil {
		t.Fatalf("decode create: %v %s", err, createRes.Body)
	}
	shareBody := `{"operation":"share","subjectIds":["usr_owner"],"skillId":"` + created.Skill.ID + `","versionId":"` + created.Versions[0].ID + `","recipientKind":"subject","recipientRef":"usr_member","recipientSubjects":["usr_member"]}`
	first := controlLibraryRequest(t, mux, key, now, platformServiceActorID, "service", "POST", path, shareBody, "usr_owner")
	if first.Code != http.StatusOK {
		t.Fatalf("first share status=%d %s", first.Code, first.Body)
	}
	dup := controlLibraryRequest(t, mux, key, now, platformServiceActorID, "service", "POST", path, shareBody, "usr_owner")
	if dup.Code != http.StatusConflict || !strings.Contains(dup.Body.String(), controlCodeAlreadyExists) {
		t.Fatalf("duplicate share status=%d %s", dup.Code, dup.Body)
	}
}

func TestFilePrivateSkillShareUpdateDuplicateMultiGrantAndIdempotentRevoke(t *testing.T) {
	testPrivateSkillShareUpdateDuplicateMultiGrantAndIdempotentRevoke(t, newLibraryFileStore(t))
}

func TestPgPrivateSkillShareUpdateDuplicateMultiGrantAndIdempotentRevoke(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL required")
	}
	s, err := NewPgStore(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	s.SetCipher(testCipher(t, 179))
	testPrivateSkillShareUpdateDuplicateMultiGrantAndIdempotentRevoke(t, s)
}

func testPrivateSkillShareUpdateDuplicateMultiGrantAndIdempotentRevoke(t *testing.T, s sharedSkillTestStore) {
	t.Helper()
	ctx := context.Background()
	suffix := newEpoch()
	owner := "usr_owner_upd_" + suffix
	member := "usr_member_upd_" + suffix
	agent := "agt_member_upd_" + suffix
	client, err := s.CreateMCPClient(ctx, MCPClient{Name: "Upd skill " + suffix, Subject: agent, CreatedBy: member})
	if err != nil {
		t.Fatal(err)
	}
	own := LibraryMemberSkillRequest{
		Operation:    "create",
		Subject:      owner,
		SubjectIDs:   []string{owner},
		Name:         "Initial Skill Name",
		Instructions: "version-one-marker-" + suffix,
	}
	made, err := s.MemberLibrarySkills(ctx, own)
	if err != nil {
		t.Fatal(err)
	}
	id := made.Skill.ID
	v1 := made.Versions[0].ID
	t.Cleanup(func() {
		if pg, ok := s.(*PgStore); ok {
			for _, q := range []string{
				`DELETE FROM narthex_library_skill_bindings WHERE skill_id=$1`,
				`DELETE FROM narthex_library_skill_binding_generations WHERE skill_id=$1`,
				`DELETE FROM narthex_library_skill_grants WHERE skill_id=$1`,
				`DELETE FROM narthex_library_skill_versions WHERE skill_id=$1`,
				`DELETE FROM narthex_library_skills WHERE id=$1`,
			} {
				_, _ = pg.pool.Exec(ctx, q, id)
			}
			_, _ = pg.pool.Exec(ctx, `DELETE FROM narthex_mcp_clients WHERE id=$1`, client.ID)
		}
	})

	// Atomic rename on new version preserves slug/bindings and encrypts name in PgStore.
	renameReq := own
	renameReq.Operation = "version"
	renameReq.SkillID = id
	renameReq.BaseVersionID = v1
	renameReq.Name = "  Renamed Skill  "
	renameReq.Instructions = "version-two-marker-" + suffix
	v2Res, err := s.MemberLibrarySkills(ctx, renameReq)
	if err != nil {
		t.Fatal(err)
	}
	v2 := v2Res.Skill.LatestVersion.ID
	if v2Res.Skill.Name != "Renamed Skill" {
		t.Fatalf("rename failed: got %q", v2Res.Skill.Name)
	}
	if pg, ok := s.(*PgStore); ok {
		var rawName string
		if err := pg.pool.QueryRow(ctx, `SELECT name FROM narthex_library_skills WHERE id=$1`, id).Scan(&rawName); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(rawName, "Renamed Skill") {
			t.Fatal("renamed skill stored unencrypted in PgStore")
		}
	}
	// Reject oversized name update.
	badRename := renameReq
	badRename.BaseVersionID = v2
	badRename.Name = strings.Repeat("a", libraryMaxNameBytes+1)
	if _, err := s.MemberLibrarySkills(ctx, badRename); err == nil {
		t.Fatal("oversized rename accepted")
	}

	// Duplicate active share is rejected until revoked or expired.
	share := own
	share.Operation = "share"
	share.SkillID = id
	share.VersionID = v1
	share.RecipientKind = "subject"
	share.RecipientRef = member
	share.RecipientSubjects = []string{member, agent}
	soon := time.Now().UTC().Add(30 * time.Minute)
	share.ExpiresAt = &soon
	gRes, err := s.MemberLibrarySkills(ctx, share)
	if err != nil || gRes.Share == nil {
		t.Fatalf("initial share: %+v %v", gRes, err)
	}
	grant := *gRes.Share
	if _, err := s.MemberLibrarySkills(ctx, share); !errors.Is(err, ErrLibrarySkillGrantExists) {
		t.Fatalf("duplicate active share error=%v, want ErrLibrarySkillGrantExists", err)
	}

	// Bind v1 via the share.
	memberReq := LibraryMemberSkillRequest{Subject: member, SubjectIDs: []string{member, agent}, Operation: "get", SkillID: id}
	bind := memberReq
	bind.Operation = "bind"
	bind.VersionID = v1
	bind.AgentSurfaceID = client.ID
	if _, err := s.MemberLibrarySkills(ctx, bind); err != nil {
		t.Fatalf("bind v1: %v", err)
	}

	gateway := NewGateway(s, server.NewMCPServer("update-share-test", "1.0.0", server.WithToolCapabilities(true)))
	if err := gateway.RefreshMCPClients(ctx); err != nil {
		t.Fatal(err)
	}
	mcp := clientLibraryServer(t, gateway, client.Slug)
	if got := callLibraryTool(t, mcp, "library_skill_read", map[string]any{"skillId": id}); !strings.Contains(got, "version-one-marker-"+suffix) {
		t.Fatalf("expected v1 before update-share: %s", got)
	}

	// Expiry-only update (clear expiry) bumps revision and preserves existing v1 binding.
	clearReq := own
	clearReq.Operation = "update-share"
	clearReq.SkillID = id
	clearReq.GrantID = grant.ID
	clearReq.Revision = grant.Revision
	clearReq.ClearExpiry = true
	cleared, err := s.MemberLibrarySkills(ctx, clearReq)
	if err != nil || cleared.Share == nil || cleared.Share.ExpiresAt != nil || cleared.Share.Revision != grant.Revision+1 {
		t.Fatalf("clear expiry failed: %+v %v", cleared, err)
	}
	grant = *cleared.Share
	if got := callLibraryTool(t, mcp, "library_skill_read", map[string]any{"skillId": id}); !strings.Contains(got, "version-one-marker-"+suffix) {
		t.Fatalf("expiry-only update dropped binding: %s", got)
	}

	// Validation guards on update-share.
	invalid := clearReq
	invalid.Revision = grant.Revision
	future := time.Now().UTC().Add(time.Hour)
	invalid.ExpiresAt = &future
	invalid.ClearExpiry = true
	if _, err := s.MemberLibrarySkills(ctx, invalid); err == nil {
		t.Fatal("accepted conflicting expiresAt and clearExpiry")
	}
	past := time.Now().UTC().Add(-time.Minute)
	invalid.ClearExpiry = false
	invalid.ExpiresAt = &past
	if _, err := s.MemberLibrarySkills(ctx, invalid); err == nil {
		t.Fatal("accepted past expiresAt")
	}
	noChange := own
	noChange.Operation = "update-share"
	noChange.SkillID = id
	noChange.GrantID = grant.ID
	noChange.Revision = grant.Revision
	if _, err := s.MemberLibrarySkills(ctx, noChange); err == nil {
		t.Fatal("accepted empty update-share")
	}
	// Non-owner cannot update.
	nonOwner := memberReq
	nonOwner.Operation = "update-share"
	nonOwner.GrantID = grant.ID
	nonOwner.Revision = grant.Revision
	nonOwner.VersionID = v2
	if _, err := s.MemberLibrarySkills(ctx, nonOwner); !errors.Is(err, ErrLibrarySkillNotFound) {
		t.Fatalf("non-owner update-share error=%v", err)
	}
	// Stale revision rejected.
	stale := own
	stale.Operation = "update-share"
	stale.SkillID = id
	stale.GrantID = grant.ID
	stale.Revision = grant.Revision - 1
	stale.VersionID = v2
	if _, err := s.MemberLibrarySkills(ctx, stale); !errors.Is(err, ErrLibraryMemberSkillConflict) {
		t.Fatalf("stale update-share error=%v", err)
	}

	// No-op update-share (same version, or clearing an already-absent expiry) is idempotent.
	noopVersion := clearReq
	noopVersion.Revision = grant.Revision
	noopVersion.ClearExpiry = false
	noopVersion.VersionID = grant.VersionID
	noopRes, err := s.MemberLibrarySkills(ctx, noopVersion)
	if err != nil || noopRes.Share == nil || noopRes.Share.Revision != grant.Revision {
		t.Fatalf("no-op version update-share bumped revision: %+v err=%v", noopRes.Share, err)
	}
	noopClear := clearReq
	noopClear.Revision = grant.Revision
	noopClearRes, err := s.MemberLibrarySkills(ctx, noopClear)
	if err != nil || noopClearRes.Share == nil || noopClearRes.Share.Revision != grant.Revision {
		t.Fatalf("no-op clearExpiry update-share bumped revision: %+v err=%v", noopClearRes.Share, err)
	}

	// Expired shared-grant bindings are pruned when another share mutation occurs.
	shortExpiry := time.Now().UTC().Add(200 * time.Millisecond)
	expShare := share
	expShare.RecipientKind = "team"
	expShare.RecipientRef = "team_exp_" + suffix
	expShare.RecipientSubjects = []string{member, agent}
	expShare.ExpiresAt = &shortExpiry
	// Temporarily revoke/use a fresh skill-scoped check via a separate grant:
	// first drop the permanent grant so binding uses the expiring grant.
	dropPerm := own
	dropPerm.Operation = "revoke-share"
	dropPerm.SkillID = id
	dropPerm.GrantID = grant.ID
	dropPerm.Revision = grant.Revision
	if _, err := s.MemberLibrarySkills(ctx, dropPerm); err != nil {
		t.Fatalf("revoke perm before expiry test: %v", err)
	}
	expRes, err := s.MemberLibrarySkills(ctx, expShare)
	if err != nil || expRes.Share == nil {
		t.Fatalf("expiring share: %+v %v", expRes, err)
	}
	if _, err := s.MemberLibrarySkills(ctx, bind); err != nil {
		t.Fatalf("bind under expiring share: %v", err)
	}
	time.Sleep(time.Until(shortExpiry.Add(20 * time.Millisecond)))
	// Create a new non-expiring share on the same skill; it must prune the expired binding.
	freshShare := share
	freshShare.VersionID = v1
	freshShare.ExpiresAt = nil
	freshRes, err := s.MemberLibrarySkills(ctx, freshShare)
	if err != nil || freshRes.Share == nil {
		t.Fatalf("fresh share after expiry: %+v %v", freshRes, err)
	}
	grant = *freshRes.Share
	if fs, ok := s.(*FileStore); ok {
		for _, b := range fs.librarySkillBindings {
			if b != nil && b.SkillID == id && b.ScopeID == client.ID {
				t.Fatalf("expired shared-grant binding survived FileStore share: %+v", b)
			}
		}
	}
	if pg, ok := s.(*PgStore); ok {
		var count int
		if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM narthex_library_skill_bindings WHERE skill_id=$1 AND scope_id=$2`, id, client.ID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("expired shared-grant binding survived PgStore share: count=%d", count)
		}
	}
	// Re-bind v1 under the fresh share so the subsequent upgrade check tests pruning on upgrade.
	if _, err := s.MemberLibrarySkills(ctx, bind); err != nil {
		t.Fatalf("re-bind v1 under fresh share: %v", err)
	}

	// Upgrading share from v1 to v2 prunes the old v1 binding immediately.
	upgrade := own
	upgrade.Operation = "update-share"
	upgrade.SkillID = id
	upgrade.GrantID = grant.ID
	upgrade.Revision = grant.Revision
	upgrade.VersionID = v2
	upgraded, err := s.MemberLibrarySkills(ctx, upgrade)
	if err != nil || upgraded.Share == nil || upgraded.Share.VersionID != v2 || upgraded.Share.Revision != grant.Revision+1 {
		t.Fatalf("upgrade share failed: %+v %v", upgraded, err)
	}
	grant = *upgraded.Share
	if got := callLibraryTool(t, mcp, "library_skill_read", map[string]any{"skillId": id}); strings.Contains(got, "version-one-marker-"+suffix) || strings.Contains(got, "version-two-marker-"+suffix) {
		t.Fatalf("old v1 binding survived version upgrade: %s", got)
	}
	// Recipient can now bind v2.
	bind.VersionID = v2
	if _, err := s.MemberLibrarySkills(ctx, bind); err != nil {
		t.Fatalf("bind v2 after upgrade: %v", err)
	}
	if got := callLibraryTool(t, mcp, "library_skill_read", map[string]any{"skillId": id}); !strings.Contains(got, "version-two-marker-"+suffix) {
		t.Fatalf("v2 binding unreadable after upgrade: %s", got)
	}

	// Revoke is idempotent when retried with the current revision (no extra bump).
	revoke := own
	revoke.Operation = "revoke-share"
	revoke.SkillID = id
	revoke.GrantID = grant.ID
	revoke.Revision = grant.Revision
	rev1, err := s.MemberLibrarySkills(ctx, revoke)
	if err != nil || rev1.Share == nil || rev1.Share.RevokedAt == nil {
		t.Fatalf("revoke: %+v %v", rev1, err)
	}
	revoke.Revision = rev1.Share.Revision
	rev2, err := s.MemberLibrarySkills(ctx, revoke)
	if err != nil || rev2.Share == nil || rev2.Share.Revision != rev1.Share.Revision {
		t.Fatalf("idempotent revoke bumped revision: first=%+v second=%+v err=%v", rev1.Share, rev2.Share, err)
	}
	// Updating a revoked share conflicts.
	revokedUpd := upgrade
	revokedUpd.Revision = rev1.Share.Revision
	if _, err := s.MemberLibrarySkills(ctx, revokedUpd); !errors.Is(err, ErrLibraryMemberSkillConflict) {
		t.Fatalf("updating revoked share error=%v", err)
	}

	// Re-sharing after revocation succeeds again.
	reShare := share
	reShare.VersionID = v2
	reShare.ExpiresAt = nil
	if _, err := s.MemberLibrarySkills(ctx, reShare); err != nil {
		t.Fatalf("re-share after revoke failed: %v", err)
	}

	// Multi-grant selection picks the grant authorizing both actor and client, preferring non-expiring.
	later := time.Now().UTC().Add(2 * time.Hour)
	teamShare := own
	teamShare.Operation = "share"
	teamShare.SkillID = id
	teamShare.VersionID = v2
	teamShare.RecipientKind = "team"
	teamShare.RecipientRef = "team_multi_" + suffix
	teamShare.RecipientSubjects = []string{member, agent}
	teamShare.ExpiresAt = &later
	if _, err := s.MemberLibrarySkills(ctx, teamShare); err != nil {
		t.Fatalf("team share: %v", err)
	}
	grants := []LibrarySkillGrant{
		{ID: "g_actor_only", SkillID: id, VersionID: v2, RecipientSubjects: []string{member}, CreatedAt: time.Now().UTC()},
		{ID: "g_expiring", SkillID: id, VersionID: v2, RecipientSubjects: []string{member, agent}, ExpiresAt: &soon, CreatedAt: time.Now().UTC()},
		{ID: "g_permanent", SkillID: id, VersionID: v2, RecipientSubjects: []string{member, agent}, ExpiresAt: nil, CreatedAt: time.Now().UTC().Add(-time.Hour)},
	}
	picked := memberSkillGrantForBind(grants, id, v2, member, agent, time.Now().UTC())
	if picked == nil || picked.ID != "g_permanent" {
		t.Fatalf("memberSkillGrantForBind picked %+v, want g_permanent", picked)
	}
}

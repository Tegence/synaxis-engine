package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func knowledgeContract(t *testing.T, s KnowledgeStore, source string) {
	t.Helper()
	ctx := context.Background()
	d := KnowledgeDocument{Source: source, ID: "tasks/one", Version: 1, Title: "Quarterly planning", Text: "Private source content"}
	if err := s.PutKnowledge(ctx, d); err != nil {
		t.Fatal(err)
	}
	if err := s.PutKnowledge(ctx, d); err != nil {
		t.Fatal(err)
	}
	changed := d
	changed.Text = "conflicting content"
	if err := s.PutKnowledge(ctx, changed); !errors.Is(err, ErrKnowledgeConflict) {
		t.Fatal(err)
	}
	page, err := searchKnowledge(ctx, s, source, "quarterly", 0)
	if err != nil || len(page.Items) != 1 {
		t.Fatal(page, err)
	}
	raw, _ := json.Marshal(page)
	if strings.Contains(string(raw), "Private") || strings.Contains(string(raw), "planning") {
		t.Fatal("index returned source content")
	}
	other, err := searchKnowledge(ctx, s, source+"-other", "quarterly", 0)
	if err != nil || len(other.Items) != 0 {
		t.Fatal("source leaked", other, err)
	}
	tombstone := KnowledgeDocument{Source: source, ID: d.ID, Version: 2, Deleted: true}
	if err = s.PutKnowledge(ctx, tombstone); err != nil {
		t.Fatal(err)
	}
	if err = s.PutKnowledge(ctx, d); err != nil {
		t.Fatal(err)
	}
	page, err = searchKnowledge(ctx, s, source, "quarterly", 0)
	if err != nil || len(page.Items) != 0 {
		t.Fatal("stale write resurrected tombstone", page, err)
	}
}
func TestKnowledgeFilePersistenceAndVersioning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.json")
	s, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	knowledgeContract(t, s, "source")
	again, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = again.PutKnowledge(context.Background(), KnowledgeDocument{Source: "source", ID: "tasks/one", Version: 1, Title: "Quarterly planning"}); err != nil {
		t.Fatal(err)
	}
	page, err := searchKnowledge(context.Background(), again, "source", "quarterly", 0)
	if err != nil || len(page.Items) != 0 {
		t.Fatal("restart lost tombstone")
	}
}
func TestKnowledgeSourceCredentialBoundary(t *testing.T) {
	s, _ := LoadFileStore(filepath.Join(t.TempDir(), "engine.json"))
	c := NewConsoleAPI(s, nil, nil, "", "secret", "http://localhost", "", "", WithAdminToken("engine-admin"))
	mux := http.NewServeMux()
	c.Routes(mux)
	token := knowledgeToken(knowledgeSigningKey("engine-admin"), "praxis.one")
	call := func(source, bearer, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/knowledge/v1/sources/"+source+"/search", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, token := range []string{"", "engine-admin", knowledgeToken(knowledgeSigningKey("other-engine"), "praxis.one")} {
		if w := call("praxis.one", token, `{"query":"test"}`); w.Code != 401 {
			t.Fatal(w.Code)
		}
	}
	if w := call("praxis.two", token, `{"query":"test"}`); w.Code != 401 {
		t.Fatal("cross-source credential accepted")
	}
	if w := call("praxis.one", token, `{"query":"test"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("praxis.one", token, `{"query":"test"} {}`); w.Code != 400 {
		t.Fatal("trailing JSON accepted")
	}
	r := httptest.NewRequest("GET", "/control/v1/meta", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("source credential became admin", w.Code)
	}
}
func TestKnowledgePostgresContract(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL required")
	}
	s, err := NewPgStore(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetCipher(testCipher(t, 42))
	source := "knowledge-test"
	defer s.pool.Exec(context.Background(), `DELETE FROM synaxis_knowledge_documents WHERE source=$1`, source)
	_, err = s.pool.Exec(context.Background(), `DELETE FROM synaxis_knowledge_documents WHERE source=$1`, source)
	if err != nil {
		t.Fatal(err)
	}
	secret := KnowledgeDocument{Source: source, ID: "private", Version: 1, Text: "confidential source text"}
	if err = s.PutKnowledge(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err = s.pool.QueryRow(context.Background(), `SELECT payload FROM synaxis_knowledge_documents WHERE source=$1 AND id='private'`, source).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "confidential") || !strings.HasPrefix(raw, encPrefix) {
		t.Fatal("knowledge payload not encrypted")
	}
	knowledgeContract(t, s, source)
}

func TestKnowledgeHostedCredentialRequiresServiceActor(t *testing.T) {
	mux, _, key, now, _ := newHostedControlConsole(t)
	path := "/control/v1/knowledge/sources/praxis.example/credential"
	for _, role := range []string{"viewer", "operator", "admin", "owner"} {
		response := controlRequest(t, mux, key, now, "usr_one", role, http.MethodPost, path, "")
		if response.Code != http.StatusForbidden {
			t.Fatal("human actor minted index credential", role, response.Code, response.Body.String())
		}
	}
	response := controlRequest(t, mux, key, now, platformServiceActorID, "service", http.MethodPost, path, "")
	if response.Code != http.StatusOK {
		t.Fatal("service credential failed", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("credential response cacheable")
	}
}

func TestKnowledgeTokenDerivationVector(t *testing.T) {
	// Shared golden vector pinned in both Narthex and praxis-engine so
	// loopback/source token derivation never drifts across repositories.
	const (
		adminToken = "synaxis-admin-vector-token-v1"
		source     = "praxis.wsp_golden"
		wantHex    = "79333d400b4688064d5f5b26ad52b39bd4d8cf5b4ac473239251a9b8c4f70238"
	)
	got := knowledgeToken(knowledgeSigningKey(adminToken), source)
	if len(got) != 64 {
		t.Fatalf("token length = %d, want 64", len(got))
	}
	// Verify deterministic output matches pinned vector.
	if got != wantHex {
		t.Fatalf("knowledgeToken = %q, want %q", got, wantHex)
	}
}

func TestKnowledgeLifecycleStatsCompactPurgeAndPerSourceIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.json")
	s, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	c := NewConsoleAPI(s, nil, nil, "", "secret", "http://localhost", "", "", WithAdminToken("engine-admin"))
	mux := http.NewServeMux()
	c.Routes(mux)

	// Verify knowledge-lifecycle capability is advertised.
	caps := c.controlCapabilities()
	foundLifecycle := false
	for _, cap := range caps {
		if cap == "knowledge-lifecycle" {
			foundLifecycle = true
		}
	}
	if !foundLifecycle {
		t.Fatalf("knowledge-lifecycle capability not advertised: %v", caps)
	}

	tokA := knowledgeToken(knowledgeSigningKey("engine-admin"), "praxis.alpha")
	tokB := knowledgeToken(knowledgeSigningKey("engine-admin"), "praxis.beta")

	req := func(method, target, bearer, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	// Put 2 docs in alpha (delete one at v2) and 1 doc in beta.
	if w := req("PUT", "/knowledge/v1/sources/praxis.alpha/documents", tokA, `{"source":"praxis.alpha","id":"tasks/1","version":1,"title":"Alpha live","text":"body"}`); w.Code != 204 {
		t.Fatal("put alpha 1", w.Code, w.Body.String())
	}
	if w := req("PUT", "/knowledge/v1/sources/praxis.alpha/documents", tokA, `{"source":"praxis.alpha","id":"tasks/2","version":1,"title":"Alpha old","text":"body"}`); w.Code != 204 {
		t.Fatal("put alpha 2", w.Code, w.Body.String())
	}
	if w := req("PUT", "/knowledge/v1/sources/praxis.alpha/documents", tokA, `{"source":"praxis.alpha","id":"tasks/2","version":2,"deleted":true}`); w.Code != 204 {
		t.Fatal("tombstone alpha 2", w.Code, w.Body.String())
	}
	if w := req("PUT", "/knowledge/v1/sources/praxis.beta/documents", tokB, `{"source":"praxis.beta","id":"tasks/1","version":1,"title":"Beta live","text":"body"}`); w.Code != 204 {
		t.Fatal("put beta 1", w.Code, w.Body.String())
	}

	// Stats check + cross-source auth boundary.
	if w := req("GET", "/knowledge/v1/sources/praxis.alpha/stats", tokB, ""); w.Code != 401 {
		t.Fatal("cross-source stats accepted", w.Code)
	}
	w := req("GET", "/knowledge/v1/sources/praxis.alpha/stats", tokA, "")
	if w.Code != 200 {
		t.Fatal("stats failed", w.Code, w.Body.String())
	}
	var stats KnowledgeStats
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.LiveDocuments != 1 || stats.Tombstones != 1 || stats.TotalEntries != 2 || stats.MaxDocuments != knowledgeMaxDocuments {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// Compact with before_version=1 leaves v2 tombstone intact.
	w = req("POST", "/knowledge/v1/sources/praxis.alpha/compact", tokA, `{"before_version":1}`)
	if w.Code != 200 {
		t.Fatal("compact v1 failed", w.Code, w.Body.String())
	}
	var cres KnowledgeCompactResult
	_ = json.Unmarshal(w.Body.Bytes(), &cres)
	if cres.RemovedTombstones != 0 || cres.Tombstones != 1 || cres.LiveDocuments != 1 {
		t.Fatalf("unexpected compact v1: %+v", cres)
	}

	// Compact with before_version=2 removes the v2 tombstone and persists across reload.
	w = req("POST", "/knowledge/v1/sources/praxis.alpha/compact", tokA, `{"before_version":2}`)
	if w.Code != 200 {
		t.Fatal("compact v2 failed", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &cres)
	if cres.RemovedTombstones != 1 || cres.Tombstones != 0 || cres.LiveDocuments != 1 {
		t.Fatalf("unexpected compact v2: %+v", cres)
	}
	reloaded, err := LoadFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	stAfter, err := reloaded.KnowledgeStats(context.Background(), "praxis.alpha")
	if err != nil || stAfter.TotalEntries != 1 || stAfter.Tombstones != 0 {
		t.Fatalf("compaction did not persist: %+v %v", stAfter, err)
	}

	// Purge alpha does not affect beta.
	w = req("DELETE", "/knowledge/v1/sources/praxis.alpha", tokA, "")
	if w.Code != 200 {
		t.Fatal("purge failed", w.Code, w.Body.String())
	}
	var pres KnowledgePurgeResult
	_ = json.Unmarshal(w.Body.Bytes(), &pres)
	if pres.Removed != 1 {
		t.Fatalf("unexpected purge result: %+v", pres)
	}
	betaStats, err := s.KnowledgeStats(context.Background(), "praxis.beta")
	if err != nil || betaStats.LiveDocuments != 1 {
		t.Fatalf("purge leaked to beta: %+v %v", betaStats, err)
	}
}

func TestKnowledgeHostedPurgeRequiresServiceActor(t *testing.T) {
	mux, store, key, now, _ := newHostedControlConsole(t)
	if err := store.PutKnowledge(context.Background(), KnowledgeDocument{Source: "praxis.example", ID: "tasks/1", Version: 1, Title: "T"}); err != nil {
		t.Fatal(err)
	}
	path := "/control/v1/knowledge/sources/praxis.example"
	for _, role := range []string{"viewer", "operator", "admin", "owner"} {
		res := controlRequest(t, mux, key, now, "usr_one", role, http.MethodDelete, path, "")
		if res.Code != http.StatusForbidden {
			t.Fatal("human actor purged knowledge source", role, res.Code)
		}
	}
	res := controlRequest(t, mux, key, now, platformServiceActorID, "service", http.MethodDelete, path, "")
	if res.Code != http.StatusOK {
		t.Fatal("service purge failed", res.Code, res.Body.String())
	}
}

func TestKnowledgeSearchRankingPrefersExactTitleAndPhrase(t *testing.T) {
	s, err := LoadFileStore(filepath.Join(t.TempDir(), "engine.json"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	docs := []KnowledgeDocument{
		{Source: "s", ID: "tasks/substring", Version: 1, Title: "Misc", Text: "rebudgeting and quarterlyness notes"},
		{Source: "s", ID: "tasks/body-exact", Version: 1, Title: "Weekly sync", Text: "We reviewed the quarterly budget in detail."},
		{Source: "s", ID: "tasks/title-phrase", Version: 1, Title: "Quarterly budget review", Text: "Final numbers for the quarterly budget."},
	}
	for _, d := range docs {
		if err := s.PutKnowledge(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	page, err := searchKnowledge(ctx, s, "s", "quarterly budget", 0)
	if err != nil || len(page.Items) != 3 {
		t.Fatalf("search = %+v, %v", page, err)
	}
	if page.Items[0].ID != "tasks/title-phrase" || page.Items[1].ID != "tasks/body-exact" || page.Items[2].ID != "tasks/substring" {
		t.Fatalf("unexpected ranking order: %+v", page.Items)
	}
}

func TestKnowledgeSearchRankingBM25IDFAndPrefixMatching(t *testing.T) {
	s, err := LoadFileStore(filepath.Join(t.TempDir(), "engine.json"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// "update" is very common across the corpus; "zephyr" is rare (high IDF).
	// Also test prefix matching ("deploy" -> "deployment").
	docs := []KnowledgeDocument{
		{Source: "s", ID: "tasks/common1", Version: 1, Title: "Update notes", Text: "weekly update update update"},
		{Source: "s", ID: "tasks/common2", Version: 1, Title: "Update log", Text: "general status update"},
		{Source: "s", ID: "tasks/common3", Version: 1, Title: "Update summary", Text: "routine status update"},
		{Source: "s", ID: "tasks/rare", Version: 1, Title: "Deployment checklist", Text: "zephyr release update"},
	}
	for _, d := range docs {
		if err := s.PutKnowledge(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	page, err := searchKnowledge(ctx, s, "s", "zephyr update", 0)
	if err != nil || len(page.Items) == 0 || page.Items[0].ID != "tasks/rare" {
		t.Fatalf("expected rare IDF term doc first, got %+v err=%v", page, err)
	}
	prefixPage, err := searchKnowledge(ctx, s, "s", "deploy", 0)
	if err != nil || len(prefixPage.Items) != 1 || prefixPage.Items[0].ID != "tasks/rare" {
		t.Fatalf("expected prefix match on deployment, got %+v err=%v", prefixPage, err)
	}
}

// A source at its total limit clears its own removal markers instead of
// refusing documents; only live documents can fill an index.
func TestKnowledgeFileAndPostgresMarkersNeverRefuseADocument(t *testing.T) {
	ctx := context.Background()
	marker := func(source string, i int) KnowledgeDocument {
		return KnowledgeDocument{Source: source, ID: fmt.Sprintf("messages/%d", i), Version: 2, Deleted: true}
	}
	check := func(t *testing.T, s KnowledgeLifecycleStore, source string) {
		t.Helper()
		if err := s.PutKnowledge(ctx, KnowledgeDocument{Source: source, ID: "tasks/new", Version: 1, Title: "Quarterly planning"}); err != nil {
			t.Fatal("a source full of removal markers refused a task:", err)
		}
		stats, err := s.KnowledgeStats(ctx, source)
		if err != nil || stats.LiveDocuments != 2 || stats.Tombstones != 0 {
			t.Fatalf("after making room: %+v %v", stats, err)
		}
		if other, err := s.KnowledgeStats(ctx, source+"-other"); err != nil || other.Tombstones != 1 {
			t.Fatalf("another source lost its removal markers: %+v %v", other, err)
		}
		page, err := searchKnowledge(ctx, s, source, "quarterly", 0)
		if err != nil || len(page.Items) != 1 {
			t.Fatal(page, err)
		}
	}
	t.Run("file", func(t *testing.T) {
		s, err := LoadFileStore(filepath.Join(t.TempDir(), "engine.json"))
		if err != nil {
			t.Fatal(err)
		}
		s.knowledgeDocuments = map[string]KnowledgeDocument{}
		for i := range knowledgeMaxTotalEntries - 1 {
			d := marker("full", i)
			s.knowledgeDocuments[d.Source+"\x00"+d.ID] = d
		}
		for _, d := range []KnowledgeDocument{marker("full-other", 1), {Source: "full", ID: "tasks/old", Version: 1, Title: "Payroll"}} {
			if err := s.PutKnowledge(ctx, d); err != nil {
				t.Fatal(err)
			}
		}
		check(t, s, "full")
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("TEST_DATABASE_URL")
		if dsn == "" {
			t.Skip("TEST_DATABASE_URL required")
		}
		s, err := NewPgStore(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.SetCipher(testCipher(t, 42))
		clean := func() {
			if _, err := s.pool.Exec(ctx, `DELETE FROM synaxis_knowledge_documents WHERE source LIKE 'knowledge-full%'`); err != nil {
				t.Fatal(err)
			}
		}
		clean()
		defer clean()
		if _, err := s.pool.Exec(ctx, `INSERT INTO synaxis_knowledge_documents(source,id,version,digest,deleted,payload) SELECT 'knowledge-full','messages/'||n,2,'x',true,'' FROM generate_series(1,$1::int) n`, knowledgeMaxTotalEntries-1); err != nil {
			t.Fatal(err)
		}
		for _, d := range []KnowledgeDocument{marker("knowledge-full-other", 1), {Source: "knowledge-full", ID: "tasks/old", Version: 1, Title: "Payroll"}} {
			if err := s.PutKnowledge(ctx, d); err != nil {
				t.Fatal(err)
			}
		}
		check(t, s, "knowledge-full")
		// Live documents still have a limit, and a document at the limit can
		// still be changed or removed.
		if _, err := s.pool.Exec(ctx, `INSERT INTO synaxis_knowledge_documents(source,id,version,digest,deleted,payload) SELECT 'knowledge-full','tasks/'||n,1,'x',false,'' FROM generate_series(1,$1::int) n`, knowledgeMaxDocuments-2); err != nil {
			t.Fatal(err)
		}
		extra := KnowledgeDocument{Source: "knowledge-full", ID: "tasks/extra", Version: 1, Title: "One more"}
		if err := s.PutKnowledge(ctx, extra); !errors.Is(err, ErrKnowledgeCapacity) {
			t.Fatal("no live limit:", err)
		}
		if err := s.PutKnowledge(ctx, KnowledgeDocument{Source: "knowledge-full", ID: "tasks/1", Version: 2, Deleted: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutKnowledge(ctx, extra); err != nil {
			t.Fatal("a freed place was refused:", err)
		}
	})
}

package oauthas

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	cimdTestClientID = "https://app.example/oauth/client.json"
	cimdTestRedirect = "https://app.example/callback"
	cimdTestVerifier = "cimd-verifier-cimd-verifier-cimd-verifier-cimd-verifier"
)

// fakeDocs serves Client ID Metadata Documents in-process, standing in for the
// public internet. Tests cannot use the real resolver here: httptest servers
// listen on loopback, which the hardened transport refuses (that refusal has
// its own test below).
type fakeDocs struct {
	mu       sync.Mutex
	handlers map[string]http.HandlerFunc
	hits     map[string]int
}

func (f *fakeDocs) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	handler := f.handlers[req.URL.String()]
	f.hits[req.URL.String()]++
	f.mu.Unlock()
	rec := httptest.NewRecorder()
	if handler == nil {
		http.NotFound(rec, req)
	} else {
		handler(rec, req)
	}
	// Mimic a real transport: a request whose context ended has no response.
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	return rec.Result(), nil
}

func (f *fakeDocs) set(rawURL string, handler http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handlers[rawURL] = handler
}

func (f *fakeDocs) hitCount(rawURL string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[rawURL]
}

func serveJSON(body string, header map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for k, v := range header {
			w.Header().Set(k, v)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

func cimdDocument(clientID string, overrides map[string]any) string {
	doc := map[string]any{
		"client_id":                  clientID,
		"client_name":                "Example Agent",
		"redirect_uris":              []string{cimdTestRedirect, "http://127.0.0.1:33418/oauth/callback"},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}
	for k, v := range overrides {
		if v == nil {
			delete(doc, k)
		} else {
			doc[k] = v
		}
	}
	encoded, _ := json.Marshal(doc)
	return string(encoded)
}

type cimdHarness struct {
	server *Server
	mux    *http.ServeMux
	docs   *fakeDocs
	now    time.Time
	epochs map[string]string
}

func newCIMDHarness(t *testing.T) *cimdHarness {
	t.Helper()
	h := &cimdHarness{
		server: New("https://engine.example", "self-hosted-password", "engine-secret"),
		mux:    http.NewServeMux(),
		docs:   &fakeDocs{handlers: map[string]http.HandlerFunc{}, hits: map[string]int{}},
		now:    time.Date(2026, time.November, 16, 12, 0, 0, 0, time.UTC),
		epochs: map[string]string{"/mcp": "root"},
	}
	h.server.now = func() time.Time { return h.now }
	h.server.SetEpochLookup(func(path string) (string, bool) {
		epoch, ok := h.epochs[path]
		return epoch, ok
	})
	h.server.cimd.client = &http.Client{
		Transport:     h.docs,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	h.server.Routes(h.mux)
	h.docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, nil), nil))
	return h
}

func (h *cimdHarness) clearCIMDCache() { clearCIMDCache(h.server) }

func clearCIMDCache(server *Server) {
	server.cimd.mu.Lock()
	server.cimd.entries = map[string]cimdEntry{}
	server.cimd.mu.Unlock()
}

func cimdAuthorizeValues(clientID, redirect string) url.Values {
	return url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {pkceChallenge(cimdTestVerifier)},
		"resource":              {"https://engine.example/mcp"},
		"state":                 {"cimd-state"},
	}
}

func (h *cimdHarness) authorizeGET(values url.Values) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?"+values.Encode(), nil))
	return rec
}

// approve completes self-hosted password consent and returns the code.
func (h *cimdHarness) approve(t *testing.T, values url.Values) string {
	t.Helper()
	values = cloneValues(values)
	values.Set("password", "self-hosted-password")
	req := httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("password approval = %d, body %s", rec.Code, rec.Body)
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || location.Query().Get("code") == "" {
		t.Fatalf("approval redirect = %q, err %v", rec.Header().Get("Location"), err)
	}
	return location.Query().Get("code")
}

func (h *cimdHarness) exchange(code, clientID, redirect string) *httptest.ResponseRecorder {
	return tokenExchange(h.server, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {clientID},
		"redirect_uri":  {redirect},
		"code_verifier": {cimdTestVerifier},
		"resource":      {"https://engine.example/mcp"},
	})
}

func cloneValues(values url.Values) url.Values {
	out := url.Values{}
	for k, v := range values {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func decodeJSONObject(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode token response %q: %v", rec.Body, err)
	}
	return body
}

func oauthErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Error
}

func TestASMetadataAdvertisesCIMDAndKeepsDCR(t *testing.T) {
	h := newCIMDHarness(t)
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	meta := decodeJSONObject(t, rec)
	if meta["client_id_metadata_document_supported"] != true {
		t.Fatalf("metadata does not advertise CIMD: %v", meta)
	}
	if meta["registration_endpoint"] != "https://engine.example/register" {
		t.Fatalf("metadata dropped the DCR endpoint: %v", meta)
	}
	if methods, _ := meta["token_endpoint_auth_methods_supported"].([]any); len(methods) != 1 || methods[0] != "none" {
		t.Fatalf("token endpoint auth methods = %v", meta["token_endpoint_auth_methods_supported"])
	}
}

func TestCIMDHappyPathConsentShowsHostAndIssuesTokens(t *testing.T) {
	h := newCIMDHarness(t)
	values := cimdAuthorizeValues(cimdTestClientID, cimdTestRedirect)

	page := h.authorizeGET(values)
	if page.Code != http.StatusOK {
		t.Fatalf("consent page = %d, body %s", page.Code, page.Body)
	}
	body := page.Body.String()
	for _, want := range []string{"<b>app.example</b>", "“Example Agent”", "returns to app.example", "Approve only if you trust app.example"} {
		if !strings.Contains(body, want) {
			t.Fatalf("consent page lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "own computer") {
		t.Fatal("consent page warns about loopback for an https redirect")
	}

	code := h.approve(t, values)
	tokens := h.exchange(code, cimdTestClientID, cimdTestRedirect)
	if tokens.Code != http.StatusOK {
		t.Fatalf("code exchange = %d, body %s", tokens.Code, tokens.Body)
	}
	issued := decodeJSONObject(t, tokens)
	access, _ := issued["access_token"].(string)
	refresh, _ := issued["refresh_token"].(string)
	if access == "" || refresh == "" {
		t.Fatalf("token response = %v, want access and refresh tokens", issued)
	}
	if clientID, _, ok := h.server.verifyAccess(access, "/mcp"); !ok || clientID != cimdTestClientID {
		t.Fatalf("access token client = %q ok=%v", clientID, ok)
	}

	again := tokenExchange(h.server, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refresh},
		"client_id":     {cimdTestClientID},
		"resource":      {"https://engine.example/mcp"},
	})
	if again.Code != http.StatusOK {
		t.Fatalf("refresh = %d, body %s", again.Code, again.Body)
	}
	// The AS's refresh tokens deliberately do not rotate, for CIMD clients too.
	if got := decodeJSONObject(t, again)["refresh_token"]; got != refresh {
		t.Fatalf("refresh rotated the token: got %v", got)
	}
	if hits := h.docs.hitCount(cimdTestClientID); hits != 1 {
		t.Fatalf("document fetched %d times across one cached flow, want 1", hits)
	}
}

func TestCIMDLoopbackRedirectWarnsAndAllowsAnyPort(t *testing.T) {
	h := newCIMDHarness(t)
	values := cimdAuthorizeValues(cimdTestClientID, "http://127.0.0.1:50123/oauth/callback")
	page := h.authorizeGET(values)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "own computer") {
		t.Fatalf("loopback consent = %d, body %s", page.Code, page.Body)
	}
	for _, redirect := range []string{
		"http://127.0.0.1:50123/other",          // path differs
		"http://localhost:50123/oauth/callback", // host spelling differs
		"https://127.0.0.1:50123/oauth/callback",
	} {
		rec := h.authorizeGET(cimdAuthorizeValues(cimdTestClientID, redirect))
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
			t.Fatalf("redirect %q = %d location %q", redirect, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestCIMDWithoutRefreshGrantGetsNoRefreshToken(t *testing.T) {
	h := newCIMDHarness(t)
	h.docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, map[string]any{"grant_types": nil}), nil))
	values := cimdAuthorizeValues(cimdTestClientID, cimdTestRedirect)
	tokens := h.exchange(h.approve(t, values), cimdTestClientID, cimdTestRedirect)
	if tokens.Code != http.StatusOK {
		t.Fatalf("code exchange = %d, body %s", tokens.Code, tokens.Body)
	}
	if _, ok := decodeJSONObject(t, tokens)["refresh_token"]; ok {
		t.Fatal("refresh token issued to a client whose document omits the refresh_token grant")
	}
}

func TestCIMDRejectsMismatchedClientIDAndUnlistedRedirect(t *testing.T) {
	h := newCIMDHarness(t)
	h.docs.set(cimdTestClientID, serveJSON(cimdDocument("https://app.example/other.json", nil), nil))
	rec := h.authorizeGET(cimdAuthorizeValues(cimdTestClientID, cimdTestRedirect))
	if rec.Code != http.StatusBadRequest || oauthErrorCode(t, rec) != "invalid_client" || rec.Header().Get("Location") != "" {
		t.Fatalf("mismatched client_id = %d %s location %q", rec.Code, rec.Body, rec.Header().Get("Location"))
	}

	h.docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, nil), nil))
	rec = h.authorizeGET(cimdAuthorizeValues(cimdTestClientID, "https://attacker.example/callback"))
	if rec.Code != http.StatusBadRequest || oauthErrorCode(t, rec) != "invalid_request" || rec.Header().Get("Location") != "" {
		t.Fatalf("unlisted redirect = %d %s location %q", rec.Code, rec.Body, rec.Header().Get("Location"))
	}
}

func TestCIMDRejectsInvalidDocuments(t *testing.T) {
	big := cimdDocument(cimdTestClientID, map[string]any{"client_uri": "https://app.example/" + strings.Repeat("x", cimdMaxDocumentBytes)})
	cases := map[string]http.HandlerFunc{
		"client secret":      serveJSON(cimdDocument(cimdTestClientID, map[string]any{"client_secret": "s"}), nil),
		"secret auth method": serveJSON(cimdDocument(cimdTestClientID, map[string]any{"token_endpoint_auth_method": "client_secret_basic"}), nil),
		"only private_key":   serveJSON(cimdDocument(cimdTestClientID, map[string]any{"token_endpoint_auth_method": nil, "token_endpoint_auth_methods_supported": []string{"private_key_jwt"}}), nil),
		"jwks and jwks_uri":  serveJSON(cimdDocument(cimdTestClientID, map[string]any{"jwks": map[string]any{}, "jwks_uri": "https://app.example/jwks"}), nil),
		"no code grant":      serveJSON(cimdDocument(cimdTestClientID, map[string]any{"grant_types": []string{"client_credentials"}}), nil),
		"no code response":   serveJSON(cimdDocument(cimdTestClientID, map[string]any{"response_types": []string{"token"}}), nil),
		"no client name":     serveJSON(cimdDocument(cimdTestClientID, map[string]any{"client_name": nil}), nil),
		"no redirects":       serveJSON(cimdDocument(cimdTestClientID, map[string]any{"redirect_uris": []string{}}), nil),
		"case-folded key":    serveJSON(strings.Replace(cimdDocument(cimdTestClientID, nil), `"client_id"`, `"Client_ID"`, 1), nil),
		"not json":           serveJSON("<html>hello</html>", nil),
		"trailing data":      serveJSON(cimdDocument(cimdTestClientID, nil)+"{}", nil),
		"oversize":           serveJSON(big, nil),
		"not found":          func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) },
		"redirect not follow": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://app.example/moved.json", http.StatusFound)
		},
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			h := newCIMDHarness(t)
			h.docs.set(cimdTestClientID, handler)
			h.docs.set("https://app.example/moved.json", serveJSON(cimdDocument(cimdTestClientID, nil), nil))
			rec := h.authorizeGET(cimdAuthorizeValues(cimdTestClientID, cimdTestRedirect))
			if rec.Code != http.StatusBadRequest || oauthErrorCode(t, rec) != "invalid_client" || rec.Header().Get("Location") != "" {
				t.Fatalf("authorize = %d %s location %q", rec.Code, rec.Body, rec.Header().Get("Location"))
			}
			if hits := h.docs.hitCount("https://app.example/moved.json"); hits != 0 {
				t.Fatalf("redirect target fetched %d times", hits)
			}
			// Invalid documents are never cached: the next request fetches again.
			h.authorizeGET(cimdAuthorizeValues(cimdTestClientID, cimdTestRedirect))
			if hits := h.docs.hitCount(cimdTestClientID); hits != 2 {
				t.Fatalf("invalid document fetched %d times over two requests, want 2", hits)
			}
		})
	}
}

func TestCIMDAcceptsNoneAmongSeveralMethods(t *testing.T) {
	h := newCIMDHarness(t)
	h.docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, map[string]any{
		"token_endpoint_auth_method":            nil,
		"token_endpoint_auth_methods_supported": []string{"private_key_jwt", "none"},
		"jwks_uri":                              "https://app.example/jwks",
	}), nil))
	if rec := h.authorizeGET(cimdAuthorizeValues(cimdTestClientID, cimdTestRedirect)); rec.Code != http.StatusOK {
		t.Fatalf("authorize = %d %s", rec.Code, rec.Body)
	}
}

func TestCIMDRejectsMalformedClientIdentifierURLsWithoutFetching(t *testing.T) {
	h := newCIMDHarness(t)
	for _, clientID := range []string{
		"https://app.example",
		"https://app.example/",
		"https://app.example/a/../client.json",
		"https://app.example/./client.json",
		"https://app.example/%2e%2e/client.json",
		"https://user@app.example/client.json",
		"https://app.example/client.json#frag",
		"https://app.example/client|json",
		"https://engine.example/oauth/client.json",
		"https://xn--pple-43d.example/client.json\u0430",
	} {
		h.docs.set(clientID, serveJSON(cimdDocument(clientID, nil), nil))
		rec := h.authorizeGET(cimdAuthorizeValues(clientID, cimdTestRedirect))
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
			t.Fatalf("client_id %q = %d %s", clientID, rec.Code, rec.Body)
		}
		if hits := h.docs.hitCount(clientID); hits != 0 {
			t.Fatalf("client_id %q was fetched", clientID)
		}
	}
}

// TestCIMDFetchRefusesSpecialUseAddresses runs the production resolver. A real
// TLS server on loopback must never receive the request, whether the
// client_id names the address literally or through a hostname.
func TestCIMDFetchRefusesSpecialUseAddresses(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("{}"))
	}))
	defer target.Close()
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())

	server := New("https://engine.example", "pw", "secret")
	server.SetEpochLookup(func(path string) (string, bool) { return "root", path == "/mcp" })
	for _, clientID := range []string{
		"https://127.0.0.1:" + port + "/client.json",
		"https://localhost:" + port + "/client.json",
		"https://[::1]:" + port + "/client.json",
		"https://10.0.0.1/client.json",
		"https://169.254.169.254/latest/meta-data",
		"https://100.100.100.200/client.json",
		"https://[::ffff:127.0.0.1]:" + port + "/client.json",
	} {
		_, err := server.resolveCIMDClient(context.Background(), clientID)
		if err == nil || isCIMDTransient(err) || !strings.Contains(err.Error(), "will not fetch") {
			t.Fatalf("resolve %q = %v, want the special-use address refusal", clientID, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("loopback server received %d requests", n)
	}
	// The same refusal surfaces as invalid_client at /authorize.
	rec := httptest.NewRecorder()
	server.handleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/authorize?"+cimdAuthorizeValues("https://127.0.0.1:"+port+"/client.json", cimdTestRedirect).Encode(), nil))
	if rec.Code != http.StatusBadRequest || oauthErrorCode(t, rec) != "invalid_client" {
		t.Fatalf("authorize with a loopback client_id = %d %s", rec.Code, rec.Body)
	}
	// The production client never follows redirects.
	if server.cimd.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("production resolver follows redirects")
	}
}

func TestCIMDTimeoutIsTransientAtAuthorizeAndToken(t *testing.T) {
	h := newCIMDHarness(t)
	values := cimdAuthorizeValues(cimdTestClientID, cimdTestRedirect)
	code := h.approve(t, values) // fetched and cached while the host was up

	h.server.cimd.timeout = 50 * time.Millisecond
	h.docs.set(cimdTestClientID, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	h.clearCIMDCache() // nothing stale to fall back on

	rec := h.authorizeGET(values)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Location") != "" {
		t.Fatalf("authorize during a metadata outage = %d %s", rec.Code, rec.Body)
	}
	tokens := h.exchange(code, cimdTestClientID, cimdTestRedirect)
	if tokens.Code != http.StatusServiceUnavailable {
		t.Fatalf("token during a metadata outage = %d %s", tokens.Code, tokens.Body)
	}
}

func TestCIMDCacheHonoursHeadersWithinBounds(t *testing.T) {
	h := newCIMDHarness(t)
	values := cimdAuthorizeValues(cimdTestClientID, cimdTestRedirect)
	fetch := func() int {
		t.Helper()
		if rec := h.authorizeGET(values); rec.Code != http.StatusOK {
			t.Fatalf("authorize = %d %s", rec.Code, rec.Body)
		}
		return h.docs.hitCount(cimdTestClientID)
	}

	h.docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, nil), map[string]string{"Cache-Control": "public, max-age=60"}))
	if fetch() != 1 || fetch() != 1 {
		t.Fatal("max-age=60 document was not reused")
	}
	h.now = h.now.Add(61 * time.Second)
	if fetch() != 2 {
		t.Fatal("expired document was not fetched again")
	}

	h.docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, nil), map[string]string{"Cache-Control": "no-store"}))
	h.now = h.now.Add(61 * time.Second)
	if fetch() != 3 || fetch() != 4 {
		t.Fatal("no-store document was cached")
	}

	h.docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, nil), map[string]string{"Cache-Control": "max-age=31536000"}))
	fetch()
	h.now = h.now.Add(cimdMaxTTL - time.Minute)
	if fetch() != 5 {
		t.Fatal("document re-fetched before the maximum cache duration")
	}
	h.now = h.now.Add(2 * time.Minute)
	if fetch() != 6 {
		t.Fatal("a year-long max-age outlived the maximum cache duration")
	}

	h.docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, nil), nil))
	h.now = h.now.Add(cimdMaxTTL + time.Minute)
	fetch()
	h.now = h.now.Add(cimdDefaultTTL - time.Second)
	if fetch() != 7 {
		t.Fatal("a document without cache headers did not get the default freshness")
	}

	// A transient failure keeps serving the last valid document (Section 6.1)…
	h.now = h.now.Add(time.Hour)
	h.docs.set(cimdTestClientID, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", http.StatusBadGateway) })
	if fetch() != 8 {
		t.Fatal("stale document served without trying to re-fetch")
	}
	// While the stale copy is served, re-fetches are spaced out.
	if fetch() != 8 {
		t.Fatal("a stale copy was re-fetched on the very next request")
	}
	// A host that stops serving the document (403, 404) is also not a
	// verdict on the client: the stale copy stays.
	h.now = h.now.Add(cimdStaleRetry + time.Second)
	h.docs.set(cimdTestClientID, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "forbidden", http.StatusForbidden) })
	if fetch() != 9 {
		t.Fatal("a 403 re-fetch did not keep serving the stale copy")
	}
	// …but a retrieved document that fails validation drops it at once.
	h.now = h.now.Add(cimdStaleRetry + time.Second)
	h.docs.set(cimdTestClientID, serveJSON(cimdDocument("https://app.example/other.json", nil), nil))
	if rec := h.authorizeGET(values); rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched re-fetch = %d, want the cached document dropped", rec.Code)
	}
	h.docs.set(cimdTestClientID, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", http.StatusBadGateway) })
	if rec := h.authorizeGET(values); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("outage after a rejected document = %d, want 503 with nothing stale", rec.Code)
	}
}

func TestCIMDConcurrentRequestsShareOneFetch(t *testing.T) {
	h := newCIMDHarness(t)
	release := make(chan struct{})
	h.docs.set(cimdTestClientID, func(w http.ResponseWriter, r *http.Request) {
		<-release
		serveJSON(cimdDocument(cimdTestClientID, nil), nil)(w, r)
	})
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.server.resolveCIMDClient(context.Background(), cimdTestClientID); err != nil {
				errs <- err
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if hits := h.docs.hitCount(cimdTestClientID); hits != 1 {
		t.Fatalf("10 concurrent resolutions made %d fetches", hits)
	}
}

func TestCIMDCacheIsBounded(t *testing.T) {
	h := newCIMDHarness(t)
	for i := range cimdMaxEntries + 20 {
		id := fmt.Sprintf("https://app%d.example/client.json", i)
		h.docs.set(id, serveJSON(cimdDocument(id, nil), nil))
		if _, err := h.server.resolveCIMDClient(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	h.server.cimd.mu.Lock()
	n := len(h.server.cimd.entries)
	h.server.cimd.mu.Unlock()
	if n > cimdMaxEntries {
		t.Fatalf("cache holds %d entries, cap is %d", n, cimdMaxEntries)
	}
}

func TestCIMDTokenEndpointRules(t *testing.T) {
	h := newCIMDHarness(t)
	values := cimdAuthorizeValues(cimdTestClientID, cimdTestRedirect)

	// Client authentication is an error for a "none" client.
	code := h.approve(t, values)
	withSecret := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {cimdTestClientID},
		"client_secret": {"guess"}, "redirect_uri": {cimdTestRedirect}, "code_verifier": {cimdTestVerifier},
		"resource": {"https://engine.example/mcp"},
	}
	if rec := tokenExchange(h.server, withSecret); rec.Code != http.StatusUnauthorized || oauthErrorCode(t, rec) != "invalid_client" {
		t.Fatalf("token with client_secret = %d %s", rec.Code, rec.Body)
	}

	// A code issued to one CIMD client cannot be redeemed under another.
	other := "https://other.example/client.json"
	h.docs.set(other, serveJSON(cimdDocument(other, nil), nil))
	code = h.approve(t, values)
	if rec := h.exchange(code, other, cimdTestRedirect); rec.Code != http.StatusBadRequest || oauthErrorCode(t, rec) != "invalid_grant" {
		t.Fatalf("code under another client_id = %d %s", rec.Code, rec.Body)
	}

	code = h.approve(t, values)
	tokens := h.exchange(code, cimdTestClientID, cimdTestRedirect)
	refresh, _ := decodeJSONObject(t, tokens)["refresh_token"].(string)
	refreshValues := url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {cimdTestClientID},
		"resource": {"https://engine.example/mcp"},
	}

	// A metadata outage with a stale copy does not break refresh…
	h.now = h.now.Add(cimdDefaultTTL + time.Minute)
	h.docs.set(cimdTestClientID, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", http.StatusServiceUnavailable) })
	if rec := tokenExchange(h.server, refreshValues); rec.Code != http.StatusOK {
		t.Fatalf("refresh during an outage with a stale document = %d %s", rec.Code, rec.Body)
	}
	// …nor does a host that answers 404 for a while…
	h.now = h.now.Add(cimdStaleRetry + time.Second)
	h.docs.set(cimdTestClientID, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	if rec := tokenExchange(h.server, refreshValues); rec.Code != http.StatusOK {
		t.Fatalf("refresh while the host answers 404, with a stale document = %d %s", rec.Code, rec.Body)
	}
	// …a withdrawn refresh grant stops it…
	h.now = h.now.Add(cimdStaleRetry + time.Second)
	h.docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, map[string]any{"grant_types": []string{"authorization_code"}}), map[string]string{"Cache-Control": "no-store"}))
	if rec := tokenExchange(h.server, refreshValues); rec.Code != http.StatusBadRequest || oauthErrorCode(t, rec) != "unauthorized_client" {
		t.Fatalf("refresh after the grant was withdrawn = %d %s", rec.Code, rec.Body)
	}
	// …and so does a document that no longer names this client.
	h.docs.set(cimdTestClientID, serveJSON(cimdDocument("https://app.example/other.json", nil), nil))
	if rec := tokenExchange(h.server, refreshValues); rec.Code != http.StatusUnauthorized || oauthErrorCode(t, rec) != "invalid_client" {
		t.Fatalf("refresh after a client_id mismatch = %d %s", rec.Code, rec.Body)
	}
}

func TestDCRClientsAreUnchangedByCIMD(t *testing.T) {
	h := newCIMDHarness(t)
	rec := registerClient(t, h.server, []string{"https://dcr.example/callback"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register = %d %s", rec.Code, rec.Body)
	}
	var registered struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &registered)
	if IsClientIDMetadataDocumentURL(registered.ClientID) {
		t.Fatalf("DCR minted a CIMD-shaped client_id %q", registered.ClientID)
	}
	values := cimdAuthorizeValues(registered.ClientID, "https://dcr.example/callback")
	page := h.authorizeGET(values)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "<b>"+registered.ClientID+"</b>") {
		t.Fatalf("DCR consent page = %d %s", page.Code, page.Body)
	}
	tokens := h.exchange(h.approve(t, values), registered.ClientID, "https://dcr.example/callback")
	if tokens.Code != http.StatusOK {
		t.Fatalf("DCR code exchange = %d %s", tokens.Code, tokens.Body)
	}
	if _, ok := decodeJSONObject(t, tokens)["refresh_token"]; !ok {
		t.Fatal("DCR client lost its refresh token")
	}
	h.docs.mu.Lock()
	fetches := len(h.docs.hits)
	h.docs.mu.Unlock()
	if fetches != 0 {
		t.Fatalf("a DCR flow made %d metadata fetches", fetches)
	}
}

// TestCIMDHostedConsentWithFirstWinsBinding drives a client-bound endpoint
// through hosted consent with the Engine's first-wins binding rule: the same
// CIMD URL re-authorizes freely (a reinstall keeps its identity), a different
// client is refused as "bound to another app", and the signed replace claim
// moves the binding.
func TestCIMDHostedConsentWithFirstWinsBinding(t *testing.T) {
	h := newHostedConsentHarness(t)
	docs := &fakeDocs{handlers: map[string]http.HandlerFunc{}, hits: map[string]int{}}
	h.server.cimd.client = &http.Client{Transport: docs}
	docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, nil), nil))
	const resource = "https://engine.example/mcp/clients/personal-work"
	h.epochs["/mcp/clients/personal-work"] = "client-epoch-1"
	dcrRedirect := h.redirect
	h.redirect = cimdTestRedirect

	var mu sync.Mutex
	bound := ""
	bind := func(replace bool) func(context.Context, string, string, string, string) error {
		return func(_ context.Context, _, _, clientID, _ string) error {
			mu.Lock()
			defer mu.Unlock()
			if bound != "" && bound != clientID && !replace {
				return fmt.Errorf("bound elsewhere: %w", ErrClientBoundToOtherApp)
			}
			bound = clientID
			return nil
		}
	}
	h.server.SetHostedConsentAuthorizer(bind(false))
	h.server.SetHostedConsentReplacer(bind(true))

	complete := func(clientID, jti string, replace bool) *httptest.ResponseRecorder {
		t.Helper()
		h.clientID = clientID
		requestToken := h.authorize(t, resource)
		claims := h.claims(requestToken, jti)
		claims.Subject, claims.Role, claims.Replace = "usr_personal_owner", "operator", replace
		return completeHostedConsent(h.mux, requestToken, approvalAssertion(t, h.privateKey, claims), nil)
	}

	if rec := complete(cimdTestClientID, "approval_jti_cimd_first", false); rec.Code != http.StatusFound {
		t.Fatalf("first CIMD approval = %d %s", rec.Code, rec.Body)
	}
	if rec := complete(cimdTestClientID, "approval_jti_cimd_again", false); rec.Code != http.StatusFound {
		t.Fatalf("same CIMD client re-authorizing = %d %s", rec.Code, rec.Body)
	}
	h.redirect = dcrRedirect // the harness's DCR client
	if rec := complete("mcp_test_client", "approval_jti_dcr_other", false); rec.Code != http.StatusForbidden ||
		rec.Header().Get(ConsentReasonHeader) != ConsentReasonClientBound {
		t.Fatalf("other client without replace = %d %s", rec.Code, rec.Body)
	}
	if rec := complete("mcp_test_client", "approval_jti_dcr_replace", true); rec.Code != http.StatusFound || bound != "mcp_test_client" {
		t.Fatalf("replace = %d %s bound=%q", rec.Code, rec.Body, bound)
	}

	// A document withdrawn between consent and completion stops the approval.
	h.redirect = cimdTestRedirect
	h.clientID = cimdTestClientID
	requestToken := h.authorize(t, resource)
	docs.set(cimdTestClientID, serveJSON(cimdDocument(cimdTestClientID, map[string]any{"redirect_uris": []string{"https://app.example/elsewhere"}}), nil))
	clearCIMDCache(h.server)
	claims := h.claims(requestToken, "approval_jti_cimd_withdrawn")
	claims.Subject, claims.Role = "usr_personal_owner", "operator"
	if rec := completeHostedConsent(h.mux, requestToken, approvalAssertion(t, h.privateKey, claims), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("completion after the redirect was delisted = %d %s", rec.Code, rec.Body)
	}
}

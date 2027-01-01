package oauthas

// OAuth Client ID Metadata Documents (CIMD).
//
// MCP 2026-07-28 makes CIMD the preferred way for a client with no prior
// relationship to identify itself: the client_id is an https URL, and the
// authorization server fetches the JSON document at that URL to learn the
// client's name and redirect URIs. Dynamic client registration (DCR, the
// stateless "mcp_v1." IDs in oauthas.go) stays supported for existing clients.
//
// This file implements draft-ietf-oauth-client-id-metadata-document-03, which
// is a superset of the -00 revision that MCP 2026-07-28 cites:
//
//   - Section 3: the URL shape (https, a path other than /, no userinfo,
//     fragment or dot segments).
//   - Sections 4, 4.1, 5 and 6: the document must name its own URL as
//     client_id, carry no shared secret, support token endpoint auth "none"
//     and the code grant.
//   - Section 4.2: exact redirect match, with a free port for loopback.
//   - Sections 6, 6.1 and 6.2: no redirects; transient and terminal failures
//     are kept apart, and only valid documents are cached, within bounds.
//   - Sections 10.1, 10.6, 10.7 and 10.11: the Engine's own host is refused,
//     the client's hostname is displayed, special-use addresses are never
//     fetched, and reads stop at 5 KB.
//
// The cache is process-local. A replica that has not seen a document fetches
// it; nothing about a CIMD client is persisted, because the URL is the whole
// registration.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"narthex/backend/internal/upstreamoauth"
)

const (
	// cimdMaxDocumentBytes is the draft's recommended read limit (Section
	// 10.11). Reaching it is an error, not a truncation.
	cimdMaxDocumentBytes = 5 * 1024
	// cimdFetchTimeout bounds one fetch end to end: connect, TLS, headers
	// and body. A browser is waiting on /authorize while it runs.
	cimdFetchTimeout = 5 * time.Second
	// cimdDefaultTTL is the freshness used when the response states none
	// (Section 6.2's minimum effective cache duration).
	cimdDefaultTTL = 5 * time.Minute
	// cimdMaxTTL caps whatever the response asks for, so a changed or
	// withdrawn document is noticed within a day (Section 6.2).
	cimdMaxTTL = 24 * time.Hour
	// cimdStaleWindow is how long after a fetch a valid document may still be
	// served when a re-fetch does not retrieve a document (Section 6.1). Only
	// a retrieved document that fails validation discards the entry at once.
	cimdStaleWindow = 24 * time.Hour
	// cimdStaleRetry spaces re-fetches while a stale copy is being served, so
	// a hung metadata host does not add a fetch to every request.
	cimdStaleRetry = time.Minute
	// cimdMaxEntries bounds the cache: /authorize is unauthenticated, so the
	// set of URLs is attacker-chosen.
	cimdMaxEntries = 512
	// cimdMaxConcurrentFetches bounds outbound fetches across all URLs.
	cimdMaxConcurrentFetches = 8
	// cimdMaxRedirectURIs and cimdMaxClientNameRunes bound what one document
	// can make the Engine keep and display.
	cimdMaxRedirectURIs    = 32
	cimdMaxClientNameRunes = 80
)

// IsClientIDMetadataDocumentURL reports whether clientID is a CIMD Client
// Identifier URL rather than an Engine-issued DCR ID. The Engine never issues
// a client_id that starts with https:// (draft Section 9.1), so the prefix is a
// reliable discriminator here. It says nothing about whether the URL is valid.
func IsClientIDMetadataDocumentURL(clientID string) bool {
	return strings.HasPrefix(clientID, "https://")
}

// cimdError is a CIMD resolution failure. With nothing cached, a transient
// failure (network, timeout, 5xx) answers 503 and any other failure answers
// invalid_client (Section 6.1).
//
// Only a rejected failure discards a cached document: one that was retrieved
// and failed validation (Section 6.1's terminal failure), or a URL that now
// resolves to an address the Engine will not fetch. A failure to retrieve the
// document at all, such as a 404 or 403 from a misconfigured host, keeps
// serving the last valid copy. A metadata-host outage must not fail refreshes
// and make clients drop their grants.
type cimdError struct {
	transient bool
	rejected  bool
	reason    string
}

func (e *cimdError) Error() string { return "client metadata document: " + e.reason }

func cimdTerminal(format string, args ...any) error {
	return &cimdError{reason: fmt.Sprintf(format, args...)}
}

func cimdTransient(format string, args ...any) error {
	return &cimdError{transient: true, reason: fmt.Sprintf(format, args...)}
}

func cimdRejected(err error) error {
	var cerr *cimdError
	if errors.As(err, &cerr) {
		return &cimdError{rejected: true, reason: cerr.reason}
	}
	return &cimdError{rejected: true, reason: err.Error()}
}

func isCIMDRejected(err error) bool {
	var cerr *cimdError
	return errors.As(err, &cerr) && cerr.rejected
}

func isCIMDTransient(err error) bool {
	var cerr *cimdError
	return errors.As(err, &cerr) && cerr.transient
}

// errCIMDRedirectNotRegistered is a valid document that does not list the
// requested redirect URI. It is the CIMD form of "unknown redirect_uri".
var errCIMDRedirectNotRegistered = errors.New("redirect_uri is not listed in the client metadata document")

// cimdClient is the validated subset of a Client ID Metadata Document.
type cimdClient struct {
	clientID string
	// name is the document's client_name, cleaned for display. It is a claim
	// made by the client, so the consent page shows it under host.
	name string
	// host is the Client Identifier URL's host (with any port), lowercased.
	// It is what the consent page relies on (Section 10.6).
	host         string
	redirectURIs []string
	// refresh reports whether grant_types includes refresh_token. RFC 7591
	// defaults an absent grant_types to authorization_code only, and MCP
	// leaves refresh-token issuance to the AS, so no refresh token is issued
	// unless the client asks for one.
	refresh bool
}

// allowsRedirect applies Section 4.2: an exact string match against a listed
// redirect URI, except that a loopback http redirect may use any port.
func (c *cimdClient) allowsRedirect(redirectURI string) bool {
	if _, ok := validClientRedirectURI(redirectURI); !ok {
		return false
	}
	for _, listed := range c.redirectURIs {
		if listed == redirectURI || loopbackRedirectMatches(listed, redirectURI) {
			return true
		}
	}
	return false
}

// loopbackRedirectMatches compares two http loopback redirect URIs ignoring
// only their ports (RFC 8252 Section 7.3, RFC 9700 Section 4.1.3). Scheme,
// host spelling, path and query must still match exactly.
func loopbackRedirectMatches(listed, requested string) bool {
	l, err := url.Parse(listed)
	if err != nil {
		return false
	}
	r, err := url.Parse(requested)
	if err != nil {
		return false
	}
	if l.Scheme != "http" || r.Scheme != "http" || !isLoopbackHost(r.Hostname()) {
		return false
	}
	return l.Hostname() == r.Hostname() && l.User == nil && r.User == nil &&
		l.EscapedPath() == r.EscapedPath() && l.RawQuery == r.RawQuery &&
		l.ForceQuery == r.ForceQuery && l.Fragment == "" && r.Fragment == ""
}

// validCIMDClientID applies Section 3 plus the Engine's own constraints: the
// ID must fit the access-token format (no '|', no whitespace or control
// characters, within maxClientIDLength), use an ASCII host so the displayed
// hostname cannot be a homograph, and not name this Engine's own host
// (Section 10.1).
func validCIMDClientID(raw, issuer string) (*url.URL, error) {
	if !IsClientIDMetadataDocumentURL(raw) {
		return nil, cimdTerminal("client_id is not an https URL")
	}
	if len(raw) > maxClientIDLength || strings.ContainsAny(raw, "|#\\") ||
		strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII }) >= 0 {
		return nil, cimdTerminal("client_id contains characters or a length this server does not accept")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Host == "" || u.Hostname() == "" || u.Fragment != "" {
		return nil, cimdTerminal("client_id is not a valid Client Identifier URL")
	}
	if u.Path == "" || u.Path == "/" {
		return nil, cimdTerminal("client_id must have a path other than /")
	}
	for _, segment := range strings.Split(u.EscapedPath(), "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == "." || decoded == ".." {
			return nil, cimdTerminal("client_id must not contain dot path segments")
		}
	}
	if issuerURL, err := url.Parse(issuer); err == nil && strings.EqualFold(issuerURL.Hostname(), u.Hostname()) {
		return nil, cimdTerminal("client_id must not be hosted on this authorization server")
	}
	return u, nil
}

// parseCIMDDocument validates a fetched document against clientID. Keys are
// read exactly: encoding/json's case-insensitive struct matching would let
// "Client_ID" stand in for client_id.
func parseCIMDDocument(clientID, host string, body []byte) (*cimdClient, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	var fields map[string]json.RawMessage
	if err := decoder.Decode(&fields); err != nil || fields == nil {
		return nil, cimdTerminal("document is not a JSON object")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, cimdTerminal("document has trailing data")
	}
	str := func(key string) (string, bool, error) {
		raw, ok := fields[key]
		if !ok {
			return "", false, nil
		}
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", true, cimdTerminal("%s must be a string", key)
		}
		return v, true, nil
	}
	strs := func(key string) ([]string, bool, error) {
		raw, ok := fields[key]
		if !ok {
			return nil, false, nil
		}
		var v []string
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, true, cimdTerminal("%s must be an array of strings", key)
		}
		return v, true, nil
	}

	// Section 4: client_id must equal the URL, by simple string comparison.
	id, _, err := str("client_id")
	if err != nil {
		return nil, err
	}
	if id != clientID {
		return nil, cimdTerminal("client_id in the document does not match the URL it was fetched from")
	}
	// Section 4.1: no shared secrets and not both key forms.
	if _, ok := fields["client_secret"]; ok {
		return nil, cimdTerminal("document must not contain client_secret")
	}
	if _, ok := fields["client_secret_expires_at"]; ok {
		return nil, cimdTerminal("document must not contain client_secret_expires_at")
	}
	_, hasJWKS := fields["jwks"]
	_, hasJWKSURI := fields["jwks_uri"]
	if hasJWKS && hasJWKSURI {
		return nil, cimdTerminal("document must not contain both jwks and jwks_uri")
	}

	// Section 5: this server supports only "none". Shared-secret methods make
	// the document invalid; otherwise "none" must be among those declared,
	// and an absent declaration means "none".
	method, hasMethod, err := str("token_endpoint_auth_method")
	if err != nil {
		return nil, err
	}
	methods, hasMethods, err := strs("token_endpoint_auth_methods_supported")
	if err != nil {
		return nil, err
	}
	for _, m := range append(append([]string{}, methods...), method) {
		switch m {
		case "client_secret_basic", "client_secret_post", "client_secret_jwt":
			return nil, cimdTerminal("document declares a shared-secret client authentication method")
		}
	}
	switch {
	case hasMethods:
		if hasMethod && !containsString(methods, method) {
			return nil, cimdTerminal("token_endpoint_auth_method is not listed in token_endpoint_auth_methods_supported")
		}
		if !containsString(methods, "none") {
			return nil, cimdTerminal("client does not support token endpoint authentication method none")
		}
	case hasMethod && method != "none":
		return nil, cimdTerminal("client does not support token endpoint authentication method none")
	}

	// Section 6: intersect grant_types and response_types with what this
	// server supports. Absent values take their RFC 7591 defaults.
	grantTypes, hasGrantTypes, err := strs("grant_types")
	if err != nil {
		return nil, err
	}
	if !hasGrantTypes {
		grantTypes = []string{"authorization_code"}
	}
	if !containsString(grantTypes, "authorization_code") {
		return nil, cimdTerminal("grant_types does not include authorization_code")
	}
	responseTypes, hasResponseTypes, err := strs("response_types")
	if err != nil {
		return nil, err
	}
	if hasResponseTypes && !containsString(responseTypes, "code") {
		return nil, cimdTerminal("response_types does not include code")
	}

	// MCP 2026-07-28 requires client_name and redirect_uris.
	name, _, err := str("client_name")
	if err != nil {
		return nil, err
	}
	name = cleanCIMDClientName(name)
	if name == "" {
		return nil, cimdTerminal("document must contain client_name")
	}
	redirects, _, err := strs("redirect_uris")
	if err != nil {
		return nil, err
	}
	if len(redirects) == 0 || len(redirects) > cimdMaxRedirectURIs {
		return nil, cimdTerminal("document must list between 1 and %d redirect_uris", cimdMaxRedirectURIs)
	}
	return &cimdClient{
		clientID:     clientID,
		name:         name,
		host:         host,
		redirectURIs: append([]string(nil), redirects...),
		refresh:      containsString(grantTypes, "refresh_token"),
	}, nil
}

func cleanCIMDClientName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, name)
	name = strings.Join(strings.Fields(name), " ")
	if utf8.RuneCountInString(name) > cimdMaxClientNameRunes {
		name = string([]rune(name)[:cimdMaxClientNameRunes]) + "…"
	}
	return name
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// cimdCacheTTL derives freshness from Cache-Control (Section 6.2). Expires is
// deliberately ignored, as the draft permits. no-store, no-cache and
// max-age=0 mean "do not reuse"; a response without directives gets the
// default; everything is capped at cimdMaxTTL.
func cimdCacheTTL(header http.Header) time.Duration {
	ttl := cimdDefaultTTL
	for _, value := range header.Values("Cache-Control") {
		for _, directive := range strings.Split(value, ",") {
			name, arg, _ := strings.Cut(strings.TrimSpace(directive), "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "no-cache":
				return 0
			case "max-age":
				seconds, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(arg), `"`), 10, 64)
				if err != nil || seconds <= 0 {
					return 0
				}
				if seconds > int64(cimdMaxTTL/time.Second) {
					ttl = cimdMaxTTL
				} else {
					ttl = time.Duration(seconds) * time.Second
				}
			}
		}
	}
	if age, err := strconv.ParseInt(strings.TrimSpace(header.Get("Age")), 10, 64); err == nil && age > 0 {
		ttl -= time.Duration(age) * time.Second
	}
	if ttl < 0 {
		return 0
	}
	if ttl > cimdMaxTTL {
		return cimdMaxTTL
	}
	return ttl
}

type cimdEntry struct {
	client *cimdClient
	fresh  time.Time // reusable without a fetch until then
	stale  time.Time // usable after a transient re-fetch failure until then
}

type cimdCall struct {
	done   chan struct{}
	client *cimdClient
	err    error
}

// cimdResolver fetches, validates and caches Client ID Metadata Documents.
type cimdResolver struct {
	client  *http.Client
	timeout time.Duration
	now     func() time.Time
	slots   chan struct{}

	mu       sync.Mutex
	entries  map[string]cimdEntry
	inflight map[string]*cimdCall
}

// newCIMDResolver uses the Engine's SSRF-hardened transport: every resolved
// address is checked and the validated IP is dialed, environment proxies are
// off, and redirects are returned rather than followed (Section 6). There is
// no loopback exception (Section 10.7 allows one only outside production, and
// the Engine's upstream OAuth path has none either); tests inject a client.
func newCIMDResolver(now func() time.Time) *cimdResolver {
	return &cimdResolver{
		client: &http.Client{
			Transport: upstreamoauth.NewHardenedTransport(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		timeout:  cimdFetchTimeout,
		now:      now,
		slots:    make(chan struct{}, cimdMaxConcurrentFetches),
		entries:  map[string]cimdEntry{},
		inflight: map[string]*cimdCall{},
	}
}

// resolve returns the validated client for clientID. Concurrent callers for
// one URL share a single fetch, and the fetch is not cancelled when the first
// caller goes away, so the others still get its result.
func (c *cimdResolver) resolve(ctx context.Context, clientID, host string) (*cimdClient, error) {
	c.mu.Lock()
	if entry, ok := c.entries[clientID]; ok && c.now().Before(entry.fresh) {
		c.mu.Unlock()
		return entry.client, nil
	}
	call, joined := c.inflight[clientID]
	if !joined {
		call = &cimdCall{done: make(chan struct{})}
		c.inflight[clientID] = call
	}
	c.mu.Unlock()

	if !joined {
		go c.run(context.WithoutCancel(ctx), clientID, host, call)
	}
	select {
	case <-call.done:
		return call.client, call.err
	case <-ctx.Done():
		return nil, cimdTransient("request ended while fetching the document")
	}
}

func (c *cimdResolver) run(ctx context.Context, clientID, host string, call *cimdCall) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	client, ttl, err := c.fetch(ctx, clientID, host)

	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.inflight, clientID)
	now := c.now()
	switch {
	case err == nil && ttl > 0:
		c.storeLocked(clientID, cimdEntry{client: client, fresh: now.Add(ttl), stale: now.Add(cimdStaleWindow)})
		log.Printf("oauthas: client metadata document accepted for %q (cached %s)", clientID, ttl)
	case err == nil:
		// The response forbids reuse; drop any older copy too.
		delete(c.entries, clientID)
		log.Printf("oauthas: client metadata document accepted for %q (not cached)", clientID)
	case isCIMDRejected(err):
		// Never cache an invalid document, and stop serving an older one.
		delete(c.entries, clientID)
		log.Printf("oauthas: client metadata document rejected for %q: %v", clientID, err)
	default:
		// Section 6.1: a failure to retrieve keeps previously valid metadata.
		if entry, ok := c.entries[clientID]; ok && now.Before(entry.stale) {
			client, err = entry.client, nil
			entry.fresh = now.Add(cimdStaleRetry)
			if entry.fresh.After(entry.stale) {
				entry.fresh = entry.stale
			}
			c.entries[clientID] = entry
		}
	}
	call.client, call.err = client, err
	close(call.done)
}

func (c *cimdResolver) storeLocked(clientID string, entry cimdEntry) {
	if _, exists := c.entries[clientID]; !exists && len(c.entries) >= cimdMaxEntries {
		now := c.now()
		oldestID, oldest := "", time.Time{}
		for id, e := range c.entries {
			if !now.Before(e.stale) {
				delete(c.entries, id)
				continue
			}
			if oldestID == "" || e.stale.Before(oldest) {
				oldestID, oldest = id, e.stale
			}
		}
		if len(c.entries) >= cimdMaxEntries && oldestID != "" {
			delete(c.entries, oldestID)
		}
	}
	c.entries[clientID] = entry
}

func (c *cimdResolver) fetch(ctx context.Context, clientID, host string) (*cimdClient, time.Duration, error) {
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return nil, 0, cimdTransient("too many client metadata fetches in progress")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, 0, cimdTerminal("client_id cannot be fetched")
	}
	request.Header.Set("Accept", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		if errors.Is(err, upstreamoauth.ErrUnsafeOutboundAddress) {
			return nil, 0, cimdRejected(cimdTerminal("client_id resolves to an address this server will not fetch"))
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, 0, cimdTerminal("client_id host does not exist")
		}
		return nil, 0, cimdTransient("fetch failed: %v", err)
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusOK:
	case response.StatusCode >= 500, response.StatusCode == http.StatusTooManyRequests,
		response.StatusCode == http.StatusRequestTimeout:
		return nil, 0, cimdTransient("server answered HTTP %d", response.StatusCode)
	case response.StatusCode >= 300 && response.StatusCode < 400:
		return nil, 0, cimdTerminal("server answered with a redirect, which is not followed")
	default:
		return nil, 0, cimdTerminal("server answered HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, cimdMaxDocumentBytes+1))
	if err != nil {
		return nil, 0, cimdTransient("reading the document failed: %v", err)
	}
	if len(body) > cimdMaxDocumentBytes {
		return nil, 0, cimdRejected(cimdTerminal("document is larger than %d bytes", cimdMaxDocumentBytes))
	}
	client, err := parseCIMDDocument(clientID, host, body)
	if err != nil {
		return nil, 0, cimdRejected(err)
	}
	return client, cimdCacheTTL(response.Header), nil
}

// resolveCIMDClient validates a CIMD client_id and returns its document.
func (s *Server) resolveCIMDClient(ctx context.Context, clientID string) (*cimdClient, error) {
	u, err := validCIMDClientID(clientID, s.issuer)
	if err != nil {
		return nil, err
	}
	return s.cimd.resolve(ctx, clientID, strings.ToLower(u.Host))
}

// checkClientRedirect is the redirect gate for /authorize and hosted-consent
// completion. A DCR client keeps its signed, network-free check; a CIMD client
// resolves its document. The returned client is nil for DCR.
func (s *Server) checkClientRedirect(ctx context.Context, clientID, redirectURI string) (*cimdClient, error) {
	if !IsClientIDMetadataDocumentURL(clientID) {
		if _, ok := validClientRedirectURI(redirectURI); !ok || !s.clientAllowsRedirect(clientID, redirectURI) {
			return nil, errUnknownClientRedirect
		}
		return nil, nil
	}
	client, err := s.resolveCIMDClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if !client.allowsRedirect(redirectURI) {
		return nil, errCIMDRedirectNotRegistered
	}
	return client, nil
}

var errUnknownClientRedirect = errors.New("unknown client_id or redirect_uri")

// writeAuthorizeClientError answers a failed redirect gate. It never
// redirects: the redirect URI is not trusted (Section 6.1, RFC 6749
// Section 4.1.2.1).
func writeAuthorizeClientError(w http.ResponseWriter, err error) {
	var cerr *cimdError
	switch {
	case errors.As(err, &cerr) && cerr.transient:
		w.Header().Set("Retry-After", "5")
		oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the client's metadata document could not be fetched; try again shortly")
	case errors.As(err, &cerr):
		oauthErr(w, http.StatusBadRequest, "invalid_client", cerr.Error())
	case errors.Is(err, errCIMDRedirectNotRegistered):
		oauthErr(w, http.StatusBadRequest, "invalid_request", err.Error())
	default:
		oauthErr(w, http.StatusBadRequest, "invalid_request", errUnknownClientRedirect.Error())
	}
}

type cimdContextKey struct{}

// checkCIMDTokenClient applies CIMD rules at /token before a grant is
// redeemed. It returns the request to continue with, or false once it has
// written an error. A DCR client passes through untouched.
func (s *Server) checkCIMDTokenClient(w http.ResponseWriter, r *http.Request, grantType string) (*http.Request, bool) {
	clientID, present, valid := oneOAuthFormValue(r.Form, "client_id")
	if !present || !valid || !IsClientIDMetadataDocumentURL(clientID) {
		return r, true
	}
	// Section 5: the method is "none", so any client authentication is an
	// error rather than something to ignore.
	if r.Header.Get("Authorization") != "" || r.Form.Has("client_secret") ||
		r.Form.Has("client_assertion") || r.Form.Has("client_assertion_type") {
		oauthErr(w, http.StatusUnauthorized, "invalid_client", "this client authenticates with method none")
		return nil, false
	}
	client, err := s.resolveCIMDClient(r.Context(), clientID)
	if err != nil {
		if isCIMDTransient(err) {
			w.Header().Set("Retry-After", "5")
			oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the client's metadata document could not be fetched; try again shortly")
		} else {
			oauthErr(w, http.StatusUnauthorized, "invalid_client", err.Error())
		}
		return nil, false
	}
	if grantType == "refresh_token" && !client.refresh {
		oauthErr(w, http.StatusBadRequest, "unauthorized_client", "the client's metadata document does not list the refresh_token grant")
		return nil, false
	}
	return r.WithContext(context.WithValue(r.Context(), cimdContextKey{}, client)), true
}

// refreshAllowed reports whether a code redemption may also mint a refresh
// token. DCR clients always could; a CIMD client only when its document
// lists the refresh_token grant.
func refreshAllowed(ctx context.Context, clientID string) bool {
	if !IsClientIDMetadataDocumentURL(clientID) {
		return true
	}
	client, _ := ctx.Value(cimdContextKey{}).(*cimdClient)
	return client != nil && client.clientID == clientID && client.refresh
}

// consentPageData is the self-hosted consent page's view. A CIMD client is
// shown by the hostname of its client_id, which the client cannot fake, with
// its self-asserted name beside it (Sections 10.6 and 10.10). A registered
// client has only where it returns to. MCP's security
// considerations also require the redirect hostname to be shown and a warning
// when the app returns to a loopback address.
func consentPageData(client *cimdClient, clientID, redirectURI, resource string, fields map[string]string, errMsg string) map[string]any {
	data := map[string]any{"Client": clientID, "Resource": resource, "Fields": fields, "Err": errMsg}
	if client != nil {
		data["ClientHost"] = client.host
		data["ClientName"] = client.name
	}
	if u, err := url.Parse(redirectURI); err == nil {
		data["RedirectHost"] = strings.ToLower(u.Hostname())
		data["Loopback"] = isLoopbackHost(u.Hostname())
		if isAppScheme(strings.ToLower(u.Scheme)) {
			data["RedirectHost"] = displayHost(redirectURI) + " on this device"
		}
	}
	return data
}

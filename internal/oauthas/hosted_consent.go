package oauthas

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	hostedConsentTTL            = 5 * time.Minute
	hostedAssertionType         = "synaxis-engine-consent+jwt"
	hostedInspectAssertionType  = "synaxis-engine-consent-inspect+jwt"
	hostedRequestPlaintextLimit = 4 << 10
	hostedRequestTokenLimit     = 6 << 10
	hostedAssertionLimit        = 8 << 10
	hostedRequestVersion        = "v3"
	hostedRequestKeyDomain      = "synaxis-hosted-consent-request-key|v3"
	hostedRequestAADDomain      = "synaxis-hosted-consent-request|v3|"
	hostedRequestDerivedKeySize = 32
)

var errHostedRequestTooLarge = errors.New("hosted consent request is too large")

// authorizationRequest is the exact OAuth request the Engine approved for
// consent. In hosted mode the browser receives only an opaque, short-lived
// authenticated-encrypted representation of this request.
type authorizationRequest struct {
	clientID     string
	redirectURI  string
	state        string
	challenge    string
	scope        string
	resourceRaw  string
	resourcePath string
	generation   string
}

func (r authorizationRequest) withinLimits() bool {
	return len(r.clientID) <= maxClientIDLength &&
		len(r.redirectURI) <= 2048 &&
		len(r.state) <= 2048 &&
		len(r.challenge) <= 128 &&
		len(r.scope) <= 1024 &&
		len(r.resourceRaw) <= 2048 &&
		len(r.resourcePath) <= 2048
}

type hostedConsent struct {
	url       *url.URL
	publicKey ed25519.PublicKey
}

type hostedRequestPayload struct {
	ClientID     string `json:"client_id"`
	RedirectURI  string `json:"redirect_uri"`
	State        string `json:"state"`
	Challenge    string `json:"challenge"`
	Scope        string `json:"scope"`
	ResourceRaw  string `json:"resource_raw"`
	ResourcePath string `json:"resource_path"`
	Generation   string `json:"generation"`
	ExpiresAt    int64  `json:"expires_at"`
}

// newHostedRequestAEAD deterministically derives a request-sealing key from
// the stable Engine secret.  The nonce remains fresh for every request; using
// a stable key means a valid five-minute request can complete on a restarted
// or another scaled Engine instance.  Replay prevention is durable state,
// rather than accidental process-local key loss.
func newHostedRequestAEAD(secret []byte) cipher.AEAD {
	kdf := hmac.New(sha256.New, secret)
	_, _ = kdf.Write([]byte(hostedRequestKeyDomain))
	key := kdf.Sum(nil)
	if len(key) != hostedRequestDerivedKeySize {
		panic("oauthas: derive hosted consent key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("oauthas: initialize hosted consent cipher: " + err.Error())
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic("oauthas: initialize hosted consent AEAD: " + err.Error())
	}
	return aead
}

// ConfigureHostedConsent delegates /authorize approval to a generic external
// consent UI. The external service is trusted only to approve a request: the
// Engine retains and revalidates every OAuth parameter before issuing a code.
//
// Call this before Routes or serving requests. consentURL must be HTTPS, except
// that loopback HTTP is accepted for local development.
func (s *Server) ConfigureHostedConsent(consentURL string, publicKey ed25519.PublicKey) error {
	u, err := url.Parse(consentURL)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("hosted consent URL must be an absolute URL without userinfo or fragment")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return errors.New("hosted consent URL must use HTTPS (loopback HTTP is allowed for development)")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("hosted consent Ed25519 public key must be %d bytes", ed25519.PublicKeySize)
	}
	keyCopy := make(ed25519.PublicKey, len(publicKey))
	copy(keyCopy, publicKey)
	urlCopy := *u
	s.hosted = &hostedConsent{url: &urlCopy, publicKey: keyCopy}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validPKCEChallenge(challenge string) bool {
	if len(challenge) < 43 || len(challenge) > 128 {
		return false
	}
	for _, c := range challenge {
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// authorizedResource normalizes an RFC 8707 resource indicator and ensures an
// explicit value names this exact Engine origin. This prevents a consent
// request for one origin from being rebound to an endpoint with the same path
// on another origin.
func (s *Server) authorizedResource(raw string) (string, bool) {
	if raw == "" {
		return "/mcp", true
	}
	resource, err := url.Parse(raw)
	if err != nil || !resource.IsAbs() || resource.Host == "" || resource.User != nil ||
		resource.Fragment != "" || resource.RawQuery != "" {
		return "", false
	}
	issuer, err := url.Parse(s.issuer)
	if err != nil || !issuer.IsAbs() || issuer.Host == "" {
		return "", false
	}
	if !strings.EqualFold(resource.Scheme, issuer.Scheme) || !strings.EqualFold(resource.Host, issuer.Host) {
		return "", false
	}
	path := strings.TrimRight(resource.Path, "/")
	if path == "" {
		return "", false
	}
	return path, true
}

func (s *Server) beginHostedConsent(w http.ResponseWriter, r *http.Request, request authorizationRequest, client *cimdClient) {
	now := s.now()
	expires := now.Add(hostedConsentTTL)

	s.mu.RLock()
	if request.generation == "" || request.generation != s.tokenGeneration {
		s.mu.RUnlock()
		s.redirectErr(w, r, request.redirectURI, request.state, "invalid_request", "authorization request was revoked")
		return
	}
	s.mu.RUnlock()

	token, err := s.hostedRequestToken(request, expires)
	if err != nil {
		if errors.Is(err, errHostedRequestTooLarge) {
			s.redirectErr(w, r, request.redirectURI, request.state, "invalid_request", "authorization request is too large")
			return
		}
		oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "could not create consent request")
		return
	}

	// Sealing does not hold the revocation barrier because entropy collection
	// must never stall RevokeAll. Recheck immediately before delivery; a revoke
	// after this point still makes the embedded generation unusable.
	s.mu.RLock()
	current := request.generation != "" && request.generation == s.tokenGeneration
	s.mu.RUnlock()
	if !current {
		s.redirectErr(w, r, request.redirectURI, request.state, "invalid_request", "authorization request was revoked")
		return
	}

	consentURL := *s.hosted.url
	q := consentURL.Query()
	q.Set("request", token)
	q.Set("engine_issuer", s.issuer)
	q.Set("completion_url", s.issuer+"/authorize/complete")
	// Platform uses this narrow, non-authoritative path hint to choose the
	// membership permission for the consent screen. The Engine retains the
	// encrypted request as authority and verifies the signed role against this
	// exact resource before it creates a code.
	q.Set("resource_path", request.resourcePath)
	// Which app asks. Also only hints: Platform signs what it showed, and the
	// Engine refuses an approval of a page that showed another app.
	shown := consentAppOf(request)
	q.Set("app_returns_to", shown.ReturnsTo)
	if shown.Host != "" {
		q.Set("app_host", shown.Host)
	}
	if client != nil && client.name != "" {
		q.Set("app_name", client.name)
	}
	consentURL.RawQuery = q.Encode()

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, consentURL.String(), http.StatusFound)
}

// consentApp is the app a consent page names, by what it cannot fake: where the
// authorization code goes, and the host of a published client_id. The name an
// app gives itself is not part of it.
type consentApp struct {
	ReturnsTo string `json:"returns_to"`
	Host      string `json:"host"`
}

func consentAppOf(request authorizationRequest) consentApp {
	app := consentApp{ReturnsTo: displayHost(request.redirectURI)}
	if IsClientIDMetadataDocumentURL(request.clientID) {
		app.Host = displayHost(request.clientID)
	}
	return app
}

// displayHost is a URL's lowercased host, with a port only when it is not the
// scheme's own. For an app's own scheme it is the scheme ("cursor:"): that, and
// not the host behind it, decides which app opens.
func displayHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if scheme := strings.ToLower(u.Scheme); isAppScheme(scheme) {
		return scheme + ":"
	}
	host := strings.ToLower(u.Host)
	if u.Scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	}
	return host
}

func (s *Server) hostedRequestToken(request authorizationRequest, expires time.Time) (string, error) {
	payload := hostedRequestPayload{
		ClientID:     request.clientID,
		RedirectURI:  request.redirectURI,
		State:        request.state,
		Challenge:    request.challenge,
		Scope:        request.scope,
		ResourceRaw:  request.resourceRaw,
		ResourcePath: request.resourcePath,
		Generation:   request.generation,
		ExpiresAt:    expires.Unix(),
	}
	var plaintext bytes.Buffer
	encoder := json.NewEncoder(&plaintext)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(payload); err != nil {
		return "", fmt.Errorf("encode hosted consent request: %w", err)
	}
	encodedPlaintext := bytes.TrimSuffix(plaintext.Bytes(), []byte{'\n'})
	if len(encodedPlaintext) == 0 || len(encodedPlaintext) > hostedRequestPlaintextLimit {
		return "", errHostedRequestTooLarge
	}

	nonce := make([]byte, s.hostedRequestAEAD.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate hosted consent nonce: %w", err)
	}
	sealed := make([]byte, len(nonce), len(nonce)+len(encodedPlaintext)+s.hostedRequestAEAD.Overhead())
	copy(sealed, nonce)
	sealed = s.hostedRequestAEAD.Seal(
		sealed,
		nonce,
		encodedPlaintext,
		[]byte(hostedRequestAADDomain+s.issuer),
	)
	token := hostedRequestVersion + "." + base64.RawURLEncoding.EncodeToString(sealed)
	if len(token) > hostedRequestTokenLimit {
		return "", errHostedRequestTooLarge
	}
	return token, nil
}

func (s *Server) verifyHostedRequestToken(token string) (authorizationRequest, time.Time, error) {
	if len(token) == 0 || len(token) > hostedRequestTokenLimit {
		return authorizationRequest{}, time.Time{}, errors.New("invalid hosted consent request")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] != hostedRequestVersion || parts[1] == "" {
		return authorizationRequest{}, time.Time{}, errors.New("invalid hosted consent request")
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(sealed) <= s.hostedRequestAEAD.NonceSize()+s.hostedRequestAEAD.Overhead() {
		return authorizationRequest{}, time.Time{}, errors.New("invalid hosted consent request")
	}
	nonce := sealed[:s.hostedRequestAEAD.NonceSize()]
	plaintext, err := s.hostedRequestAEAD.Open(
		nil,
		nonce,
		sealed[s.hostedRequestAEAD.NonceSize():],
		[]byte(hostedRequestAADDomain+s.issuer),
	)
	if err != nil || len(plaintext) == 0 || len(plaintext) > hostedRequestPlaintextLimit {
		return authorizationRequest{}, time.Time{}, errors.New("invalid hosted consent request")
	}

	var payload hostedRequestPayload
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return authorizationRequest{}, time.Time{}, errors.New("invalid hosted consent request")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return authorizationRequest{}, time.Time{}, errors.New("invalid hosted consent request")
	}
	request := authorizationRequest{
		clientID:     payload.ClientID,
		redirectURI:  payload.RedirectURI,
		state:        payload.State,
		challenge:    payload.Challenge,
		scope:        payload.Scope,
		resourceRaw:  payload.ResourceRaw,
		resourcePath: payload.ResourcePath,
		generation:   payload.Generation,
	}
	now := s.now()
	expires := time.Unix(payload.ExpiresAt, 0)
	if !request.withinLimits() || request.generation == "" ||
		!now.Before(expires) || expires.After(now.Add(hostedConsentTTL)) {
		return authorizationRequest{}, time.Time{}, errors.New("hosted consent request expired or invalid")
	}
	return request, expires, nil
}

type hostedAssertionHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

type hostedApprovalClaims struct {
	Audience     string `json:"aud"`
	EngineIssuer string `json:"engine_issuer"`
	// ResourcePath must be signed by Platform and exactly match the sealed
	// request.  The browser-visible query parameter is only a display hint; it
	// is never sufficient authority for a delegated client endpoint.
	ResourcePath string `json:"resource_path"`
	// Subject is supplied exclusively by the Platform-signed approval. It is
	// optional for legacy shared resources, but required by the Engine callback
	// before a client-bound endpoint can be authorized.
	Subject string `json:"sub,omitempty"`
	// Role is the Platform workspace role that approved the request. The
	// Engine validates it against the resource class; a browser cannot upgrade
	// an operator's personal-client approval into broad root MCP access.
	Role          string `json:"role,omitempty"`
	RequestSHA256 string `json:"request_sha256"`
	JTI           string `json:"jti"`
	ExpiresAt     int64  `json:"exp"`
	Approved      bool   `json:"approved"`
	// Replace is the member's explicit choice, on Platform's consent page, to
	// move a subject-bound endpoint's binding to this OAuth client (see
	// SetHostedConsentReplacer). It means nothing for shared resources.
	Replace bool `json:"replace,omitempty"`
	// App is what the consent page showed. A Platform from before it was shown
	// leaves it out; any other must have shown the app that really asks.
	App *consentApp `json:"app,omitempty"`
}

func (s *Server) verifyHostedApproval(assertion, requestToken string) (hostedApprovalClaims, error) {
	var claims hostedApprovalClaims
	if len(assertion) == 0 || len(assertion) > hostedAssertionLimit {
		return claims, errors.New("invalid hosted consent approval")
	}
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return claims, errors.New("invalid hosted consent approval")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims, errors.New("invalid hosted consent approval")
	}
	var header hostedAssertionHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil ||
		header.Algorithm != "EdDSA" || header.Type != hostedAssertionType {
		return claims, errors.New("invalid hosted consent approval")
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(claimsJSON, &claims) != nil {
		return claims, errors.New("invalid hosted consent approval")
	}
	var required struct {
		Approved *bool `json:"approved"`
	}
	if json.Unmarshal(claimsJSON, &required) != nil || required.Approved == nil {
		return claims, errors.New("invalid hosted consent approval")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(s.hosted.publicKey, []byte(parts[0]+"."+parts[1]), signature) {
		return claims, errors.New("invalid hosted consent approval")
	}

	now := s.now()
	requestHash := sha256.Sum256([]byte(requestToken))
	expectedHash := base64.RawURLEncoding.EncodeToString(requestHash[:])
	if claims.Audience != s.issuer ||
		claims.EngineIssuer != s.issuer ||
		claims.ResourcePath == "" ||
		(claims.Subject != "" && !validHostedSubject(claims.Subject)) ||
		(claims.Role != "" && !validHostedRole(claims.Role)) ||
		subtle.ConstantTimeCompare([]byte(claims.RequestSHA256), []byte(expectedHash)) != 1 ||
		!validOpaqueID(claims.JTI) ||
		claims.ExpiresAt <= now.Unix() ||
		claims.ExpiresAt > now.Add(hostedConsentTTL).Unix() {
		return hostedApprovalClaims{}, errors.New("invalid hosted consent approval")
	}
	return claims, nil
}

func validHostedRole(role string) bool {
	switch role {
	case "owner", "admin", "operator", "viewer":
		return true
	default:
		return false
	}
}

func validHostedSubject(subject string) bool {
	if len(subject) == 0 || len(subject) > 200 || strings.TrimSpace(subject) != subject {
		return false
	}
	for _, c := range subject {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '@' {
			continue
		}
		return false
	}
	return true
}

func validOpaqueID(id string) bool {
	if len(id) < 16 || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z') &&
			!(c >= 'A' && c <= 'Z') &&
			!(c >= '0' && c <= '9') &&
			c != '-' && c != '_' {
			return false
		}
	}
	return true
}

type hostedInspectClaims struct {
	Audience      string `json:"aud"`
	EngineIssuer  string `json:"engine_issuer"`
	Subject       string `json:"sub"`
	Role          string `json:"role"`
	RequestSHA256 string `json:"request_sha256"`
	ExpiresAt     int64  `json:"exp"`
}

type hostedConsentInspectResponse struct {
	ResourcePath  string `json:"resource_path"`
	EndpointKind  string `json:"endpoint_kind,omitempty"`
	EndpointLabel string `json:"endpoint_label,omitempty"`
	ClientKind    string `json:"client_kind"`
	ClientHost    string `json:"client_host,omitempty"`
	ClientName    string `json:"client_name,omitempty"`
	RedirectHost  string `json:"redirect_host,omitempty"`
	Loopback      bool   `json:"loopback,omitempty"`
	Scope         string `json:"scope,omitempty"`
	ExpiresAt     int64  `json:"expires_at"`
	BindingState  string `json:"binding_state"`
}

func (s *Server) verifyHostedInspectAssertion(assertion, requestToken string) (hostedInspectClaims, error) {
	var claims hostedInspectClaims
	if len(assertion) == 0 || len(assertion) > hostedAssertionLimit {
		return claims, errors.New("invalid hosted consent inspection assertion")
	}
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return claims, errors.New("invalid hosted consent inspection assertion")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims, errors.New("invalid hosted consent inspection assertion")
	}
	var header hostedAssertionHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil ||
		header.Algorithm != "EdDSA" || header.Type != hostedInspectAssertionType {
		return claims, errors.New("invalid hosted consent inspection assertion")
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(claimsJSON, &claims) != nil {
		return claims, errors.New("invalid hosted consent inspection assertion")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(s.hosted.publicKey, []byte(parts[0]+"."+parts[1]), signature) {
		return claims, errors.New("invalid hosted consent inspection assertion")
	}
	now := s.now()
	requestHash := sha256.Sum256([]byte(requestToken))
	expectedHash := base64.RawURLEncoding.EncodeToString(requestHash[:])
	if claims.Audience != s.issuer ||
		claims.EngineIssuer != s.issuer ||
		!validHostedSubject(claims.Subject) ||
		!validHostedRole(claims.Role) ||
		subtle.ConstantTimeCompare([]byte(claims.RequestSHA256), []byte(expectedHash)) != 1 ||
		claims.ExpiresAt <= now.Unix() ||
		claims.ExpiresAt > now.Add(hostedConsentTTL).Unix() {
		return hostedInspectClaims{}, errors.New("invalid hosted consent inspection assertion")
	}
	return claims, nil
}

func (s *Server) handleHostedConsentInspect(w http.ResponseWriter, r *http.Request) {
	if s.hosted == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	r.Body = http.MaxBytesReader(w, r.Body, hostedAssertionLimit+hostedRequestTokenLimit+1024)
	if err := r.ParseForm(); err != nil {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "invalid form")
		return
	}
	requestToken := r.PostForm.Get("request")
	assertion := r.PostForm.Get("assertion")

	request, requestExpires, err := s.verifyHostedRequestToken(requestToken)
	if err != nil {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "invalid or expired consent request")
		return
	}
	claims, err := s.verifyHostedInspectAssertion(assertion, requestToken)
	if err != nil {
		oauthErr(w, http.StatusUnauthorized, "invalid_approval", "inspection assertion rejected")
		return
	}
	if err := s.syncTokenGeneration(r.Context()); err != nil {
		oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authorization state unavailable")
		return
	}
	cimdApp, err := s.revalidateHostedRequestWithClient(r.Context(), request)
	if err != nil {
		if isCIMDTransient(err) {
			unavailable(w)
			return
		}
		oauthErr(w, http.StatusBadRequest, "invalid_request", "authorization request is no longer valid")
		return
	}

	now := s.now()
	requestHash := sha256.Sum256([]byte(requestToken))
	requestReplayKey := base64.RawURLEncoding.EncodeToString(requestHash[:])
	requestReplayStorageKey := "request:" + requestReplayKey

	s.mu.RLock()
	if request.generation == "" || request.generation != s.tokenGeneration || !now.Before(requestExpires) {
		s.mu.RUnlock()
		oauthErr(w, http.StatusBadRequest, "invalid_request", "invalid or expired consent request")
		return
	}
	if expires, replayed := s.usedConsentRequests[requestReplayKey]; replayed && now.Before(expires) {
		s.mu.RUnlock()
		oauthErr(w, http.StatusConflict, "approval_replayed", "consent request has already been decided")
		return
	}
	if _, inFlight := s.hostedInFlightRequests[requestReplayKey]; inFlight {
		s.mu.RUnlock()
		oauthErr(w, http.StatusConflict, "approval_replayed", "consent request is already being decided")
		return
	}
	s.mu.RUnlock()

	if inspectStore, ok := s.grantStoreForRequest().(OAuthGrantReplayInspectStore); ok {
		grantCtx, cancel := grantStoreContext(r.Context())
		used, err := inspectStore.IsHostedConsentReplayUsed(grantCtx, requestReplayStorageKey, now)
		cancel()
		if err != nil {
			oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authorization state unavailable")
			return
		}
		if used {
			oauthErr(w, http.StatusConflict, "approval_replayed", "consent request has already been decided")
			return
		}
	}

	bindingState := "ready"
	var endpointInfo HostedConsentEndpointInfo
	if s.hostedConsentInspector != nil {
		info, err := s.hostedConsentInspector(r.Context(), claims.Subject, claims.Role, request.clientID, request.resourcePath)
		switch {
		case err == nil:
			endpointInfo = info
		case errors.Is(err, ErrAuthorizationStateUnavailable):
			unavailable(w)
			return
		case errors.Is(err, ErrClientBoundToOtherApp):
			bindingState = "bound_other_app"
			endpointInfo = info
		default:
			oauthErr(w, http.StatusForbidden, "access_denied", "the resource owner is not permitted to authorize this client")
			return
		}
	} else if clientBoundResource(request.resourcePath) {
		oauthErr(w, http.StatusForbidden, "access_denied", "the resource owner is not permitted to authorize this client")
		return
	}

	response := hostedConsentInspectResponse{
		ResourcePath:  request.resourcePath,
		EndpointKind:  endpointInfo.EndpointKind,
		EndpointLabel: endpointInfo.EndpointLabel,
		ClientKind:    "dcr",
		Scope:         request.scope,
		ExpiresAt:     requestExpires.Unix(),
		BindingState:  bindingState,
	}
	if cimdApp != nil {
		response.ClientKind = "cimd"
		response.ClientHost = cimdApp.host
		response.ClientName = cimdApp.name
	}
	if redirectURL, err := url.Parse(request.redirectURI); err == nil {
		response.RedirectHost = strings.ToLower(redirectURL.Hostname())
		response.Loopback = isLoopbackHost(redirectURL.Hostname())
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleHostedConsentComplete(w http.ResponseWriter, r *http.Request) {
	if s.hosted == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	r.Body = http.MaxBytesReader(w, r.Body, hostedAssertionLimit+hostedRequestTokenLimit+1024)
	if err := r.ParseForm(); err != nil {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "invalid form")
		return
	}
	requestToken := r.PostForm.Get("request")
	assertion := r.PostForm.Get("assertion")

	request, requestExpires, err := s.verifyHostedRequestToken(requestToken)
	if err != nil {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "invalid or expired consent request")
		return
	}

	claims, err := s.verifyHostedApproval(assertion, requestToken)
	if err != nil {
		oauthErr(w, http.StatusUnauthorized, "invalid_approval", "approval assertion rejected")
		return
	}
	if claims.ResourcePath != request.resourcePath {
		oauthErr(w, http.StatusUnauthorized, "invalid_approval", "approval assertion rejected")
		return
	}
	// The page's address can be edited, so somebody could send a link that
	// names a trusted app over their own request.
	if claims.Approved && claims.App != nil && *claims.App != consentAppOf(request) {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "the approval page showed another app")
		return
	}
	if err := s.syncTokenGeneration(r.Context()); err != nil {
		oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authorization state unavailable")
		return
	}
	if err := s.revalidateHostedRequest(r.Context(), request); err != nil {
		if isCIMDTransient(err) {
			unavailable(w)
			return
		}
		oauthErr(w, http.StatusBadRequest, "invalid_request", "authorization request is no longer valid")
		return
	}

	// Reserve the signed approval and sealed request before handing the
	// client-bound decision to durable Engine state.  PgStore makes this pair
	// atomic across replicas; the local maps remain a compatibility fallback for
	// deliberately in-memory servers.
	now := s.now()
	requestHash := sha256.Sum256([]byte(requestToken))
	requestReplayKey := base64.RawURLEncoding.EncodeToString(requestHash[:])
	approvalReplayKey := "approval:" + claims.JTI
	requestReplayStorageKey := "request:" + requestReplayKey
	reservationExpires := requestExpires
	if claimExpires := time.Unix(claims.ExpiresAt, 0); claimExpires.Before(reservationExpires) {
		reservationExpires = claimExpires
	}
	store := s.grantStoreForRequest()
	reservationID := ""

	s.mu.Lock()
	s.cleanupHostedStateLocked(now)
	if !now.Before(time.Unix(claims.ExpiresAt, 0)) {
		s.mu.Unlock()
		oauthErr(w, http.StatusUnauthorized, "invalid_approval", "approval assertion rejected")
		return
	}
	if request.generation == "" || request.generation != s.tokenGeneration ||
		!now.Before(requestExpires) {
		s.mu.Unlock()
		oauthErr(w, http.StatusBadRequest, "invalid_request", "invalid or expired consent request")
		return
	}
	if store == nil {
		if _, replayed := s.usedApprovalJTIs[claims.JTI]; replayed {
			s.mu.Unlock()
			oauthErr(w, http.StatusConflict, "approval_replayed", "approval assertion has already been used")
			return
		}
		if _, replayed := s.usedConsentRequests[requestReplayKey]; replayed {
			s.mu.Unlock()
			oauthErr(w, http.StatusConflict, "approval_replayed", "consent request has already been decided")
			return
		}
		if _, inFlight := s.hostedInFlightRequests[requestReplayKey]; inFlight {
			s.mu.Unlock()
			oauthErr(w, http.StatusConflict, "approval_replayed", "consent request is already being decided")
			return
		}
		s.hostedInFlightRequests[requestReplayKey] = struct{}{}
	}
	s.mu.Unlock()

	if store != nil {
		reservationID = randToken(24)
		grantCtx, cancel := grantStoreContext(r.Context())
		reserved, err := store.ReserveHostedConsentReplay(
			grantCtx,
			reservationID,
			approvalReplayKey,
			requestReplayStorageKey,
			reservationExpires,
			now,
		)
		cancel()
		if err != nil {
			oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authorization state unavailable")
			return
		}
		if !reserved {
			oauthErr(w, http.StatusConflict, "approval_replayed", "consent request or approval assertion has already been decided")
			return
		}
	}

	releaseReservation := func() {
		if store == nil {
			s.mu.Lock()
			delete(s.hostedInFlightRequests, requestReplayKey)
			s.mu.Unlock()
			return
		}
		grantCtx, cancel := grantStoreContext(r.Context())
		_ = store.ReleaseHostedConsentReplay(grantCtx, reservationID)
		cancel()
	}
	finalizeReservation := func() {
		if store == nil {
			return
		}
		// The durable reservation is already a replay fence.  Finalization is
		// bookkeeping only, so an outage here must not discard a code that was
		// safely persisted and redirected to the OAuth client.
		grantCtx, cancel := grantStoreContext(r.Context())
		_ = store.FinalizeHostedConsentReplay(grantCtx, reservationID)
		cancel()
	}

	// A denial has no client-bound side effect. An approval is checked by the
	// Engine callback before code issuance. For client-bound resources, that
	// callback is mandatory; for a shared resource it provides defense in depth
	// when a current hosted Engine has been configured with role-aware consent.
	if claims.Approved && s.hostedConsentAuthorizer != nil {
		if claims.Subject == "" || claims.Role == "" {
			releaseReservation()
			oauthErr(w, http.StatusForbidden, "access_denied", "the resource owner is not permitted to authorize this client")
			return
		}
		authorize := s.hostedConsentAuthorizer
		if claims.Replace && clientBoundResource(request.resourcePath) && s.hostedConsentReplacer != nil {
			authorize = s.hostedConsentReplacer
		}
		if err := authorize(r.Context(), claims.Subject, claims.Role, request.clientID, request.resourcePath); err != nil {
			releaseReservation()
			switch {
			case errors.Is(err, ErrAuthorizationStateUnavailable):
				unavailable(w)
			case errors.Is(err, ErrClientBoundToOtherApp):
				// Platform reads this header to tell the member what to do
				// (reset the agent's connection) instead of "unavailable".
				w.Header().Set(ConsentReasonHeader, ConsentReasonClientBound)
				oauthErr(w, http.StatusForbidden, "access_denied", "this agent endpoint is already connected to another app")
			default:
				oauthErr(w, http.StatusForbidden, "access_denied", "the resource owner is not permitted to authorize this client")
			}
			return
		}
	} else if claims.Approved && clientBoundResource(request.resourcePath) {
		releaseReservation()
		oauthErr(w, http.StatusForbidden, "access_denied", "the resource owner is not permitted to authorize this client")
		return
	}

	if claims.Approved {
		if err := s.recordApproval(r.Context(), request, claims.Subject); err != nil {
			log.Printf("oauthas: record approval: %v", err)
			releaseReservation()
			unavailable(w)
			return
		}
	}

	// The first reservation wins, but revocation or a natural request expiry may
	// have happened while the durable authorizer ran. Revalidate every state
	// prerequisite before minting a code.
	s.mu.Lock()
	now = s.now()
	if !now.Before(time.Unix(claims.ExpiresAt, 0)) ||
		request.generation == "" || request.generation != s.tokenGeneration ||
		!now.Before(requestExpires) {
		s.mu.Unlock()
		releaseReservation()
		oauthErr(w, http.StatusBadRequest, "invalid_request", "invalid or expired consent request")
		return
	}
	if store == nil {
		if _, replayed := s.usedApprovalJTIs[claims.JTI]; replayed {
			s.mu.Unlock()
			releaseReservation()
			oauthErr(w, http.StatusConflict, "approval_replayed", "approval assertion has already been used")
			return
		}
		if _, replayed := s.usedConsentRequests[requestReplayKey]; replayed {
			s.mu.Unlock()
			releaseReservation()
			oauthErr(w, http.StatusConflict, "approval_replayed", "consent request has already been decided")
			return
		}
	}
	code := ""
	if claims.Approved {
		var created bool
		var createErr error
		code, created, createErr = s.createAuthorizationCodeLocked(r.Context(), request)
		if createErr != nil {
			s.mu.Unlock()
			releaseReservation()
			oauthErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "authorization state unavailable")
			return
		}
		if !created {
			s.mu.Unlock()
			releaseReservation()
			oauthErr(w, http.StatusBadRequest, "invalid_request", "authorization request was revoked")
			return
		}
	}
	// These are a process-local cache/compatibility record.  When a durable
	// store is configured, ReserveHostedConsentReplay is the cross-instance
	// authority; retaining the maps preserves diagnostics and existing tests.
	s.usedApprovalJTIs[claims.JTI] = reservationExpires
	s.usedConsentRequests[requestReplayKey] = reservationExpires
	if store == nil {
		delete(s.hostedInFlightRequests, requestReplayKey)
	}
	s.mu.Unlock()
	finalizeReservation()

	if !claims.Approved {
		s.redirectErr(
			w,
			r,
			request.redirectURI,
			request.state,
			"access_denied",
			"the resource owner denied the request",
		)
		return
	}
	// Delivery stays outside the barrier so a slow client cannot block
	// revocation. If RevokeAll wins before delivery, its generation fence makes
	// the just-issued durable code unusable.
	s.redirectAuthorizationCode(w, r, request, code)
}

// revalidateHostedRequest re-checks a sealed request at completion. A CIMD
// client's document is resolved again (normally from cache), so a withdrawn
// or changed document stops the approval; a transient fetch failure is
// returned as such so the caller can answer 503.
func (s *Server) revalidateHostedRequest(ctx context.Context, request authorizationRequest) error {
	_, err := s.revalidateHostedRequestWithClient(ctx, request)
	return err
}

func (s *Server) revalidateHostedRequestWithClient(ctx context.Context, request authorizationRequest) (*cimdClient, error) {
	if !request.withinLimits() || !validPKCEChallenge(request.challenge) {
		return nil, errHostedRequestInvalid
	}
	resource, ok := s.authorizedResource(request.resourceRaw)
	if !ok || resource != request.resourcePath {
		return nil, errHostedRequestInvalid
	}
	s.mu.RLock()
	if request.generation == "" || request.generation != s.tokenGeneration {
		s.mu.RUnlock()
		return nil, errHostedRequestInvalid
	}
	if _, ok := s.epochForLocked(resource); !ok {
		s.mu.RUnlock()
		return nil, errHostedRequestInvalid
	}
	s.mu.RUnlock()
	return s.checkClientRedirect(ctx, request.clientID, request.redirectURI)
}

var errHostedRequestInvalid = errors.New("hosted consent request is no longer valid")

func (s *Server) cleanupHostedStateLocked(now time.Time) {
	for jti, expires := range s.usedApprovalJTIs {
		if !now.Before(expires) {
			delete(s.usedApprovalJTIs, jti)
		}
	}
	for requestHash, expires := range s.usedConsentRequests {
		if !now.Before(expires) {
			delete(s.usedConsentRequests, requestHash)
		}
	}
}

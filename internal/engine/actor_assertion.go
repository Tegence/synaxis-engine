package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	platformActorAssertionHeader = "X-Synaxis-Actor-Assertion"
	platformActorAssertionType   = "synaxis-engine-actor+jwt"
	platformServiceActorID       = "platform-service"
	platformActorAssertionMaxAge = 2 * time.Minute
	platformActorClockSkew       = 10 * time.Second
	maxActorAssertionBytes       = 32768
	maxActorRequestBodyBytes     = 2 << 20
)

var ErrInvalidPlatformActorAssertion = errors.New("invalid Platform actor assertion")

// PlatformActor is the verified Platform identity responsible for a single
// hosted management request. It is deliberately carried only in request
// context: handlers must never recover identity from user-controlled headers.
// Connection-namespace ACL enforcement will consume this value directly.
type PlatformActor struct {
	InspectionEventID          string
	InspectionExcludedSubjects string
	WorkSubjects               string
	WorkspaceID                string
	UserID                     string
	Role                       string
}

type platformActorContextKey struct{}

// PlatformActorFromContext retrieves the actor only when the ConsoleAPI has
// verified a Platform-signed assertion for this request.
func PlatformActorFromContext(ctx context.Context) (PlatformActor, bool) {
	actor, ok := ctx.Value(platformActorContextKey{}).(PlatformActor)
	return actor, ok
}

func withPlatformActor(ctx context.Context, actor PlatformActor) context.Context {
	return context.WithValue(ctx, platformActorContextKey{}, actor)
}

// PlatformActorVerifier validates the short-lived Ed25519 assertions sent by
// the hosted Platform. The Engine holds only the public key and fails closed
// when any request binding differs or a JTI is replayed within its lifetime.
type PlatformActorVerifier struct {
	workspaceID string
	audience    string
	publicKey   ed25519.PublicKey
	now         func() time.Time
	mu          sync.Mutex
	seenJTI     map[string]int64
}

const maxSeenActorJTIs = 8192

func (v *PlatformActorVerifier) recordJTI(jti string, expiresAt, nowUnix int64) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seenJTI == nil {
		v.seenJTI = make(map[string]int64)
	}
	if exp, exists := v.seenJTI[jti]; exists && exp > nowUnix {
		return false
	}
	if len(v.seenJTI) >= 128 {
		for id, exp := range v.seenJTI {
			if exp <= nowUnix {
				delete(v.seenJTI, id)
			}
		}
	}
	if len(v.seenJTI) >= maxSeenActorJTIs {
		// Fail closed under flood rather than allowing unbounded memory or replay.
		return false
	}
	v.seenJTI[jti] = expiresAt
	return true
}

type actorAssertionHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

type actorAssertionClaims struct {
	InspectionEventID          string `json:"inspection_event,omitempty"`
	InspectionExcludedSubjects string `json:"inspection_excluded_subjects,omitempty"`
	WorkSubjects               string `json:"work_subjects,omitempty"`
	Issuer                     string `json:"iss"`
	Audience                   string `json:"aud"`
	WorkspaceID                string `json:"workspace_id"`
	UserID                     string `json:"user_id"`
	Role                       string `json:"role"`
	Method                     string `json:"method"`
	Path                       string `json:"path"`
	BodySHA256                 string `json:"body_sha256"`
	IssuedAt                   int64  `json:"iat"`
	ExpiresAt                  int64  `json:"exp"`
	JTI                        string `json:"jti"`
}

// NewPlatformActorVerifier configures hosted request verification. audience
// must be the Engine's canonical issuer/origin, which is also what Platform
// stores as the workspace Engine tenant URL.
func NewPlatformActorVerifier(
	workspaceID,
	audience string,
	publicKey ed25519.PublicKey,
) (*PlatformActorVerifier, error) {
	if !validActorIdentifier(workspaceID) {
		return nil, fmt.Errorf("hosted actor workspace ID is invalid")
	}
	normalizedAudience := normalizeActorAudience(audience)
	if normalizedAudience == "" {
		return nil, fmt.Errorf("hosted actor audience is invalid")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("hosted actor public key is invalid")
	}
	return &PlatformActorVerifier{
		workspaceID: workspaceID,
		audience:    normalizedAudience,
		publicKey:   append(ed25519.PublicKey(nil), publicKey...),
		now:         time.Now,
	}, nil
}

// VerifyRequest validates the Platform actor assertion against every
// request-bound claim. It restores the request body after hashing so the
// selected ConsoleAPI handler receives precisely the bytes that were signed.
func (v *PlatformActorVerifier) VerifyRequest(r *http.Request) (PlatformActor, error) {
	if v == nil || r == nil || len(v.publicKey) != ed25519.PublicKeySize {
		return PlatformActor{}, ErrInvalidPlatformActorAssertion
	}
	values := r.Header.Values(platformActorAssertionHeader)
	if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > maxActorAssertionBytes {
		return PlatformActor{}, ErrInvalidPlatformActorAssertion
	}
	header, claims, signingInput, signature, err := parseActorAssertion(values[0])
	if err != nil || header.Algorithm != "EdDSA" || header.Type != platformActorAssertionType ||
		!ed25519.Verify(v.publicKey, []byte(signingInput), signature) {
		return PlatformActor{}, ErrInvalidPlatformActorAssertion
	}
	if !validActorClaims(claims, v) {
		return PlatformActor{}, ErrInvalidPlatformActorAssertion
	}
	requestPath, ok := normalizedActorRequestPath(r)
	if !ok || claims.Method != r.Method || claims.Path != requestPath {
		return PlatformActor{}, ErrInvalidPlatformActorAssertion
	}
	body, err := readBoundedActorRequestBody(r)
	if err != nil {
		return PlatformActor{}, ErrInvalidPlatformActorAssertion
	}
	wantHash, err := base64.RawURLEncoding.Strict().DecodeString(claims.BodySHA256)
	if err != nil || len(wantHash) != sha256.Size {
		return PlatformActor{}, ErrInvalidPlatformActorAssertion
	}
	gotHash := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(wantHash, gotHash[:]) != 1 {
		return PlatformActor{}, ErrInvalidPlatformActorAssertion
	}
	nowFn := time.Now
	if v.now != nil {
		nowFn = v.now
	}
	if !v.recordJTI(claims.JTI, claims.ExpiresAt, nowFn().UTC().Unix()) {
		return PlatformActor{}, ErrInvalidPlatformActorAssertion
	}
	return PlatformActor{
		InspectionEventID:          claims.InspectionEventID,
		InspectionExcludedSubjects: claims.InspectionExcludedSubjects,
		WorkSubjects:               claims.WorkSubjects,
		WorkspaceID:                claims.WorkspaceID,
		UserID:                     claims.UserID,
		Role:                       claims.Role,
	}, nil
}

func parseActorAssertion(raw string) (actorAssertionHeader, actorAssertionClaims, string, []byte, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return actorAssertionHeader{}, actorAssertionClaims{}, "", nil, ErrInvalidPlatformActorAssertion
	}
	headerJSON, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil || len(headerJSON) == 0 || len(headerJSON) > 1024 {
		return actorAssertionHeader{}, actorAssertionClaims{}, "", nil, ErrInvalidPlatformActorAssertion
	}
	claimsJSON, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(claimsJSON) == 0 || len(claimsJSON) > 24576 {
		return actorAssertionHeader{}, actorAssertionClaims{}, "", nil, ErrInvalidPlatformActorAssertion
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return actorAssertionHeader{}, actorAssertionClaims{}, "", nil, ErrInvalidPlatformActorAssertion
	}
	var header actorAssertionHeader
	if err := decodeStrictActorJSON(headerJSON, &header); err != nil {
		return actorAssertionHeader{}, actorAssertionClaims{}, "", nil, ErrInvalidPlatformActorAssertion
	}
	var claims actorAssertionClaims
	if err := decodeStrictActorJSON(claimsJSON, &claims); err != nil {
		return actorAssertionHeader{}, actorAssertionClaims{}, "", nil, ErrInvalidPlatformActorAssertion
	}
	return header, claims, parts[0] + "." + parts[1], signature, nil
}

func decodeStrictActorJSON(body []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("actor assertion contains trailing JSON")
	}
	return nil
}

func validActorClaims(claims actorAssertionClaims, verifier *PlatformActorVerifier) bool {
	if !validWorkSubjects(claims.WorkSubjects, claims.Method, claims.Path) {
		return false
	}
	if !validInspectionExcludedSubjects(claims.InspectionExcludedSubjects, claims.Role, claims.Method, claims.Path) {
		return false
	}
	if claims.InspectionEventID != "" && (!validActorIdentifier(claims.InspectionEventID) || (claims.Role != "owner" && claims.Role != "admin") || !validInspectionRead(claims.Method, claims.Path)) {
		return false
	}
	if claims.Issuer != "synaxis-platform" ||
		claims.Audience != verifier.audience ||
		claims.WorkspaceID != verifier.workspaceID ||
		!validActorIdentifier(claims.WorkspaceID) ||
		!validActorIdentifier(claims.UserID) ||
		!validActorRole(claims.Role) ||
		!validActorHTTPMethod(claims.Method) ||
		!validActorAPIPath(claims.Path) ||
		!validActorIdentifier(claims.JTI) {
		return false
	}
	if claims.Role == "service" {
		if claims.UserID != platformServiceActorID || !platformServiceControlRoute(claims.Method, claims.Path) {
			return false
		}
	} else if claims.UserID == platformServiceActorID {
		return false
	}
	now := time.Now
	if verifier.now != nil {
		now = verifier.now
	}
	nowUnix := now().UTC().Unix()
	if claims.IssuedAt <= 0 || claims.ExpiresAt <= claims.IssuedAt ||
		claims.ExpiresAt-claims.IssuedAt > int64(platformActorAssertionMaxAge/time.Second) ||
		claims.IssuedAt > nowUnix+int64(platformActorClockSkew/time.Second) ||
		claims.ExpiresAt <= nowUnix {
		return false
	}
	return true
}

// Platform background jobs need a principal for a few closed control-plane
// routes. Keep that principal narrower than a workspace member so future ACL
// checks cannot accidentally use it to mutate connections or approvals.
func platformServiceControlRoute(method, requestPath string) bool {
	switch {
	case method == http.MethodPost && (requestPath == "/api/oauth/revoke-all" || requestPath == "/api/oauth/apps/disconnect"):
		return true
	case method == http.MethodGet && requestPath == "/api/oauth/apps":
		return true
	case method == http.MethodPut && requestPath == "/api/usage/grant":
		return true
	case method == http.MethodGet && requestPath == "/api/usage":
		return true
	case method == http.MethodGet && requestPath == "/api/activation":
		return true
	case method == http.MethodGet && platformServiceLibraryPublicationCandidateRoute(requestPath):
		return true
	case method == http.MethodPost && platformServiceLibraryPublicationClaimRoute(requestPath):
		return true
	case method == http.MethodPost && platformServiceApprovalDecisionRoute(requestPath):
		return true
	case platformServiceControlV1Route(method, requestPath):
		return true
	default:
		return false
	}
}

// platformServiceApprovalDecisionRoute allows the hosted Platform service
// principal to commit signature-verified Slack Approve/Deny decisions on
// non-private workspace approvals. Private browser approvals, standing
// allowances, and retry approvals stay human-only.
func platformServiceApprovalDecisionRoute(requestPath string) bool {
	if !strings.HasPrefix(requestPath, "/api/approvals/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")
	if len(parts) != 4 || parts[0] != "api" || parts[1] != "approvals" {
		return false
	}
	id, action := parts[2], parts[3]
	if action != "approve" && action != "deny" {
		return false
	}
	if !validActorIdentifier(id) || strings.HasPrefix(internalApprovalID(id), "private_") {
		return false
	}
	return true
}

// platformServiceControlV1Route is the /control/v1 counterpart of the closed
// service allowlist above. The service principal receives version discovery,
// the sanitized run-correlation feed, per-client operations that a hosted
// control plane performs from background jobs (reading lifecycle state, what a
// client's connections can do now or an activation snapshot, installing or clearing an opaque profile binding, and
// minting a workload client's short-lived token), and the subject-scoped
// Library group (member artifact reads and exact-version grant management,
// each one exact operation per route). It still cannot list, register,
// rename, reset, or revoke clients.
func platformServiceControlV1Route(method, requestPath string) bool {
	if method == http.MethodPost && knowledgeCredentialRoute(requestPath) {
		return true
	}
	if method == http.MethodDelete && knowledgeSourcePurgeRoute(requestPath) {
		return true
	}
	if method == http.MethodPost && requestPath == "/control/v1/workload-clients" {
		return true
	}
	parts := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")
	if len(parts) >= 4 && parts[0] == "control" && parts[1] == "v1" && validActorIdentifier(parts[3]) {
		if parts[2] == "workload-clients" && ((len(parts) == 4 && method == http.MethodGet) || (len(parts) == 5 && parts[4] == "revoke" && method == http.MethodPost)) {
			return true
		}
		if parts[2] == "connection-grants" && len(parts) == 5 && parts[4] == "recipients" && method == http.MethodPut {
			return true
		}
		if parts[2] == "subjects" && len(parts) == 5 && parts[4] == "access" && method == http.MethodPut {
			return true
		}
		if parts[2] == "subjects" && len(parts) == 5 && parts[4] == "connections" && method == http.MethodGet {
			return true
		}
	}
	if requestPath == "/control/v1/connection-grants" && method == http.MethodGet {
		return true
	}
	if method == http.MethodPut && platformServiceControlMCPClientRoute(requestPath, "personal-connections") {
		return true
	}
	// A workload client's egress mark and its own parked approvals
	// (egress_policy_control.go).
	if platformServiceControlEgressRoute(method, requestPath) {
		return true
	}
	// Caller-delegated connections and Library artifact erasure: create one
	// connection, read/patch/delete it by name, set its listing token, and
	// erase one artifact. Each dynamic segment is an actor identifier.
	if platformServiceControlConnectionRoute(method, requestPath) {
		return true
	}
	if method == http.MethodDelete && platformServiceControlLibraryArtifactRoute(requestPath) {
		return true
	}
	// Connecting a member's workload client: replace its exact connection and
	// folder lists, and set its Library projection. The handlers refuse an
	// interactive client and, on PATCH, any field but libraryProjection and
	// revision. The client ID is an actor identifier.
	if platformServiceControlMCPClientConnectRoute(method, requestPath) {
		return true
	}
	switch {
	case method == http.MethodPost && requestPath == controlV1PathPrefix+"browser-runtime":
		return true
	case method == http.MethodPost && requestPath == managedBrowserReconcilePath:
		return true
	case method == http.MethodGet && requestPath == controlV1PathPrefix+"meta":
		return true
	case method == http.MethodGet && requestPath == controlV1PathPrefix+"run-correlations":
		return true
	case method == http.MethodGet && platformServiceControlMCPClientRoute(requestPath, "lifecycle-state"):
		return true
	case method == http.MethodGet && platformServiceControlMCPClientRoute(requestPath, "connections"):
		return true
	case method == http.MethodGet && platformServiceControlMCPClientRoute(requestPath, "activation-snapshot"):
		return true
	case (method == http.MethodPut || method == http.MethodDelete) && platformServiceControlMCPClientRoute(requestPath, "profile-binding"):
		return true
	case method == http.MethodPost && platformServiceControlMCPClientRoute(requestPath, "workload-token"):
		return true
	case method == http.MethodPost && requestPath == controlV1PathPrefix+"library/chat-replies/classify":
		return true
	case method == http.MethodPost && platformServiceControlLibraryArtifactRoute(requestPath, "save"):
		return true
	case method == http.MethodGet && requestPath == controlV1PathPrefix+"library/artifacts":
		return true
	case method == http.MethodPost && (requestPath == controlV1PathPrefix+"library/member-skills" || requestPath == controlV1PathPrefix+"library/skill-grants"):
		return true
	case method == http.MethodPost && requestPath == controlV1PathPrefix+"library/collaboration":
		return true
	case method == http.MethodGet && requestPath == controlV1PathPrefix+"library/recipients":
		return true
	case method == http.MethodGet && platformServiceControlLibraryArtifactRoute(requestPath):
		return true
	case method == http.MethodGet && platformServiceControlLibraryArtifactRoute(requestPath, "versions", "*", "media"):
		return true
	case method == http.MethodGet && platformServiceControlLibraryArtifactRoute(requestPath, "versions", "*"):
		return true
	case method == http.MethodPost && platformServiceControlLibraryArtifactRoute(requestPath, "grants"):
		return true
	case method == http.MethodPost && platformServiceControlLibraryArtifactRoute(requestPath, "grants", "*", "revoke"):
		return true
	default:
		return false
	}
}

// platformServiceControlLibraryArtifactRoute recognizes exactly one
// /control/v1/library/artifacts/{id}[/suffix...] shape. A "*" suffix element
// is a dynamic segment; every dynamic segment (the artifact, version, and
// grant IDs) is constrained to the actor identifier alphabet so a differently
// encoded path cannot alias a signed one.
func platformServiceControlLibraryArtifactRoute(requestPath string, suffix ...string) bool {
	parts := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")
	if len(parts) != 5+len(suffix) ||
		parts[0] != "control" ||
		parts[1] != "v1" ||
		parts[2] != "library" ||
		parts[3] != "artifacts" ||
		!validActorIdentifier(parts[4]) {
		return false
	}
	for i, want := range suffix {
		got := parts[5+i]
		if want == "*" {
			if !validActorIdentifier(got) {
				return false
			}
			continue
		}
		if got != want {
			return false
		}
	}
	return true
}

// platformServiceControlMCPClientRoute mirrors
// platformServiceLibraryPublicationRoute: one exact dynamic resource route per
// operation, with the opaque client ID constrained to the actor identifier
// alphabet so a differently encoded path cannot alias a signed one.
func platformServiceControlMCPClientRoute(requestPath, operation string) bool {
	parts := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")
	if len(parts) != 5 ||
		parts[0] != "control" ||
		parts[1] != "v1" ||
		parts[2] != "mcp-clients" ||
		parts[4] != operation {
		return false
	}
	return validActorIdentifier(parts[3])
}

// platformServiceLibraryPublicationCandidateRoute deliberately recognizes one
// dynamic resource route instead of making the entire Library API available
// to the Platform service principal. The opaque artifact ID is constrained to
// the same unescaped identifier alphabet as every actor assertion field, so a
// signed path cannot be confused with a differently encoded route.
func platformServiceLibraryPublicationCandidateRoute(requestPath string) bool {
	return platformServiceLibraryPublicationRoute(requestPath, "publication-candidate")
}

// platformServiceLibraryPublicationClaimRoute is intentionally separate from
// the candidate read. The Platform can only claim the exact reviewed artifact
// version/digest it just observed; it never receives general Library write
// authority through this service principal.
func platformServiceLibraryPublicationClaimRoute(requestPath string) bool {
	return platformServiceLibraryPublicationRoute(requestPath, "publication-claim")
}

func platformServiceLibraryPublicationRoute(requestPath, operation string) bool {
	parts := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")
	if len(parts) != 5 ||
		parts[0] != "api" ||
		parts[1] != "library" ||
		parts[2] != "artifacts" ||
		parts[4] != operation {
		return false
	}
	return validActorIdentifier(parts[3])
}

func readBoundedActorRequestBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	if r.ContentLength > maxActorRequestBodyBytes {
		return nil, errors.New("request body exceeds actor assertion limit")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxActorRequestBodyBytes+1))
	_ = r.Body.Close()
	if err != nil || len(body) > maxActorRequestBodyBytes {
		return nil, errors.New("request body exceeds actor assertion limit")
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return body, nil
}

func normalizedActorRequestPath(r *http.Request) (string, bool) {
	if r.URL == nil || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.URL.Fragment != "" || r.URL.RawFragment != "" || !validActorAPIPath(r.URL.Path) {
		return "", false
	}
	return r.URL.Path, true
}

func validActorIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 200 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' || character == '_' || character == '.' || character == '@' {
			continue
		}
		return false
	}
	return true
}

func validActorRole(role string) bool {
	switch role {
	case "owner", "admin", "operator", "viewer", "service":
		return true
	default:
		return false
	}
}

func validActorHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// validActorAPIPath accepts only the two management surfaces a hosted
// Platform may sign for: the compatibility console under /api/ and the
// versioned control contract under /control/v1/. Every other prefix (a future
// /control/v2, a look-alike such as /controlx, the MCP data plane, or a
// traversal that only normalizes into a control path) fails closed.
func validActorAPIPath(raw string) bool {
	if raw == "" || strings.Contains(raw, "\\") || strings.ContainsRune(raw, '\x00') ||
		strings.Contains(raw, "%") || !validActorAPIPathPrefix(raw) {
		return false
	}
	if path.Clean(raw) != raw || strings.HasSuffix(raw, "/") {
		return false
	}
	for _, segment := range strings.Split(strings.TrimPrefix(raw, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func validActorAPIPathPrefix(raw string) bool {
	return strings.HasPrefix(raw, "/api/") || strings.HasPrefix(raw, controlV1PathPrefix)
}

func normalizeActorAudience(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		parsed.RawFragment != "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawPath != "" {
		return ""
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return ""
	}
	return parsed.Scheme + "://" + strings.ToLower(parsed.Host)
}

func knowledgeCredentialRoute(path string) bool {
	const prefix = "/control/v1/knowledge/sources/"
	const suffix = "/credential"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return false
	}
	return knowledgeSourceID.MatchString(strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix))
}

func knowledgeSourcePurgeRoute(path string) bool {
	const prefix = "/control/v1/knowledge/sources/"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	source := strings.TrimPrefix(path, prefix)
	return !strings.Contains(source, "/") && knowledgeSourceID.MatchString(source)
}

// platformServiceControlEgressRoute admits the egress mark (GET, PUT) and the
// client approval routes: list (GET), cancel (POST) and one decision (POST
// approve|deny). Every dynamic segment is an actor identifier.
func platformServiceControlEgressRoute(method, requestPath string) bool {
	parts := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")
	if len(parts) < 5 || parts[0] != "control" || parts[1] != "v1" || parts[2] != "mcp-clients" || !validActorIdentifier(parts[3]) {
		return false
	}
	switch {
	case len(parts) == 5 && parts[4] == "egress-policy":
		return method == http.MethodGet || method == http.MethodPut
	case len(parts) == 5 && parts[4] == "approvals":
		return method == http.MethodGet
	case len(parts) == 6 && parts[4] == "approvals" && parts[5] == "cancel":
		return method == http.MethodPost
	case len(parts) == 7 && parts[4] == "approvals" && validActorIdentifier(parts[5]) && (parts[6] == "approve" || parts[6] == "deny"):
		return method == http.MethodPost
	}
	return false
}

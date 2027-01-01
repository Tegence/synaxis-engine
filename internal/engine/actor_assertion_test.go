package engine

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testActorJTISeq atomic.Int64

func newActorVerifier(t *testing.T) (*PlatformActorVerifier, ed25519.PrivateKey, time.Time) {
	t.Helper()
	seed := bytes.Repeat([]byte{0x7c}, ed25519.SeedSize)
	privateKey := ed25519.NewKeyFromSeed(seed)
	verifier, err := NewPlatformActorVerifier(
		"wsp_actor",
		"https://engine.example",
		privateKey.Public().(ed25519.PublicKey),
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.August, 1, 7, 0, 0, 0, time.UTC)
	verifier.now = func() time.Time { return now }
	return verifier, privateKey, now
}

func signActorAssertionForTest(
	t *testing.T,
	privateKey ed25519.PrivateKey,
	claims actorAssertionClaims,
) string {
	t.Helper()
	headerJSON, err := json.Marshal(actorAssertionHeader{
		Algorithm: "EdDSA",
		Type:      platformActorAssertionType,
	})
	if err != nil {
		t.Fatal(err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	header := base64.RawURLEncoding.EncodeToString(headerJSON)
	payload := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := header + "." + payload
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(
		ed25519.Sign(privateKey, []byte(signingInput)),
	)
}

func actorClaimsForTest(now time.Time, method, requestPath string, body []byte) actorAssertionClaims {
	hash := sha256.Sum256(body)
	return actorAssertionClaims{
		Issuer:      "synaxis-platform",
		Audience:    "https://engine.example",
		WorkspaceID: "wsp_actor",
		UserID:      "usr_actor",
		Role:        "operator",
		Method:      method,
		Path:        requestPath,
		BodySHA256:  base64.RawURLEncoding.EncodeToString(hash[:]),
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(90 * time.Second).Unix(),
		JTI:         fmt.Sprintf("assertion_%d", testActorJTISeq.Add(1)),
	}
}

func actorRequest(method, requestPath string, body []byte, assertion string) *http.Request {
	request := httptest.NewRequest(method, requestPath, bytes.NewReader(body))
	request.Header.Set(platformActorAssertionHeader, assertion)
	return request
}

func TestPlatformActorVerifierBindsEveryRequestAttribute(t *testing.T) {
	verifier, privateKey, now := newActorVerifier(t)
	body := []byte(`{"name":"Linear","group":"operations"}`)
	claims := actorClaimsForTest(now, http.MethodPost, "/api/servers", body)
	request := actorRequest(http.MethodPost, "/api/servers", body, signActorAssertionForTest(t, privateKey, claims))
	// A browser-controlled header cannot replace or influence the signed actor.
	request.Header.Set("X-Synaxis-User-ID", "usr_browser_spoof")
	request.Header.Set("X-Synaxis-User-Role", "owner")

	actor, err := verifier.VerifyRequest(request)
	if err != nil {
		t.Fatalf("verify valid assertion: %v", err)
	}
	if actor != (PlatformActor{WorkspaceID: "wsp_actor", UserID: "usr_actor", Role: "operator"}) {
		t.Fatalf("verified actor=%+v", actor)
	}
	if got := request.Header.Get("X-Synaxis-User-ID"); got != "usr_browser_spoof" {
		t.Fatalf("test request unexpectedly altered raw header=%q", got)
	}
	if got := readRequestTestBody(t, request); !bytes.Equal(got, body) {
		t.Fatalf("handler body=%q, want signed body=%q", got, body)
	}
	// Exact JTI replay inside the lifetime must be rejected.
	replayReq := actorRequest(http.MethodPost, "/api/servers", body, request.Header.Get(platformActorAssertionHeader))
	if _, err := verifier.VerifyRequest(replayReq); !errors.Is(err, ErrInvalidPlatformActorAssertion) {
		t.Fatalf("replayed actor assertion accepted: %v", err)
	}
}

func TestPlatformActorVerifierRejectsTamperingAndMismatches(t *testing.T) {
	verifier, privateKey, now := newActorVerifier(t)
	body := []byte(`{"name":"Linear"}`)
	baseClaims := actorClaimsForTest(now, http.MethodPost, "/api/servers", body)

	tests := []struct {
		name   string
		claims actorAssertionClaims
		method string
		path   string
		body   []byte
		mutate func(string) string
	}{
		{
			name:   "signature",
			claims: baseClaims,
			method: http.MethodPost,
			path:   "/api/servers",
			body:   body,
			mutate: func(token string) string {
				if token[len(token)-1] == 'A' {
					return token[:len(token)-1] + "B"
				}
				return token[:len(token)-1] + "A"
			},
		},
		{
			name: "expired",
			claims: func() actorAssertionClaims {
				claims := baseClaims
				claims.IssuedAt = now.Add(-2 * time.Minute).Unix()
				claims.ExpiresAt = now.Add(-time.Second).Unix()
				return claims
			}(),
			method: http.MethodPost, path: "/api/servers", body: body,
		},
		{
			name: "audience",
			claims: func() actorAssertionClaims {
				claims := baseClaims
				claims.Audience = "https://other-engine.example"
				return claims
			}(),
			method: http.MethodPost, path: "/api/servers", body: body,
		},
		{
			name: "workspace",
			claims: func() actorAssertionClaims {
				claims := baseClaims
				claims.WorkspaceID = "wsp_other"
				return claims
			}(),
			method: http.MethodPost, path: "/api/servers", body: body,
		},
		{
			name: "path",
			claims: func() actorAssertionClaims {
				claims := baseClaims
				claims.Path = "/api/logs"
				return claims
			}(),
			method: http.MethodPost, path: "/api/servers", body: body,
		},
		{
			name: "method",
			claims: func() actorAssertionClaims {
				claims := baseClaims
				claims.Method = http.MethodGet
				return claims
			}(),
			method: http.MethodPost, path: "/api/servers", body: body,
		},
		{
			name:   "body",
			claims: baseClaims,
			method: http.MethodPost,
			path:   "/api/servers",
			body:   []byte(`{"name":"GitHub"}`),
		},
		{
			name: "service actor outside control route",
			claims: func() actorAssertionClaims {
				claims := baseClaims
				claims.UserID = platformServiceActorID
				claims.Role = "service"
				return claims
			}(),
			method: http.MethodPost, path: "/api/servers", body: body,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertion := signActorAssertionForTest(t, privateKey, test.claims)
			if test.mutate != nil {
				assertion = test.mutate(assertion)
			}
			_, err := verifier.VerifyRequest(actorRequest(test.method, test.path, test.body, assertion))
			if !errors.Is(err, ErrInvalidPlatformActorAssertion) {
				t.Fatalf("verify mismatch error=%v, want invalid assertion", err)
			}
		})
	}

	// A differently escaped request path is not the exact normalized Engine
	// operation Platform signed, even if a router could decode it to the same
	// visible endpoint.
	rawPathRequest := actorRequest(
		http.MethodPost,
		"/api/servers",
		body,
		signActorAssertionForTest(t, privateKey, baseClaims),
	)
	rawPathRequest.URL.RawPath = "/api/%73ervers"
	if _, err := verifier.VerifyRequest(rawPathRequest); !errors.Is(err, ErrInvalidPlatformActorAssertion) {
		t.Fatalf("escaped-path assertion error=%v, want invalid assertion", err)
	}
}

func TestPlatformServiceActorAllowsOnlyExactLibraryPublicationRoutes(t *testing.T) {
	verifier, privateKey, now := newActorVerifier(t)
	candidatePath := "/api/library/artifacts/libart_candidate_123/publication-candidate"
	claimPath := "/api/library/artifacts/libart_candidate_123/publication-claim"
	for _, allowed := range []struct {
		name   string
		method string
		path   string
		body   []byte
	}{
		{name: "candidate", method: http.MethodGet, path: candidatePath},
		{name: "claim", method: http.MethodPost, path: claimPath, body: []byte(`{"artifactVersionId":"libartv_candidate_123","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`)},
	} {
		t.Run(allowed.name, func(t *testing.T) {
			claims := actorClaimsForTest(now, allowed.method, allowed.path, allowed.body)
			claims.UserID = platformServiceActorID
			claims.Role = "service"
			actor, err := verifier.VerifyRequest(actorRequest(allowed.method, allowed.path, allowed.body, signActorAssertionForTest(t, privateKey, claims)))
			if err != nil {
				t.Fatalf("verify publication %s service assertion: %v", allowed.name, err)
			}
			if actor.UserID != platformServiceActorID || actor.Role != "service" {
				t.Fatalf("service actor = %+v", actor)
			}
		})
	}

	for _, test := range []struct {
		name   string
		method string
		path   string
	}{
		{name: "wrong candidate method", method: http.MethodPost, path: candidatePath},
		{name: "wrong claim method", method: http.MethodGet, path: claimPath},
		{name: "unsafe artifact identifier", method: http.MethodGet, path: "/api/library/artifacts/artifact~123/publication-candidate"},
		{name: "extra path segment", method: http.MethodGet, path: candidatePath + "/extra"},
		{name: "other library resource", method: http.MethodGet, path: "/api/library/artifacts/libart_candidate_123"},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := actorClaimsForTest(now, test.method, test.path, nil)
			candidate.UserID = platformServiceActorID
			candidate.Role = "service"
			_, err := verifier.VerifyRequest(actorRequest(test.method, test.path, nil, signActorAssertionForTest(t, privateKey, candidate)))
			if !errors.Is(err, ErrInvalidPlatformActorAssertion) {
				t.Fatalf("service %s assertion error=%v, want invalid assertion", test.name, err)
			}
		})
	}
}

func TestHostedConsoleRequiresMachineTokenAndActorAssertion(t *testing.T) {
	verifier, privateKey, now := newActorVerifier(t)
	api := NewConsoleAPI(
		nil,
		nil,
		nil,
		"self-hosted-password",
		"test-session-secret",
		"https://engine.example",
		"https://app.example",
		"",
		WithAdminToken("machine-token"),
		WithLocalAdminAuth(true), // hosted verifier must still prevent this bypass.
		WithPlatformActorVerifier(verifier),
	)
	mux := http.NewServeMux()
	api.Routes(mux)

	claims := actorClaimsForTest(now, http.MethodGet, "/api/gateway", nil)
	validAssertion := signActorAssertionForTest(t, privateKey, claims)
	valid := actorRequest(http.MethodGet, "/api/gateway", nil, validAssertion)
	valid.Header.Set("Authorization", "Bearer machine-token")
	valid.Header.Set("X-Synaxis-User-ID", "usr_spoof")
	validResponse := httptest.NewRecorder()
	mux.ServeHTTP(validResponse, valid)
	if validResponse.Code != http.StatusOK {
		t.Fatalf("valid hosted actor request=%d body=%s", validResponse.Code, validResponse.Body.String())
	}

	local := api.signToken()
	for name, request := range map[string]*http.Request{
		"machine token only": requestWithBearer(http.MethodGet, "/api/gateway", "machine-token"),
		"assertion only":     actorRequest(http.MethodGet, "/api/gateway", nil, validAssertion),
		"local session":      requestWithBearer(http.MethodGet, "/api/gateway", local),
		"raw spoof": func() *http.Request {
			request := requestWithBearer(http.MethodGet, "/api/gateway", "machine-token")
			request.Header.Set("X-Synaxis-User-ID", "usr_spoof")
			return request
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), "assertion") {
				t.Fatalf("hosted %s status=%d body=%s", name, response.Code, response.Body.String())
			}
		})
	}

	if _, ok := api.authorize(valid); ok {
		t.Fatal("replayed assertion was unexpectedly authorized")
	}

	freshClaims := actorClaimsForTest(now, http.MethodGet, "/api/gateway", nil)
	freshAssertion := signActorAssertionForTest(t, privateKey, freshClaims)
	fresh := actorRequest(http.MethodGet, "/api/gateway", nil, freshAssertion)
	fresh.Header.Set("Authorization", "Bearer machine-token")
	fresh.Header.Set("X-Synaxis-User-ID", "usr_spoof")
	authorized, ok := api.authorize(fresh)
	if !ok {
		t.Fatal("valid assertion was not authorized")
	}
	actor, ok := PlatformActorFromContext(authorized.Context())
	if !ok || actor.UserID != "usr_actor" || actor.Role != "operator" || actor.WorkspaceID != "wsp_actor" {
		t.Fatalf("actor context=%+v ok=%v", actor, ok)
	}
	if got := api.approvalDecisionActor(authorized); got != "platform:usr_actor" {
		t.Fatalf("approval actor=%q", got)
	}
}

func requestWithBearer(method, requestPath, token string) *http.Request {
	request := httptest.NewRequest(method, requestPath, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	return request
}

func readRequestTestBody(t *testing.T, request *http.Request) []byte {
	t.Helper()
	body, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestValidActorAPIPathAcceptsOnlyConsoleAndControlV1Prefixes(t *testing.T) {
	for path, want := range map[string]bool{
		"/api/servers":                                     true,
		"/api/mcp-clients/mcpcli_1/revoke":                 true,
		"/control/v1/meta":                                 true,
		"/control/v1/mcp-clients":                          true,
		"/control/v1/mcp-clients/mcpcli_1/profile-binding": true,
		"/control/v1/run-correlations":                     true,
		// Only the exact v1 prefix: no other version, no look-alike prefix,
		// no bare prefix, and no trailing slash.
		"/control/v2/x":            false,
		"/control/v1":              false,
		"/control/v1/":             false,
		"/controlx":                false,
		"/controlx/v1/meta":        false,
		"/control/v10/meta":        false,
		"/control/V1/meta":         false,
		"/control":                 false,
		"/control/":                false,
		"/api":                     false,
		"/apix/servers":            false,
		"/control/v1/mcp-clients/": false,
		// Traversal that only normalizes into a control path fails the
		// path.Clean fixed-point check, as do escapes and control bytes.
		"/api/../control/v1":         false,
		"/api/../control/v1/meta":    false,
		"/control/v1/../api/servers": false,
		"/control/v1/./meta":         false,
		"/control/v1//meta":          false,
		"/control/v1/mcp%2Dclients":  false,
		"/control/v1/mcp\\clients":   false,
		"/control/v1/mcp\x00clients": false,
		// The MCP data plane and the signed runtime ingress are never
		// assertion-addressable.
		"/mcp":                              false,
		"/mcp/clients/codex":                false,
		"/runtime/clients/codex/activation": false,
		"":                                  false,
	} {
		if got := validActorAPIPath(path); got != want {
			t.Fatalf("validActorAPIPath(%q)=%t; want %t", path, got, want)
		}
	}
}

func TestPlatformServiceActorAllowsOnlyExactControlV1ServiceRoutes(t *testing.T) {
	verifier, privateKey, now := newActorVerifier(t)
	clientPath := "/control/v1/mcp-clients/mcpcli_service_123"
	bindingBody := []byte(`{"revision":1,"profileId":"aap_1","profileRevision":1,"policyDigest":"` + libraryDigest("policy") + `"}`)
	for _, allowed := range []struct {
		name   string
		method string
		path   string
		body   []byte
	}{
		{name: "meta", method: http.MethodGet, path: "/control/v1/meta"},
		{name: "run correlations", method: http.MethodGet, path: "/control/v1/run-correlations"},
		{name: "lifecycle state", method: http.MethodGet, path: clientPath + "/lifecycle-state"},
		{name: "connections", method: http.MethodGet, path: clientPath + "/connections"},
		{name: "activation snapshot", method: http.MethodGet, path: clientPath + "/activation-snapshot"},
		{name: "bind profile", method: http.MethodPut, path: clientPath + "/profile-binding", body: bindingBody},
		{name: "unbind profile", method: http.MethodDelete, path: clientPath + "/profile-binding", body: []byte(`{"revision":2}`)},
		// Connecting a member's workload client; the handlers limit both to
		// workload clients and PATCH to libraryProjection plus revision.
		{name: "set library projection", method: http.MethodPatch, path: clientPath, body: []byte(`{"libraryProjection":"private_outputs","revision":1}`)},
		{name: "namespaces", method: http.MethodPut, path: clientPath + "/namespaces", body: []byte(`{"connectionNamespaceIds":[],"connectionIds":[],"revision":1}`)},
	} {
		t.Run(allowed.name, func(t *testing.T) {
			claims := actorClaimsForTest(now, allowed.method, allowed.path, allowed.body)
			claims.UserID = platformServiceActorID
			claims.Role = "service"
			actor, err := verifier.VerifyRequest(actorRequest(allowed.method, allowed.path, allowed.body, signActorAssertionForTest(t, privateKey, claims)))
			if err != nil {
				t.Fatalf("verify %s service assertion: %v", allowed.name, err)
			}
			if actor.UserID != platformServiceActorID || actor.Role != "service" {
				t.Fatalf("service actor = %+v", actor)
			}
		})
	}

	for _, test := range []struct {
		name   string
		method string
		path   string
	}{
		{name: "list clients", method: http.MethodGet, path: "/control/v1/mcp-clients"},
		{name: "register client", method: http.MethodPost, path: "/control/v1/mcp-clients"},
		{name: "read client", method: http.MethodGet, path: clientPath},
		{name: "patch namespaces", method: http.MethodPatch, path: clientPath + "/namespaces"},
		{name: "replace client", method: http.MethodPut, path: clientPath},
		{name: "unsafe patch identifier", method: http.MethodPatch, path: "/control/v1/mcp-clients/mcpcli~123"},
		{name: "unsafe namespaces identifier", method: http.MethodPut, path: "/control/v1/mcp-clients/mcpcli~123/namespaces"},
		{name: "extra namespaces segment", method: http.MethodPut, path: clientPath + "/namespaces/extra"},
		{name: "oauth reset", method: http.MethodPost, path: clientPath + "/oauth-client/reset"},
		{name: "revoke", method: http.MethodPost, path: clientPath + "/revoke"},
		{name: "wrong binding method", method: http.MethodPost, path: clientPath + "/profile-binding"},
		{name: "wrong snapshot method", method: http.MethodPost, path: clientPath + "/activation-snapshot"},
		{name: "wrong lifecycle method", method: http.MethodPost, path: clientPath + "/lifecycle-state"},
		{name: "wrong connections method", method: http.MethodPost, path: clientPath + "/connections"},
		{name: "unsafe lifecycle identifier", method: http.MethodGet, path: "/control/v1/mcp-clients/mcpcli~123/lifecycle-state"},
		{name: "extra lifecycle segment", method: http.MethodGet, path: clientPath + "/lifecycle-state/extra"},
		{name: "wrong meta method", method: http.MethodPost, path: "/control/v1/meta"},
		{name: "wrong feed method", method: http.MethodPost, path: "/control/v1/run-correlations"},
		{name: "feed sub-resource", method: http.MethodGet, path: "/control/v1/run-correlations/lrc_1"},
		{name: "unsafe client identifier", method: http.MethodGet, path: "/control/v1/mcp-clients/mcpcli~123/activation-snapshot"},
		{name: "extra path segment", method: http.MethodGet, path: clientPath + "/activation-snapshot/extra"},
		{name: "other client operation", method: http.MethodGet, path: clientPath + "/skill-authoring-lease"},
		{name: "future version", method: http.MethodGet, path: "/control/v2/meta"},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := actorClaimsForTest(now, test.method, test.path, nil)
			candidate.UserID = platformServiceActorID
			candidate.Role = "service"
			_, err := verifier.VerifyRequest(actorRequest(test.method, test.path, nil, signActorAssertionForTest(t, privateKey, candidate)))
			if !errors.Is(err, ErrInvalidPlatformActorAssertion) {
				t.Fatalf("service %s assertion error=%v, want invalid assertion", test.name, err)
			}
		})
	}
}

func TestPlatformServiceActorAllowsOnlyWorkspaceApprovalDecisions(t *testing.T) {
	verifier, privateKey, now := newActorVerifier(t)
	for _, allowed := range []struct {
		name string
		path string
	}{
		{name: "approve prefixed", path: "/api/approvals/prk_123/approve"},
		{name: "deny raw", path: "/api/approvals/abc123/deny"},
	} {
		t.Run(allowed.name, func(t *testing.T) {
			claims := actorClaimsForTest(now, http.MethodPost, allowed.path, nil)
			claims.UserID = platformServiceActorID
			claims.Role = "service"
			actor, err := verifier.VerifyRequest(actorRequest(http.MethodPost, allowed.path, nil, signActorAssertionForTest(t, privateKey, claims)))
			if err != nil {
				t.Fatalf("verify %s service assertion: %v", allowed.name, err)
			}
			if actor.UserID != platformServiceActorID || actor.Role != "service" {
				t.Fatalf("service actor = %+v", actor)
			}
		})
	}

	for _, test := range []struct {
		name   string
		method string
		path   string
	}{
		{name: "get approval", method: http.MethodGet, path: "/api/approvals/prk_123/approve"},
		{name: "private approval", method: http.MethodPost, path: "/api/approvals/private_0123456789abcdef0123456789abcdef/approve"},
		{name: "private prefixed approval", method: http.MethodPost, path: "/api/approvals/prk_private_0123456789abcdef0123456789abcdef/deny"},
		{name: "always-allow", method: http.MethodPost, path: "/api/approvals/prk_123/always-allow"},
		{name: "approve-retry", method: http.MethodPost, path: "/api/approvals/prk_123/approve-retry"},
		{name: "list approvals", method: http.MethodGet, path: "/api/approvals"},
		{name: "extra segment", method: http.MethodPost, path: "/api/approvals/prk_123/approve/extra"},
		{name: "unsafe id", method: http.MethodPost, path: "/api/approvals/prk~123/approve"},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := actorClaimsForTest(now, test.method, test.path, nil)
			claims.UserID = platformServiceActorID
			claims.Role = "service"
			if _, err := verifier.VerifyRequest(actorRequest(test.method, test.path, nil, signActorAssertionForTest(t, privateKey, claims))); !errors.Is(err, ErrInvalidPlatformActorAssertion) {
				t.Fatalf("service %s assertion error=%v, want invalid assertion", test.name, err)
			}
		})
	}
}

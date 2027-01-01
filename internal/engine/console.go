package engine

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"narthex/backend/internal/ratelimit"
)

type callTriageLock struct {
	mu   sync.Mutex
	refs int
}

// connector is the console's view of the OAuth connect flow — the subset of
// *Connector that handleConnect / handleOAuthCallback drive. It exists as an
// interface purely as a test seam: StartConnect's first step is network
// Discovery (SSRF-blocked against loopback), so a fake lets us assert what
// creds reach StartConnect without standing up a real authorization server.
// *Connector satisfies it, so production wiring is unchanged.
type connector interface {
	StartConnect(ctx context.Context, actorSubject, name, label, group, url, redirectURI string, sc *StaticCreds) (ConnectStartResult, error)
	StartMemberConnect(ctx context.Context, account Account, subject, redirectURI string) (ConnectStartResult, error)
}

type managedConnector interface {
	StartManagedConnect(ctx context.Context, actorSubject, name, label, group, upstreamURL, provider, scope string) (ConnectStartResult, error)
	StartManagedMemberConnect(ctx context.Context, account Account, subject string) (ConnectStartResult, error)
	StartBundleConnect(ctx context.Context, actorSubject string, targets []BundleTarget, redirectURI string, managed bool, sc *StaticCreds) (ConnectStartResult, error)
	FinishManagedConnect(ctx context.Context, actorSubject, state, browserProof, code string, denied bool, authorize func(context.Context, Account, bool) error) (ConnectCompleteResult, error)
}

// ConsoleAPI is the management API the web console talks to — folded INTO the
// engine process so add/delete/rename/connect reflect in the live MCP server
// immediately (no separate service, no cross-process reload).
type ConsoleAPI struct {
	browserSignIn    *BrowserSignInService
	accountOAuth     *LinkedAccountOAuth
	managedMCPOAuth  *ManagedMCPOAuth
	store            AccountStore
	connStore        ConnectorStore      // store's connector facet; nil = connectors unsupported (501)
	nsStore          NamespaceStore      // store's endpoint-bundle facet; nil = endpoints unsupported (501)
	apprLog          ApprovalLog         // store's approval facet; nil = approvals unsupported (501)
	audit            AuditSink           // store's audit facet; nil = call detail/replay unsupported (501)
	triage           AuditTriage         // store's triage facet; nil = flagged decisions unsupported (501)
	usage            *UsageGate          // nil = self-hosted/unlimited
	skillStore       SkillStore          // store's skills facet; nil = skills unsupported (501)
	skillFetcher     SkillSourceFetcher  // git-fetch seam for skill-source sync; defaults to gitFetcher
	libraryStore     LibraryStore        // store's portable Library v2 facet; nil = library unsupported (501)
	memoryStore      LibraryMemoryStore  // durable, surface-scoped Library memory facet
	draftGenerator   SkillDraftGenerator // server-side only; nil = creator unavailable (503)
	gw               *Gateway
	conn             connector
	passwordDigest   [sha256.Size]byte
	passwordFacts    consolePasswordFacts // safe classes only, for /api/posture (posture.go)
	adminTokenDigest [sha256.Size]byte
	knowledgeKey     []byte
	hasAdminToken    bool
	localAdminAuth   bool
	actorVerifier    *PlatformActorVerifier
	revokeOAuth      func(context.Context) error
	oauthApps        OAuthApps
	secret           []byte
	selfURL          string   // engine's own public base (issuer)
	consoleURL       string   // where to bounce the browser after OAuth
	origins          []string // CORS allowlist (comma-separated CONSOLE_ORIGIN)
	// readinessCheck verifies the durable store backing this Engine. It is
	// intentionally separate from the authenticated account-health endpoint:
	// a readiness probe must not fan out to upstream providers or disclose
	// provider state.
	readinessCheck func(context.Context) error
	// loginThrottle bounds online brute-force attempts against the shared
	// console password. Denial is backoff-by-429, never a lockout: the engine
	// is single-user by design and the administrator must not be lockable.
	loginThrottle *ratelimit.Limiter
	// trustProxyHeaders switches loginThrottle's key from RemoteAddr to the
	// trusted last hop of X-Forwarded-For. See WithTrustProxyHeaders: this
	// must only be enabled behind an operator-controlled reverse proxy.
	trustProxyHeaders bool
	// lifecycleCtx is cancelled before graceful HTTP shutdown begins. /readyz
	// uses it to stop advertising a draining Engine as ready while /healthz
	// remains the small process-liveness probe.
	lifecycleCtx context.Context
	// engineVersion and provisionGeneration are reported verbatim on
	// GET /control/v1/meta. Both are opaque to the Engine: the version is a
	// build label and the generation is a hosted pinning number.
	engineVersion       string
	provisionGeneration int64
	// workloadTokens mints brokered workload-client access tokens (the OAuth
	// server's IssueResourceAccess). nil leaves the workload-token route and
	// the workload-clients capability unavailable.
	workloadTokens WorkloadTokenIssuer
	triageMu       sync.Mutex
	triageLocks    map[int64]*callTriageLock
}

func (c *ConsoleAPI) lockCallTriage(id int64) func() {
	c.triageMu.Lock()
	if c.triageLocks == nil {
		c.triageLocks = map[int64]*callTriageLock{}
	}
	entry := c.triageLocks[id]
	if entry == nil {
		entry = &callTriageLock{}
		c.triageLocks[id] = entry
	}
	entry.refs++
	c.triageMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		c.triageMu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(c.triageLocks, id)
		}
		c.triageMu.Unlock()
	}
}

// callRecordIsPrivate reports whether rec belongs to a personal connection,
// or nil when neither the row nor a live connection can tell.
func (c *ConsoleAPI) callRecordIsPrivate(rec CallRecord) *bool {
	private := rec.AccountOwnerSubject != ""
	if !private {
		a, found := c.store.Account(rec.Account)
		// A row bound to an incarnation also records its owner, if it had one.
		if !found && rec.AccountIncarnationID == "" {
			return nil
		}
		private = found && a.IsPersonal()
	}
	return &private
}

// ConsoleOption configures optional management API behavior without forcing
// self-hosted callers to provide platform-only settings.
type ConsoleOption func(*ConsoleAPI)

// WithAdminToken enables machine-to-machine access to protected management
// endpoints. Only its digest and a purpose-derived knowledge signing key are kept,
// and presented tokens are compared to that digest in constant time.
//
// An empty token leaves machine access disabled.
func WithAdminToken(token string) ConsoleOption {
	digest := sha256.Sum256([]byte(token))
	enabled := token != ""
	return func(c *ConsoleAPI) {
		if !enabled {
			return
		}
		c.adminTokenDigest = digest
		c.knowledgeKey = knowledgeSigningKey(token)
		c.hasAdminToken = true
	}
}

// WithLocalAdminAuth controls the password-issued local management session.
// Hosted engines disable it and rely exclusively on the server-side machine
// credential; self-hosted engines keep it enabled by default.
func WithLocalAdminAuth(enabled bool) ConsoleOption {
	return func(c *ConsoleAPI) {
		c.localAdminAuth = enabled
	}
}

// WithTrustProxyHeaders switches the login-throttle rate-limit key from
// r.RemoteAddr to the last entry of a present X-Forwarded-For header (see
// ratelimit.ClientIP). Leaving it disabled (the default) preserves the
// original RemoteAddr-only behavior.
//
// Enable this ONLY when the Engine sits directly behind exactly one
// reverse-proxy hop the operator controls (nginx, Caddy, Traefik, Cloudflare
// Tunnel, ...). The Engine binary has no TLS of its own, so a self-hosted
// deployment almost always runs behind such a proxy — without this option,
// every request's RemoteAddr is the proxy's own fixed address, so every real
// client shares one rate-limit bucket and a single attacker can exhaust it to
// lock out the legitimate administrator. Enabling it when the Engine is
// otherwise directly reachable, or behind more than one untrusted hop, lets
// an attacker spoof X-Forwarded-For to pick their own rate-limit key instead.
func WithTrustProxyHeaders(enabled bool) ConsoleOption {
	return func(c *ConsoleAPI) {
		c.trustProxyHeaders = enabled
	}
}

// WithPlatformActorVerifier enables the hosted Platform-to-Engine identity
// boundary. When configured, every protected management request must present
// both the Engine machine token and a valid request-bound Platform assertion.
// Leaving it unset retains self-hosted local-admin compatibility.
func WithPlatformActorVerifier(verifier *PlatformActorVerifier) ConsoleOption {
	return func(c *ConsoleAPI) {
		c.actorVerifier = verifier
	}
}

// WithOAuthRevoker wires the workspace-wide MCP authorization revocation
// operation used by the closed Platform when a member loses Engine access.
func WithOAuthRevoker(revoke func(context.Context) error) ConsoleOption {
	return func(c *ConsoleAPI) {
		c.revokeOAuth = revoke
	}
}

// WithUsageGate exposes the hosted usage report and signed-grant control
// endpoints. Leaving it unset preserves unlimited self-hosted behavior.
func WithUsageGate(gate *UsageGate) ConsoleOption {
	return func(c *ConsoleAPI) {
		c.usage = gate
	}
}

// WithReadinessCheck configures the bounded durable-store check performed by
// the public /readyz probe. A nil check preserves the lightweight local test
// and embedded-server behavior; production supplies a query against the
// token-generation store, which also verifies Postgres connectivity.
func WithReadinessCheck(check func(context.Context) error) ConsoleOption {
	return func(c *ConsoleAPI) {
		c.readinessCheck = check
	}
}

// WithLifecycleContext lets /readyz report an Engine as unavailable as soon
// as shutdown begins. Passing nil deliberately behaves like an uncancelled
// context so option callers cannot accidentally make a newly-created API
// permanently unready.
func WithLifecycleContext(ctx context.Context) ConsoleOption {
	if ctx == nil {
		ctx = context.Background()
	}
	return func(c *ConsoleAPI) {
		c.lifecycleCtx = ctx
	}
}

// WithSkillFetcher overrides the git-fetch seam used by skill-source sync
// (default: gitFetcher, which shells out to the system `git` binary). Tests
// use this to supply a fake fetcher with canned files, so skills console
// tests never touch a real repository or subprocess.
func WithSkillFetcher(f SkillSourceFetcher) ConsoleOption {
	return func(c *ConsoleAPI) {
		c.skillFetcher = f
	}
}

// WithSkillDraftGenerator enables server-side LLM-backed draft creation. The
// generator receives a bounded prompt but no browser credentials, connection
// secrets, or ability to publish/bind a skill. A nil generator deliberately
// leaves POST /api/library/skill-drafts unavailable.
func WithSkillDraftGenerator(generator SkillDraftGenerator) ConsoleOption {
	return func(c *ConsoleAPI) {
		c.draftGenerator = generator
	}
}

func NewConsoleAPI(store AccountStore, gw *Gateway, conn *Connector, password, secret, selfURL, consoleURL, origin string, options ...ConsoleOption) *ConsoleAPI {
	var origins []string
	for _, o := range strings.Split(origin, ",") {
		if o = strings.TrimSpace(o); o != "" {
			origins = append(origins, strings.TrimRight(o, "/"))
		}
	}
	// Decide connector/approval support once: stores without the facet get
	// 501s from the corresponding endpoints instead of runtime surprises.
	caps := resolveStoreCapabilities(store)
	api := &ConsoleAPI{
		store: store, connStore: caps.Connectors, nsStore: caps.Namespaces, apprLog: caps.Approvals, audit: caps.Audit, triage: caps.Triage, skillStore: caps.Skills, libraryStore: caps.Library, memoryStore: caps.Memory, gw: gw, conn: conn, passwordDigest: sha256.Sum256([]byte(password)), secret: []byte(secret),
		selfURL: strings.TrimRight(selfURL, "/"), consoleURL: strings.TrimRight(consoleURL, "/"), origins: origins, localAdminAuth: true, lifecycleCtx: context.Background(),
		loginThrottle: ratelimit.New(10, 5*time.Minute),
		skillFetcher:  newGitFetcher(),
	}
	api.passwordFacts = consolePasswordFactsFor(password, secret)
	for _, option := range options {
		if option != nil {
			option(api)
		}
	}
	return api
}

// serverDTO is the legacy self-hosted management transport. Management clients
// key accounts by uuid; the engine's unique key is Name, so uuid == Name.
type serverDTO struct {
	UUID                  string `json:"uuid"`
	Name                  string `json:"name"`       // legacy alias for ToolPrefix
	Namespace             string `json:"namespace"`  // legacy alias for ToolPrefix
	ToolPrefix            string `json:"toolPrefix"` // stable tool/account key
	DisplayName           string `json:"displayName"`
	ConnectionNamespace   string `json:"connectionNamespace"` // display label for legacy clients
	ConnectionNamespaceID string `json:"connectionNamespaceId,omitempty"`
	ConnectionScope       string `json:"connectionScope,omitempty"`
	OwnerSubject          string `json:"ownerSubject,omitempty"`
	Revision              int64  `json:"revision,omitempty"`
	Group                 string `json:"group"` // legacy alias for ConnectionNamespace
	Transport             string `json:"transport"`
	URL                   string `json:"url"`
	Status                string `json:"status"`
	ErrorStatus           string `json:"errorStatus"`
	Description           string `json:"description"`
	AuthState             string `json:"authState"`
	ConnectURL            string `json:"connectUrl,omitempty"`
	// ReadOnly mirrors Account.ReadOnly for legacy management clients.
	ReadOnly bool `json:"readOnly"`
	// AskBeforeDestructive: a person approves every call of a tool that
	// deletes or destroys, unless the tool has a preset of its own.
	AskBeforeDestructive bool `json:"askBeforeDestructive"`
	// MemberCredentials: each member's agent calls this connection with that
	// member's own account.
	MemberCredentials bool `json:"memberCredentials,omitempty"`
	// CallerDelegated marks a caller-delegated account (approvals happen at
	// its upstream); the same block as the control-v1 connection DTO.
	CallerDelegated *callerDelegatedDTO `json:"callerDelegated,omitempty"`
	// InitialVerification is populated only on token-auth creation (POST /api/servers)
	// so callers can surface truthful "saved, not live yet" recovery without
	// asking the user to create a duplicate connection.
	InitialVerification *initialVerificationDTO `json:"initialVerification,omitempty"`
	// OAuthApp is present when the connection signs in with its own
	// pre-registered OAuth app, whose credentials POST .../connect can replace.
	// Only serverDTOs sets it, and only for an actor who may do that.
	OAuthApp *oauthAppDTO `json:"oauthApp,omitempty"`
	// SignedInBy is Account.CredentialSubject, for the same actors. Only
	// serverDTOs sets it.
	SignedInBy string `json:"signedInBy,omitempty"`
}

// initialVerificationDTO reports the outcome of the initial live check after
// saving a bearer-token connection. Error copy is always sanitized by
// toolListingFailurePresentation; bearer tokens and raw upstream bodies never
// appear here.
type initialVerificationDTO struct {
	Verified  bool   `json:"verified"`
	ToolCount int    `json:"toolCount,omitempty"`
	Code      string `json:"code,omitempty"`
	Error     string `json:"error,omitempty"`
	Recovery  string `json:"recovery,omitempty"`
}

// oauthAppDTO is the secret-free projection of a pre-registered OAuth app.
// The client secret is reported only as set.
type oauthAppDTO struct {
	ClientID        string `json:"clientId,omitempty"`
	Scope           string `json:"scope"`
	ClientSecretSet bool   `json:"clientSecretSet"`
	Managed         bool   `json:"managed,omitempty"`
	ManagedProvider string `json:"managedProvider,omitempty"`
}

func newOAuthAppDTO(a Account) *oauthAppDTO {
	if a.AuthMode != "oauth" || !hasStaticOAuthApp(a) {
		return nil
	}
	if isManagedMCPAccount(a) {
		return &oauthAppDTO{
			Scope:           a.Scope,
			Managed:         true,
			ManagedProvider: ManagedMCPProviderForURL(a.URL),
		}
	}
	return &oauthAppDTO{ClientID: a.ClientID, Scope: a.Scope, ClientSecretSet: a.ClientSecret != ""}
}

// serverDTOs projects accounts for one actor. Every console response that
// returns a connection goes through it, so oauthApp reaches only an actor who
// may manage that connection: the boundary handleConnect enforces. namespaces
// carries ownership lookups the caller already made.
func (c *ConsoleAPI) serverDTOs(ctx context.Context, actor PlatformActor, namespaces *namespaceCache, accounts []Account) []serverDTO {
	if !connectionNamespaceAdministrator(actor) {
		c.loadOwnershipNamespaces(ctx, namespaces, accounts)
	}
	out := make([]serverDTO, 0, len(accounts))
	for _, a := range accounts {
		dto := toDTO(a)
		if canManageAccountPreloaded(actor, a, namespaces.byID) {
			dto.OAuthApp = newOAuthAppDTO(a)
			dto.SignedInBy = credentialPerson(a)
		}
		out = append(out, dto)
	}
	return out
}

func (c *ConsoleAPI) serverDTO(ctx context.Context, actor PlatformActor, a Account) serverDTO {
	return c.serverDTOs(ctx, actor, newNamespaceCache(), []Account{a})[0]
}

// toDTO is the part of the projection that does not depend on the actor.
func toDTO(a Account) serverDTO {
	display := a.Label
	if display == "" {
		display = a.Name
	}
	auth := "needs_auth"
	switch {
	case a.AuthMode == "token":
		auth = "token"
	case a.AccessToken != "" || a.RefreshToken != "":
		auth = "connected"
	}
	return serverDTO{
		UUID: a.Name, Name: a.Name, Namespace: a.Name, ToolPrefix: a.Name, DisplayName: display,
		ConnectionNamespace: a.Group, ConnectionNamespaceID: a.ConnectionNamespaceID,
		ConnectionScope: string(a.ConnectionScope), OwnerSubject: a.OwnerSubject, Revision: a.Revision, Group: a.Group,
		Transport: "http", URL: a.URL, Status: "", ErrorStatus: "NONE", AuthState: auth,
		ReadOnly: a.ReadOnly, AskBeforeDestructive: a.AsksBeforeDestructive(), MemberCredentials: a.MemberCredentials,
		CallerDelegated: newCallerDelegatedDTO(a),
	}
}

// consoleMux is where the console's routes are registered: the Engine's
// *http.ServeMux, or a test's recorder that lists every one of them
// (route_access_test.go).
type consoleMux interface {
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

func (c *ConsoleAPI) Routes(mux consoleMux) {
	c.knowledgeRoutes(mux)
	pub := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if c.cors(w, r) {
				return
			}
			fn(w, r)
		}
	}
	sec := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if c.cors(w, r) {
				return
			}
			authorized, ok := c.authorize(r)
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			fn(w, authorized)
		}
	}
	// service is sec for the workspace-wide controls that only Platform's own
	// service actor may use on a hosted Engine. A member's assertion, whatever
	// the role, is refused: Platform decides who may ask, then calls as itself.
	service := func(fn http.HandlerFunc) http.HandlerFunc {
		return sec(func(w http.ResponseWriter, r *http.Request) {
			if c.actorVerifier != nil {
				actor, ok := PlatformActorFromContext(r.Context())
				if !ok || actor.Role != "service" || actor.UserID != platformServiceActorID {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "this route requires the Platform service"})
					return
				}
			}
			fn(w, r)
		})
	}
	// Deliberately separate from /api/health: these public probes never expose
	// account or upstream health details. /healthz is process liveness, while
	// /readyz verifies the durable store and refuses traffic during draining.
	mux.HandleFunc("/healthz", pub(c.handleLiveness))
	mux.HandleFunc("/readyz", pub(c.handleReadiness))
	mux.HandleFunc("/api/auth", pub(c.handleAuthStatus))
	if c.localAdminAuth {
		mux.HandleFunc("/api/login", pub(c.handleLogin))
	}
	mux.HandleFunc("/api/oauth/callback", pub(c.handleOAuthCallback)) // hands state+code to the console, no bearer
	mux.HandleFunc("/api/oauth/complete", sec(c.handleOAuthComplete))
	mux.HandleFunc("/api/oauth/bundle-connect", sec(c.handleBundleConnect))
	mux.HandleFunc("/api/gateway", sec(c.handleGateway))
	mux.HandleFunc("/api/health", sec(c.handleHealth))
	mux.HandleFunc("/api/uptime", sec(c.handleUptime))
	mux.HandleFunc("/api/logs", sec(c.handleLogs))
	mux.HandleFunc("/api/logs/{id}", sec(c.handleLogByID))
	mux.HandleFunc("/api/logs/{id}/replay", sec(c.handleLogReplay))
	mux.HandleFunc("/api/logs/{id}/triage", sec(c.handleLogTriage))
	mux.HandleFunc("/api/activity/calls", sec(c.handleActivityCalls))
	mux.HandleFunc("/api/activity/summary", sec(c.handleActivitySummary))
	mux.HandleFunc("/api/servers", sec(c.handleServers))
	mux.HandleFunc("/api/account-oauth/{provider}/start", sec(c.linkedOAuthHandler(apiWire, false)))
	mux.HandleFunc("/api/account-oauth/{provider}/complete", sec(c.linkedOAuthHandler(apiWire, true)))
	mux.HandleFunc("/api/browser-sign-ins", sec(c.browserSignInHandler(apiWire, "list")))
	mux.HandleFunc("/api/browser-sign-ins/start", sec(c.browserSignInHandler(apiWire, "start")))
	for _, action := range []string{"view", "save", "cancel", "submit"} {
		mux.HandleFunc("/api/browser-sign-ins/{flowId}/"+action, sec(c.browserSignInHandler(apiWire, action)))
	}
	mux.HandleFunc("/api/website-accounts/{accountId}", sec(c.websiteAccountHandler(apiWire, false)))
	mux.HandleFunc("/api/website-accounts/{accountId}/disconnect", sec(c.websiteAccountHandler(apiWire, true)))
	mux.HandleFunc("/api/connection-model", sec(c.handleConnectionModel))
	mux.HandleFunc("/api/posture", sec(c.handlePosture))
	mux.HandleFunc("/api/linked-accounts", sec(c.integrationAccountHandler(apiWire, "create")))
	mux.HandleFunc("/api/linked-accounts/{accountId}", sec(c.integrationAccountHandler(apiWire, "account")))
	mux.HandleFunc("/api/linked-accounts/{accountId}/token", sec(c.integrationAccountHandler(apiWire, "token")))
	mux.HandleFunc("/api/connections/{id}/accounts", sec(c.linkedAccountHandler(apiWire, "create")))
	mux.HandleFunc("/api/connections/{id}/accounts/{accountId}", sec(c.linkedAccountHandler(apiWire, "account")))
	mux.HandleFunc("/api/connections/{id}/accounts/{accountId}/token", sec(c.linkedAccountHandler(apiWire, "token")))
	mux.HandleFunc("/api/servers/{id}", sec(c.handleServerByID))
	mux.HandleFunc("/api/servers/{id}/connect", sec(c.handleConnect))
	mux.HandleFunc("/api/servers/{id}/token", sec(c.handleToken))
	mux.HandleFunc("/api/servers/{id}/tools", sec(c.handleTools))
	mux.HandleFunc("POST /api/servers/{id}/tools/refresh", sec(c.handleToolsRefresh))
	mux.HandleFunc("/api/servers/{id}/tools/{tool}", sec(c.handleToolPolicy))
	mux.HandleFunc("/api/servers/{id}/tool-review", sec(c.handleToolReview))
	mux.HandleFunc("GET /api/tool-reviews", sec(c.handleToolReviews))
	mux.HandleFunc("/api/member-credentials", sec(c.handleMemberCredentials))
	mux.HandleFunc("/api/member-credentials/{id}", sec(c.handleMemberCredential))
	mux.HandleFunc("/api/member-credentials/{id}/connect", sec(c.handleMemberCredentialConnect))
	mux.HandleFunc("/api/member-credentials/{id}/token", sec(c.handleMemberCredentialToken))
	// Connection namespaces are credential ownership folders. They are wholly
	// distinct from /api/namespaces below, which remains the legacy endpoint
	// bundle API for shared MCP delivery.
	mux.HandleFunc("/api/connection-namespaces", sec(c.handleConnectionNamespaces))
	mux.HandleFunc("/api/connection-namespaces/{id}", sec(c.handleConnectionNamespaceByID))
	mux.HandleFunc("/api/connection-namespaces/{id}/managers", sec(c.handleConnectionNamespaceManagers))
	mux.HandleFunc("/api/connection-namespaces/{id}/managers/{subject}", sec(c.handleConnectionNamespaceManagerBySubject))
	// MCP clients are subject-bound registrations for scoped delivery. The
	// console never mints credentials or accepts an OAuth client ID directly;
	// binding remains in the signed consent path.
	mux.HandleFunc("/api/connection-grants", sec(c.handleConnectionGrants))
	mux.HandleFunc("/api/connection-grants/{id}", sec(c.handleConnectionGrantByID))
	mux.HandleFunc("/api/connection-grants/{id}/revoke", sec(c.handleConnectionGrantRevoke))
	mux.HandleFunc("/control/v1/connection-grants", c.controlV1(c.handleConnectionGrants))
	mux.HandleFunc("/control/v1/connection-grants/{id}", c.controlV1(c.handleConnectionGrantByID))
	mux.HandleFunc("/control/v1/connection-grants/{id}/revoke", c.controlV1(c.handleConnectionGrantRevoke))
	mux.HandleFunc("/control/v1/connection-grants/{id}/recipients", c.controlV1(c.handleConnectionGrantRecipients))
	mux.HandleFunc("/control/v1/subjects/{subject}/access", c.controlV1(c.handleSubjectAccess))
	mux.HandleFunc("/control/v1/subjects/{subject}/connections", c.controlV1(c.handleSubjectConnections))
	mux.HandleFunc("/api/mcp-clients", sec(c.handleMCPClients))
	mux.HandleFunc("/api/mcp-clients/{id}", sec(c.handleMCPClientByID))
	mux.HandleFunc("/api/mcp-clients/{id}/namespaces", sec(c.handleMCPClientNamespaces))
	mux.HandleFunc("/api/mcp-clients/{id}/oauth-client/reset", sec(c.handleMCPClientOAuthReset))
	mux.HandleFunc("/api/mcp-clients/{id}/revoke", sec(c.handleMCPClientRevoke))
	// /control/v1 is the versioned machine-to-machine contract
	// (docs/CONTROL_V1.md). The routes share the handlers and stores above and
	// differ only at the wire boundary: the same CORS and credential chain as
	// sec, then problem-details failures, an echoed correlation ID, retry
	// convergence, and Idempotency-Key support. Every route added here must be
	// added to the contract document in the same change.
	mux.HandleFunc("/control/v1/meta", c.controlV1(c.handleControlMeta))
	mux.HandleFunc("/control/v1/workload-clients", c.controlV1(c.handleServiceWorkloadClients))
	mux.HandleFunc("/control/v1/workload-clients/{id}", c.controlV1(c.handleServiceWorkloadClients))
	mux.HandleFunc("/control/v1/workload-clients/{id}/revoke", c.controlV1(c.handleServiceWorkloadClients))
	mux.HandleFunc("/control/v1/mcp-clients", c.controlV1(c.handleControlMCPClients))
	mux.HandleFunc("/control/v1/mcp-clients/{id}", c.controlV1(c.handleControlMCPClientByID))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/personal-connections", c.controlV1(c.handlePersonalWorkloadConnections))
	c.registerEgressControlRoutes(mux)
	mux.HandleFunc("/control/v1/mcp-clients/{id}/namespaces", c.controlV1(c.handleControlMCPClientNamespaces))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/oauth-client/reset", c.controlV1(c.handleControlMCPClientOAuthReset))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/revoke", c.controlV1(c.handleControlMCPClientRevoke))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/profile-binding", c.controlV1(c.handleControlMCPClientProfileBinding))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/connection-evidence", c.controlV1(c.handleControlMCPClientConnectionEvidence))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/lifecycle-state", c.controlV1(c.handleControlMCPClientLifecycleState))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/connections", c.controlV1(c.handleControlMCPClientConnections))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/activation-snapshot", c.controlV1(c.handleControlMCPClientActivationSnapshot))
	// The Platform service mints a short-lived workload bearer here. Its
	// success body is a credential, so the route skips Idempotency-Key replay
	// (which would persist that body at rest) but keeps the rest of the v1
	// boundary.
	mux.HandleFunc("/control/v1/mcp-clients/{id}/workload-token", c.controlV1Credential(c.handleControlMCPClientWorkloadToken))
	mux.HandleFunc("/control/v1/run-correlations", c.controlV1(c.handleControlRunCorrelations))
	// The subject-scoped Library group: a hosting control plane reads one
	// member's owned and granted artifacts, serves an exact version body only
	// under that scope, and manages exact-version grants. The subject travels
	// in X-Synaxis-Subject because a signed actor assertion binds a bare path.
	mux.HandleFunc("/control/v1/library/chat-replies/classify", c.controlV1(c.handleControlLibraryChatClassify))
	mux.HandleFunc("/control/v1/library/skill-grants", c.controlV1Credential(c.handleControlSkillGrants))
	mux.HandleFunc("/control/v1/library/member-skills", c.controlV1Credential(c.handleControlMemberSkills))
	mux.HandleFunc("/control/v1/library/artifacts/{id}/save", c.controlV1(c.handleControlLibraryChatSave))
	mux.HandleFunc("/control/v1/work-inspection", c.controlV1(c.handleControlWorkInspection))
	mux.HandleFunc("/control/v1/library/artifacts", c.controlV1(c.handleControlLibraryArtifacts))
	mux.HandleFunc("/control/v1/library/artifacts/{id}", c.controlV1(c.handleControlLibraryArtifactByID))
	mux.HandleFunc("DELETE /control/v1/library/artifacts/{id}", c.controlV1(c.handleControlLibraryArtifactDelete))
	mux.HandleFunc("/control/v1/library/artifacts/{id}/versions/{version}/media", c.controlV1(c.handleControlLibraryArtifactVersion))
	mux.HandleFunc("/control/v1/library/artifacts/{id}/versions/{version}", c.controlV1(c.handleControlLibraryArtifactVersion))
	mux.HandleFunc("/control/v1/library/artifacts/{id}/grants", c.controlV1(c.handleControlLibraryArtifactGrants))
	mux.HandleFunc("/control/v1/library/artifacts/{id}/grants/{grant}/revoke", c.controlV1(c.handleControlLibraryArtifactGrantRevoke))
	mux.HandleFunc("/control/v1/library/collaboration", c.controlV1Credential(c.handleControlLibraryCollaboration))
	mux.HandleFunc("/control/v1/library/recipients", c.controlV1(c.handleControlLibraryRecipients))
	mux.HandleFunc("/control/v1/connections", c.controlV1(c.handleControlConnections))
	mux.HandleFunc("/control/v1/account-oauth/{provider}/start", c.controlV1Boundary(c.linkedOAuthHandler(controlWire, false), false))
	mux.HandleFunc("/control/v1/account-oauth/{provider}/complete", c.controlV1Boundary(c.linkedOAuthHandler(controlWire, true), false))
	mux.HandleFunc("/control/v1/browser-runtime", c.controlV1Boundary(c.browserRuntimeHandler, false))
	mux.HandleFunc(managedBrowserReconcilePath, c.controlV1Boundary(c.handleManagedBrowserReconcile, false))
	mux.HandleFunc("/control/v1/browser-sign-ins", c.controlV1Boundary(c.browserSignInHandler(controlWire, "list"), false))
	mux.HandleFunc("/control/v1/browser-sign-ins/start", c.controlV1Boundary(c.browserSignInHandler(controlWire, "start"), false))
	for _, action := range []string{"view", "save", "cancel", "submit"} {
		mux.HandleFunc("/control/v1/browser-sign-ins/{flowId}/"+action, c.controlV1Boundary(c.browserSignInHandler(controlWire, action), false))
	}
	mux.HandleFunc("/control/v1/website-accounts/{accountId}", c.controlV1Boundary(c.websiteAccountHandler(controlWire, false), false))
	mux.HandleFunc("/control/v1/website-accounts/{accountId}/disconnect", c.controlV1Boundary(c.websiteAccountHandler(controlWire, true), false))
	mux.HandleFunc("/control/v1/connection-model", c.controlV1(c.handleControlConnectionModel))
	// Private labels must not enter the plaintext control replay cache or be
	// replayed after connection access changes. These routes reject replay keys.
	mux.HandleFunc("/control/v1/linked-accounts", c.controlV1Boundary(c.integrationAccountHandler(controlWire, "create"), false))
	mux.HandleFunc("/control/v1/linked-accounts/{accountId}", c.controlV1Boundary(c.integrationAccountHandler(controlWire, "account"), false))
	mux.HandleFunc("/control/v1/linked-accounts/{accountId}/token", c.controlV1Boundary(c.integrationAccountHandler(controlWire, "token"), false))
	mux.HandleFunc("/control/v1/connections/{id}/accounts", c.controlV1Boundary(c.linkedAccountHandler(controlWire, "create"), false))
	mux.HandleFunc("/control/v1/connections/{id}/accounts/{accountId}", c.controlV1Boundary(c.linkedAccountHandler(controlWire, "account"), false))
	mux.HandleFunc("/control/v1/connections/{id}/accounts/{accountId}/token", c.controlV1Boundary(c.linkedAccountHandler(controlWire, "token"), false))
	mux.HandleFunc("/control/v1/connections/{name}", c.controlV1(c.handleControlConnectionByName))
	mux.HandleFunc("/control/v1/connections/{name}/token", c.controlV1(c.handleControlConnectionToken))
	// Any other shape or method under the group reaches the same auth
	// chain rather than Go's plain-text 404, so a wrong method, a bare
	// collection path, or a service-principal path outside its narrow
	// allowlist all converge on one problem-details response.
	mux.HandleFunc("/control/v1/", c.controlV1(c.handleControlNotFound))
	// Skill authoring is intentionally narrower than generic MCP-client
	// management: only an owner/admin can open or revoke a temporary window.
	mux.HandleFunc("/api/mcp-clients/{id}/skill-authoring-lease", sec(c.handleMCPClientSkillAuthoringLease))
	mux.HandleFunc("/api/mcp-clients/{id}/skill-authoring-adoption", sec(c.handleMCPClientSkillAuthoringAdoption))
	mux.HandleFunc("/api/mcp-clients/{id}/skill-authoring-lease/revoke", sec(c.handleMCPClientSkillAuthoringLeaseRevoke))
	mux.HandleFunc("/api/connectors", sec(c.handleConnectors))
	mux.HandleFunc("/api/connectors/{slug}", sec(c.handleConnectorBySlug))
	mux.HandleFunc("/api/connectors/{slug}/rotate-tokens", sec(c.handleConnectorRotateTokens))
	// Endpoint is the preferred product term for a reusable M:N account
	// bundle. The namespace routes remain exact aliases for rolling upgrades
	// and existing management clients.
	mux.HandleFunc("/api/endpoints", sec(c.handleNamespaces))
	mux.HandleFunc("/api/endpoints/{slug}", sec(c.handleNamespaceBySlug))
	mux.HandleFunc("/api/endpoints/{slug}/rotate-tokens", sec(c.handleNamespaceRotateTokens))
	mux.HandleFunc("/api/endpoints/{slug}/accounts/{account}", sec(c.handleNamespaceAccount))
	mux.HandleFunc("/api/namespaces", sec(deprecatedHandler("route:/api/namespaces", c.handleNamespaces)))
	mux.HandleFunc("/api/namespaces/{slug}", sec(deprecatedHandler("route:/api/namespaces", c.handleNamespaceBySlug)))
	mux.HandleFunc("/api/namespaces/{slug}/accounts/{account}", sec(deprecatedHandler("route:/api/namespaces", c.handleNamespaceAccount)))
	mux.HandleFunc("/api/guardrails/test", sec(c.handleGuardrailTest))
	mux.HandleFunc("/api/config", sec(c.handlePortableConfig))
	mux.HandleFunc("/api/config/import", sec(c.handlePortableConfigImport))
	mux.HandleFunc("/api/approvals", sec(c.handleApprovals))
	mux.HandleFunc("/api/oauth/revoke-all", service(c.handleOAuthRevokeAll))
	mux.HandleFunc("GET /api/oauth/apps", service(c.handleOAuthApps))
	mux.HandleFunc("POST /api/oauth/apps/disconnect", service(c.handleOAuthAppDisconnect))
	// Activation is a deliberately narrow, credential-free control metric. In
	// hosted mode it is reserved for the Platform service actor; it must never
	// become a second way to enumerate connection metadata.
	mux.HandleFunc("/api/activation", service(c.handleActivation))
	mux.HandleFunc("/api/usage", service(c.handleUsage))
	mux.HandleFunc("/api/usage/grant", service(c.handleUsageGrant))
	mux.HandleFunc("/api/approvals/{id}/approve", sec(func(w http.ResponseWriter, r *http.Request) {
		c.handleApprovalDecision(w, r, "approved")
	}))
	mux.HandleFunc("/api/approvals/{id}/deny", sec(func(w http.ResponseWriter, r *http.Request) {
		c.handleApprovalDecision(w, r, "denied")
	}))
	mux.HandleFunc("/api/approvals/{id}/approve-retry", sec(c.handleApproveRetry))
	mux.HandleFunc("/api/approvals/{id}/withdraw-retry", sec(c.handleWithdrawRetry))
	// Standing allowances (allowances_console.go).
	mux.HandleFunc("/api/approvals/{id}/always-allow", sec(c.handleApprovalAlwaysAllow))
	mux.HandleFunc("/api/approval-allowances", sec(c.handleApprovalAllowances))
	mux.HandleFunc("/api/approval-allowances/{id}/revoke", sec(c.handleApprovalAllowanceRevoke))
	// Skills: versioned procedure files tracked from a git source and
	// delivered through the virtual-connector "carrier" they're attached to.
	// See skills_console.go for handlers/DTOs and skills.go for the domain
	// model and the design decisions made where the report flagged an open
	// question.
	mux.HandleFunc("/api/skill-sources", sec(deprecatedHandler("route:/api/skills", c.handleSkillSources)))
	mux.HandleFunc("/api/skill-sources/{id}", sec(deprecatedHandler("route:/api/skills", c.handleSkillSourceByID)))
	mux.HandleFunc("/api/skill-sources/{id}/sync", sec(deprecatedHandler("route:/api/skills", c.handleSkillSourceSync)))
	mux.HandleFunc("/api/skills", sec(deprecatedHandler("route:/api/skills", c.handleSkills)))
	mux.HandleFunc("/api/skills/{id}", sec(deprecatedHandler("route:/api/skills", c.handleSkillByID)))
	mux.HandleFunc("/api/skills/{id}/versions", sec(deprecatedHandler("route:/api/skills", c.handleSkillVersions)))
	mux.HandleFunc("/api/skills/{id}/checks", sec(deprecatedHandler("route:/api/skills", c.handleSkillChecks)))
	mux.HandleFunc("/api/skills/{id}/pins", sec(deprecatedHandler("route:/api/skills", c.handleSkillPins)))
	mux.HandleFunc("/api/skills/{id}/pins/{slug}", sec(deprecatedHandler("route:/api/skills", c.handleSkillPinBySlug)))
	// Library v2 is deliberately distinct from the legacy /api/skills Git
	// source surface above. Its binding scopes are generic opaque references,
	// never credential-owning connection namespaces.
	mux.HandleFunc("/api/library/resolve", sec(c.handleLibraryResolve))
	// Drafting availability tells the browser which generator paths exist
	// here; a hosted Engine always defers to Platform.
	mux.HandleFunc("/api/library/drafting", sec(c.handleLibraryDrafting))
	mux.HandleFunc("/api/library/skills", sec(c.handleLibrarySkills))
	mux.HandleFunc("/api/library/skills/{id}", sec(c.handleLibrarySkillByID))
	mux.HandleFunc("/api/library/skills/{id}/versions", sec(c.handleLibrarySkillVersions))
	mux.HandleFunc("/api/library/skills/{id}/versions/{versionId}/bundle", sec(c.handleLibrarySkillVersionBundle))
	mux.HandleFunc("/api/library/skills/{id}/versions/{versionId}/files/{path...}", sec(c.handleLibrarySkillVersionFile))
	mux.HandleFunc("/api/library/skills/{id}/bindings", sec(c.handleLibrarySkillBindings))
	mux.HandleFunc("/api/library/skills/{id}/bindings/{binding}", sec(c.handleLibrarySkillBindingByID))
	mux.HandleFunc("/api/library/skills/{id}/evaluations", sec(c.handleLibrarySkillEvaluations))
	mux.HandleFunc("/api/library/skills/{id}/evidence", sec(c.handleLibrarySkillEvidence))
	mux.HandleFunc("/api/library/skill-drafts", sec(c.handleLibrarySkillDrafts))
	// Platform-only handoff for hosted LLM drafting. This is intentionally not
	// an extension of the browser-facing skill-drafts route: the handler
	// requires a verified owner/admin actor assertion and remains outside the
	// Platform browser proxy allowlist.
	mux.HandleFunc("/api/library/skill-drafts/platform-import", sec(c.handleLibraryPlatformSkillDraftImport))
	mux.HandleFunc("/api/library/artifact-drafts", sec(c.handleLibraryArtifactDrafts))
	mux.HandleFunc("/api/library/artifact-drafts/platform-import", sec(c.handleLibraryPlatformArtifactDraftImport))
	mux.HandleFunc("/api/library/artifacts/{id}/collaboration", sec(c.handleLibraryCollaboration))
	mux.HandleFunc("/api/public/artifacts/mcp/{artifact}/{grant}", pub(c.handleCollaborationMCP))
	mux.HandleFunc("/api/public/artifacts/collaborate", pub(c.handlePublicLibraryCollaboration))
	mux.HandleFunc("/api/library/artifacts", sec(c.handleLibraryArtifacts))
	mux.HandleFunc("/api/library/artifacts/{id}", sec(c.handleLibraryArtifactByID))
	mux.HandleFunc("/api/library/artifacts/{id}/versions", sec(c.handleLibraryArtifactVersions))
	mux.HandleFunc("/api/library/artifacts/{id}/media/{versionId}", sec(c.handleLibraryArtifactMedia))
	mux.HandleFunc("/api/library/artifacts/{id}/grants", sec(c.handleLibraryArtifactGrants))
	mux.HandleFunc("/api/library/artifacts/{id}/grants/{grant}/revoke", sec(c.handleLibraryArtifactGrantRevoke))
	mux.HandleFunc("/api/library/artifacts/{id}/review", sec(c.handleLibraryArtifactReview))
	mux.HandleFunc("/api/library/artifacts/{id}/publication-candidate", sec(c.handleLibraryPublicationCandidate))
	mux.HandleFunc("/api/library/artifacts/{id}/publication-claim", sec(c.handleLibraryPublicationClaim))
	mux.HandleFunc("/api/library/runs", sec(c.handleLibraryRuns))
	mux.HandleFunc("/api/library/runs/{id}", sec(c.handleLibraryRunByID))
	mux.HandleFunc("/api/library/memories", sec(c.handleLibraryMemories))
	mux.HandleFunc("/api/library/memories/{id}", sec(c.handleLibraryMemoryByID))
	mux.HandleFunc("/api/library/memories/{id}/versions", sec(c.handleLibraryMemoryVersions))
	mux.HandleFunc("/api/library/memories/{id}/overlaps", sec(c.handleLibraryMemoryOverlaps))
	mux.HandleFunc("/api/library/memories/{id}/review", sec(c.handleLibraryMemoryReview))
	mux.HandleFunc("/api/library/memories/{id}/grants", sec(c.handleLibraryMemoryGrants))
	mux.HandleFunc("/api/library/memories/{id}/grants/{grant}/revoke", sec(c.handleLibraryMemoryGrantRevoke))
	// One-time decide link (MOBI-15): the "decide_url" carried on webhook-v2
	// call.parked events (notify.go) and, later, the approval email/Slack
	// buttons. Deliberately public/unauthenticated — knowledge of the
	// unguessable id (128-bit random hex) is the whole capability, same
	// trust model as a magic link. GET only renders a confirm page; the
	// actual decision requires a POST so an email link-scanner's GET
	// prefetch can never silently approve or deny a call.
	mux.HandleFunc("/a/{id}", pub(c.handleOneTimeDecide))
	mux.HandleFunc("/a/{id}/approve", pub(func(w http.ResponseWriter, r *http.Request) {
		c.handleOneTimeDecideAction(w, r, ApprovalApproved)
	}))
	mux.HandleFunc("/a/{id}/deny", pub(func(w http.ResponseWriter, r *http.Request) {
		c.handleOneTimeDecideAction(w, r, ApprovalDenied)
	}))
}

func (c *ConsoleAPI) handleUsage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c.usage == nil {
		writeJSON(w, http.StatusOK, UsageReport{Mode: "unlimited", Status: "unlimited"})
		return
	}
	report, err := c.usage.Report(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "usage meter unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (c *ConsoleAPI) handleUsageGrant(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c.usage == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "hosted usage enforcement is not configured"})
		return
	}
	var req struct {
		Grant string `json:"grant"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxUsageGrantBytes+1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil || strings.TrimSpace(req.Grant) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a valid signed grant is required"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a valid signed grant is required"})
		return
	}
	report, err := c.usage.ApplyGrant(r.Context(), req.Grant)
	if err != nil {
		// Signature/claim/revision details are useful to the trusted control
		// plane but never include the assertion itself or signing material.
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (c *ConsoleAPI) handleOAuthRevokeAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c.revokeOAuth == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "OAuth revocation unavailable"})
		return
	}
	if err := c.revokeOAuth(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "OAuth revocation unavailable"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- middleware helpers ---

func (c *ConsoleAPI) cors(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	for _, o := range c.origins {
		if o == origin {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
			break
		}
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
	// Keyset cursors for Activity and Library lists, and the health "probe
	// now" flag, use headers rather than query strings deliberately: a hosted
	// Platform-to-Engine actor assertion binds and accepts only a bare path
	// with no query string. These headers therefore cross both the browser and
	// Platform proxy without changing the signed actor path.
	w.Header().Set("Access-Control-Allow-Headers", "Authorization,Content-Type,X-Synaxis-Logs-Before-Ts,X-Synaxis-Logs-Before-Id,X-Synaxis-Library-Cursor,X-Synaxis-Library-Limit,X-Synaxis-Library-Filter,"+activityQueryHeader+","+healthRefreshHeader)
	w.Header().Set("Access-Control-Expose-Headers", "X-Synaxis-Library-Next-Cursor,X-Synaxis-Library-Review-Count")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

func (c *ConsoleAPI) authed(r *http.Request) bool {
	_, ok := c.authorize(r)
	return ok
}

// authorize is the /api view of the shared authentication chain. The /control
// surface uses authorizeControl directly so it can name the failure class in
// its problem body; both surfaces accept exactly the same credentials.
func (c *ConsoleAPI) authorize(r *http.Request) (*http.Request, bool) {
	authorized, failure := c.authorizeControl(r)
	return authorized, failure == nil
}

func (c *ConsoleAPI) machineAuthed(r *http.Request) bool {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return false
	}
	if !c.hasAdminToken {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(digest[:], c.adminTokenDigest[:]) == 1
}

func (c *ConsoleAPI) signToken() string {
	exp := strconv.FormatInt(time.Now().Add(7*24*time.Hour).Unix(), 10)
	return exp + "." + c.mac(exp)
}

func (c *ConsoleAPI) validToken(tok string) bool {
	exp, sig, ok := strings.Cut(tok, ".")
	if !ok {
		return false
	}
	n, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || time.Now().Unix() > n {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(c.mac(exp)))
}

func (c *ConsoleAPI) mac(msg string) string {
	m := hmac.New(sha256.New, c.secret)
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

// --- handlers ---

func (c *ConsoleAPI) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{
		"authRequired":      true,
		"localLoginEnabled": c.localAdminAuth,
	})
}

func (c *ConsoleAPI) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// Throttle by RemoteAddr host by default, so the limit cannot be bypassed
	// by spoofing X-Forwarded-For. WithTrustProxyHeaders opts into keying on
	// the trusted last X-Forwarded-For hop instead, for deployments behind an
	// operator-controlled reverse proxy where RemoteAddr is always the proxy.
	if !c.loginThrottle.Allow(ratelimit.ClientIP(r, c.trustProxyHeaders)) {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts, try again later"})
		return
	}
	var req struct{ Password string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	password := sha256.Sum256([]byte(req.Password))
	if subtle.ConstantTimeCompare(password[:], c.passwordDigest[:]) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid password"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": c.signToken()})
}

const readinessCheckTimeout = 2 * time.Second

// beginProbe applies the common public-probe HTTP contract. It intentionally
// runs before any readiness work so unsupported methods cannot be used to
// trigger a store query.
func beginProbe(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func writeProbe(w http.ResponseWriter, r *http.Request, statusCode int, ready bool, status string) {
	if r.Method == http.MethodHead {
		w.WriteHeader(statusCode)
		return
	}
	writeJSON(w, statusCode, map[string]any{
		"ready":   ready,
		"service": "synaxis-engine",
		"status":  status,
	})
}

// handleLiveness is deliberately inexpensive: it only proves that this HTTP
// process can answer a request. It stays independent from Postgres and from
// the shutdown lifecycle, which lets an orchestrator distinguish a live but
// draining or dependency-unready Engine from a dead process.
func (c *ConsoleAPI) handleLiveness(w http.ResponseWriter, r *http.Request) {
	if !beginProbe(w, r) {
		return
	}
	writeProbe(w, r, http.StatusOK, true, "ok")
}

// readinessContext joins a request cancellation, the Engine lifecycle, and a
// short bounded dependency check. HTTP Server.Shutdown waits for active
// requests rather than cancelling them, so joining lifecycleCtx prevents a
// concurrent /readyz request from returning a stale 200 after draining starts.
func (c *ConsoleAPI) readinessContext(requestCtx context.Context) (context.Context, func()) {
	ctx, cancelRequest := context.WithCancel(requestCtx)
	stopLifecycle := func() bool { return false }
	if c.lifecycleCtx != nil {
		stopLifecycle = context.AfterFunc(c.lifecycleCtx, cancelRequest)
	}
	ctx, cancelTimeout := context.WithTimeout(ctx, readinessCheckTimeout)
	return ctx, func() {
		cancelTimeout()
		stopLifecycle()
		cancelRequest()
	}
}

// handleReadiness verifies the initialized durable store when a check was
// supplied by the Engine. Failure details are kept out of this public endpoint
// so provisioning health probes cannot become a database-error disclosure.
func (c *ConsoleAPI) handleReadiness(w http.ResponseWriter, r *http.Request) {
	if !beginProbe(w, r) {
		return
	}
	if c.lifecycleCtx != nil && c.lifecycleCtx.Err() != nil {
		writeProbe(w, r, http.StatusServiceUnavailable, false, "shutting_down")
		return
	}
	if c.readinessCheck != nil {
		ctx, cancel := c.readinessContext(r.Context())
		err := c.readinessCheck(ctx)
		cancel()
		// Prefer the lifecycle result in the narrow race where shutdown begins
		// while the dependency check is returning.
		if c.lifecycleCtx != nil && c.lifecycleCtx.Err() != nil {
			writeProbe(w, r, http.StatusServiceUnavailable, false, "shutting_down")
			return
		}
		if err != nil {
			writeProbe(w, r, http.StatusServiceUnavailable, false, "unavailable")
			return
		}
	}
	writeProbe(w, r, http.StatusOK, true, "ok")
}

// auditPersistenceReporter is the concrete-store diagnostic facet for the
// durable audit writer. It deliberately stays off the AuditSink interface so
// file-backed development stores simply omit the field.
type auditPersistenceReporter interface {
	AuditPersistenceStats() AuditPersistenceStats
}

func (c *ConsoleAPI) handleGateway(w http.ResponseWriter, r *http.Request) {
	_, individualConnections := c.store.(MCPClientAccessStore)
	resp := map[string]any{
		"connectorUrl":              c.selfURL + "/mcp",
		"mcpClientConnectionGrants": individualConnections,
		"oauthCallbackUrl":          c.selfURL + "/api/oauth/callback",
		"endpoint":                  "mcp",
		"namespace":                 "narthex",
		"ready":                     true,
	}
	if providers := c.managedMCPOAuth.ProviderIDs(); len(providers) > 0 {
		resp["managedOAuthProviders"] = providers
	}
	// Audit drop counters make lossy-under-outage auditing visible to the
	// console. Only counts and the static drop-reason category cross this
	// boundary — never LastError, which can carry driver error text.
	actor, actorOK := c.connectionNamespaceActor(r)
	if reporter, ok := c.store.(auditPersistenceReporter); ok && actorOK && connectionNamespaceAdministrator(actor) {
		stats := reporter.AuditPersistenceStats()
		resp["auditPersistence"] = map[string]any{
			"enqueued":       stats.Enqueued,
			"persisted":      stats.Persisted,
			"dropped":        stats.Dropped,
			"failures":       stats.Failures,
			"retries":        stats.Retries,
			"queueDepth":     stats.QueueDepth,
			"lastDropReason": stats.LastDropReason,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// healthRefreshHeader asks /api/health for live probes instead of recorded
// rows: the console's "probe now". It is a header, not Cache-Control (which
// browsers send on every no-store fetch) and not a query string (which the
// hosted actor assertion rejects).
const healthRefreshHeader = "X-Synaxis-Health-Refresh"

// handleHealth reports the accounts this actor can read, and probes only
// those: an operator never waits on, or dials, a provider in another folder.
func (c *ConsoleAPI) handleHealth(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	accounts := c.readableAccounts(r.Context(), actor, c.store.Accounts())
	var health []AccountHealth
	switch strings.ToLower(strings.TrimSpace(r.Header.Get(healthRefreshHeader))) {
	case "1", "true":
		health = c.gw.ProbeHealthFor(r.Context(), accounts)
	default:
		health = c.gw.HealthFor(r.Context(), accounts)
	}
	out := make([]AccountHealth, 0, len(health))
	for _, item := range health {
		out = append(out, publicAccountHealth(item))
	}
	writeJSON(w, http.StatusOK, out)
}

// publicAccountHealth is a defense-in-depth boundary for /api/health. Gateway
// creates these rows, but the management API must never depend on a caller
// having remembered to redact a provider error before returning it to a
// browser. Normalize every status into the small safe presentation contract.
func publicAccountHealth(item AccountHealth) AccountHealth {
	item.Status, item.Detail, item.Recovery = healthPresentation(item.Status)
	item.internalErr = nil
	return item
}

// logsPageSize is the fixed page size for both the default (newest) and
// cursor-paged /api/logs reads. Kept in sync by convention with the
// console client's own page-size constant.
const logsPageSize = 100

// maxLogsFetchAttempts bounds how many raw store pages handleLogs will pull
// while backfilling a page short on VISIBLE rows (see below) — at most
// maxLogsFetchAttempts*logsPageSize raw rows read for one request, no matter
// how sparse this actor's visible history is within that window. Without a
// bound, a namespace-scoped operator whose account accounts for a tiny slice
// of a busy shared platform's audit volume could turn every 30s poll into an
// unbounded scan of the whole tool_calls table. The tradeoff: if more than
// maxLogsFetchAttempts*logsPageSize consecutive raw rows are invisible to
// this actor, the response can still come back short of logsPageSize even
// though more visible history exists further back — the same shape of
// staleness this change fixes, just pushed from "triggered by any one
// invisible row in the page" (the reported bug) to "triggered only by a
// deeply skewed run of thousands of consecutive invisible rows" (very
// unlikely for a real namespace's activity mix).
const maxLogsFetchAttempts = 20

// logsBeforeTSHeader and logsBeforeIDHeader carry the Activity "Load older"
// keyset cursor as request headers rather than a ?before_ts=&before_id=
// query string. This is deliberate, not stylistic: the hosted
// Platform-to-Engine actor assertion (actor_assertion.go,
// normalizedActorRequestPath) cryptographically binds and accepts only a
// bare request path with an EMPTY query string — any request carrying one is
// rejected outright (401) before handleLogs ever runs. Platform's reverse
// proxy also forwards the browser's original query string to the Engine
// unchanged while signing only the path, so a query-string cursor cannot be
// made to work without changing that cross-service signing contract. Every
// "operator"-role actor (the exact role this pagination fix targets) is
// authenticated through that hosted path — self-hosted mode never has an
// "operator" — so a query-string cursor would 401 for precisely the actors
// who most need "Load older". Headers are outside the assertion's bound
// claims and pass through the proxy unmodified, so they carry the cursor
// through both self-hosted and hosted deployments alike.
const (
	logsBeforeTSHeader = "X-Synaxis-Logs-Before-Ts"
	logsBeforeIDHeader = "X-Synaxis-Logs-Before-Id"
)

// handleLogs: GET /api/logs — the newest logsPageSize VISIBLE summary rows by
// default. Sending the logsBeforeTSHeader (RFC3339) + logsBeforeIDHeader
// request headers together pages backward from that keyset cursor instead
// (Activity "Load older"), e.g. from the oldest row of a previous page —
// both must be present, or neither. The FileStore audit sink is an
// in-memory ring bounded at 500 rows (see audit.go); paging past that bound
// on a self-hosted file store returns nothing older, even though
// Postgres-backed workspaces retain the full AUDIT_RETENTION_DAYS window.
//
// The store is read in raw pages of logsPageSize, and each raw page is
// visibility-filtered before joining the response. A raw page that mixes
// visible and invisible rows — a normal occurrence for the "operator" role,
// which is scoped to its own caller subjects via visibleCallPreloaded — would
// otherwise shrink the filtered response below logsPageSize even though more
// visible history sits just past the unfetched remainder. Since the frontend
// infers "more pages exist" purely from the response length equaling
// logsPageSize, that silently ends the "Load older" affordance for exactly
// the scoped, least-privileged actors who most need to page back through
// incident history — no error, no signal, the button just stops appearing.
// So when a raw page comes back full (meaning the store may hold more) but
// the response is still short of logsPageSize, the handler keeps advancing
// the cursor and pulling further raw pages, folding in only the newly
// visible rows, until the response reaches logsPageSize rows, or the store
// is genuinely exhausted (a raw fetch returns fewer than logsPageSize rows),
// or maxLogsFetchAttempts is reached. This preserves the existing
// bare-JSON-array response contract, so the frontend's length-based
// "hasMore" inference becomes correct again rather than needing its own
// signal.
func (c *ConsoleAPI) handleLogs(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	beforeTSRaw := strings.TrimSpace(r.Header.Get(logsBeforeTSHeader))
	beforeIDRaw := strings.TrimSpace(r.Header.Get(logsBeforeIDHeader))

	var cursorTS time.Time
	var cursorID int64
	haveCursor := false
	switch {
	case beforeTSRaw == "" && beforeIDRaw == "":
		// No cursor: the first raw fetch below reads from the newest row via
		// RecentCalls.
	case beforeTSRaw == "" || beforeIDRaw == "":
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "before_ts and before_id headers must be provided together"})
		return
	default:
		beforeTS, parseErr := time.Parse(time.RFC3339, beforeTSRaw)
		if parseErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid before_ts header: must be RFC3339"})
			return
		}
		beforeID, parseErr := strconv.ParseInt(beforeIDRaw, 10, 64)
		if parseErr != nil || beforeID < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid before_id header: must be a positive integer"})
			return
		}
		cursorTS, cursorID = beforeTS, beforeID
		haveCursor = true
	}

	admin := connectionNamespaceAdministrator(actor)
	// Operators pay one account listing per request plus one lookup per
	// distinct namespace across every page scanned — not one account and
	// namespace pair per record, nor a fresh listing per page.
	var accountsByName map[string]Account
	namespaces := newNamespaceCache()
	if !admin {
		accountsByName = c.accountsByName()
	}
	out := make([]CallRecord, 0, logsPageSize)
	for attempt := 0; attempt < maxLogsFetchAttempts && len(out) < logsPageSize; attempt++ {
		var raw []CallRecord
		var err error
		if haveCursor {
			raw, err = c.gw.RecentCallsBefore(r.Context(), cursorTS, cursorID, logsPageSize)
		} else {
			raw, err = c.gw.RecentCalls(r.Context(), logsPageSize)
		}
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "activity records unavailable"})
			return
		}
		if len(raw) == 0 {
			break
		}

		if admin {
			out = append(out, raw...)
		} else {
			c.loadCallNamespaces(r.Context(), namespaces, accountsByName, raw)
			for _, call := range raw {
				if visibleCallPreloaded(actor, call, accountsByName, namespaces.byID) {
					out = append(out, call)
				}
			}
		}

		last := raw[len(raw)-1]
		cursorTS, cursorID = last.TS, last.ID
		haveCursor = true

		if len(raw) < logsPageSize {
			break // store genuinely exhausted past this point
		}
	}
	if len(out) > logsPageSize {
		out = out[:logsPageSize] // keep newest-first order; the trimmed tail is the next page's cursor
	}
	c.hideForeignCallErrors(actor, out)
	writeJSON(w, http.StatusOK, out)
}

// hideForeignCallErrors clears the errors of other people's calls on a hosted
// Engine. Upstream errors can contain retained arguments or result excerpts.
// Shared activity summaries expose status; body reads use inspection.
func (c *ConsoleAPI) hideForeignCallErrors(actor PlatformActor, calls []CallRecord) {
	if c.actorVerifier == nil {
		return
	}
	for i := range calls {
		if !actorOwnsCall(actor, calls[i]) {
			calls[i].Error = ""
		}
	}
}

// --- flight recorder: call inspector + replay ---

// auditSupported writes the 501 and returns false when the store lacks the
// AuditSink facet (CallDetail) — same pattern as connectorsSupported. The
// list endpoint stays soft (empty list) for backward compatibility; detail
// and replay are new surfaces and can be honest about the missing facet.
func (c *ConsoleAPI) auditSupported(w http.ResponseWriter) bool {
	if c.audit == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "call detail not supported by this store"})
		return false
	}
	return true
}

// handleLogByID: GET /api/logs/{id} → the full CallRecord including the
// recorded args/result payloads (empty strings mean recording was off).
func (c *ConsoleAPI) handleLogByID(w http.ResponseWriter, r *http.Request) {
	if !c.auditSupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid call id"})
		return
	}
	rec, _, ok := c.visibleCallRecord(w, r, id)
	if !ok {
		return
	}
	if hasGuardToken(rec.Guard, "flagged:injection") && rec.Result != "" {
		rec.FlaggedSpans = findInjectionMatchesInRecordedPayload(rec.Result)
	}
	rec.Private = c.callRecordIsPrivate(rec)
	writeJSON(w, http.StatusOK, rec)
}

// handleLogReplay: POST /api/logs/{id}/replay with optional body
// {"force": bool} re-issues the recorded call through the live dispatch path.
// 200 → the NEW CallRecord (decision "replay", payloads included — OK=false
// with an error still means the replay itself ran); 404 unknown id; 409 the
// tool is (or may be) mutating and force was not set — the frontend confirms
// and retries with {"force": true}; 400 the row cannot be replayed (no
// recorded payload, or the account/tool is no longer live).
func (c *ConsoleAPI) handleLogReplay(w http.ResponseWriter, r *http.Request) {
	if !c.auditSupported(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid call id"})
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	// Existence and namespace checks up front: Replay folds "unknown id" into
	// a generic error, while an ungranted record must remain undiscoverable.
	original, actor, ok := c.visibleCallRecord(w, r, id)
	if !ok {
		return
	}
	// A replay skips approval gating, so replaying a call an approval stopped,
	// or a tool that needs approval now, is itself an approval decision: it
	// needs the authority to decide.
	if approvalBlocked(original.Decision) || c.gw.approvalRequiredNow(r.Context(), original) {
		account, found := c.store.Account(original.Account)
		if !found || !c.canManageAccount(r.Context(), actor, account) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only someone who can decide approvals for this connection can replay this call"})
			return
		}
	}
	replayCtx := r.Context()
	if actor.UserID != "" {
		replayCtx = withMemberCaller(replayCtx, memberCaller{subject: actor.UserID})
	}
	rec, err := c.gw.Replay(replayCtx, id, req.Force)
	if err != nil {
		if errors.Is(err, ErrReplayForceRequired) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rec.Private = c.callRecordIsPrivate(rec)
	writeJSON(w, http.StatusOK, rec)
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// reservedEndpointSlugs may never name a shared connector or endpoint bundle:
// `/mcp/clients/{slug}` is the subject-bound MCP client prefix — sharing the
// prefix would invite routing confusion.
var reservedEndpointSlugs = map[string]bool{"clients": true}

// slugify turns "Notion Tegence" into "notion_tegence" — lowercase, non-alnum
// collapsed to single underscores, trimmed.
func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prev := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prev = false
		} else if !prev {
			b.WriteByte('_')
			prev = true
		}
	}
	return strings.Trim(b.String(), "_")
}

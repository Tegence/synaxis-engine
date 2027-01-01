package engine

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"narthex/backend/internal/upstreamoauth"
)

// Connector runs the upstream OAuth flow for adding an account (the engine's own
// "Connect", which the console will drive). Pending flows are durable and
// single-use (connect_pending.go): in Postgres on PgStore, in the file on
// FileStore, in memory for stores without the PendingConnectStore facet.
// Reuses internal/upstreamoauth — the same client we already own.
type Connector struct {
	store        AccountStore
	gw           *Gateway
	managedOAuth *ManagedMCPOAuth
	mu           sync.Mutex
	pend         map[string]*pendingConnect
	// discover is a test seam; nil uses upstreamoauth.Discover.
	discover func(context.Context, string) (*upstreamoauth.Metadata, error)
	// exchange is a test seam; nil uses upstreamoauth.Exchange.
	exchange func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error)
	// afterPersist is a test seam for the narrow delete/recreate window between
	// a successful OAuth credential write and its live tool registration.
	afterPersist func()
}

// ConnectStartResult carries the authorization redirect returned to the console
// when starting an OAuth connection flow. The browser that started the flow
// keeps BrowserProof and presents it to finish. CallbackMode is "console" when
// the provider returns to the console directly (RedirectURI), and "engine" when
// it returns to the Engine's callback, which hands the browser to the console.
type ConnectStartResult struct {
	AuthorizeURL string `json:"authorizeUrl"`
	CallbackMode string `json:"callbackMode,omitempty"`
	State        string `json:"state,omitempty"`
	BrowserProof string `json:"browserProof,omitempty"`
	RedirectURI  string `json:"redirectUri,omitempty"`
}

// BundleTarget names one Google Workspace MCP account to include in a single
// shared OAuth authorization flow.
type BundleTarget struct {
	Name  string
	URL   string
	Scope string
}

// ConnectCompleteResult summarizes the outcome of an OAuth authorization flow,
// including multi-account bundles and requested-vs-granted scope differences.
type ConnectCompleteResult struct {
	Account          string   `json:"account"`
	Accounts         []string `json:"accounts,omitempty"`
	ToolCount        int      `json:"toolCount"`
	GrantedScopes    []string `json:"grantedScopes,omitempty"`
	MissingScopes    []string `json:"missingScopes,omitempty"`
	MemberCredential bool     `json:"memberCredential,omitempty"`
	AuthMethod       string   `json:"authMethod,omitempty"`
	ConnectionScope  string   `json:"connectionScope,omitempty"`
	Cancelled        bool     `json:"-"`
}

const pendingConnectTTL = 10 * time.Minute

type pendingConnect struct {
	name, label, group, url          string
	clientID, clientSecret, verifier string
	scope                            string
	meta                             *upstreamoauth.Metadata
	redirectURI                      string
	created                          time.Time
	accountExisted                   bool
	accountPrecondition              OAuthCompletionPrecondition
	staticClient                     bool
	// memberSubject is set when a member connects their own account to an
	// account in member-credential mode; incarnationID pins that account.
	memberSubject, incarnationID string
	// browserProofHash and actorSubject bind a console-started flow to the
	// actor and browser that began it; only the deprecated /admin/connect route
	// leaves them empty. managedProvider marks a Synaxis-managed app.
	managedProvider, browserProofHash, actorSubject string
	targets                                         []pendingConnectTarget
}

func (p *pendingConnect) persistedScope() string {
	if p != nil && p.staticClient {
		return p.scope
	}
	return ""
}

// StaticCreds carries pre-registered OAuth app credentials for the
// static-client connect path (providers that don't allow RFC 7591 DCR).
// When passed to StartConnect, it skips Register and uses these creds
// directly. A nil *StaticCreds selects the DCR path (unchanged behavior).
type StaticCreds struct {
	ClientID, ClientSecret, Scope string
	AuthorizationExtras           map[string]string
}

const gmailMCPURL = "https://gmailmcp.googleapis.com/mcp/v1"
const slackMCPURL = "https://mcp.slack.com/mcp"

var googleWorkspaceMCPHosts = map[string]bool{
	"gmailmcp.googleapis.com":    true,
	"drivemcp.googleapis.com":    true,
	"sheetsmcp.googleapis.com":   true,
	"docsmcp.googleapis.com":     true,
	"calendarmcp.googleapis.com": true,
	"slidesmcp.googleapis.com":   true,
	"chatmcp.googleapis.com":     true,
	"tasksmcp.googleapis.com":    true,
}

// hasStaticOAuthApp reports whether an account holds a pre-registered OAuth
// client. A dynamically registered client is stored without a scope.
func hasStaticOAuthApp(a Account) bool {
	return a.ClientID != "" && a.Scope != ""
}

// effectiveStaticCreds preserves a pre-registered OAuth client across a
// reauthorization. Static-client accounts persist their client ID, optional
// secret, and requested scope after the first successful flow; reusing those
// credentials avoids incorrectly falling back to upstream DCR. DCR accounts
// have no persisted scope, so their legacy no-body behavior remains unchanged.
//
// Google Workspace MCP servers require offline consent parameters to reliably
// issue a refresh token. They are intentionally derived only for Google's
// first-party MCP URLs rather than persisted in the account record, so no new
// credential schema is needed.
func effectiveStaticCreds(requested *StaticCreds, existing Account, accountExisted bool, upstreamURL string) *StaticCreds {
	if requested == nil && accountExisted && hasStaticOAuthApp(existing) {
		requested = &StaticCreds{
			ClientID:     existing.ClientID,
			ClientSecret: existing.ClientSecret,
			Scope:        existing.Scope,
		}
	}
	if requested == nil {
		return nil
	}
	effective := *requested
	effective.AuthorizationExtras = copyAuthorizationExtras(requested.AuthorizationExtras)
	if isGoogleWorkspaceMCPURL(upstreamURL) {
		effective.AuthorizationExtras = map[string]string{
			"access_type":            "offline",
			"prompt":                 "consent",
			"include_granted_scopes": "true",
		}
	}
	return &effective
}

func isGmailMCPURL(upstreamURL string) bool {
	return strings.TrimRight(strings.TrimSpace(upstreamURL), "/") == gmailMCPURL
}

func isGoogleWorkspaceMCPURL(upstreamURL string) bool {
	u, err := url.Parse(strings.TrimSpace(upstreamURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return false
	}
	if !googleWorkspaceMCPHosts[strings.ToLower(u.Hostname())] {
		return false
	}
	trimmedPath := strings.TrimRight(u.Path, "/")
	return trimmedPath == "/mcp/v1" || trimmedPath == "/mcp/v1self"
}

func parseHTTPSHost(rawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Host == "" {
		return "", false
	}
	return strings.ToLower(u.Host), true
}

func canReuseStaticOAuthClient(sourceURL, targetURL string) bool {
	if isGoogleWorkspaceMCPURL(sourceURL) && isGoogleWorkspaceMCPURL(targetURL) {
		return true
	}
	srcHost, srcOK := parseHTTPSHost(sourceURL)
	dstHost, dstOK := parseHTTPSHost(targetURL)
	return srcOK && dstOK && srcHost == dstHost
}

func isSlackMCPURL(upstreamURL string) bool {
	return strings.TrimRight(strings.TrimSpace(upstreamURL), "/") == slackMCPURL
}

// validateStaticCredsForUpstream enforces requirements that are specific to a
// first-party provider's officially supported OAuth client type. Google and
// Slack both document their MCP connection as a confidential OAuth client, so
// an empty secret must not start a flow that cannot exchange its code.
func validateStaticCredsForUpstream(sc *StaticCreds, upstreamURL string) error {
	if sc == nil || strings.TrimSpace(sc.ClientSecret) != "" {
		return nil
	}
	switch {
	case isGmailMCPURL(upstreamURL):
		return errors.New("clientSecret is required for Gmail's pre-registered OAuth app")
	case isGoogleWorkspaceMCPURL(upstreamURL):
		return errors.New("clientSecret is required for Google Workspace's pre-registered OAuth app")
	case isSlackMCPURL(upstreamURL):
		return errors.New("clientSecret is required for Slack's pre-registered OAuth app")
	}
	return nil
}

func copyAuthorizationExtras(extras map[string]string) map[string]string {
	if len(extras) == 0 {
		return nil
	}
	copy := make(map[string]string, len(extras))
	for key, value := range extras {
		copy[key] = value
	}
	return copy
}

func NewConnector(store AccountStore, gw *Gateway) *Connector {
	return &Connector{store: store, gw: gw, pend: map[string]*pendingConnect{}}
}

// CancelMemberPendingConnects drops any pending member OAuth flows for account
// and/or subject, both in process memory and in any durable PendingConnectCleaner.
func (c *Connector) CancelMemberPendingConnects(ctx context.Context, account, subject string) {
	if c == nil || (account == "" && subject == "") {
		return
	}
	c.mu.Lock()
	for state, p := range c.pend {
		if p != nil && pendingConnectMatchesMember(p.name, p.memberSubject, account, subject) {
			delete(c.pend, state)
		}
	}
	c.mu.Unlock()
	if cleaner, ok := c.store.(PendingConnectCleaner); ok {
		cleanupCtx, cancel := approvalWriteContext(ctx)
		defer cancel()
		if _, err := deleteMemberPendingConnects(cleanupCtx, cleaner, account, subject); err != nil {
			log.Printf("engine: delete pending member connects for %q: %v", account, err)
		}
	}
}

// SetManagedMCPOAuth attaches platform-managed OAuth credentials used for
// single-click managed provider flows.
func (c *Connector) SetManagedMCPOAuth(m *ManagedMCPOAuth) { c.managedOAuth = m }

// errProviderSignIn marks a sign-in that could not start because the
// provider's own address did not describe one.
var errProviderSignIn = errors.New("the provider did not offer a sign-in")

func (c *Connector) discoverMetadata(ctx context.Context, upstreamURL string) (*upstreamoauth.Metadata, error) {
	if c.discover != nil {
		return c.discover(ctx, upstreamURL)
	}
	return upstreamoauth.Discover(ctx, upstreamURL)
}

func newBrowserProof() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func splitUniqueScopes(rawList ...string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, raw := range rawList {
		// Google separates scopes with spaces (RFC 6749); Slack with commas.
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
			if !seen[part] {
				seen[part] = true
				out = append(out, part)
			}
		}
	}
	return out
}

func joinUniqueScopes(rawList ...string) string {
	return strings.Join(splitUniqueScopes(rawList...), " ")
}

func computeScopeOutcome(requestedRaw []string, grantedRaw string) (granted, missing []string) {
	granted = splitUniqueScopes(grantedRaw)
	if len(granted) == 0 {
		return nil, nil
	}
	grantedSet := make(map[string]bool, len(granted))
	for _, s := range granted {
		grantedSet[s] = true
	}
	for _, req := range splitUniqueScopes(requestedRaw...) {
		if !grantedSet[req] {
			missing = append(missing, req)
		}
	}
	return granted, missing
}

// StartConnect: discovery + PKCE for an OAuth upstream; returns the authorize
// URL the browser should visit. sc==nil selects the DCR path (RFC 7591 Register
// + the authoritative scope discovered from the upstream). sc!=nil selects the static-client path (pre-registered app):
// the supplied client_id/client_secret are used directly (no Register call) and
// sc.Scope is requested. Runtime behavior (refresh, dispatch) is identical.
//
// A console flow passes its actorSubject and gets a browser proof to finish
// with (FinishManagedConnect). An empty actorSubject starts an unbound flow for
// the deprecated /admin/connect route, finished by FinishConnect.
func (c *Connector) StartConnect(ctx context.Context, actorSubject, name, label, group, url, redirectURI string, sc *StaticCreds) (ConnectStartResult, error) {
	existingAccount, accountExisted := c.store.Account(name)
	accountPrecondition := OAuthCompletionPrecondition{}
	if accountExisted {
		if existingAccount.IncarnationID == "" {
			return ConnectStartResult{}, errors.New("existing account has no durable incarnation")
		}
		if !equalAccountURL(existingAccount.URL, url) {
			return ConnectStartResult{}, ErrConnectAccountURLChanged
		}
		accountPrecondition = oauthCompletionPreconditionForAccount(existingAccount)
		accountPrecondition.URL = url
	}
	sc = effectiveStaticCreds(sc, existingAccount, accountExisted, url)
	if err := validateStaticCredsForUpstream(sc, url); err != nil {
		return ConnectStartResult{}, err
	}
	meta, err := c.discoverMetadata(ctx, url)
	if err != nil {
		return ConnectStartResult{}, fmt.Errorf("discover: %w: %w", errProviderSignIn, err)
	}
	var ci *upstreamoauth.ClientInfo
	scope := meta.Scope
	var authorizationExtras map[string]string
	if sc != nil {
		ci, err = upstreamoauth.StaticClient(sc.ClientID, sc.ClientSecret)
		if err != nil {
			return ConnectStartResult{}, fmt.Errorf("static client: %w", err)
		}
		scope = sc.Scope
		authorizationExtras = sc.AuthorizationExtras
	} else {
		ci, err = upstreamoauth.RegisterDiscoveredClient(ctx, meta, redirectURI)
		if err != nil {
			return ConnectStartResult{}, fmt.Errorf("register (DCR): %w", err)
		}
	}
	pkce, state, err := upstreamoauth.NewPKCE()
	if err != nil {
		return ConnectStartResult{}, err
	}
	var browserProof, browserProofHash string
	if actorSubject != "" {
		if browserProof, err = newBrowserProof(); err != nil {
			return ConnectStartResult{}, err
		}
		browserProofHash = oauthLinkHash(browserProof)
	}
	if err := c.putPending(ctx, state, &pendingConnect{
		name: name, label: label, group: group, url: url,
		clientID: ci.ClientID, clientSecret: ci.ClientSecret, verifier: pkce.Verifier,
		scope: scope, meta: meta, redirectURI: redirectURI, created: time.Now(),
		accountExisted: accountExisted, accountPrecondition: accountPrecondition,
		staticClient: sc != nil, browserProofHash: browserProofHash, actorSubject: actorSubject,
	}); err != nil {
		return ConnectStartResult{}, fmt.Errorf("record pending connect: %w", err)
	}
	authorizeURL := upstreamoauth.AuthorizeURL(meta, ci.ClientID, redirectURI, pkce.Challenge, state, scope, authorizationExtras)
	if browserProof == "" {
		return ConnectStartResult{AuthorizeURL: authorizeURL, State: state}, nil
	}
	return ConnectStartResult{AuthorizeURL: authorizeURL, CallbackMode: "engine", State: state, BrowserProof: browserProof}, nil
}

// StartMemberConnect begins one member's own authorization of an account in
// member-credential mode. It reuses the account's OAuth client, because the
// member's tokens are later refreshed with that client.
func (c *Connector) StartMemberConnect(ctx context.Context, account Account, subject, redirectURI string) (ConnectStartResult, error) {
	if c == nil {
		return ConnectStartResult{}, errors.New("OAuth connector is unavailable")
	}
	if subject == "" {
		return ConnectStartResult{}, errors.New("actor subject is required")
	}
	if account.AuthMode != "oauth" || account.ClientID == "" || account.IncarnationID == "" {
		return ConnectStartResult{}, errors.New("connect this account once before members connect their own")
	}
	meta, err := c.discoverMetadata(ctx, account.URL)
	if err != nil {
		return ConnectStartResult{}, fmt.Errorf("discover: %w: %w", errProviderSignIn, err)
	}
	ci, err := upstreamoauth.StaticClient(account.ClientID, account.ClientSecret)
	if err != nil {
		return ConnectStartResult{}, fmt.Errorf("client: %w", err)
	}
	scope := meta.Scope
	var extras map[string]string
	if sc := effectiveStaticCreds(nil, account, true, account.URL); sc != nil {
		scope, extras = sc.Scope, sc.AuthorizationExtras
	}
	pkce, state, err := upstreamoauth.NewPKCE()
	if err != nil {
		return ConnectStartResult{}, err
	}
	browserProof, err := newBrowserProof()
	if err != nil {
		return ConnectStartResult{}, err
	}
	if err := c.putPending(ctx, state, &pendingConnect{
		name: account.Name, url: account.URL,
		clientID: ci.ClientID, clientSecret: ci.ClientSecret, verifier: pkce.Verifier,
		scope: scope, meta: meta, redirectURI: redirectURI, created: time.Now(),
		memberSubject: subject, incarnationID: account.IncarnationID,
		browserProofHash: oauthLinkHash(browserProof), actorSubject: subject,
	}); err != nil {
		return ConnectStartResult{}, fmt.Errorf("record pending connect: %w", err)
	}
	return ConnectStartResult{
		AuthorizeURL: upstreamoauth.AuthorizeURL(meta, ci.ClientID, redirectURI, pkce.Challenge, state, scope, extras),
		CallbackMode: "engine", State: state, BrowserProof: browserProof,
	}, nil
}

// StartManagedConnect starts an OAuth flow using a Synaxis-managed app and
// a fixed console callback URL, binding completion to actorSubject and a
// per-flow browser proof. The managed client secret never enters pending state
// or the account store.
func (c *Connector) StartManagedConnect(ctx context.Context, actorSubject, name, label, group, upstreamURL, provider, scope string) (ConnectStartResult, error) {
	scope = strings.TrimSpace(scope)
	if actorSubject == "" {
		return ConnectStartResult{}, errors.New("actor subject is required for managed OAuth")
	}
	if c.managedOAuth == nil || provider == "" || ManagedMCPProviderForURL(upstreamURL) != provider {
		return ConnectStartResult{}, errors.New("managed OAuth is not available for this provider")
	}
	app, ok := c.managedOAuth.AppForProvider(provider)
	if !ok {
		return ConnectStartResult{}, errors.New("managed OAuth is not configured for this provider")
	}
	redirectURI := c.managedOAuth.RedirectURI()
	if redirectURI == "" {
		return ConnectStartResult{}, errors.New("managed OAuth callback origin is not configured")
	}
	if scope == "" {
		return ConnectStartResult{}, errors.New("scope is required for a managed OAuth app")
	}
	if err := validateManagedMCPScope(upstreamURL, scope); err != nil {
		return ConnectStartResult{}, err
	}
	existingAccount, accountExisted := c.store.Account(name)
	accountPrecondition := OAuthCompletionPrecondition{}
	if accountExisted {
		if existingAccount.IncarnationID == "" {
			return ConnectStartResult{}, errors.New("existing account has no durable incarnation")
		}
		if !equalAccountURL(existingAccount.URL, upstreamURL) {
			return ConnectStartResult{}, ErrConnectAccountURLChanged
		}
		accountPrecondition = oauthCompletionPreconditionForAccount(existingAccount)
		accountPrecondition.URL = upstreamURL
	}
	sc := effectiveStaticCreds(&StaticCreds{
		ClientID: app.ClientID,
		Scope:    scope,
	}, existingAccount, accountExisted, upstreamURL)
	// The managed client is shared by every workspace; incremental consent
	// would carry scopes granted elsewhere into this connection.
	delete(sc.AuthorizationExtras, "include_granted_scopes")
	meta, err := c.discoverMetadata(ctx, upstreamURL)
	if err != nil {
		return ConnectStartResult{}, fmt.Errorf("discover: %w: %w", errProviderSignIn, err)
	}
	pkce, state, err := upstreamoauth.NewPKCE()
	if err != nil {
		return ConnectStartResult{}, err
	}
	browserProof, err := newBrowserProof()
	if err != nil {
		return ConnectStartResult{}, err
	}
	if err := c.putPending(ctx, state, &pendingConnect{
		name: name, label: label, group: group, url: upstreamURL,
		clientID: app.ClientID, verifier: pkce.Verifier,
		scope: scope, meta: meta, redirectURI: redirectURI, created: time.Now(),
		accountExisted: accountExisted, accountPrecondition: accountPrecondition,
		staticClient: true, managedProvider: provider,
		browserProofHash: oauthLinkHash(browserProof), actorSubject: actorSubject,
	}); err != nil {
		return ConnectStartResult{}, fmt.Errorf("record pending connect: %w", err)
	}
	return ConnectStartResult{
		AuthorizeURL: upstreamoauth.AuthorizeURL(meta, app.ClientID, redirectURI, pkce.Challenge, state, scope, sc.AuthorizationExtras),
		CallbackMode: "console",
		State:        state,
		BrowserProof: browserProof,
		RedirectURI:  redirectURI,
	}, nil
}

// StartManagedMemberConnect begins a member's own authorization for a managed
// OAuth account, bound to subject and a per-flow browser proof.
func (c *Connector) StartManagedMemberConnect(ctx context.Context, account Account, subject string) (ConnectStartResult, error) {
	if c == nil {
		return ConnectStartResult{}, errors.New("OAuth connector is unavailable")
	}
	if subject == "" {
		return ConnectStartResult{}, errors.New("actor subject is required for managed OAuth")
	}
	if account.AuthMode != "oauth" || account.IncarnationID == "" || !isManagedMCPAccount(account) {
		return ConnectStartResult{}, errors.New("account does not use a managed OAuth app")
	}
	if c.managedOAuth == nil {
		return ConnectStartResult{}, errors.New("managed OAuth is not configured")
	}
	provider, app, ok := c.managedOAuth.AppForURL(account.URL)
	if !ok || app.ClientID != account.ClientID {
		return ConnectStartResult{}, errors.New("managed OAuth app is unavailable or rotated; reconnect this account")
	}
	if err := validateManagedMCPScope(account.URL, account.Scope); err != nil {
		return ConnectStartResult{}, err
	}
	redirectURI := c.managedOAuth.RedirectURI()
	if redirectURI == "" {
		return ConnectStartResult{}, errors.New("managed OAuth callback origin is not configured")
	}
	meta, err := c.discoverMetadata(ctx, account.URL)
	if err != nil {
		return ConnectStartResult{}, fmt.Errorf("discover: %w: %w", errProviderSignIn, err)
	}
	scope := account.Scope
	var extras map[string]string
	if sc := effectiveStaticCreds(nil, account, true, account.URL); sc != nil {
		scope, extras = sc.Scope, sc.AuthorizationExtras
	}
	delete(extras, "include_granted_scopes") // shared managed client: see StartManagedConnect
	if strings.TrimSpace(scope) == "" {
		scope = meta.Scope
	}
	pkce, state, err := upstreamoauth.NewPKCE()
	if err != nil {
		return ConnectStartResult{}, err
	}
	browserProof, err := newBrowserProof()
	if err != nil {
		return ConnectStartResult{}, err
	}
	if err := c.putPending(ctx, state, &pendingConnect{
		name: account.Name, url: account.URL,
		clientID: app.ClientID, verifier: pkce.Verifier,
		scope: scope, meta: meta, redirectURI: redirectURI, created: time.Now(),
		staticClient: true, memberSubject: subject, incarnationID: account.IncarnationID,
		managedProvider: provider, browserProofHash: oauthLinkHash(browserProof), actorSubject: subject,
	}); err != nil {
		return ConnectStartResult{}, fmt.Errorf("record pending connect: %w", err)
	}
	return ConnectStartResult{
		AuthorizeURL: upstreamoauth.AuthorizeURL(meta, app.ClientID, redirectURI, pkce.Challenge, state, scope, extras),
		CallbackMode: "console",
		State:        state,
		BrowserProof: browserProof,
		RedirectURI:  redirectURI,
	}, nil
}

// StartBundleConnect begins one Google OAuth authorization flow whose tokens
// activate multiple Google Workspace MCP accounts at once. Managed flows keep
// the client secret in Engine memory and return to the console; BYO flows
// ErrBundleScopeMismatch refuses a Google Workspace bundle OAuth flow whose
// targets mix personal and shared connections or different personal owners.
var ErrBundleScopeMismatch = errors.New("bundled connections must share the same personal or shared scope")

func validateBundleUniformScope(accounts []Account) error {
	if len(accounts) <= 1 {
		return nil
	}
	firstScope := accounts[0].ConnectionScope
	if firstScope == "" {
		firstScope = ConnectionScopeShared
	}
	firstOwner := accounts[0].OwnerSubject
	for _, a := range accounts[1:] {
		scope := a.ConnectionScope
		if scope == "" {
			scope = ConnectionScopeShared
		}
		if scope != firstScope || (firstScope == ConnectionScopePersonal && a.OwnerSubject != firstOwner) {
			return ErrBundleScopeMismatch
		}
	}
	return nil
}

// accept sc and return to redirectURI. Both bind completion to a browserProof.
func (c *Connector) StartBundleConnect(
	ctx context.Context,
	actorSubject string,
	targets []BundleTarget,
	redirectURI string,
	managed bool,
	sc *StaticCreds,
) (ConnectStartResult, error) {
	if actorSubject == "" {
		return ConnectStartResult{}, errors.New("actor subject is required for bundle connect")
	}
	if len(targets) < 1 || len(targets) > 8 {
		return ConnectStartResult{}, errors.New("bundle connect requires between 1 and 8 connections")
	}
	seen := make(map[string]bool, len(targets))
	existingAccounts := make([]Account, 0, len(targets))
	pendingTargets := make([]pendingConnectTarget, 0, len(targets))
	targetScopes := make([]string, 0, len(targets))
	for _, t := range targets {
		name := strings.TrimSpace(t.Name)
		upstreamURL := strings.TrimSpace(t.URL)
		scope := joinUniqueScopes(t.Scope)
		if name == "" || seen[name] {
			return ConnectStartResult{}, errors.New("bundle connect targets must be unique")
		}
		seen[name] = true
		if !isGoogleWorkspaceMCPURL(upstreamURL) {
			return ConnectStartResult{}, errors.New("bundle connect supports only Google Workspace MCP servers")
		}
		if scope == "" {
			return ConnectStartResult{}, errors.New("each bundled connection requires at least one OAuth scope")
		}
		if managed {
			if err := validateManagedMCPScope(upstreamURL, scope); err != nil {
				return ConnectStartResult{}, err
			}
		}
		existing, found := c.store.Account(name)
		if !found {
			return ConnectStartResult{}, ErrConnectAccountDeleted
		}
		if existing.IncarnationID == "" {
			return ConnectStartResult{}, errors.New("existing account has no durable incarnation")
		}
		if !equalAccountURL(existing.URL, upstreamURL) {
			return ConnectStartResult{}, ErrConnectAccountURLChanged
		}
		existingAccounts = append(existingAccounts, existing)
		precondition := oauthCompletionPreconditionForAccount(existing)
		precondition.URL = upstreamURL
		pendingTargets = append(pendingTargets, pendingConnectTarget{
			Name:                name,
			URL:                 upstreamURL,
			Scope:               scope,
			AccountPrecondition: precondition,
		})
		targetScopes = append(targetScopes, scope)
	}
	if err := validateBundleUniformScope(existingAccounts); err != nil {
		return ConnectStartResult{}, err
	}
	combinedScope := joinUniqueScopes(targetScopes...)
	extras := map[string]string{
		"access_type":            "offline",
		"prompt":                 "consent",
		"include_granted_scopes": "true",
	}
	meta, err := c.discoverMetadata(ctx, pendingTargets[0].URL)
	if err != nil {
		return ConnectStartResult{}, fmt.Errorf("discover: %w: %w", errProviderSignIn, err)
	}
	pkce, state, err := upstreamoauth.NewPKCE()
	if err != nil {
		return ConnectStartResult{}, err
	}
	browserProof, err := newBrowserProof()
	if err != nil {
		return ConnectStartResult{}, err
	}
	if managed {
		if c.managedOAuth == nil {
			return ConnectStartResult{}, errors.New("managed OAuth is not configured")
		}
		app, ok := c.managedOAuth.AppForProvider(ManagedMCPProviderGoogleWorkspace)
		if !ok {
			return ConnectStartResult{}, errors.New("managed OAuth is not configured for Google Workspace")
		}
		cb := c.managedOAuth.RedirectURI()
		if cb == "" {
			return ConnectStartResult{}, errors.New("managed OAuth callback origin is not configured")
		}
		delete(extras, "include_granted_scopes") // shared managed client: see StartManagedConnect
		if err := c.putPending(ctx, state, &pendingConnect{
			name: pendingTargets[0].Name, url: pendingTargets[0].URL,
			clientID: app.ClientID, verifier: pkce.Verifier,
			scope: combinedScope, meta: meta, redirectURI: cb, created: time.Now(),
			accountExisted: true, accountPrecondition: pendingTargets[0].AccountPrecondition,
			staticClient: true, managedProvider: ManagedMCPProviderGoogleWorkspace,
			browserProofHash: oauthLinkHash(browserProof), actorSubject: actorSubject,
			targets: pendingTargets,
		}); err != nil {
			return ConnectStartResult{}, fmt.Errorf("record pending connect: %w", err)
		}
		return ConnectStartResult{
			AuthorizeURL: upstreamoauth.AuthorizeURL(meta, app.ClientID, cb, pkce.Challenge, state, combinedScope, extras),
			CallbackMode: "console",
			State:        state,
			BrowserProof: browserProof,
			RedirectURI:  cb,
		}, nil
	}
	if sc == nil || strings.TrimSpace(sc.ClientID) == "" || strings.TrimSpace(sc.ClientSecret) == "" {
		return ConnectStartResult{}, errors.New("clientId and clientSecret are required for Google Workspace's pre-registered OAuth app")
	}
	cb := strings.TrimSpace(redirectURI)
	if cb == "" {
		return ConnectStartResult{}, errors.New("redirectURI is required")
	}
	ci, err := upstreamoauth.StaticClient(strings.TrimSpace(sc.ClientID), strings.TrimSpace(sc.ClientSecret))
	if err != nil {
		return ConnectStartResult{}, fmt.Errorf("static client: %w", err)
	}
	if err := c.putPending(ctx, state, &pendingConnect{
		name: pendingTargets[0].Name, url: pendingTargets[0].URL,
		clientID: ci.ClientID, clientSecret: ci.ClientSecret, verifier: pkce.Verifier,
		scope: combinedScope, meta: meta, redirectURI: cb, created: time.Now(),
		accountExisted: true, accountPrecondition: pendingTargets[0].AccountPrecondition,
		staticClient: true, browserProofHash: oauthLinkHash(browserProof), actorSubject: actorSubject,
		targets: pendingTargets,
	}); err != nil {
		return ConnectStartResult{}, fmt.Errorf("record pending connect: %w", err)
	}
	return ConnectStartResult{
		AuthorizeURL: upstreamoauth.AuthorizeURL(meta, ci.ClientID, cb, pkce.Challenge, state, combinedScope, extras),
		CallbackMode: "engine", State: state, BrowserProof: browserProof,
	}, nil
}

// FinishConnect: the OAuth callback — exchange the code, persist the account,
// and register its tools live (no restart needed).
func (c *Connector) FinishConnect(ctx context.Context, state, code string) (string, int, error) {
	res, err := c.FinishConnectResult(ctx, state, code)
	if err != nil {
		return res.Account, res.ToolCount, err
	}
	return res.Account, res.ToolCount, nil
}

// FinishConnectResult exchanges the authorization code, persists one or more
// target accounts, and returns granted vs missing scopes when reported by the
// provider.
func (c *Connector) FinishConnectResult(ctx context.Context, state, code string) (ConnectCompleteResult, error) {
	p, err := c.takePending(ctx, state)
	if err != nil {
		return ConnectCompleteResult{}, err
	}
	if p.browserProofHash != "" || p.managedProvider != "" {
		return ConnectCompleteResult{}, errPendingConnectUnknown
	}
	if p.memberSubject != "" {
		current, found := c.store.Account(p.name)
		if !found {
			return ConnectCompleteResult{}, ErrConnectAccountDeleted
		}
		if current.IncarnationID == "" || current.IncarnationID != p.incarnationID || !current.MemberCredentials || current.IsPersonal() {
			return ConnectCompleteResult{}, ErrConnectAccountReplaced
		}
	}
	exchange := c.exchange
	if exchange == nil {
		exchange = upstreamoauth.Exchange
	}
	tokens, err := exchange(ctx, p.meta, code, p.redirectURI, p.clientID, p.clientSecret, p.verifier)
	if err != nil {
		return ConnectCompleteResult{}, fmt.Errorf("exchange: %w", err)
	}
	return c.finishAuthorized(ctx, p, tokens)
}

// finishAuthorized stores the exchanged tokens of a completed flow and
// registers its tools. p.clientSecret is empty for a Synaxis-managed app.
func (c *Connector) finishAuthorized(ctx context.Context, p *pendingConnect, tokens *upstreamoauth.Tokens) (ConnectCompleteResult, error) {
	if len(p.targets) > 0 {
		return c.finishTargets(ctx, p, p.clientID, p.clientSecret, tokens)
	}
	if p.memberSubject != "" {
		// A member's own credential changes no tools: nothing to re-aggregate.
		if err := c.gw.PutMemberCredentialLocked(ctx, MemberCredential{
			Account: p.name, IncarnationID: p.incarnationID, Subject: p.memberSubject,
			AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken,
		}); err != nil {
			return ConnectCompleteResult{}, fmt.Errorf("store: %w", err)
		}
		return ConnectCompleteResult{Account: p.name, MemberCredential: true}, nil
	}
	completion := Account{
		Name: p.name, URL: p.url, AuthMode: "oauth",
		ClientID: p.clientID, ClientSecret: p.clientSecret,
		AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken,
		TokenEndpoint: p.meta.TokenEndpoint, Resource: p.meta.Resource, Scope: p.persistedScope(),
		CredentialSubject: p.actorSubject,
	}
	var (
		persisted  Account
		persistErr error
		before     Account
		hadBefore  bool
	)
	if p.accountExisted {
		before, hadBefore = c.store.Account(p.name)
		// Credential-only completion is atomic in the store: labels and tool
		// policy changed during consent are preserved, while deletion,
		// replacement, ownership moves, and URL retargeting reject the callback.
		// CompleteOAuthLocked additionally serializes against any in-flight
		// token refresh for this account, so a stale refresh cannot overwrite
		// the freshly-authorized credentials.
		persisted, persistErr = c.gw.CompleteOAuthLocked(ctx, p.accountPrecondition, completion)
	} else {
		// Legacy admin can start OAuth before an account row exists. Create (not
		// Upsert) ensures a concurrent account cannot be overwritten.
		completion.Label, completion.Group = p.label, p.group
		persistErr = c.store.Create(ctx, completion)
		if persistErr == nil {
			var found bool
			persisted, found = c.store.Account(p.name)
			if !found {
				persistErr = ErrConnectAccountDeleted
			}
		}
	}
	if persistErr != nil {
		return ConnectCompleteResult{}, fmt.Errorf("store: %w", persistErr)
	}
	if hadBefore && before.ClientID != "" && oauthClientBindingChanged(before, persisted) {
		c.CancelMemberPendingConnects(ctx, persisted.Name, "")
	}
	if c.afterPersist != nil {
		c.afterPersist()
	}
	authMethod := "oauth"
	if p.managedProvider != "" {
		authMethod = "managed"
	}
	connectionScope := accountScopeString(persisted)
	// Scope visibility is a Google Workspace feature; other providers (Slack,
	// arbitrary static clients) keep their previous connect=ok outcome.
	var granted, missing []string
	if isGoogleWorkspaceMCPURL(p.url) {
		granted, missing = computeScopeOutcome([]string{p.persistedScope()}, tokens.Scope)
	}
	n, err := c.gw.AddAccountForIncarnation(ctx, persisted.Name, persisted.IncarnationID)
	if err != nil {
		return ConnectCompleteResult{
			Account:         p.name,
			GrantedScopes:   granted,
			MissingScopes:   missing,
			AuthMethod:      authMethod,
			ConnectionScope: connectionScope,
		}, fmt.Errorf("aggregate: %w", err)
	}
	return ConnectCompleteResult{
		Account:         p.name,
		ToolCount:       n,
		GrantedScopes:   granted,
		MissingScopes:   missing,
		AuthMethod:      authMethod,
		ConnectionScope: connectionScope,
	}, nil
}

func (c *Connector) finishTargets(ctx context.Context, p *pendingConnect, clientID, clientSecret string, tokens *upstreamoauth.Tokens) (ConnectCompleteResult, error) {
	accounts := make([]string, 0, len(p.targets))
	requestedScopes := make([]string, 0, len(p.targets))
	persistedTargets := make([]Account, 0, len(p.targets))
	checkedTargets := make([]Account, 0, len(p.targets))
	beforeByName := make(map[string]Account, len(p.targets))
	// Check every target before writing any, so an account deleted, replaced,
	// moved, or retargeted during consent rejects the whole bundle and the
	// "no credentials were saved" outcome stays true.
	for _, target := range p.targets {
		current, found := c.store.Account(target.Name)
		if !found {
			return ConnectCompleteResult{}, fmt.Errorf("store: %w", ErrConnectAccountDeleted)
		}
		if err := target.AccountPrecondition.validateAccount(current); err != nil {
			return ConnectCompleteResult{}, fmt.Errorf("store: %w", err)
		}
		if current.AuthMode != "oauth" {
			return ConnectCompleteResult{}, fmt.Errorf("store: %w", ErrConnectAccountReplaced)
		}
		checkedTargets = append(checkedTargets, current)
		beforeByName[target.Name] = current
	}
	if err := validateBundleUniformScope(checkedTargets); err != nil {
		return ConnectCompleteResult{}, fmt.Errorf("store: %w", err)
	}
	var storeErr error
	for _, target := range p.targets {
		scope := target.Scope
		if !p.staticClient {
			scope = ""
		}
		completion := Account{
			Name: target.Name, URL: target.URL, AuthMode: "oauth",
			ClientID: clientID, ClientSecret: clientSecret,
			AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken,
			TokenEndpoint: p.meta.TokenEndpoint, Resource: target.URL, Scope: scope,
			CredentialSubject: p.actorSubject,
		}
		persisted, err := c.gw.CompleteOAuthLocked(ctx, target.AccountPrecondition, completion)
		if err != nil {
			if len(persistedTargets) == 0 {
				return ConnectCompleteResult{}, fmt.Errorf("store: %w", err)
			}
			// A race after the check above: earlier targets already hold the
			// new tokens, so register them and report a generic failure rather
			// than a "changed" outcome that claims nothing was saved.
			storeErr = fmt.Errorf("store %s: %v", target.Name, err)
			break
		}
		if before := beforeByName[persisted.Name]; before.ClientID != "" && oauthClientBindingChanged(before, persisted) {
			c.CancelMemberPendingConnects(ctx, persisted.Name, "")
		}
		persistedTargets = append(persistedTargets, persisted)
		accounts = append(accounts, persisted.Name)
		if scope != "" {
			requestedScopes = append(requestedScopes, scope)
		}
	}
	if c.afterPersist != nil {
		c.afterPersist()
	}
	authMethod := "oauth"
	if p.managedProvider != "" {
		authMethod = "managed"
	}
	bundleScope := "shared"
	for _, persisted := range persistedTargets {
		if persisted.IsPersonal() {
			bundleScope = "personal"
			break
		}
	}
	totalTools := 0
	succeeded := 0
	var lastAggErr error
	for _, persisted := range persistedTargets {
		n, err := c.gw.AddAccountForIncarnation(ctx, persisted.Name, persisted.IncarnationID)
		if err != nil {
			lastAggErr = err
			continue
		}
		succeeded++
		totalTools += n
	}
	granted, missing := computeScopeOutcome(requestedScopes, tokens.Scope)
	if storeErr != nil {
		return ConnectCompleteResult{
			Account:         accounts[0],
			Accounts:        accounts,
			ToolCount:       totalTools,
			GrantedScopes:   granted,
			MissingScopes:   missing,
			AuthMethod:      authMethod,
			ConnectionScope: bundleScope,
		}, storeErr
	}
	if succeeded == 0 && lastAggErr != nil {
		return ConnectCompleteResult{
			Account:         accounts[0],
			Accounts:        accounts,
			GrantedScopes:   granted,
			MissingScopes:   missing,
			AuthMethod:      authMethod,
			ConnectionScope: bundleScope,
		}, fmt.Errorf("aggregate: %w", lastAggErr)
	}
	return ConnectCompleteResult{
		Account:         accounts[0],
		Accounts:        accounts,
		ToolCount:       totalTools,
		GrantedScopes:   granted,
		MissingScopes:   missing,
		AuthMethod:      authMethod,
		ConnectionScope: bundleScope,
	}, nil
}

// FinishManagedConnect completes any console-started OAuth flow after verifying the initiating actor, single-use browser proof, and current account
// authorization before exchanging the authorization code.
func (c *Connector) FinishManagedConnect(
	ctx context.Context,
	actorSubject, state, browserProof, code string,
	denied bool,
	authorize func(context.Context, Account, bool) error,
) (ConnectCompleteResult, error) {
	p, err := c.takePending(ctx, state)
	if err != nil {
		return ConnectCompleteResult{}, err
	}
	if p.browserProofHash == "" || p.actorSubject == "" ||
		p.actorSubject != actorSubject ||
		subtle.ConstantTimeCompare([]byte(p.browserProofHash), []byte(oauthLinkHash(browserProof))) != 1 {
		return ConnectCompleteResult{}, errPendingConnectUnknown
	}
	if denied {
		return ConnectCompleteResult{Account: p.name, Cancelled: true}, nil
	}
	// A managed app's secret stays in Engine memory: the exchange uses it, and
	// neither pending state nor the account ever stores it.
	exchangeSecret := p.clientSecret
	if p.managedProvider != "" {
		app, ok := c.managedOAuth.AppForProvider(p.managedProvider)
		if !ok || app.ClientID != p.clientID {
			return ConnectCompleteResult{}, ErrConnectAccountReplaced
		}
		exchangeSecret = app.ClientSecret
	}
	if len(p.targets) > 0 {
		for _, target := range p.targets {
			current, found := c.store.Account(target.Name)
			if !found {
				return ConnectCompleteResult{}, ErrConnectAccountDeleted
			}
			if err := target.AccountPrecondition.validateAccount(current); err != nil {
				return ConnectCompleteResult{}, err
			}
			if current.AuthMode != "oauth" {
				return ConnectCompleteResult{}, ErrConnectAccountReplaced
			}
			if authorize != nil {
				if err := authorize(ctx, current, false); err != nil {
					return ConnectCompleteResult{}, err
				}
			}
		}
	} else {
		current, found := c.store.Account(p.name)
		if !found {
			return ConnectCompleteResult{}, ErrConnectAccountDeleted
		}
		if p.memberSubject != "" {
			if current.IncarnationID == "" || current.IncarnationID != p.incarnationID ||
				!current.MemberCredentials || current.IsPersonal() ||
				current.AuthMode != "oauth" || current.ClientID != p.clientID {
				return ConnectCompleteResult{}, ErrConnectAccountReplaced
			}
		} else if p.accountExisted {
			if err := p.accountPrecondition.validateAccount(current); err != nil {
				return ConnectCompleteResult{}, err
			}
			if current.AuthMode == "token" {
				return ConnectCompleteResult{}, ErrConnectAccountReplaced
			}
		}
		if authorize != nil {
			if err := authorize(ctx, current, p.memberSubject != ""); err != nil {
				return ConnectCompleteResult{}, err
			}
		}
	}
	exchange := c.exchange
	if exchange == nil {
		exchange = upstreamoauth.Exchange
	}
	tokens, err := exchange(ctx, p.meta, code, p.redirectURI, p.clientID, exchangeSecret, p.verifier)
	if err != nil {
		return ConnectCompleteResult{}, fmt.Errorf("exchange: %w", err)
	}
	return c.finishAuthorized(ctx, p, tokens)
}

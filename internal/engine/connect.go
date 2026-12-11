package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"narthex/backend/internal/upstreamoauth"
)

// Connector runs the upstream OAuth flow for adding an account (the engine's own
// "Connect", which the console will drive). Pending flows are durable and
// single-use (connect_pending.go): in Postgres on PgStore, in the file on
// FileStore, in memory for stores without the PendingConnectStore facet.
// Reuses internal/upstreamoauth — the same client we already own.
type Connector struct {
	store AccountStore
	gw    *Gateway
	mu    sync.Mutex
	pend  map[string]*pendingConnect
	// exchange is a test seam; nil uses upstreamoauth.Exchange.
	exchange func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error)
	// afterPersist is a test seam for the narrow delete/recreate window between
	// a successful OAuth credential write and its live tool registration.
	afterPersist func()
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
// Gmail requires offline consent parameters to reliably issue a refresh token.
// They are intentionally derived only for its first-party MCP URL rather than
// persisted in the account record, so no new credential schema is needed.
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
	if isGmailMCPURL(upstreamURL) {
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

// StartConnect: discovery + PKCE for an OAuth upstream; returns the authorize
// URL the browser should visit. sc==nil selects the DCR path (RFC 7591 Register
// + the authoritative scope discovered from the upstream). sc!=nil selects the static-client path (pre-registered app):
// the supplied client_id/client_secret are used directly (no Register call) and
// sc.Scope is requested. Runtime behavior (refresh, dispatch) is identical.
func (c *Connector) StartConnect(ctx context.Context, name, label, group, url, redirectURI string, sc *StaticCreds) (string, error) {
	existingAccount, accountExisted := c.store.Account(name)
	accountPrecondition := OAuthCompletionPrecondition{}
	if accountExisted {
		if existingAccount.IncarnationID == "" {
			return "", errors.New("existing account has no durable incarnation")
		}
		if !equalAccountURL(existingAccount.URL, url) {
			return "", ErrConnectAccountURLChanged
		}
		accountPrecondition = oauthCompletionPreconditionForAccount(existingAccount)
		accountPrecondition.URL = url
	}
	sc = effectiveStaticCreds(sc, existingAccount, accountExisted, url)
	if err := validateStaticCredsForUpstream(sc, url); err != nil {
		return "", err
	}
	meta, err := upstreamoauth.Discover(ctx, url)
	if err != nil {
		return "", fmt.Errorf("discover: %w", err)
	}
	var ci *upstreamoauth.ClientInfo
	scope := meta.Scope
	var authorizationExtras map[string]string
	if sc != nil {
		ci, err = upstreamoauth.StaticClient(sc.ClientID, sc.ClientSecret)
		if err != nil {
			return "", fmt.Errorf("static client: %w", err)
		}
		scope = sc.Scope
		authorizationExtras = sc.AuthorizationExtras
	} else {
		ci, err = upstreamoauth.RegisterDiscoveredClient(ctx, meta, redirectURI)
		if err != nil {
			return "", fmt.Errorf("register (DCR): %w", err)
		}
	}
	pkce, state, err := upstreamoauth.NewPKCE()
	if err != nil {
		return "", err
	}
	if err := c.putPending(ctx, state, &pendingConnect{
		name: name, label: label, group: group, url: url,
		clientID: ci.ClientID, clientSecret: ci.ClientSecret, verifier: pkce.Verifier,
		scope: scope, meta: meta, redirectURI: redirectURI, created: time.Now(),
		accountExisted: accountExisted, accountPrecondition: accountPrecondition,
		staticClient: sc != nil,
	}); err != nil {
		return "", fmt.Errorf("record pending connect: %w", err)
	}
	return upstreamoauth.AuthorizeURL(meta, ci.ClientID, redirectURI, pkce.Challenge, state, scope, authorizationExtras), nil
}

// StartMemberConnect begins one member's own authorization of an account in
// member-credential mode. It reuses the account's OAuth client, because the
// member's tokens are later refreshed with that client.
func (c *Connector) StartMemberConnect(ctx context.Context, account Account, subject, redirectURI string) (string, error) {
	if account.AuthMode != "oauth" || account.ClientID == "" || account.IncarnationID == "" {
		return "", errors.New("connect this account once before members connect their own")
	}
	meta, err := upstreamoauth.Discover(ctx, account.URL)
	if err != nil {
		return "", fmt.Errorf("discover: %w", err)
	}
	ci, err := upstreamoauth.StaticClient(account.ClientID, account.ClientSecret)
	if err != nil {
		return "", fmt.Errorf("client: %w", err)
	}
	scope := meta.Scope
	var extras map[string]string
	if sc := effectiveStaticCreds(nil, account, true, account.URL); sc != nil {
		scope, extras = sc.Scope, sc.AuthorizationExtras
	}
	pkce, state, err := upstreamoauth.NewPKCE()
	if err != nil {
		return "", err
	}
	if err := c.putPending(ctx, state, &pendingConnect{
		name: account.Name, url: account.URL,
		clientID: ci.ClientID, clientSecret: ci.ClientSecret, verifier: pkce.Verifier,
		scope: scope, meta: meta, redirectURI: redirectURI, created: time.Now(),
		memberSubject: subject, incarnationID: account.IncarnationID,
	}); err != nil {
		return "", fmt.Errorf("record pending connect: %w", err)
	}
	return upstreamoauth.AuthorizeURL(meta, ci.ClientID, redirectURI, pkce.Challenge, state, scope, extras), nil
}

// FinishConnect: the OAuth callback — exchange the code, persist the account,
// and register its tools live (no restart needed).
func (c *Connector) FinishConnect(ctx context.Context, state, code string) (string, int, error) {
	p, err := c.takePending(ctx, state)
	if err != nil {
		return "", 0, err
	}
	exchange := c.exchange
	if exchange == nil {
		exchange = upstreamoauth.Exchange
	}
	tokens, err := exchange(ctx, p.meta, code, p.redirectURI, p.clientID, p.clientSecret, p.verifier)
	if err != nil {
		return "", 0, fmt.Errorf("exchange: %w", err)
	}
	if p.memberSubject != "" {
		// A member's own credential changes no tools: nothing to re-aggregate.
		if err := c.gw.PutMemberCredentialLocked(ctx, MemberCredential{
			Account: p.name, IncarnationID: p.incarnationID, Subject: p.memberSubject,
			AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken,
		}); err != nil {
			return "", 0, fmt.Errorf("store: %w", err)
		}
		return p.name, 0, nil
	}
	completion := Account{
		Name: p.name, URL: p.url, AuthMode: "oauth",
		ClientID: p.clientID, ClientSecret: p.clientSecret,
		AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken,
		TokenEndpoint: p.meta.TokenEndpoint, Resource: p.meta.Resource, Scope: p.persistedScope(),
	}
	var (
		persisted  Account
		persistErr error
	)
	if p.accountExisted {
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
		return "", 0, fmt.Errorf("store: %w", persistErr)
	}
	if c.afterPersist != nil {
		c.afterPersist()
	}
	n, err := c.gw.AddAccountForIncarnation(ctx, persisted.Name, persisted.IncarnationID)
	if err != nil {
		return p.name, 0, fmt.Errorf("aggregate: %w", err)
	}
	return p.name, n, nil
}

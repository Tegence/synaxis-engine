package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"narthex/backend/internal/oauthas"
)

// mcpClientProjectionTTL bounds how long a subject-bound client endpoint may
// serve requests without re-deriving itself from durable state. Every
// mutation that can affect a client's projection (console handlers via
// refreshMCPClientProjection/RefreshMCPClients, and account/namespace changes
// via RefreshConnectors) already calls buildMCPClient synchronously — for
// every active client — before the mutating request returns, which resets
// this window. So in the steady state this TTL only bounds staleness from a
// source OTHER than an in-process mutation (e.g. a durable write this replica
// has not yet been told to refresh for); it is not the primary freshness
// mechanism.
const mcpClientProjectionTTL = 5 * time.Second

// errMCPClientConsentRefused is the one refusal AuthorizeMCPConsent gives an
// actor who may not consent for a client-bound resource. The OAuth server
// maps any refusal to the same generic access_denied, and keeping a single
// error here keeps the Engine side just as uninformative.
var errMCPClientConsentRefused = errors.New("actor cannot authorize this MCP client")

// mcpClientStore returns the durable subject-bound delivery registry. It is a
// facet rather than a requirement of AccountStore so older self-hosted store
// implementations keep compiling, but production FileStore and PgStore both
// implement it.
func (g *Gateway) mcpClientStore() (MCPClientStore, bool) {
	store, ok := g.store.(MCPClientStore)
	return store, ok
}

// mcpClientLookup is the error-aware slug lookup. ActiveMCPClient folds a
// failed read into "not found", which on the OAuth path became a 401 or a
// terminal invalid_grant for a perfectly healthy agent.
type mcpClientLookup interface {
	LookupActiveMCPClient(ctx context.Context, slug string) (MCPClient, bool, error)
}

func lookupActiveMCPClient(ctx context.Context, store MCPClientStore, slug string) (MCPClient, bool, error) {
	var client MCPClient
	var found bool
	var err error
	if lookup, ok := store.(mcpClientLookup); ok {
		client, found, err = lookup.LookupActiveMCPClient(ctx, slug)
	} else {
		client, found = store.ActiveMCPClient(ctx, slug)
	}
	if err != nil || !found {
		return client, found, err
	}
	if access, ok := store.(ConnectionGrantStore); ok {
		allowed, err := access.SubjectAllowed(ctx, client.Subject)
		if err != nil || !allowed {
			return MCPClient{}, false, err
		}
	}
	return client, true, nil
}

// buildMCPClient projects one durable client registration into its dedicated
// /mcp/clients/{slug} surface. The registry itself owns authorization; this
// method builds only the tool projection and therefore rechecks every account
// boundary defensively rather than trusting a human-readable folder label.
// accounts must come from one successful durable listing: projecting from a
// failed read would silently drop every upstream tool.
func (g *Gateway) buildMCPClient(client MCPClient, accounts []Account) error {
	if client.Status != MCPClientStatusActive || client.Slug == "" || client.Epoch == "" {
		return fmt.Errorf("MCP client is not live")
	}

	var grants []ConnectionGrant
	if store, ok := g.store.(ConnectionGrantStore); ok {
		var err error
		grants, err = store.ConnectionGrants(context.Background())
		if err != nil {
			return err
		}
		for i := range grants {
			if grants[i].OwnerSubject != "" {
				allowed, err := store.SubjectAllowed(context.Background(), grants[i].OwnerSubject)
				if err != nil {
					return err
				}
				if !allowed {
					grants[i].RecipientSubjects = nil
				}
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.clientEndpoints == nil {
		g.clientEndpoints = map[string]*connectorServer{}
	}
	_, libraryAvailable := g.store.(LibraryStore)
	_, memoryAvailable := g.store.(LibraryMemoryStore)
	// A private_outputs client is offered no memory tool, so its bootstrap
	// must not send an agent to one.
	features := mcpBootstrapFeatures{
		library: libraryAvailable,
		memory:  libraryAvailable && memoryAvailable && libraryProjectionAllowsTool(client.LibraryProjection, "library_memory_recall"),
	}
	endpoint, ok := g.clientEndpoints[client.Slug]
	if !ok {
		endpoint = &connectorServer{kind: endpointKindClient}
		m := newSynaxisMCPServer("narthex-client-"+client.Slug, mcpBootstrapSurfaceClient, features,
			server.WithHooks(g.clientHooks(endpoint)))
		// Only a workload client's transport lifts X-Synaxis-Caller-Grant;
		// clientAccountHandler still drops it for any other caller.
		handler := NewStreamableMCPHandler(m, "/mcp/clients/"+client.Slug)
		if client.Kind == MCPClientKindWorkload {
			handler = newCallerGrantStreamableMCPHandler(m, "/mcp/clients/"+client.Slug)
		}
		endpoint.mcp = m
		endpoint.handler = handler
		g.clientEndpoints[client.Slug] = endpoint
	}
	endpoint.bootstrap.Store(&features)
	endpoint.kind = endpointKindClient
	endpoint.epoch = client.Epoch
	endpoint.revision = client.Revision
	endpoint.guards = nil
	endpoint.refreshedAt = time.Now()

	var tools []cachedTool
	missing := []Account{}
	for _, account := range accounts {
		direct := mcpClientDeliversAccount(client, account)
		if client.Kind == MCPClientKindWorkload && g.projectedIncarnations[account.Name] != account.IncarnationID &&
			!accountNeverAuthorized(account) && // nobody has had its tools yet
			(direct || clientGrantedAccount(client, account, grants)) {
			missing = append(missing, account)
		}
		for _, cached := range g.cached[account.Name] {
			if cached.accountIncarnationID == "" || cached.accountIncarnationID != account.IncarnationID || cached.accountRevision != account.Revision || !equalAccountSnapshotURL(cached.accountURL, account.URL) {
				continue
			}
			grantID := ""
			if !direct {
				for _, grant := range grants {
					if connectionGrantAllows(grant, account, client.Subject, cached.sourceName, time.Now()) {
						grantID = grant.ID
						break
					}
				}
				if grantID == "" {
					continue
				}
			}
			tool := cached
			// A workload client's write tool parks for its owner's approval
			// under its egress mark, or when the run says the agent has read
			// Praxis. Inside the client/account guard, so the parked row names
			// the agent. A granted tool is held in connectionGrantHandler.
			if client.Kind == MCPClientKindWorkload && direct {
				tool.handler = g.outsideWriteApprovalHandler(client.Slug, account, tool.sourceName, tool.tool, tool.handler)
			}
			// Recheck the durable client/account boundary immediately before an
			// upstream call. A static MCPServer can briefly retain a prior tools
			// list on another Engine replica, but it must never turn that stale
			// list into credential access after a folder/account mutation.
			if direct {
				tool.handler = g.clientAccountHandler(client.Slug, account.Name, account.IncarnationID, tool.handler)
			} else {
				tool.handler = g.connectionGrantHandler(client.Slug, grantID, account, tool.sourceName, tool.tool, tool.handler)
			}
			tool.handler = g.scopedHandler(
				client.Slug,
				endpointKindClient,
				client.Epoch,
				false,
				nil,
				tool.handler,
			)
			tools = append(tools, tool)
		}
	}
	projected := serverTools(tools)
	// The root /mcp server retains its owner/admin Library projection. A
	// subject-bound client endpoint instead gets a small, independently
	// guarded projection whose identity is derived from this durable client
	// record. It is part of the same atomic tool set, so a refresh cannot
	// leave a stale built-in behind.
	if libraryStore, ok := g.store.(LibraryStore); ok {
		// The Library helpers register onto an MCPServer. A private scratch
		// server with no sessions collects their definitions and closures
		// without notifying anyone.
		scratch := server.NewMCPServer("narthex-client-library", synaxisMCPServerVersion)
		registerMCPClientLibraryTools(
			scratch,
			libraryStore,
			g.audit,
			client,
			func(ctx context.Context) bool {
				return g.mcpClientMayUseLibrary(ctx, client.Slug, client.ID, client.Subject, client.Epoch)
			},
		)
		for _, tool := range scratch.ListTools() {
			projected = append(projected, *tool)
		}
	}
	endpoint.missing.Store(&missing)
	endpoint.setTools(projected)
	return nil
}

// clientHooks writes a client endpoint's handshake instructions
// from its current Library facets (connectorServer.bootstrap), so a later
// projection change reaches the next initialize or server/discover without
// replacing the endpoint's MCPServer and its sessions. It also names, beside
// the tools, the connections whose tools are missing from the list.
func (g *Gateway) clientHooks(endpoint *connectorServer) *server.Hooks {
	hooks := &server.Hooks{}
	hooks.AddAfterListTools(func(_ context.Context, _ any, _ *mcp.ListToolsRequest, result *mcp.ListToolsResult) {
		if missing := endpoint.missing.Load(); result != nil && missing != nil && len(*missing) > 0 {
			if result.Meta == nil {
				result.Meta = &mcp.Meta{}
			}
			if result.Meta.AdditionalFields == nil {
				result.Meta.AdditionalFields = map[string]any{}
			}
			result.Meta.AdditionalFields[missingConnectionsMetaKey] = g.missingConnections(*missing)
		}
	})
	hooks.AddAfterInitialize(func(_ context.Context, _ any, _ *mcp.InitializeRequest, result *mcp.InitializeResult) {
		if features := endpoint.bootstrap.Load(); features != nil && result != nil {
			result.Instructions = mcpBootstrapInstructions(mcpBootstrapSurfaceClient, *features)
		}
	})
	hooks.AddAfterDiscover(func(_ context.Context, _ any, _ *mcp.DiscoverRequest, result *mcp.DiscoverResult) {
		if features := endpoint.bootstrap.Load(); features != nil && result != nil {
			result.Instructions = mcpBootstrapInstructions(mcpBootstrapSurfaceClient, *features)
		}
	})
	return hooks
}

// RefreshMCPClients synchronizes every active, subject-bound delivery
// endpoint from durable state. Console mutations call it after a successful
// CAS write; account ownership and tool changes reach it via
// RefreshConnectors. It returns an error rather than leaving an endpoint
// newly authorizable without a live projection.
func (g *Gateway) RefreshMCPClients(ctx context.Context) error {
	g.endpointMu.Lock()
	defer g.endpointMu.Unlock()
	accounts, err := g.listAccounts(ctx)
	if err != nil {
		return fmt.Errorf("list accounts: %w", err)
	}
	return g.refreshMCPClientsLocked(ctx, accounts)
}

// refreshMCPClientsLocked requires endpointMu. It intentionally keeps the
// OAuth revoker outside Gateway.mu: revocation can acquire OAuth locks and
// must never run while a request handler is holding the live endpoint map.
func (g *Gateway) refreshMCPClientsLocked(ctx context.Context, accounts []Account) error {
	store, ok := g.mcpClientStore()
	if !ok {
		g.mu.Lock()
		stale := make(map[string]string, len(g.clientEndpoints))
		for slug, endpoint := range g.clientEndpoints {
			stale[slug] = endpoint.epoch
		}
		g.clientEndpoints = map[string]*connectorServer{}
		revoke := g.revokeResource
		revokeEpoch := g.revokeResourceEpoch
		g.mu.Unlock()
		for slug, epoch := range stale {
			if revokeEpoch != nil && epoch != "" {
				revokeEpoch("/mcp/clients/"+slug, epoch)
			} else if revoke != nil {
				revoke("/mcp/clients/" + slug)
			}
		}
		return nil
	}
	clients, err := store.ActiveMCPClients(ctx)
	if err != nil {
		return fmt.Errorf("list MCP clients: %w", err)
	}
	g.mu.Lock()
	previousEpochs := make(map[string]string, len(g.clientEndpoints))
	for slug, endpoint := range g.clientEndpoints {
		previousEpochs[slug] = endpoint.epoch
	}
	g.mu.Unlock()

	seen := make(map[string]string, len(clients))
	for _, client := range clients {
		if access, ok := g.store.(ConnectionGrantStore); ok {
			allowed, err := access.SubjectAllowed(ctx, client.Subject)
			if err != nil {
				return err
			}
			if !allowed {
				continue
			}
		}
		if err := g.buildMCPClient(client, accounts); err != nil {
			return fmt.Errorf("build MCP client %q: %w", client.Slug, err)
		}
		seen[client.Slug] = client.Epoch
	}

	g.mu.Lock()
	revoked := make(map[string]string)
	for slug := range g.clientEndpoints {
		epoch, live := seen[slug]
		if !live {
			delete(g.clientEndpoints, slug)
			revoked[slug] = previousEpochs[slug]
			continue
		}
		// If a previous endpoint generation was served before this refresh,
		// discard pending OAuth code/refresh state for its path as a faster
		// complement to the epoch check in RequireAuth.
		if previousEpochs[slug] != "" && previousEpochs[slug] != epoch {
			revoked[slug] = previousEpochs[slug]
		}
	}
	revoke := g.revokeResource
	revokeEpoch := g.revokeResourceEpoch
	g.mu.Unlock()
	for slug, epoch := range revoked {
		if revokeEpoch != nil && epoch != "" {
			revokeEpoch("/mcp/clients/"+slug, epoch)
		} else if revoke != nil {
			revoke("/mcp/clients/" + slug)
		}
	}
	return nil
}

// MCPClientEpoch resolves only a currently-projected, active client endpoint.
// It performs a short durable lookup before trusting the live map, so a
// revoked or reassigned record cannot be served by a stale Engine replica.
func (g *Gateway) MCPClientEpoch(slug string) (string, bool) {
	g.mu.Lock()
	endpoint, live := g.clientEndpoints[normalizeMCPClientSlug(slug)]
	if !live || endpoint.kind != endpointKindClient || endpoint.epoch == "" {
		g.mu.Unlock()
		return "", false
	}
	// oauthas calls its epoch resolver while holding its own generation lock.
	// Keep this lookup memory-only. Revocation/rebinding is checked durably by
	// MCPClientAllowsOAuthClient outside that lock on every token/code/refresh
	// use, while a refreshed local projection immediately rotates this endpoint
	// generation without globally stalling OAuth on a database round-trip.
	epoch := endpoint.epoch
	g.mu.Unlock()
	return epoch, true
}

// MCPClientHandler returns a projected subject-bound endpoint. The caller
// must still wrap it in OAuth RequireAuth; this lookup deliberately does not
// turn a server handle into a bearer capability.
func (g *Gateway) MCPClientHandler(slug string) (http.Handler, bool) {
	slug = normalizeMCPClientSlug(slug)
	g.mu.Lock()
	endpoint, ok := g.clientEndpoints[slug]
	live := ok && endpoint.kind == endpointKindClient
	g.mu.Unlock()
	if !live {
		return nil, false
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Rebuild from durable state only when the cached projection is older
		// than mcpClientProjectionTTL (or has disappeared/changed kind). A
		// mutation-triggered rebuild — console handlers, account/namespace
		// changes — already refreshed it well within that window (see
		// mcpClientProjectionTTL's doc comment), so this bounds worst-case
		// staleness rather than driving freshness on every request.
		g.mu.Lock()
		current, found := g.clientEndpoints[slug]
		stale := !found || current.kind != endpointKindClient || time.Since(current.refreshedAt) >= mcpClientProjectionTTL
		g.mu.Unlock()
		refreshFailed := false
		if stale {
			if err := g.refreshMCPClientRequest(r.Context(), slug); err != nil {
				if errors.Is(err, ErrMCPClientNotFound) || errors.Is(err, ErrMCPClientRevoked) {
					http.NotFound(w, r)
					return
				}
				// A failed durable read is no verdict on the client: answering
				// 404 here told Streamable HTTP clients their session was gone.
				// Keep serving the last good projection instead; every tool call
				// still re-checks the durable client/account boundary and fails
				// closed on its own (clientAccountHandler, mcpClientMayUseLibrary).
				log.Printf("engine: refresh MCP client %q: %v (serving last projection)", slug, err)
				refreshFailed = true
			}
		}
		g.mu.Lock()
		live, found := g.clientEndpoints[slug]
		var handler http.Handler
		if found && live.kind == endpointKindClient {
			handler = live.handler
		}
		g.mu.Unlock()
		if handler == nil && refreshFailed {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "MCP client endpoint unavailable", http.StatusServiceUnavailable)
			return
		}
		if handler == nil {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	}), true
}

// MCPClientAllowsOAuthClient is the per-token callback used by oauthas. It is
// checked for every client-bound access-token, authorization-code, and refresh
// redemption; an epoch alone would revoke stale tokens but could not prevent a
// new token being minted for a rebound OAuth client. It returns an error, not
// false, when durable state could not be read, so the OAuth server answers a
// database hiccup with a retryable 503 rather than a 401 or invalid_grant.
func (g *Gateway) MCPClientAllowsOAuthClient(oauthClientID, resource string) (bool, error) {
	slug, ok := mcpClientSlugFromResource(resource)
	if !ok || strings.TrimSpace(oauthClientID) == "" {
		return false, nil
	}
	store, ok := g.mcpClientStore()
	if !ok {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	client, ok, err := lookupActiveMCPClient(ctx, store, slug)
	if err != nil {
		return false, fmt.Errorf("load MCP client: %w", err)
	}
	if !ok || client.OAuthClientID != oauthClientID {
		return false, nil
	}
	// A matching binding must also be the kind of binding the client may
	// hold: a workload client only its reserved workload identity, an
	// interactive client never one. The stores never write anything else, so
	// this only makes a corrupt record fail closed.
	if !mcpClientOAuthBindingConsistent(client) {
		return false, nil
	}
	if g.mcpClientProjectionMatches(client) {
		return true, nil
	}
	// This callback runs outside oauthas's generation lock. A replica that has
	// observed a durable reset/rebind but not the corresponding console refresh
	// repairs its own projection before it can authorize the DCR identity.
	// Failure remains fail-closed: an old refresh grant must never be upgraded
	// against a stale endpoint epoch.
	if err := g.RefreshMCPClients(ctx); err != nil {
		return false, err
	}
	return g.mcpClientProjectionMatches(client), nil
}

func (g *Gateway) mcpClientProjectionMatches(client MCPClient) bool {
	g.mu.Lock()
	endpoint, ok := g.clientEndpoints[client.Slug]
	matched := ok && endpoint.kind == endpointKindClient &&
		endpoint.epoch == client.Epoch && endpoint.revision == client.Revision
	g.mu.Unlock()
	return matched
}

// InspectMCPConsent performs the read-only authorization and binding check
// used by /authorize/inspect so Platform can render Engine-verified endpoint
// metadata and offer "Replace sign-in" upfront without mutating any binding.
func (g *Gateway) InspectMCPConsent(ctx context.Context, subject, role, oauthClientID, resource string) (oauthas.HostedConsentEndpointInfo, error) {
	subject = strings.TrimSpace(subject)
	role = strings.TrimSpace(role)
	oauthClientID = strings.TrimSpace(oauthClientID)
	if subject == "" || oauthClientID == "" {
		return oauthas.HostedConsentEndpointInfo{}, errors.New("consent actor or OAuth client is missing")
	}
	slug, clientResource := mcpClientSlugFromResource(resource)
	if !clientResource {
		switch role {
		case "owner", "admin":
		default:
			return oauthas.HostedConsentEndpointInfo{}, errors.New("only a workspace owner or admin may authorize shared MCP access")
		}
		if resource == "/mcp" {
			return oauthas.HostedConsentEndpointInfo{
				EndpointKind:  "root",
				EndpointLabel: "Full workspace MCP",
			}, nil
		}
		endpointSlug := strings.TrimPrefix(resource, "/mcp/")
		if cs, ok := g.connectorStore(); ok {
			if vc, found := cs.VirtualConnector(ctx, endpointSlug); found {
				label := strings.TrimSpace(vc.Label)
				if label == "" {
					label = endpointSlug
				}
				return oauthas.HostedConsentEndpointInfo{
					EndpointKind:  "connector",
					EndpointLabel: label,
				}, nil
			}
		}
		if nsStore, ok := g.namespaceStore(); ok {
			if ns, found := nsStore.Namespace(ctx, endpointSlug); found {
				label := strings.TrimSpace(ns.Label)
				if label == "" {
					label = endpointSlug
				}
				return oauthas.HostedConsentEndpointInfo{
					EndpointKind:  "bundle",
					EndpointLabel: label,
				}, nil
			}
		}
		return oauthas.HostedConsentEndpointInfo{
			EndpointKind:  "connector",
			EndpointLabel: endpointSlug,
		}, nil
	}

	store, ok := g.mcpClientStore()
	if !ok {
		return oauthas.HostedConsentEndpointInfo{}, errors.New("MCP client registry is unavailable")
	}
	client, found, err := lookupActiveMCPClient(ctx, store, slug)
	if err != nil {
		return oauthas.HostedConsentEndpointInfo{}, fmt.Errorf("%w: load MCP client: %w", oauthas.ErrAuthorizationStateUnavailable, err)
	}
	if !found {
		return oauthas.HostedConsentEndpointInfo{}, errors.New("MCP client endpoint is unavailable")
	}
	actor := PlatformActor{UserID: subject, Role: role}
	if !MCPClientAllowsActor(client, actor) {
		return oauthas.HostedConsentEndpointInfo{}, errMCPClientConsentRefused
	}
	info := oauthas.HostedConsentEndpointInfo{
		EndpointKind:  "client",
		EndpointLabel: strings.TrimSpace(client.Name),
	}
	if client.OAuthClientID != "" && client.OAuthClientID != oauthClientID {
		return info, fmt.Errorf("%w: %w", ErrMCPClientOAuthBinding, oauthas.ErrClientBoundToOtherApp)
	}
	return info, nil
}

// AuthorizeMCPConsent is the durable Engine-side half of a Platform consent.
// Platform's query resource only chooses which member can open its UI; this
// method sees the actual OAuth resource and signed role, so it is the final
// authority against browser query tampering.
//
// For shared root/connector resources only owners and admins can authorize.
// For /mcp/clients/{slug}, an owner, admin, or operator may authorize only a
// registration owned by their exact subject. The first approved OAuth client
// (a DCR registration or a Client ID Metadata Document URL) binds through a
// CAS mutation; a different client never silently replaces it. A workload client is refused for every actor, before any
// binding, with the same error as a subject mismatch: its OAuth identity is
// brokered by the control plane and never claimed through browser consent.
// Both the hosted and the self-hosted password consent paths call this.
func (g *Gateway) AuthorizeMCPConsent(ctx context.Context, subject, role, oauthClientID, resource string) error {
	return g.authorizeMCPConsent(ctx, subject, role, oauthClientID, resource, false)
}

// ReplaceMCPConsent is AuthorizeMCPConsent for the member's explicit "Replace
// sign-in" choice: when the subject-bound endpoint is already bound to another
// DCR client, the same member that may bind it moves the binding to this one
// in one revision-checked write. The epoch rotates and the previous epoch's
// grants are revoked, so the app that held the old binding is signed out.
// Every other check is identical; a workload client is still never claimable.
func (g *Gateway) ReplaceMCPConsent(ctx context.Context, subject, role, oauthClientID, resource string) error {
	return g.authorizeMCPConsent(ctx, subject, role, oauthClientID, resource, true)
}

func (g *Gateway) authorizeMCPConsent(ctx context.Context, subject, role, oauthClientID, resource string, replace bool) error {
	subject = strings.TrimSpace(subject)
	role = strings.TrimSpace(role)
	oauthClientID = strings.TrimSpace(oauthClientID)
	if subject == "" || oauthClientID == "" {
		return errors.New("consent actor or OAuth client is missing")
	}
	slug, clientResource := mcpClientSlugFromResource(resource)
	if !clientResource {
		switch role {
		case "owner", "admin":
			return nil
		default:
			return errors.New("only a workspace owner or admin may authorize shared MCP access")
		}
	}

	store, ok := g.mcpClientStore()
	if !ok {
		return errors.New("MCP client registry is unavailable")
	}
	client, found, err := lookupActiveMCPClient(ctx, store, slug)
	if err != nil {
		return fmt.Errorf("%w: load MCP client: %w", oauthas.ErrAuthorizationStateUnavailable, err)
	}
	if !found {
		return errors.New("MCP client endpoint is unavailable")
	}
	actor := PlatformActor{UserID: subject, Role: role}
	// MCPClientAllowsActor never admits a workload client, whatever the
	// actor, so this single refusal covers both cases indistinguishably.
	if !MCPClientAllowsActor(client, actor) {
		return errMCPClientConsentRefused
	}
	if client.OAuthClientID != "" && client.OAuthClientID != oauthClientID && !replace {
		// The actor is entitled to this endpoint; only the app differs. Say so,
		// so consent can offer to replace the sign-in instead of reporting a
		// generic failure.
		return fmt.Errorf("%w: %w", ErrMCPClientOAuthBinding, oauthas.ErrClientBoundToOtherApp)
	}
	if client.OAuthClientID != oauthClientID {
		bind := store.BindMCPClientOAuthClient
		if replace {
			bind = store.ReplaceMCPClientOAuthClient
		}
		previous := client.OAuthClientID
		bound, err := bind(ctx, client.ID, oauthClientID, MCPClientPrecondition{
			ID: client.ID, Revision: client.Revision,
		}, actor)
		if err != nil {
			// A duplicate approval of the same DCR registration is harmless. A
			// different binding is not: reload only to distinguish that safe
			// idempotency case from a genuine concurrent takeover attempt.
			if errors.Is(err, ErrMCPClientRevision) {
				if current, ok := store.ActiveMCPClient(ctx, client.ID); ok &&
					MCPClientAllowsActor(current, actor) && current.OAuthClientID == oauthClientID {
					bound = current
				} else {
					return fmt.Errorf("%w: %w", ErrMCPClientOAuthBinding, oauthas.ErrClientBoundToOtherApp)
				}
			} else {
				return err
			}
		}
		if previous != "" && bound.OAuthClientID == oauthClientID {
			log.Printf("engine: MCP client %q sign-in replaced by its member; the previous app's tokens are revoked", client.Slug)
		}
		replacedEpoch := replace && previous != "" && bound.OAuthClientID == oauthClientID && bound.Epoch != client.Epoch
		client = bound
		if err := g.RefreshMCPClients(ctx); err != nil {
			return err
		}
		if replacedEpoch {
			cleanupCtx, cancel := approvalWriteContext(ctx)
			cleanupCtx = withPlatformActor(cleanupCtx, actor)
			if _, err := g.CancelEndpointApprovals(cleanupCtx, client.Slug, "platform:"+actor.UserID, "MCP client sign-in was replaced"); err != nil {
				log.Printf("engine: cancel pending approvals after sign-in replacement for %q: %v", client.Slug, err)
			}
			if err := g.revokeClientAllowances(cleanupCtx, client.Slug, client.Epoch); err != nil {
				log.Printf("engine: revoke standing allowances after sign-in replacement for %q: %v", client.Slug, err)
			}
			cancel()
		}
	} else if err := g.RefreshMCPClients(ctx); err != nil {
		return err
	}
	if epoch, live := g.MCPClientEpoch(client.Slug); !live || epoch != client.Epoch {
		return errors.New("MCP client endpoint could not be refreshed")
	}
	return nil
}

// refreshMCPClientRequest serializes a one-client rebuild against account and
// folder mutations. Its data-plane caller deliberately uses the request
// context, then the per-tool guard below repeats the policy immediately before
// a potentially long upstream call.
func (g *Gateway) refreshMCPClientRequest(ctx context.Context, slug string) error {
	store, ok := g.mcpClientStore()
	if !ok {
		return ErrMCPClientNotFound
	}
	g.endpointMu.Lock()
	defer g.endpointMu.Unlock()
	// Parallel requests that all found the projection stale queue here; only
	// the first needs to rebuild.
	g.mu.Lock()
	current, found := g.clientEndpoints[slug]
	fresh := found && current.kind == endpointKindClient && time.Since(current.refreshedAt) < mcpClientProjectionTTL
	g.mu.Unlock()
	if fresh {
		return nil
	}
	// Read only after acquiring the projection mutex. Reading first leaves a
	// window in which a console mutation publishes a newer epoch/toolset and
	// this request then overwrites it with a stale client snapshot.
	client, found, err := lookupActiveMCPClient(ctx, store, slug)
	if err != nil {
		return fmt.Errorf("load MCP client: %w", err)
	}
	if !found {
		return ErrMCPClientNotFound
	}
	accounts, err := g.listAccounts(ctx)
	if err != nil {
		return fmt.Errorf("list accounts: %w", err)
	}
	return g.buildMCPClient(client, accounts)
}

// clientAccountHandler is a final authorization gate around each cached tool
// closure. It is intentionally independent of a prior tools/list projection:
// an account moved out of a selected folder, made personal for another member,
// or a revoked client cannot dispatch a call just because a stream established
// before the mutation still knows the tool name.
func (g *Gateway) clientAccountHandler(slug, accountName, accountIncarnationID string, inner server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		client, ok := g.mcpClientMayUseAccount(ctx, slug, accountName, accountIncarnationID)
		if !ok {
			return mcp.NewToolResultError("this connection is no longer available to this MCP client"), nil
		}
		// The durable client says who this call acts for; an account in
		// member-credential mode uses that member's own credential, and a
		// caller grant must name this client (act.client).
		workload := client.Kind == MCPClientKindWorkload
		ctx = withMemberCaller(ctx, memberCaller{subject: client.Subject, workload: workload, clientID: client.ID})
		if !workload {
			// Caller grants are read only for a workload client.
			ctx = withCallerGrants(ctx, nil)
		}
		return inner(ctx, req)
	}
}

func (g *Gateway) mcpClientMayUseAccount(ctx context.Context, slug, accountName, accountIncarnationID string) (MCPClient, bool) {
	store, ok := g.mcpClientStore()
	if !ok {
		return MCPClient{}, false
	}
	client, ok, err := lookupActiveMCPClient(ctx, store, slug)
	if err != nil || !ok {
		return MCPClient{}, false
	}
	account, ok := g.store.Account(accountName)
	if !ok || accountIncarnationID == "" || account.IncarnationID != accountIncarnationID ||
		!mcpClientDeliversAccount(client, account) {
		return MCPClient{}, false
	}
	return client, !account.IsPersonal() || account.OwnerSubject == client.Subject
}

// mcpClientMayUseLibrary is the final durable guard for a direct-agent
// Library built-in. Unlike connection delivery it intentionally does not
// consult ConnectionNamespaceIDs: Library scopes are generic records and must
// never inherit or reinterpret a credential-owning connection namespace.
// Matching the immutable registration ID, subject, and current epoch prevents
// a stale stream (or another client registered by the same subject) from
// inheriting this endpoint's private artifact surface after a refresh,
// authorization reset, or revocation.
func (g *Gateway) mcpClientMayUseLibrary(ctx context.Context, slug, clientID, subject, epoch string) bool {
	store, ok := g.mcpClientStore()
	if !ok {
		return false
	}
	client, ok, err := lookupActiveMCPClient(ctx, store, slug)
	return err == nil && ok && client.ID == clientID && client.Subject == subject && client.Epoch == epoch
}

func mcpClientSlugFromResource(resource string) (string, bool) {
	const prefix = "/mcp/clients/"
	slug, ok := strings.CutPrefix(strings.TrimRight(strings.TrimSpace(resource), "/"), prefix)
	if !ok || slug == "" || strings.Contains(slug, "/") || normalizeMCPClientSlug(slug) != slug {
		return "", false
	}
	return slug, true
}

// logMCPClientRefresh is a small shared helper for console mutation paths:
// the durable write remains authoritative, but the caller receives a useful
// failure rather than pretending its endpoint is already usable.
func (g *Gateway) logMCPClientRefresh(ctx context.Context) error {
	if err := g.RefreshMCPClients(ctx); err != nil {
		log.Printf("engine: refresh MCP client endpoints: %v", err)
		return err
	}
	return nil
}

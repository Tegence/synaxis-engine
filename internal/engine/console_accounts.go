package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"narthex/backend/internal/upstreamoauth"
)

const (
	maxDisabledTools = 2000
	maxToolNameBytes = 256
)

// --- approvals: pending (approval-gated) tool calls awaiting a decision ---

// approvalsSupported writes the 501 and returns false when the store lacks
// the ApprovalLog facet (same pattern as connectorsSupported).
func (c *ConsoleAPI) approvalsSupported(w http.ResponseWriter) bool {
	if c.apprLog == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "approvals not supported by this store"})
		return false
	}
	return true
}

// handleApprovals: GET lists approval records newest-first. ALL records are
// returned (status distinguishes pending from decided history) — the frontend
// filters status == "pending" for actionable rows.
func (c *ConsoleAPI) handleApprovals(w http.ResponseWriter, r *http.Request) {
	if !c.approvalsSupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	calls, err := c.apprLog.PendingCalls(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "approval records unavailable"})
		return
	}
	retries := c.gw.approvalRetries(r.Context(), calls)
	agents := c.approvalAgentNames(r.Context(), calls)
	accounts := map[string]string{}
	if list, err := c.gw.listAccounts(r.Context()); err == nil {
		for _, account := range list {
			accounts[account.Name] = account.Label
		}
	}
	out := make([]PendingCall, 0, len(calls))
	for _, call := range calls {
		if c.visibleApproval(r.Context(), actor, call) {
			shown := c.approvalForActor(actor, call)
			if identity, retryable := call.retryIdentity(); retryable && !shown.InspectionRequired && !shown.InspectionExcluded {
				shown.ArgsDigest = identity.digest
			}
			if retry := retries[call.ID]; retry != nil && c.canManageAllowance(r.Context(), actor, call.Account) && !c.privateToolPayload(actor, call.Account) {
				shown.RetryView = retry
			}
			if call.EndpointKind == endpointKindClient {
				shown.AgentName = agents[call.Connector]
			}
			if !shown.InspectionRequired {
				shown.AccountName = accounts[call.Account]
			}
			out = append(out, shown)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// approvalAgentNames maps the endpoint slugs of agents to their names. Without
// them the console falls back to the slug, as it does for a connection's name.
func (c *ConsoleAPI) approvalAgentNames(ctx context.Context, calls []PendingCall) map[string]string {
	if !slices.ContainsFunc(calls, func(call PendingCall) bool { return call.EndpointKind == endpointKindClient }) {
		return nil
	}
	store, ok := c.store.(MCPClientStore)
	if !ok {
		return nil
	}
	clients, err := store.MCPClients(ctx)
	if err != nil {
		log.Printf("engine: approvals: could not read agent names: %v", err)
		return nil
	}
	names := make(map[string]string, len(clients))
	for _, client := range clients {
		names[client.Slug] = client.Name
	}
	return names
}

type approvalDecisionRequest struct {
	Note string `json:"note"`
}

const decisionActorHeader = "X-Synaxis-Decision-Actor"

// validSlackDecisionActor accepts only "slack" or "slack:<id>" with 1..64
// ASCII identifier bytes so a delegated Slack click records a stable actor
// without trusting arbitrary display names.
func validSlackDecisionActor(value string) bool {
	if value == "slack" {
		return true
	}
	suffix, ok := strings.CutPrefix(value, "slack:")
	if !ok || len(suffix) == 0 || len(suffix) > 64 {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		ch := suffix[i]
		if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

func (c *ConsoleAPI) approvalDecisionActor(r *http.Request) string {
	// The hosted Platform actor is available only after the Ed25519 assertion
	// has been checked against this exact request. Never recover it from raw
	// X-Synaxis-* headers: those are browser-controlled before the proxy strips
	// them and are not an authentication boundary.
	if actor, ok := PlatformActorFromContext(r.Context()); ok {
		if actor.Role == "service" {
			if raw := strings.TrimSpace(r.Header.Get(decisionActorHeader)); validSlackDecisionActor(raw) {
				return raw
			}
			return "platform-admin"
		}
		return "platform:" + actor.UserID
	}
	if c.machineAuthed(r) {
		if c.actorVerifier == nil {
			if raw := strings.TrimSpace(r.Header.Get(decisionActorHeader)); validSlackDecisionActor(raw) {
				return raw
			}
		}
		return "platform-admin"
	}
	return "local-admin"
}

// handleApprovalDecision resolves a parked call through a durable conditional
// transition. A retry of the same decision is deliberately idempotent; a
// contradictory decision gets 409 and never overwrites the audit history.
func (c *ConsoleAPI) handleApprovalDecision(w http.ResponseWriter, r *http.Request, status string) {
	if !c.approvalsSupported(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	id := internalApprovalID(r.PathValue("id"))
	if id == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
		return
	}
	if _, _, ok := c.managedApprovalRecord(w, r, id); !ok {
		return
	}
	var req approvalDecisionRequest
	if r.Body != nil {
		// JSON escaping can take six bytes for one byte of note.
		dec := json.NewDecoder(io.LimitReader(r.Body, 6*int64(maxApprovalNoteBytes)+1024))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid approval decision body"})
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid approval decision body"})
			return
		}
	}
	p, transitioned, err := c.gw.DecideWithMetadataTransition(r.Context(), id, ApprovalDecision{
		Status: status,
		Actor:  c.approvalDecisionActor(r),
		Note:   req.Note,
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrApprovalInvalidDecision):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		case errors.Is(err, ErrApprovalNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
		case errors.Is(err, ErrApprovalToolHeld):
			writeJSON(w, http.StatusConflict, map[string]string{
				"code":  "tool_held",
				"error": "this tool changed and is on hold pending review; review the tool change before approving",
			})
		case errors.Is(err, ErrApprovalExpired):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "pending call already decided (status \"expired\")"})
		case errors.Is(err, ErrApprovalNotPending):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "pending call already decided (status " + strconv.Quote(p.Status) + ")"})
		default:
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not record approval decision"})
		}
		return
	}
	isPrivate := p.PrivateOwnerSubject != ""
	if !isPrivate {
		if acc, found := c.store.Account(p.Account); found && acc.IsPersonal() {
			isPrivate = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":            p.ID,
		"status":        p.Status,
		"decided_by":    p.DecidedBy,
		"decision_note": p.DecisionNote,
		"tool":          p.Tool,
		"account":       p.Account,
		"connector":     p.Connector,
		"private":       isPrivate,
		"transitioned":  transitioned,
	})
}

const (
	headerPolicySaved        = "X-Synaxis-Policy-Saved"
	headerConnectionScope    = "X-Synaxis-Connection-Scope"
	headerConnectionRevision = "X-Synaxis-Connection-Revision"
	headerTokenUnverified    = "X-Synaxis-Token-Unverified"
)

func setAccountPolicyHeaders(w http.ResponseWriter, a Account, saved bool) {
	if saved {
		w.Header().Set(headerPolicySaved, "true")
	}
	if scope := accountScopeString(a); scope != "" {
		w.Header().Set(headerConnectionScope, scope)
	}
	if a.Revision > 0 {
		w.Header().Set(headerConnectionRevision, strconv.FormatInt(a.Revision, 10))
	}
}

// handleTools: GET lists an account's tools with enabled/disabled + hints;
// PUT { "disabled": [...] } sets the disabled set and re-aggregates live.
// A listing failure answers with writeToolListingError's contract.
func (c *ConsoleAPI) handleTools(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	account, _, ok := c.managedAccount(w, r, id)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		tools, err := c.gw.ListAccountTools(r.Context(), id)
		if err != nil {
			writeToolListingError(w, id, err, "")
			return
		}
		writeJSON(w, http.StatusOK, tools)
	case http.MethodPut:
		var req struct {
			Disabled []string `json:"disabled"`
			Revision *int64   `json:"revision"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if req.Revision != nil && *req.Revision < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision must be positive"})
			return
		}
		if len(req.Disabled) > maxDisabledTools {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many disabled tools"})
			return
		}
		seenDisabled := make(map[string]bool, len(req.Disabled))
		normalized := make([]string, 0, len(req.Disabled))
		for _, raw := range req.Disabled {
			if hasDisallowedSingleLineRunes(raw) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "disabled tool names must be valid single-line tool names"})
				return
			}
			name := strings.TrimSpace(raw)
			if name == "" || len(name) > maxToolNameBytes || !utf8.ValidString(name) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "disabled tool names must be valid single-line tool names"})
				return
			}
			if seenDisabled[name] {
				continue
			}
			seenDisabled[name] = true
			normalized = append(normalized, name)
		}
		pre := accountPolicyPrecondition(account)
		if req.Revision != nil {
			pre.Revision = *req.Revision
		}
		updated, err := c.store.UpdateAccountPolicy(r.Context(), id, pre, AccountPolicyMutation{DisabledTools: &normalized})
		if err != nil {
			writeAccountPolicyMutationError(w, err, "could not update connection policy")
			return
		}
		if updated.Revision != account.Revision {
			newlyDisabled := false
			for _, name := range updated.DisabledTools {
				if !slices.Contains(account.DisabledTools, name) {
					newlyDisabled = true
					break
				}
			}
			cancelNote := "tool policy changed"
			if newlyDisabled {
				cancelNote = "tool was disabled"
			}
			c.gw.cleanupAccountLifecycle(
				r.Context(),
				id,
				endpointCleanupActor(r.Context()),
				cancelNote,
				func(call PendingCall) bool { return call.AccountRevision < updated.Revision },
				len(updated.DisabledTools) > 0,
				func(a ApprovalAllowance) bool { return slices.Contains(updated.DisabledTools, a.Tool) },
			)
			if len(updated.DisabledTools) > 0 {
				cleanupCtx, cancel := approvalWriteContext(r.Context())
				if _, err := c.gw.withdrawAccountRetries(cleanupCtx, id, updated.DisabledTools); err != nil {
					log.Printf("engine: withdraw retry approvals for disabled tools on %q: %v", id, err)
				}
				cancel()
			}
		}
		setAccountPolicyHeaders(w, updated, true)
		// Re-aggregate so /mcp reflects the curation immediately. Until that
		// succeeds the curation is saved but not live, so say so rather than
		// answer with a listing (or, as before, 200 null).
		if err := c.gw.refreshAccountTools(r.Context(), id); err != nil {
			c.gw.reprojectCachedAccountTools(r.Context(), updated)
			writeToolListingError(w, id, err, toolPolicySavedNotLive)
			return
		}
		tools, err := c.gw.ListAccountTools(r.Context(), id)
		if err != nil {
			c.gw.reprojectCachedAccountTools(r.Context(), updated)
			writeToolListingError(w, id, err, toolPolicySavedNotLive)
			return
		}
		writeJSON(w, http.StatusOK, tools)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// toolPolicySavedNotLive leads a listing error that follows a successful
// policy write, so the console knows not to resubmit it.
const toolPolicySavedNotLive = "The tool policy was saved, but the live tool list could not be refreshed. "

// tokenSavedNotLive leads a listing error that follows a successful bearer
// token update, so the console advances the revision instead of resubmitting.
const tokenSavedNotLive = "The access token was saved, but the live connection could not be verified. "

// writeToolListingError answers a failed live tool listing with the console's
// recovery contract — {"error": safe sentence, "code", "recovery"}:
//
//	409 needs_auth/connect, auth_expired/reauthorize: an authorization problem
//	504 timeout/retry: the provider did not answer in time
//	502 unreachable/retry: the provider failed; error/retry: the Engine did
//
// A connection deleted meanwhile is the usual 404. The raw cause can carry a
// provider's own response (an OAuth error body, say), so it is logged here
// and never returned. prefix, possibly empty, leads the sentence.
func writeToolListingError(w http.ResponseWriter, account string, err error, prefix string) {
	if errors.Is(err, ErrAccountNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
		return
	}
	httpStatus, code, sentence, recovery := toolListingFailurePresentation(account, err)
	writeJSON(w, httpStatus, map[string]string{"error": prefix + sentence, "code": code, "recovery": recovery})
}

// toolListingFailurePresentation logs a failed listing's raw cause and returns
// what may be said about it.
func toolListingFailurePresentation(account string, err error) (httpStatus int, code, sentence, recovery string) {
	status := toolListingStatusError
	var listing *toolListingError
	if errors.As(err, &listing) {
		status = listing.status
	}
	log.Printf("engine: list tools account=%q status=%s: %v", account, status, err)
	return toolListingPresentation(status)
}

// toolListingPresentation is the public half of writeToolListingError: the
// health presentation of a listing status, with a sentence fit for a tool
// listing where the health wording would not be.
func toolListingPresentation(status string) (httpStatus int, code, sentence, recovery string) {
	if status == toolListingStatusError {
		return http.StatusBadGateway, toolListingStatusError, "Synaxis could not load this connection's tools. Try again.", healthRecoveryRetry
	}
	code, sentence, recovery = healthPresentation(status)
	switch code {
	case healthStatusNeedsAuth, healthStatusAuthExpired:
		return http.StatusConflict, code, sentence, recovery
	case healthStatusTimeout:
		return http.StatusGatewayTimeout, code, "The provider did not respond before the tool list request timed out.", recovery
	default:
		return http.StatusBadGateway, code, sentence, recovery
	}
}

func (c *ConsoleAPI) handleServers(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		namespaces := newNamespaceCache()
		accts := c.readableAccountsCached(r.Context(), actor, namespaces, c.store.Accounts())
		writeJSON(w, http.StatusOK, c.serverDTOs(r.Context(), actor, namespaces, accts))
	case http.MethodPost:
		c.create(w, r, actor)
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// staticCredsFromRequest normalizes the credential-bearing portion of a
// pre-registered OAuth app request. It deliberately returns only a private
// engine value: callers must never include the resulting client secret in a
// management DTO, error response, or log entry.
func staticCredsFromRequest(clientID, clientSecret, scope string, authorizationExtras map[string]string) (*StaticCreds, error) {
	clientID = strings.TrimSpace(clientID)
	clientSecret = strings.TrimSpace(clientSecret)
	scope = strings.TrimSpace(scope)
	extras, err := upstreamoauth.ValidateAuthorizationExtras(authorizationExtras)
	if err != nil {
		return nil, err
	}
	if clientID == "" && clientSecret == "" && scope == "" && len(extras) == 0 {
		return nil, nil
	}
	if clientID == "" {
		return nil, errors.New("clientId is required for a pre-registered OAuth app")
	}
	if scope == "" {
		return nil, errors.New("scope is required for a pre-registered OAuth app")
	}
	return &StaticCreds{
		ClientID:            clientID,
		ClientSecret:        clientSecret,
		Scope:               scope,
		AuthorizationExtras: extras,
	}, nil
}

func writeStaticOAuthConfigPersistenceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrConnectAccountDeleted):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
	case errors.Is(err, ErrConnectAccountURLChanged),
		errors.Is(err, ErrConnectAccountReplaced),
		errors.Is(err, ErrConnectAccountMoved),
		errors.Is(err, ErrAccountIncarnation):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; reload and try again"})
	default:
		// Store errors are intentionally not exposed: they may contain driver
		// context, while the incoming request included credential material.
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not save OAuth client configuration"})
	}
}

func (c *ConsoleAPI) create(w http.ResponseWriter, r *http.Request, actor PlatformActor) {
	var req struct {
		Name                  string           `json:"name"`
		Namespace             string           `json:"namespace"`
		ToolPrefix            string           `json:"toolPrefix"`
		ConnectionNamespace   *string          `json:"connectionNamespace"`
		ConnectionNamespaceID *string          `json:"connectionNamespaceId"`
		ConnectionScope       *ConnectionScope `json:"connectionScope"`
		OwnerSubject          *string          `json:"ownerSubject"`
		Group                 *string          `json:"group"`
		Transport             string           `json:"transport"`
		URL                   string           `json:"url"`
		BearerToken           string           `json:"bearerToken"`
		AskBeforeDestructive  bool             `json:"askBeforeDestructive"`
		ReadOnly              bool             `json:"readOnly"`
		// OAuth app credentials are accepted here so the Engine holds the
		// static-client configuration before browser consent; handleConnect
		// replaces them. No response ever includes the secret: serverDTO
		// reports only that one is set, and only to
		// an actor who may manage the connection.
		OAuthClientID              string `json:"oauthClientId"`
		OAuthClientSecret          string `json:"oauthClientSecret"`
		OAuthScope                 string `json:"oauthScope"`
		OAuthClientSourceAccountID string `json:"oauthClientSourceAccountId"`
		OAuthManaged               bool   `json:"oauthManaged"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	friendly := strings.TrimSpace(req.Name)
	if friendly == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	validated, err := validateAccountDisplayName(req.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": controlCodeValidationFailed, "error": err.Error()})
		return
	}
	friendly = validated
	bearerToken := ""
	if strings.TrimSpace(req.BearerToken) != "" {
		validatedToken, err := validateBearerToken(req.BearerToken)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"code": controlCodeValidationFailed, "error": err.Error()})
			return
		}
		bearerToken = validatedToken
	}
	toolPrefix := strings.TrimSpace(req.ToolPrefix)
	legacyNamespace := strings.TrimSpace(req.Namespace)
	if legacyNamespace != "" {
		NoteDeprecated("field:account.namespace")
	}
	if toolPrefix != "" && legacyNamespace != "" && slugify(toolPrefix) != slugify(legacyNamespace) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "toolPrefix and namespace must resolve to the same tool prefix"})
		return
	}
	if toolPrefix == "" {
		toolPrefix = legacyNamespace
	}
	if toolPrefix == "" {
		// Legacy clients supplied only name. Keep deriving the stable account
		// key exactly as before so existing integrations and imports continue
		// to work unchanged.
		toolPrefix = friendly
	}
	name := slugify(toolPrefix)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tool prefix must contain letters or numbers"})
		return
	}
	upstreamURL := strings.TrimSpace(req.URL)
	if err := upstreamoauth.ValidateUpstreamURL(upstreamURL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "url must be a valid https URL"})
		return
	}
	var staticCreds *StaticCreds
	switch {
	case req.OAuthManaged:
		if strings.TrimSpace(req.OAuthClientID) != "" || strings.TrimSpace(req.OAuthClientSecret) != "" || strings.TrimSpace(req.OAuthClientSourceAccountID) != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot provide client credentials when using managed OAuth"})
			return
		}
		if strings.TrimSpace(req.BearerToken) != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "managed OAuth cannot be used with a bearer token"})
			return
		}
		scope := strings.TrimSpace(req.OAuthScope)
		if scope == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scope is required for a managed OAuth app"})
			return
		}
		_, app, ok := c.managedMCPOAuth.AppForURL(upstreamURL)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "managed OAuth is not configured for this provider"})
			return
		}
		if err := validateManagedMCPScope(upstreamURL, scope); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		staticCreds = &StaticCreds{
			ClientID: app.ClientID,
			Scope:    scope,
		}
	case strings.TrimSpace(req.OAuthClientSourceAccountID) != "":
		sourceID := strings.TrimSpace(req.OAuthClientSourceAccountID)
		creds, statusCode, errMsg := c.resolveReusedStaticOAuthClient(
			r.Context(),
			actor,
			sourceID,
			strings.TrimSpace(req.OAuthScope),
			upstreamURL,
			strings.TrimSpace(req.OAuthClientID),
			strings.TrimSpace(req.OAuthClientSecret),
		)
		if errMsg != "" {
			writeJSON(w, statusCode, map[string]string{"error": errMsg})
			return
		}
		staticCreds = creds
	default:
		var err error
		staticCreds, err = staticCredsFromRequest(req.OAuthClientID, req.OAuthClientSecret, req.OAuthScope, nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	if !req.OAuthManaged {
		if err := validateStaticCredsForUpstream(staticCreds, upstreamURL); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	if staticCreds != nil && strings.TrimSpace(req.BearerToken) != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pre-registered OAuth credentials cannot be used with a bearer token"})
		return
	}
	if req.ConnectionNamespace != nil && req.Group != nil &&
		strings.TrimSpace(*req.ConnectionNamespace) != strings.TrimSpace(*req.Group) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "connectionNamespace and group must match when both are provided"})
		return
	}
	connectionNamespace := ""
	if req.ConnectionNamespace != nil {
		connectionNamespace = strings.TrimSpace(*req.ConnectionNamespace)
	} else if req.Group != nil {
		// Only a client that sends group without connectionNamespace relies
		// on the alias; current clients send both during rolling upgrades.
		NoteDeprecated("field:account.group")
		connectionNamespace = strings.TrimSpace(*req.Group)
	}
	namespaceID := ""
	if req.ConnectionNamespaceID != nil {
		namespaceID = strings.TrimSpace(*req.ConnectionNamespaceID)
	}
	if connectionNamespace == "" && namespaceID == "" && actor.Role != "operator" {
		connectionNamespace = "General"
	}
	scope := ConnectionScopeShared
	if req.ConnectionScope != nil {
		var scopeErr error
		scope, scopeErr = normalizedConnectionScope(*req.ConnectionScope)
		if scopeErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid connection scope"})
			return
		}
	}
	ownerSubject := ""
	if req.OwnerSubject != nil {
		ownerSubject = strings.TrimSpace(*req.OwnerSubject)
	}
	if actor.Role == "operator" {
		// An invited operator starts with a personal credential by default. A
		// shared credential is an explicit exception: it must name an existing
		// durable namespace for which this actor has a manager grant. This lets a
		// namespace owner delegate a team folder without turning every operator
		// into a workspace-wide connection administrator.
		if req.ConnectionScope == nil {
			scope = ConnectionScopePersonal
		}
		switch scope {
		case ConnectionScopePersonal:
			if ownerSubject != "" && ownerSubject != actor.UserID {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "a personal connection must be owned by its creator"})
				return
			}
			ownerSubject = actor.UserID
		case ConnectionScopeShared:
			// A label can be minted by an old console during a rolling upgrade;
			// it is not proof of a pre-existing delegated boundary. Require the
			// opaque ID so a shared connection is never created merely by typing a
			// new folder name.
			if namespaceID == "" {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "choose a managed connection namespace before creating a shared connection"})
				return
			}
		case ConnectionScopeService:
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "operators may not create service connections"})
			return
		}
		if connectionNamespace != "" && namespaceID == "" {
			// Do not let the legacy label path create a folder on behalf of an
			// invited operator. Their Personal namespace is created automatically;
			// every other destination must be an already-delegated durable ID.
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "use your automatic Personal namespace or select a delegated connection namespace by ID"})
			return
		}
	}
	if scope == ConnectionScopePersonal && ownerSubject == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ownerSubject is required for a personal connection"})
		return
	}
	if scope != ConnectionScopePersonal {
		ownerSubject = ""
	}
	var namespace ConnectionNamespace
	if actor.Role == "operator" && scope == ConnectionScopePersonal && namespaceID == "" && connectionNamespace == "" {
		namespace, err = c.defaultPersonalConnectionNamespace(r.Context(), actor)
	} else {
		// A manager grant permits an operator to use an existing folder, never
		// to mint one. This also closes legacy-label paths that could otherwise
		// turn a personal creation into a future shared/root authority boundary.
		createIfMissing := actor.Role != "operator"
		namespace, err = c.resolveManagedConnectionNamespace(
			r.Context(), actor, namespaceID, connectionNamespace, createIfMissing,
		)
	}
	if err != nil {
		writeConnectionNamespaceResolutionError(w, err)
		return
	}
	if namespace.OwnerSubject != "" && (scope != ConnectionScopePersonal || namespace.OwnerSubject != ownerSubject) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "personal folders accept only their owner's personal connections"})
		return
	}
	a := Account{
		Name:                  name,
		Label:                 friendly,
		Group:                 namespace.Label,
		URL:                   upstreamURL,
		AuthMode:              "oauth",
		ConnectionNamespaceID: namespace.ID,
		ConnectionScope:       scope,
		OwnerSubject:          ownerSubject,
		ReadOnly:              req.ReadOnly,
	}
	if req.AskBeforeDestructive {
		a.ToolOverrides = withDestructiveDefault(nil, true)
	}
	if staticCreds != nil {
		a.ClientID = staticCreds.ClientID
		a.ClientSecret = staticCreds.ClientSecret
		a.Scope = staticCreds.Scope
	}
	if bearerToken != "" {
		a.AuthMode, a.BearerToken, a.CredentialSubject = "token", bearerToken, actor.UserID
	}
	if err := c.store.Create(r.Context(), a); err != nil {
		if errors.Is(err, ErrAccountExists) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "tool prefix " + strconv.Quote(name) + " already exists; choose a unique toolPrefix"})
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not save connection"})
		return
	}
	created, found := c.store.Account(name)
	if !found {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "connection could not be read after creation"})
		return
	}
	setAccountPolicyHeaders(w, created, false)
	dto := c.serverDTO(r.Context(), actor, created)
	if a.AuthMode == "token" {
		toolCount, aggErr := c.gw.AddAccount(r.Context(), name)
		if aggErr != nil {
			_, code, sentence, recovery := toolListingFailurePresentation(name, aggErr)
			dto.InitialVerification = &initialVerificationDTO{
				Verified: false,
				Code:     code,
				Error:    sentence,
				Recovery: recovery,
			}
			w.Header().Set(headerTokenUnverified, "true")
		} else {
			dto.InitialVerification = &initialVerificationDTO{
				Verified:  true,
				ToolCount: toolCount,
			}
		}
	}
	writeJSON(w, http.StatusCreated, dto)
}

func (c *ConsoleAPI) handleServerByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, actor, ok := c.managedAccount(w, r, id)
	if !ok {
		return
	}
	if (r.Method == http.MethodDelete || r.Method == http.MethodPatch) && c.refuseCallerDelegatedConsoleWrite(w, a, actor) {
		return
	}
	switch r.Method {
	case http.MethodDelete:
		var req struct {
			Revision *int64 `json:"revision"`
		}
		if r.Body != nil {
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
			if err := dec.Decode(&req); err != nil {
				if !errors.Is(err, io.EOF) {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
					return
				}
			} else if dec.Decode(&struct{}{}) != io.EOF {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
				return
			}
		}
		expectedRevision := a.Revision
		if req.Revision != nil {
			if *req.Revision < 1 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision must be positive"})
				return
			}
			expectedRevision = *req.Revision
		}
		if err := c.store.Delete(r.Context(), id, a.IncarnationID, expectedRevision); err != nil {
			if errors.Is(err, ErrAccountIncarnation) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; reload and try again"})
				return
			}
			if errors.Is(err, ErrConnectionNamespaceRevision) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; reload and try again"})
				return
			}
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not delete connection"})
			return
		}
		c.gw.cleanupAccountLifecycle(r.Context(), id, endpointCleanupActor(r.Context()), "connection was removed", nil, true, nil)
		cleanupCtx, cancel := approvalWriteContext(r.Context())
		if _, err := c.gw.withdrawAccountRetries(cleanupCtx, id, nil); err != nil {
			log.Printf("engine: withdraw retry approvals for removed connection %q: %v", id, err)
		}
		cancel()
		c.gw.RemoveAccount(id, a.IncarnationID)
		if scope := accountScopeString(a); scope != "" {
			w.Header().Set(headerConnectionScope, scope)
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPatch:
		c.update(w, r, a, actor)
	default:
		w.Header().Set("Allow", "PATCH, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) update(w http.ResponseWriter, r *http.Request, a Account, actor PlatformActor) {
	var req struct {
		DisplayName           *string          `json:"displayName"`
		ConnectionNamespace   *string          `json:"connectionNamespace"`
		ConnectionNamespaceID *string          `json:"connectionNamespaceId"`
		ConnectionScope       *ConnectionScope `json:"connectionScope"`
		OwnerSubject          *string          `json:"ownerSubject"`
		Revision              *int64           `json:"revision"`
		Group                 *string          `json:"group"`
		ReadOnly              *bool            `json:"readOnly"`
		MemberCredentials     *bool            `json:"memberCredentials"`
		AskBeforeDestructive  *bool            `json:"askBeforeDestructive"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	label := a.Label
	labelPresent := req.DisplayName != nil
	namespacePresent := req.ConnectionNamespaceID != nil || req.ConnectionNamespace != nil || req.Group != nil
	assignmentPresent := namespacePresent || req.ConnectionScope != nil || req.OwnerSubject != nil
	if req.DisplayName != nil {
		d, err := validateAccountDisplayName(*req.DisplayName)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"code": controlCodeValidationFailed, "error": err.Error()})
			return
		}
		label = d
	}
	if req.ConnectionNamespace != nil && req.Group != nil &&
		strings.TrimSpace(*req.ConnectionNamespace) != strings.TrimSpace(*req.Group) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "connectionNamespace and group must match when both are provided"})
		return
	}
	legacyNamespace := ""
	if req.ConnectionNamespace != nil {
		legacyNamespace = strings.TrimSpace(*req.ConnectionNamespace)
	} else if req.Group != nil {
		NoteDeprecated("field:account.group")
		legacyNamespace = strings.TrimSpace(*req.Group)
	}
	requestedNamespaceID := ""
	if req.ConnectionNamespaceID != nil {
		requestedNamespaceID = strings.TrimSpace(*req.ConnectionNamespaceID)
	}
	// ponytail: rename changes only the display Label, NOT Name — so Claude's
	// tool prefix (tegence_notion__) stays stable instead of churning on rename.
	// Re-read immediately before mutating. This retains omitted fields and,
	// more importantly, prevents a stale manager from overwriting an ownership
	// transition which completed between the initial authorization check and
	// this request body being parsed.
	current, exists := c.store.Account(a.Name)
	if !exists || !c.canManageAccount(r.Context(), actor, current) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
		return
	}
	a = current
	if problem := callerDelegatedConsoleEditProblem(a, req.ConnectionScope, req.MemberCredentials); problem != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	if req.Revision != nil && *req.Revision < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision must be positive"})
		return
	}
	if !assignmentPresent && req.Revision != nil && a.Revision != *req.Revision {
		writeJSON(w, http.StatusConflict, map[string]string{"code": controlCodeRevisionMismatch, "error": "connection changed; refresh and try again"})
		return
	}
	if !labelPresent {
		label = a.Label
	}
	if assignmentPresent {
		targetID := a.ConnectionNamespaceID
		if actor.Role == "operator" && requestedNamespaceID == "" && legacyNamespace != "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "select a delegated connection namespace by ID"})
			return
		}
		if requestedNamespaceID != "" || legacyNamespace != "" {
			namespace, err := c.resolveManagedConnectionNamespace(
				r.Context(), actor, requestedNamespaceID, legacyNamespace,
				actor.Role != "operator",
			)
			if err != nil {
				writeConnectionNamespaceResolutionError(w, err)
				return
			}
			targetID = namespace.ID
		}
		scope := a.ConnectionScope
		if req.ConnectionScope != nil {
			var scopeErr error
			scope, scopeErr = normalizedConnectionScope(*req.ConnectionScope)
			if scopeErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid connection scope"})
				return
			}
		}
		ownerSubject := a.OwnerSubject
		if req.OwnerSubject != nil {
			ownerSubject = strings.TrimSpace(*req.OwnerSubject)
		}
		if scope == ConnectionScopePersonal && ownerSubject == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ownerSubject is required for a personal connection"})
			return
		}
		if scope != ConnectionScopePersonal {
			ownerSubject = ""
		}
		if !connectionNamespaceAdministrator(actor) &&
			(scope != a.ConnectionScope || ownerSubject != a.OwnerSubject) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only a workspace administrator may change connection scope"})
			return
		}
		if targetID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "connection namespace is required"})
			return
		}
		target, found := c.connectionNamespaceStore()
		if !found {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "connection namespaces are not supported by this store"})
			return
		}
		ns, found := target.ConnectionNamespace(r.Context(), targetID)
		if !found || !c.canManageConnectionNamespace(actor, ns) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "connection namespace access is not permitted"})
			return
		}
		if ns.OwnerSubject != "" && (scope != ConnectionScopePersonal || ownerSubject != ns.OwnerSubject) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "personal folders accept only their owner's personal connections"})
			return
		}
		if scope == ConnectionScopePersonal && a.MemberCredentials {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "turn off member sign-ins before making a connection personal"})
			return
		}
		expectedRevision := a.Revision
		if req.Revision != nil {
			expectedRevision = *req.Revision
		}
		if expectedRevision < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision must be positive"})
			return
		}
		updated, err := c.gw.MoveAccountToConnectionNamespace(r.Context(), a.Name, a.IncarnationID, AccountConnectionAssignment{
			ConnectionNamespaceID: ns.ID,
			Scope:                 scope,
			OwnerSubject:          ownerSubject,
		}, expectedRevision)
		if err != nil {
			switch {
			case errors.Is(err, ErrConnectionNamespaceRevision), errors.Is(err, ErrAccountIncarnation):
				writeJSON(w, http.StatusConflict, map[string]string{"code": controlCodeRevisionMismatch, "error": "connection changed; refresh and try again"})
			case errors.Is(err, ErrConnectionNamespaceNotFound), errors.Is(err, ErrAccountNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection or namespace not found"})
			case errors.Is(err, ErrInvalidConnectionScope):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid connection assignment"})
			default:
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not move connection"})
			}
			return
		}
		a = updated
	}
	if req.MemberCredentials != nil && *req.MemberCredentials && a.IsPersonal() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "only a shared connection can use each member's own account"})
		return
	}
	rebound := false
	if labelPresent || req.ReadOnly != nil || req.MemberCredentials != nil || req.AskBeforeDestructive != nil {
		mutation := AccountPolicyMutation{ReadOnly: req.ReadOnly, MemberCredentials: req.MemberCredentials}
		if labelPresent {
			mutation.Label = &label
		}
		if req.AskBeforeDestructive != nil {
			overrides := withDestructiveDefault(a.ToolOverrides, *req.AskBeforeDestructive)
			mutation.ToolOverrides = &overrides
		}
		previousRevision := a.Revision
		beforePolicy := a
		pre := accountPolicyPrecondition(a)
		if !assignmentPresent && req.Revision != nil {
			pre.Revision = *req.Revision
		}
		updated, err := c.store.UpdateAccountPolicy(r.Context(), a.Name, pre, mutation)
		if err != nil {
			writeAccountPolicyMutationError(w, err, "could not update connection")
			return
		}
		a = updated
		if updated.Revision != beforePolicy.Revision {
			if beforePolicy.MemberCredentials && !updated.MemberCredentials {
				c.cancelMemberPendingConnects(r.Context(), updated.Name, "")
			}
			cancelNote := "connection policy changed"
			switchedReadOnly := !beforePolicy.ReadOnly && updated.ReadOnly
			switchedMemberCreds := beforePolicy.MemberCredentials != updated.MemberCredentials
			switch {
			case switchedReadOnly:
				cancelNote = "connection switched to read-only"
			case beforePolicy.MemberCredentials != updated.MemberCredentials:
				cancelNote = "connection credential mode changed"
			}
			c.gw.cleanupAccountLifecycle(
				r.Context(),
				updated.Name,
				endpointCleanupActor(r.Context()),
				cancelNote,
				func(call PendingCall) bool { return call.AccountRevision < updated.Revision },
				switchedReadOnly || switchedMemberCreds,
				func(alw ApprovalAllowance) bool {
					if switchedReadOnly && !c.gw.accountToolIsReadOnly(updated, alw.Tool) {
						return true
					}
					if switchedMemberCreds && alw.EndpointKind == endpointKindClient {
						return true
					}
					return false
				},
			)
			if switchedMemberCreds {
				cleanupCtx, cancel := approvalWriteContext(r.Context())
				if _, err := c.gw.withdrawAccountRetries(cleanupCtx, updated.Name, nil); err != nil {
					log.Printf("engine: withdraw retry approvals for credential mode change on %q: %v", updated.Name, err)
				}
				cancel()
			} else if switchedReadOnly {
				cleanupCtx, cancel := approvalWriteContext(r.Context())
				if lifecycle, ok := c.gw.approvalLifecycle(); ok {
					if calls, err := lifecycle.PendingCalls(cleanupCtx); err != nil {
						log.Printf("engine: list pending calls for read-only retry cleanup on %q: %v", updated.Name, err)
					} else {
						seen := map[string]bool{}
						var writeTools []string
						now := time.Now().UTC()
						for _, call := range calls {
							if call.Account == updated.Name && call.Retry.active(now) && !c.gw.accountToolIsReadOnly(updated, call.Tool) && !seen[call.Tool] {
								seen[call.Tool] = true
								writeTools = append(writeTools, call.Tool)
							}
						}
						if len(writeTools) > 0 {
							if _, err := c.gw.withdrawAccountRetries(cleanupCtx, updated.Name, writeTools); err != nil {
								log.Printf("engine: withdraw retry approvals for write tools on %q: %v", updated.Name, err)
							}
						}
					}
				}
				cancel()
			}
		}
		setAccountPolicyHeaders(w, a, true)
		// Member credentials change how calls authenticate, never the tool
		// list: rebind the cached tools to the new revision, as a move does,
		// instead of re-listing the upstream.
		if !labelPresent && req.ReadOnly == nil && req.AskBeforeDestructive == nil && c.gw.rebindCachedAccount(a, previousRevision) {
			c.gw.RefreshConnectors(r.Context())
			rebound = true
		}
	}
	// A namespace-only move changes account ownership metadata, not live tool
	// identity or policy. Label/read-only fields always trigger reaggregation,
	// even when their persisted values already match: that makes retrying a
	// previous upstream failure repair the stale live cache.
	if (labelPresent || req.ReadOnly != nil || req.MemberCredentials != nil || req.AskBeforeDestructive != nil) && !rebound {
		if _, err := c.gw.ReplaceAccount(r.Context(), a.Name); err != nil {
			c.gw.reprojectCachedAccountTools(r.Context(), a)
			writeToolListingError(w, a.Name, err, toolPolicySavedNotLive)
			return
		}
	}
	if persisted, found := c.store.Account(a.Name); found {
		a = persisted
	}
	writeJSON(w, http.StatusOK, c.serverDTO(r.Context(), actor, a))
}

func (c *ConsoleAPI) resolveReusedStaticOAuthClient(
	ctx context.Context,
	actor PlatformActor,
	sourceID, scope, upstreamURL, explicitClientID, explicitClientSecret string,
) (*StaticCreds, int, string) {
	if explicitClientID != "" || explicitClientSecret != "" {
		return nil, http.StatusBadRequest, "cannot provide client credentials when reusing another connection's OAuth app"
	}
	if scope == "" {
		return nil, http.StatusBadRequest, "scope is required for a pre-registered OAuth app"
	}
	source, found := c.store.Account(sourceID)
	if !found || !c.canManageAccount(ctx, actor, source) {
		return nil, http.StatusNotFound, "OAuth source connection not found"
	}
	if source.AuthMode != "oauth" || !hasStaticOAuthApp(source) {
		return nil, http.StatusBadRequest, "source connection has no saved pre-registered OAuth app"
	}
	if isManagedMCPAccount(source) {
		return nil, http.StatusBadRequest, "source connection uses a Synaxis-managed OAuth app; select managed OAuth instead"
	}
	if !canReuseStaticOAuthClient(source.URL, upstreamURL) {
		return nil, http.StatusBadRequest, "OAuth app credentials can only be reused across the same provider"
	}
	return &StaticCreds{
		ClientID:     source.ClientID,
		ClientSecret: source.ClientSecret,
		Scope:        scope,
	}, 0, ""
}

func (c *ConsoleAPI) handleConnect(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, actor, ok := c.managedAccount(w, r, id)
	if !ok {
		return
	}
	if c.refuseCallerDelegatedConsoleWrite(w, a, actor) {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if a.AuthMode == "token" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "this connection uses an access token; update its token instead of starting OAuth"})
		return
	}
	// Optional body selects the connect path. A no-body request reuses a static
	// client that was safely saved with the account, if one exists; otherwise it
	// takes the legacy RFC 7591 DCR path. If any static field or provider
	// authorization extra is present, this request supplies a pre-registered
	// client and is durably saved before browser authorization begins. The client
	// secret is credential material: it is never logged or echoed in a response.
	var req struct {
		ClientID              string            `json:"clientId"`
		ClientSecret          string            `json:"clientSecret"`
		Scope                 string            `json:"scope"`
		ClientSourceAccountID string            `json:"clientSourceAccountId"`
		Managed               bool              `json:"managed"`
		AuthorizationExtras   map[string]string `json:"authorizationExtras"`
		Revision              *int64            `json:"revision"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Revision != nil {
		if *req.Revision < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision must be positive"})
			return
		}
		if a.Revision != *req.Revision {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; reload and try again"})
			return
		}
	}
	label := a.Label
	if label == "" {
		label = a.Name
	}
	if req.Managed {
		if strings.TrimSpace(req.ClientID) != "" || strings.TrimSpace(req.ClientSecret) != "" || strings.TrimSpace(req.ClientSourceAccountID) != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot provide client credentials when using managed OAuth"})
			return
		}
		mc, ok := c.conn.(managedConnector)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "managed OAuth is not supported by this connector"})
			return
		}
		scope := strings.TrimSpace(req.Scope)
		if scope == "" {
			scope = strings.TrimSpace(a.Scope)
		}
		if scope == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scope is required for a managed OAuth app"})
			return
		}
		provider, _, ok := c.managedMCPOAuth.AppForURL(a.URL)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "managed OAuth is not configured for this provider"})
			return
		}
		if err := validateManagedMCPScope(a.URL, scope); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		// Nothing is saved before consent: the pending flow carries the managed
		// client and scope, and completion writes them together with the tokens.
		// Saving first would wipe a bring-your-own secret if the user cancelled.
		result, err := mc.StartManagedConnect(r.Context(), actor.UserID, a.Name, label, a.Group, a.URL, provider, scope)
		if err != nil {
			writeConnectStartError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, result)
		return
	}
	emptyBody := strings.TrimSpace(req.ClientID) == "" &&
		strings.TrimSpace(req.ClientSecret) == "" &&
		strings.TrimSpace(req.Scope) == "" &&
		strings.TrimSpace(req.ClientSourceAccountID) == "" &&
		len(req.AuthorizationExtras) == 0
	if emptyBody && isManagedMCPAccount(a) {
		mc, ok := c.conn.(managedConnector)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "managed OAuth is not supported by this connector"})
			return
		}
		provider, _, ok := c.managedMCPOAuth.AppForURL(a.URL)
		if !ok {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "managed OAuth is not configured for this provider"})
			return
		}
		result, err := mc.StartManagedConnect(r.Context(), actor.UserID, a.Name, label, a.Group, a.URL, provider, a.Scope)
		if err != nil {
			writeConnectStartError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, result)
		return
	}
	var sc *StaticCreds
	if sourceID := strings.TrimSpace(req.ClientSourceAccountID); sourceID != "" {
		extras, err := upstreamoauth.ValidateAuthorizationExtras(req.AuthorizationExtras)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		creds, statusCode, errMsg := c.resolveReusedStaticOAuthClient(
			r.Context(),
			actor,
			sourceID,
			strings.TrimSpace(req.Scope),
			a.URL,
			strings.TrimSpace(req.ClientID),
			strings.TrimSpace(req.ClientSecret),
		)
		if errMsg != "" {
			writeJSON(w, statusCode, map[string]string{"error": errMsg})
			return
		}
		creds.AuthorizationExtras = extras
		sc = creds
	} else {
		var err error
		sc, err = staticCredsFromRequest(req.ClientID, req.ClientSecret, req.Scope, req.AuthorizationExtras)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	// A reauthorization has no browser-supplied credentials. Resolve the
	// existing static client here too, so a Gmail connection with a missing
	// confidential-client secret fails clearly before starting OAuth.
	if err := validateStaticCredsForUpstream(effectiveStaticCreds(sc, a, true, a.URL), a.URL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if sc != nil {
		configStore, ok := c.store.(StaticOAuthConfigStore)
		if !ok {
			// Do not begin a static OAuth flow unless its retry-critical client
			// configuration can be persisted. Falling back to DCR here would
			// silently break Gmail and other non-DCR providers after cancellation.
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "static OAuth configuration is not supported by this store"})
			return
		}
		before := a
		persisted, err := configStore.SaveStaticOAuthConfig(r.Context(), a.Name, oauthCompletionPreconditionForAccount(a), StaticOAuthConfig{
			ClientID:     sc.ClientID,
			ClientSecret: sc.ClientSecret,
			Scope:        sc.Scope,
		})
		if err != nil {
			writeStaticOAuthConfigPersistenceError(w, err)
			return
		}
		if before.ClientID != "" && oauthClientBindingChanged(before, persisted) {
			c.cancelMemberPendingConnects(r.Context(), persisted.Name, "")
		}
		a = persisted
	}

	if actor.UserID == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "actor identity is required to start sign-in", "code": "forbidden"})
		return
	}
	result, err := c.conn.StartConnect(r.Context(), actor.UserID, a.Name, label, a.Group, a.URL, c.selfURL+"/api/oauth/callback", sc)
	if err != nil {
		writeConnectStartError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, result)
}

// writeConnectStartError tells a provider that offers no sign-in, or is not
// answering, apart from a fault of this Engine: the console blames the
// Engine for a 502 without a code.
func writeConnectStartError(w http.ResponseWriter, err error) {
	body := map[string]string{"error": err.Error()}
	if errors.Is(err, errProviderSignIn) {
		body["code"] = "provider_sign_in_unavailable"
	}
	writeJSON(w, http.StatusBadGateway, body)
}

var errOAuthCompleteForbidden = errors.New("not permitted to complete sign-in for this connection")

func (c *ConsoleAPI) handleOAuthComplete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	if actor.UserID == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "actor identity is required to complete sign-in",
			"code":  "forbidden",
		})
		return
	}
	mc, ok := c.conn.(managedConnector)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "managed OAuth completion is not supported"})
		return
	}
	var req struct {
		State        string `json:"state"`
		BrowserProof string `json:"browserProof"`
		Code         string `json:"code"`
		Denied       bool   `json:"denied"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.State == "" || len(req.State) > 256 ||
		req.BrowserProof == "" || len(req.BrowserProof) > 256 ||
		len(req.Code) > 8192 ||
		(req.Code == "" && !req.Denied) ||
		(req.Denied && req.Code != "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid OAuth completion request"})
		return
	}
	authorize := func(ctx context.Context, current Account, memberFlow bool) error {
		if memberFlow {
			accounts, err := c.memberAccounts(ctx, actor)
			if err != nil {
				return err
			}
			for _, candidate := range accounts {
				if candidate.Name == current.Name {
					return nil
				}
			}
			return errOAuthCompleteForbidden
		}
		if current.CallerDelegated && !c.callerDelegatedWriter(actor) {
			return errOAuthCompleteForbidden
		}
		if !c.canManageAccount(ctx, actor, current) {
			return errOAuthCompleteForbidden
		}
		return nil
	}
	result, err := mc.FinishManagedConnect(
		r.Context(),
		actor.UserID,
		req.State,
		req.BrowserProof,
		req.Code,
		req.Denied,
		authorize,
	)
	if err != nil {
		if errors.Is(err, errOAuthCompleteForbidden) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "you no longer have permission to complete sign-in for this connection",
				"code":  "forbidden",
			})
			return
		}
		switch code := oauthConnectReturnState(err); code {
		case "expired":
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "sign-in timed out or was already completed; start connecting again",
				"code":  "expired",
			})
		case "changed":
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "this connection changed while signing in; reload and start again",
				"code":  "changed",
			})
		default:
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error": "could not complete sign-in; check the connection and try again",
				"code":  "error",
			})
		}
		return
	}
	if result.Cancelled {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "cancelled",
			"account": result.Account,
		})
		return
	}
	resp := map[string]any{
		"status":    "connected",
		"account":   result.Account,
		"toolCount": result.ToolCount,
	}
	if len(result.Accounts) > 0 {
		resp["accounts"] = result.Accounts
	}
	if len(result.GrantedScopes) > 0 {
		resp["grantedScopes"] = result.GrantedScopes
	}
	if len(result.MissingScopes) > 0 {
		resp["missingScopes"] = result.MissingScopes
	}
	if result.MemberCredential {
		resp["memberCredential"] = true
	} else {
		if result.AuthMethod != "" {
			resp["authMethod"] = result.AuthMethod
		}
		scopeHeader := result.ConnectionScope
		var rev int64
		if len(result.Accounts) <= 1 {
			if saved, found := c.store.Account(result.Account); found {
				if scopeHeader == "" {
					scopeHeader = accountScopeString(saved)
				}
				rev = saved.Revision
			}
		}
		if scopeHeader != "" {
			resp["connectionScope"] = scopeHeader
			w.Header().Set(headerConnectionScope, scopeHeader)
		}
		if rev > 0 {
			w.Header().Set(headerConnectionRevision, strconv.FormatInt(rev, 10))
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (c *ConsoleAPI) handleBundleConnect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	if actor.UserID == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "actor identity is required to start sign-in",
			"code":  "forbidden",
		})
		return
	}
	mc, ok := c.conn.(managedConnector)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "bundle OAuth is not supported by this connector"})
		return
	}
	var req struct {
		AccountIDs            []string         `json:"accountIds"`
		Revisions             map[string]int64 `json:"revisions,omitempty"`
		Managed               bool             `json:"managed"`
		ClientSourceAccountID string           `json:"clientSourceAccountId"`
		ClientID              string           `json:"clientId"`
		ClientSecret          string           `json:"clientSecret"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if len(req.AccountIDs) < 1 || len(req.AccountIDs) > 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "select between 1 and 8 Google Workspace connections"})
		return
	}
	seenIDs := make(map[string]bool, len(req.AccountIDs))
	accounts := make([]Account, 0, len(req.AccountIDs))
	for _, rawID := range req.AccountIDs {
		id := strings.TrimSpace(rawID)
		if id == "" || seenIDs[id] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "accountIds must be non-empty and unique"})
			return
		}
		seenIDs[id] = true
		account, found := c.store.Account(id)
		if !found || !c.canManageAccount(r.Context(), actor, account) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
			return
		}
		if c.refuseCallerDelegatedConsoleWrite(w, account, actor) {
			return
		}
		if account.AuthMode != "oauth" || !isGoogleWorkspaceMCPURL(account.URL) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bundle connect supports only Google Workspace OAuth connections"})
			return
		}
		if strings.TrimSpace(account.Scope) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "every bundled connection must specify at least one OAuth scope"})
			return
		}
		if expectedRev, hasRev := req.Revisions[id]; hasRev {
			if expectedRev < 1 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision must be positive"})
				return
			}
			if account.Revision != expectedRev {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; reload and try again"})
				return
			}
		}
		accounts = append(accounts, account)
	}
	for id, rev := range req.Revisions {
		trimmed := strings.TrimSpace(id)
		if !seenIDs[trimmed] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revisions must reference only selected connections"})
			return
		}
		if rev < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision must be positive"})
			return
		}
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
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": ErrBundleScopeMismatch.Error()})
			return
		}
	}

	var (
		useManaged bool
		byoSC      *StaticCreds
	)
	explicitClientID := strings.TrimSpace(req.ClientID)
	explicitClientSecret := strings.TrimSpace(req.ClientSecret)
	sourceID := strings.TrimSpace(req.ClientSourceAccountID)
	switch {
	case req.Managed:
		if sourceID != "" || explicitClientID != "" || explicitClientSecret != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot provide client credentials when using managed OAuth"})
			return
		}
		if _, ok := c.managedMCPOAuth.AppForProvider(ManagedMCPProviderGoogleWorkspace); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "managed OAuth is not configured for Google Workspace"})
			return
		}
		// Client configuration is written only on successful completion
		// (finishTargets), so a cancelled bundle leaves every account unchanged.
		useManaged = true
	case sourceID != "" || explicitClientID != "" || explicitClientSecret != "":
		var resolved *StaticCreds
		if sourceID != "" {
			creds, statusCode, errMsg := c.resolveReusedStaticOAuthClient(
				r.Context(),
				actor,
				sourceID,
				accounts[0].Scope,
				accounts[0].URL,
				explicitClientID,
				explicitClientSecret,
			)
			if errMsg != "" {
				writeJSON(w, statusCode, map[string]string{"error": errMsg})
				return
			}
			resolved = creds
		} else {
			var err error
			resolved, err = staticCredsFromRequest(explicitClientID, explicitClientSecret, accounts[0].Scope, nil)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
		if err := validateStaticCredsForUpstream(resolved, accounts[0].URL); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		byoSC = resolved
	default:
		allManaged := true
		allBYO := true
		for _, a := range accounts {
			if !isManagedMCPAccount(a) {
				allManaged = false
			}
			if !hasStaticOAuthApp(a) || isManagedMCPAccount(a) || a.ClientID != accounts[0].ClientID || strings.TrimSpace(a.ClientSecret) == "" {
				allBYO = false
			}
		}
		switch {
		case allManaged:
			if _, ok := c.managedMCPOAuth.AppForProvider(ManagedMCPProviderGoogleWorkspace); !ok {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "managed OAuth is not configured for Google Workspace"})
				return
			}
			useManaged = true
		case allBYO:
			byoSC = &StaticCreds{
				ClientID:     accounts[0].ClientID,
				ClientSecret: accounts[0].ClientSecret,
				Scope:        accounts[0].Scope,
			}
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "all bundled connections must use the same Google OAuth app"})
			return
		}
	}

	if useManaged {
		for _, a := range accounts {
			if err := validateManagedMCPScope(a.URL, strings.TrimSpace(a.Scope)); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
	}

	targets := make([]BundleTarget, 0, len(accounts))
	for _, a := range accounts {
		targets = append(targets, BundleTarget{
			Name:  a.Name,
			URL:   a.URL,
			Scope: strings.TrimSpace(a.Scope),
		})
	}
	result, err := mc.StartBundleConnect(
		r.Context(),
		actor.UserID,
		targets,
		c.selfURL+"/api/oauth/callback",
		useManaged,
		byoSC,
	)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// handleOAuthCallback receives the provider's redirect. It lands in whichever
// browser opened the authorize link, so it finishes nothing: it hands state and
// code to the console, where only the tab holding the flow's browser proof can
// complete it (handleOAuthComplete).
func (c *ConsoleAPI) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state, code, denied := q.Get("state"), q.Get("code"), q.Get("error") != ""
	if state == "" || code == "" && !denied {
		http.Redirect(w, r, c.consoleURL+"/?connect=error", http.StatusFound)
		return
	}
	next := url.Values{"state": {state}}
	if denied {
		next.Set("error", "access_denied")
	} else {
		next.Set("code", code)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, mcpOAuthCallbackURL(c.consoleURL)+"?"+next.Encode(), http.StatusFound)
}

// mcpOAuthCallbackURL is Web's page that finishes a connection sign-in. Web
// serves it at the root of its origin, while a hosted Engine's CONSOLE_URL is
// one workspace's address (https://…/app/{slug}), so its path is dropped.
func mcpOAuthCallbackURL(consoleURL string) string {
	return consoleOrigin(consoleURL) + "/oauth/mcp/callback"
}

func consoleOrigin(consoleURL string) string {
	if u, err := url.Parse(consoleURL); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	return consoleURL
}

// oauthConnectReturnState maps only our durable stale-account outcomes to a
// safe recovery instruction. It deliberately never exposes an upstream OAuth
// provider response or credential detail in a browser redirect.
func oauthConnectReturnState(err error) string {
	switch {
	case errors.Is(err, ErrConnectAccountDeleted),
		errors.Is(err, ErrConnectAccountURLChanged),
		errors.Is(err, ErrConnectAccountReplaced),
		errors.Is(err, ErrConnectAccountMoved),
		errors.Is(err, ErrAccountIncarnation):
		return "changed"
	case errors.Is(err, errPendingConnectUnknown):
		return "expired"
	default:
		return "error"
	}
}

func (c *ConsoleAPI) handleToken(w http.ResponseWriter, r *http.Request) {
	// Older console clients used POST; PUT is the documented update method.
	// Reject safe methods before reading a body so a GET can never rotate a
	// credential without the normal mutation checks.
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		w.Header().Set("Allow", "PUT, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	id := r.PathValue("id")
	a, actor, ok := c.managedAccount(w, r, id)
	if !ok || c.refuseCallerDelegatedConsoleWrite(w, a, actor) {
		return
	}
	var req struct {
		Token    string `json:"token"`
		Revision *int64 `json:"revision"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	validatedToken, err := validateBearerToken(req.Token)
	if err != nil {
		if strings.TrimSpace(req.Token) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token is required"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": controlCodeValidationFailed, "error": err.Error()})
		return
	}
	expectedRevision := a.Revision
	if req.Revision != nil {
		if *req.Revision < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "revision must be positive"})
			return
		}
		expectedRevision = *req.Revision
	}
	wasOAuth := !a.CallerDelegated && a.AuthMode != "token"
	updated, err := c.store.SetBearerToken(r.Context(), a.Name, a.IncarnationID, validatedToken, actor.UserID, expectedRevision)
	if err != nil {
		switch {
		case errors.Is(err, ErrAccountNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
		case errors.Is(err, ErrConnectionNamespaceRevision), errors.Is(err, ErrAccountIncarnation):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; refresh and try again"})
		default:
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not save connection token"})
		}
		return
	}
	if wasOAuth {
		c.cancelMemberPendingConnects(r.Context(), updated.Name, "")
		c.gw.cleanupAccountLifecycle(
			r.Context(),
			updated.Name,
			endpointCleanupActor(r.Context()),
			"connection switched to access token",
			func(call PendingCall) bool { return call.AccountRevision < updated.Revision },
			a.MemberCredentials,
			func(alw ApprovalAllowance) bool { return alw.EndpointKind == endpointKindClient },
		)
		cleanupCtx, cancel := approvalWriteContext(r.Context())
		if _, err := c.gw.withdrawAccountRetries(cleanupCtx, updated.Name, nil); err != nil {
			log.Printf("engine: withdraw retry approvals for token switch on %q: %v", updated.Name, err)
		}
		cancel()
	}
	setAccountPolicyHeaders(w, updated, true)
	if _, err := c.gw.ReplaceAccount(r.Context(), updated.Name); err != nil {
		writeToolListingError(w, updated.Name, err, tokenSavedNotLive)
		return
	}
	writeJSON(w, http.StatusOK, c.serverDTO(r.Context(), actor, updated))
}

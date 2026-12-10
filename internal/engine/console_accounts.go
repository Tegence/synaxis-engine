package engine

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"narthex/backend/internal/upstreamoauth"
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
	out := make([]PendingCall, 0, len(calls))
	for _, call := range calls {
		if c.visibleApproval(r.Context(), actor, call) {
			out = append(out, c.approvalForActor(actor, call))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

type approvalDecisionRequest struct {
	Note string `json:"note"`
}

func (c *ConsoleAPI) approvalDecisionActor(r *http.Request) string {
	// The hosted Platform actor is available only after the Ed25519 assertion
	// has been checked against this exact request. Never recover it from raw
	// X-Synaxis-* headers: those are browser-controlled before the proxy strips
	// them and are not an authentication boundary.
	if actor, ok := PlatformActorFromContext(r.Context()); ok {
		return "platform:" + actor.UserID
	}
	if c.machineAuthed(r) {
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
	id := r.PathValue("id")
	if _, _, ok := c.managedApprovalRecord(w, r, id); !ok {
		return
	}
	var req approvalDecisionRequest
	if r.Body != nil {
		dec := json.NewDecoder(io.LimitReader(r.Body, int64(maxApprovalNoteBytes)+1024))
		if err := dec.Decode(&req); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid approval decision body"})
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid approval decision body"})
			return
		}
	}
	p, err := c.gw.DecideWithMetadata(r.Context(), id, ApprovalDecision{
		Status: status,
		Actor:  c.approvalDecisionActor(r),
		Note:   req.Note,
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrApprovalNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
		case errors.Is(err, ErrApprovalExpired):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "pending call already decided (status \"expired\")"})
		case errors.Is(err, ErrApprovalNotPending):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "pending call already decided (status " + strconv.Quote(p.Status) + ")"})
		default:
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not record approval decision"})
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id":            p.ID,
		"status":        p.Status,
		"decided_by":    p.DecidedBy,
		"decision_note": p.DecisionNote,
	})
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
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if req.Disabled == nil {
			req.Disabled = []string{}
		}
		if _, err := c.store.UpdateAccountPolicy(r.Context(), id, accountPolicyPrecondition(account), AccountPolicyMutation{DisabledTools: &req.Disabled}); err != nil {
			writeAccountPolicyMutationError(w, err, "could not update connection policy")
			return
		}
		// Re-aggregate so /mcp reflects the curation immediately. Until that
		// succeeds the curation is saved but not live, so say so rather than
		// answer with a listing (or, as before, 200 null).
		if err := c.gw.refreshAccountTools(r.Context(), id); err != nil {
			writeToolListingError(w, id, err, toolPolicySavedNotLive)
			return
		}
		tools, err := c.gw.ListAccountTools(r.Context(), id)
		if err != nil {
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
	status := toolListingStatusError
	var listing *toolListingError
	if errors.As(err, &listing) {
		status = listing.status
	}
	log.Printf("engine: list tools account=%q status=%s: %v", account, status, err)
	httpStatus, code, sentence, recovery := toolListingPresentation(status)
	writeJSON(w, httpStatus, map[string]string{"error": prefix + sentence, "code": code, "recovery": recovery})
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
		// OAuth app credentials are accepted here so the Engine holds the
		// static-client configuration before browser consent; handleConnect
		// replaces them. No response ever includes the secret: serverDTO
		// reports only that one is set, and only to
		// an actor who may manage the connection.
		OAuthClientID     string `json:"oauthClientId"`
		OAuthClientSecret string `json:"oauthClientSecret"`
		OAuthScope        string `json:"oauthScope"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	friendly := strings.TrimSpace(req.Name)
	if friendly == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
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
	staticCreds, err := staticCredsFromRequest(req.OAuthClientID, req.OAuthClientSecret, req.OAuthScope, nil)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateStaticCredsForUpstream(staticCreds, upstreamURL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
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
	}
	if staticCreds != nil {
		a.ClientID = staticCreds.ClientID
		a.ClientSecret = staticCreds.ClientSecret
		a.Scope = staticCreds.Scope
	}
	if t := strings.TrimSpace(req.BearerToken); t != "" {
		a.AuthMode, a.BearerToken = "token", t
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
	if a.AuthMode == "token" {
		_, _ = c.gw.AddAccount(r.Context(), name) // aggregate immediately; tools appear live
	}
	writeJSON(w, http.StatusCreated, c.serverDTO(r.Context(), actor, created))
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
		if err := c.store.Delete(r.Context(), id, a.IncarnationID, a.Revision); err != nil {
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
		c.gw.RemoveAccount(id, a.IncarnationID)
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
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	label := a.Label
	labelPresent := req.DisplayName != nil
	namespacePresent := req.ConnectionNamespaceID != nil || req.ConnectionNamespace != nil || req.Group != nil
	assignmentPresent := namespacePresent || req.ConnectionScope != nil || req.OwnerSubject != nil
	if req.DisplayName != nil {
		d := strings.TrimSpace(*req.DisplayName)
		if d == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "displayName cannot be empty"})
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
				writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; refresh and try again"})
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
	if labelPresent || req.ReadOnly != nil || req.MemberCredentials != nil {
		mutation := AccountPolicyMutation{ReadOnly: req.ReadOnly, MemberCredentials: req.MemberCredentials}
		if labelPresent {
			mutation.Label = &label
		}
		previousRevision := a.Revision
		updated, err := c.store.UpdateAccountPolicy(r.Context(), a.Name, accountPolicyPrecondition(a), mutation)
		if err != nil {
			writeAccountPolicyMutationError(w, err, "could not update connection")
			return
		}
		a = updated
		// Member credentials change how calls authenticate, never the tool
		// list: rebind the cached tools to the new revision, as a move does,
		// instead of re-listing the upstream.
		if !labelPresent && req.ReadOnly == nil && c.gw.rebindCachedAccount(a, previousRevision) {
			c.gw.RefreshConnectors(r.Context())
			rebound = true
		}
	}
	// A namespace-only move changes account ownership metadata, not live tool
	// identity or policy. Label/read-only fields always trigger reaggregation,
	// even when their persisted values already match: that makes retrying a
	// previous upstream failure repair the stale live cache.
	if (labelPresent || req.ReadOnly != nil || req.MemberCredentials != nil) && !rebound {
		if _, err := c.gw.ReplaceAccount(r.Context(), a.Name); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
	}
	if persisted, found := c.store.Account(a.Name); found {
		a = persisted
	}
	writeJSON(w, http.StatusOK, c.serverDTO(r.Context(), actor, a))
}

func (c *ConsoleAPI) handleConnect(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, _, ok := c.managedAccount(w, r, id)
	if !ok {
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
		ClientID            string            `json:"clientId"`
		ClientSecret        string            `json:"clientSecret"`
		Scope               string            `json:"scope"`
		AuthorizationExtras map[string]string `json:"authorizationExtras"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	sc, err := staticCredsFromRequest(req.ClientID, req.ClientSecret, req.Scope, req.AuthorizationExtras)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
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
		persisted, err := configStore.SaveStaticOAuthConfig(r.Context(), a.Name, oauthCompletionPreconditionForAccount(a), StaticOAuthConfig{
			ClientID:     sc.ClientID,
			ClientSecret: sc.ClientSecret,
			Scope:        sc.Scope,
		})
		if err != nil {
			writeStaticOAuthConfigPersistenceError(w, err)
			return
		}
		a = persisted
	}

	label := a.Label
	if label == "" {
		label = a.Name
	}
	authURL, err := c.conn.StartConnect(r.Context(), a.Name, label, a.Group, a.URL, c.selfURL+"/api/oauth/callback", sc)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"authorizeUrl": authURL})
}

func (c *ConsoleAPI) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("error") != "" {
		http.Redirect(w, r, c.consoleURL+"/?connect=error", http.StatusFound)
		return
	}
	code, state := q.Get("code"), q.Get("state")
	if code == "" || state == "" {
		http.Redirect(w, r, c.consoleURL+"/?connect=error", http.StatusFound)
		return
	}
	if _, _, err := c.conn.FinishConnect(r.Context(), state, code); err != nil {
		http.Redirect(w, r, c.consoleURL+"/?connect="+oauthConnectReturnState(err), http.StatusFound)
		return
	}
	http.Redirect(w, r, c.consoleURL+"/?connect=ok", http.StatusFound)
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
	var req struct{ Token string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil || strings.TrimSpace(req.Token) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token is required"})
		return
	}
	updated, err := c.store.SetBearerToken(r.Context(), a.Name, a.IncarnationID, strings.TrimSpace(req.Token), a.Revision)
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
	_, _ = c.gw.ReplaceAccount(r.Context(), updated.Name)
	writeJSON(w, http.StatusOK, c.serverDTO(r.Context(), actor, updated))
}

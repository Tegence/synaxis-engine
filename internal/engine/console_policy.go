package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"

	"narthex/backend/internal/upstreamoauth"
)

var toolAliasPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// writeAccountPolicyMutationError keeps a concurrent ownership transition
// indistinguishable from any other stale console snapshot. In particular, a
// former namespace manager must not learn the destination folder through an
// error response after their authorization was revoked.
func writeAccountPolicyMutationError(w http.ResponseWriter, err error, fallback string) {
	if errors.Is(err, ErrInvalidConnectionScope) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "only a shared connection can use each member's own account"})
		return
	}
	if errors.Is(err, ErrAccountPolicyPrecondition) ||
		errors.Is(err, ErrAccountIncarnation) ||
		errors.Is(err, ErrConnectionNamespaceRevision) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; refresh and try again"})
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]string{"error": fallback})
}

// handleToolPolicy persists one tool's model-visible alias/description,
// availability, and durable governance profile. Connector allowlists keep
// using the stable upstream name, while a governance profile applies to every
// delivery surface the tool can reach.
func (c *ConsoleAPI) handleToolPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	accountID, toolName := r.PathValue("id"), r.PathValue("tool")
	account, _, ok := c.managedAccount(w, r, accountID)
	if !ok {
		return
	}
	tools, err := c.gw.ListAccountTools(r.Context(), accountID)
	if err != nil {
		writeToolListingError(w, accountID, err, "")
		return
	}
	var current ToolInfo
	found := false
	for _, tool := range tools {
		if tool.Name == toolName {
			current, found = tool, true
			break
		}
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tool not found"})
		return
	}

	var req struct {
		Alias            *string           `json:"alias"`
		Description      *string           `json:"description"`
		Enabled          *bool             `json:"enabled"`
		GovernancePreset *GovernancePreset `json:"governancePreset"`
		Revision         *int64            `json:"revision"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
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
	override := account.ToolOverrides[toolName]
	if req.Alias != nil {
		override.Alias = strings.TrimSpace(*req.Alias)
		if override.Alias == toolName {
			override.Alias = ""
		}
		if override.Alias != "" && !toolAliasPattern.MatchString(override.Alias) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "alias must be 1-128 letters, numbers, dots, dashes, or underscores"})
			return
		}
		effective := override.Alias
		if effective == "" {
			effective = toolName
		}
		for _, other := range tools {
			if other.Name == toolName {
				continue
			}
			otherEffective := other.Alias
			if otherEffective == "" {
				otherEffective = other.Name
			}
			if otherEffective == effective {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "alias collides with tool " + strconv.Quote(other.Name)})
				return
			}
		}
	}
	if req.Description != nil {
		override.Description = strings.TrimSpace(*req.Description)
		if len(override.Description) > 8000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "description must be at most 8000 bytes"})
			return
		}
		if !utf8.ValidString(override.Description) || hasDisallowedMultiLineRunes(override.Description) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "description must not contain control or hidden formatting characters"})
			return
		}
	}
	beforePreset := account.ToolOverrides[toolName].GovernancePreset
	if req.GovernancePreset != nil {
		preset, err := normalizedGovernancePreset(*req.GovernancePreset)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "governancePreset must be read_only, safe_write, high_risk, or empty"})
			return
		}
		if preset == GovernancePresetReadOnly && !current.ReadOnly {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read-only governance requires a tool Synaxis classifies as read-only"})
			return
		}
		if preset.requiresApproval() && accountDeliveredOnlyByExactGrant(account) {
			writeApprovalNotSupportedForDelegated(w, r)
			return
		}
		if preset == "" && account.AsksBeforeDestructive() {
			// Without this the connection's own answer would apply again.
			preset = GovernancePresetStandard
		}
		override.GovernancePreset = preset
	}

	disabled := append([]string(nil), account.DisabledTools...)
	if req.Enabled != nil {
		if *req.Enabled {
			disabled = without(disabled, toolName)
		} else {
			disabled = appendUnique(disabled, toolName)
		}
	}
	overrides := copyAccount(account).ToolOverrides
	if overrides == nil {
		overrides = map[string]ToolOverride{}
	}
	if override.Alias == "" && override.Description == "" && override.GovernancePreset == "" {
		delete(overrides, toolName)
	} else {
		overrides[toolName] = override
	}
	pre := accountPolicyPrecondition(account)
	if req.Revision != nil {
		pre.Revision = *req.Revision
	}
	updatedAccount, err := c.store.UpdateAccountPolicy(r.Context(), accountID, pre, AccountPolicyMutation{
		DisabledTools: &disabled,
		ToolOverrides: &overrides,
	})
	if err != nil {
		writeAccountPolicyMutationError(w, err, "could not update connection policy")
		return
	}
	if updatedAccount.Revision != account.Revision {
		cancelNote := "tool policy changed"
		toolDisabled := slices.Contains(updatedAccount.DisabledTools, toolName)
		presetRequiresApproval := override.GovernancePreset.requiresApproval()
		presetTightenedHighRisk := override.GovernancePreset == GovernancePresetHighRisk && beforePreset != GovernancePresetHighRisk
		if req.Enabled != nil && !*req.Enabled && toolDisabled {
			cancelNote = "tool was disabled"
		} else if presetRequiresApproval && override.GovernancePreset != beforePreset {
			cancelNote = "tool governance policy changed"
		}
		c.gw.cleanupAccountLifecycle(
			r.Context(),
			accountID,
			endpointCleanupActor(r.Context()),
			cancelNote,
			func(call PendingCall) bool { return call.AccountRevision < updatedAccount.Revision },
			toolDisabled || presetRequiresApproval,
			func(a ApprovalAllowance) bool { return a.Tool == toolName },
		)
		if toolDisabled || presetTightenedHighRisk {
			cleanupCtx, cancel := approvalWriteContext(r.Context())
			if _, err := c.gw.withdrawAccountRetries(cleanupCtx, accountID, []string{toolName}); err != nil {
				log.Printf("engine: withdraw retry approvals for tool %q on %q: %v", toolName, accountID, err)
			}
			cancel()
		}
	}
	setAccountPolicyHeaders(w, updatedAccount, true)
	if err := c.gw.refreshAccountTools(r.Context(), accountID); err != nil {
		// Enforce disables and tightened governance presets immediately against
		// the cached snapshot even when the upstream provider is unreachable.
		c.gw.reprojectCachedAccountTools(r.Context(), updatedAccount)
		writeToolListingError(w, accountID, err, toolPolicySavedNotLive)
		return
	}
	updated, err := c.gw.ListAccountTools(r.Context(), accountID)
	if err != nil {
		c.gw.reprojectCachedAccountTools(r.Context(), updatedAccount)
		writeToolListingError(w, accountID, err, toolPolicySavedNotLive)
		return
	}
	for _, tool := range updated {
		if tool.Name == toolName {
			if tool.ConnectionScope == "" {
				tool.ConnectionScope = accountScopeString(updatedAccount)
			}
			if tool.Revision == 0 {
				tool.Revision = updatedAccount.Revision
			}
			writeJSON(w, http.StatusOK, tool)
			return
		}
	}
	current.Alias, current.Description = override.Alias, override.Description
	current.GovernancePreset = override.GovernancePreset
	if current.GovernancePreset == GovernancePresetStandard {
		current.GovernancePreset = ""
	}
	current.ConnectionScope = accountScopeString(updatedAccount)
	current.Revision = updatedAccount.Revision
	if req.Enabled != nil {
		current.Enabled = *req.Enabled
	}
	writeJSON(w, http.StatusOK, current)
}

type guardrailTestRequest struct {
	Input                string          `json:"input"`
	StructuredContent    json.RawMessage `json:"structuredContent,omitempty"`
	Redact               []string        `json:"redact"`
	MaxResultBytes       int             `json:"maxResultBytes"`
	DisableInjectionScan bool            `json:"disableInjectionScan"`
}

func (c *ConsoleAPI) handleGuardrailTest(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req guardrailTestRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if msg, ok := validateMaxResultBytes(req.MaxResultBytes); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}
	if msg, ok := validateRedact(req.Redact); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}
	rawStructured := bytes.TrimSpace(req.StructuredContent)
	hasStructured := len(rawStructured) > 0 && !bytes.Equal(rawStructured, []byte("null"))
	if hasStructured && !json.Valid(rawStructured) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "structuredContent must be valid JSON"})
		return
	}
	var sample *mcp.CallToolResult
	inputBytes := len(req.Input)
	if hasStructured {
		sample = &mcp.CallToolResult{RawStructuredContent: rawStructured}
		if req.Input != "" {
			sample.Content = []mcp.Content{mcp.TextContent{Type: "text", Text: req.Input}}
		}
		inputBytes += len(rawStructured)
	} else {
		sample = mcp.NewToolResultText(req.Input)
	}
	result, markers, redactedPatterns := applyGuardsDetailed(sample, compileGuards(VirtualConnector{
		Slug: "console-test", Redact: req.Redact, MaxResultBytes: req.MaxResultBytes,
		DisableInjectionScan: req.DisableInjectionScan,
	}))
	var textParts []string
	for _, item := range result.Content {
		if text, ok := getGuardableText(item); ok {
			textParts = append(textParts, text)
		}
	}
	joinedText := strings.Join(textParts, "\n")
	outputBytes := len(joinedText)
	joinedOutput := joinedText

	var structuredCompact string
	structuredDropped := false
	if hasStructured {
		if result.StructuredContent != nil {
			if encoded, err := encodeNoEscapeJSON(result.StructuredContent); err == nil {
				structuredCompact = encoded
				outputBytes += len(encoded)
			}
			var pretty bytes.Buffer
			enc := json.NewEncoder(&pretty)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(result.StructuredContent); err == nil {
				prettyStr := strings.TrimSuffix(pretty.String(), "\n")
				if joinedOutput == "" {
					joinedOutput = prettyStr
				} else {
					joinedOutput = joinedOutput + "\n\n" + prettyStr
				}
			}
		} else {
			structuredDropped = true
		}
	}

	resp := map[string]any{
		"output":      joinedOutput,
		"markers":     splitMarkers(markers),
		"inputBytes":  inputBytes,
		"outputBytes": outputBytes,
		"truncated":   hasGuardToken(markers, "truncated"),
	}
	if hasStructured {
		if structuredDropped {
			resp["structuredDropped"] = true
		} else {
			resp["structuredOutput"] = result.StructuredContent
		}
	}
	if len(redactedPatterns) > 0 {
		resp["redactedPatterns"] = redactedPatterns
	}
	if hasGuardToken(markers, "flagged:injection") {
		spanSource := joinedText
		if structuredCompact != "" {
			if spanSource == "" {
				spanSource = structuredCompact
			} else {
				spanSource += "\n" + structuredCompact
			}
		}
		if spans := findInjectionMatchesInRecordedPayload(spanSource); len(spans) > 0 {
			resp["flaggedSpans"] = spans
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleLogTriage applies the selected durable policy and records the
// disposition on the audit row so resolved findings stay out of the queue.
func (c *ConsoleAPI) handleLogTriage(w http.ResponseWriter, r *http.Request) {
	if c.triage == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "flagged triage not supported by this store"})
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
		Action string `json:"action"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	unlock := c.lockCallTriage(id)
	defer unlock()
	rec, actor, ok := c.visibleCallRecord(w, r, id)
	if !ok {
		return
	}
	if !hasGuardToken(rec.Guard, flaggedGuardToken) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "call is not flagged for injection"})
		return
	}
	if req.Action != "block" && req.Action != "require_approval" && req.Action != "false_positive" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be block, require_approval, or false_positive"})
		return
	}
	if rec.Triage != "" {
		writeJSON(w, http.StatusConflict, map[string]any{
			"code":   "already_triaged",
			"error":  "this flagged call was already triaged; reload the queue",
			"triage": rec.Triage,
		})
		return
	}
	var triage string
	var notLive *notLiveDTO
	switch req.Action {
	case "block":
		account, found := c.store.Account(rec.Account)
		if !found || !c.canManageAccount(r.Context(), actor, account) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
			return
		}
		if rec.AccountIncarnationID != "" &&
			(account.IncarnationID != rec.AccountIncarnationID || account.OwnerSubject != rec.AccountOwnerSubject) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "connection was deleted or replaced since this flagged call"})
			return
		}
		disabled := appendUnique(account.DisabledTools, rec.Tool)
		updatedAccount, err := c.store.UpdateAccountPolicy(r.Context(), rec.Account, accountPolicyPrecondition(account), AccountPolicyMutation{DisabledTools: &disabled})
		if err != nil {
			writeAccountPolicyMutationError(w, err, "could not block tool")
			return
		}
		c.gw.cleanupAccountLifecycle(
			r.Context(),
			rec.Account,
			endpointCleanupActor(r.Context()),
			"tool was disabled",
			func(call PendingCall) bool { return call.AccountRevision < updatedAccount.Revision },
			true,
			func(a ApprovalAllowance) bool { return a.Tool == rec.Tool },
		)
		cleanupCtx, cancel := approvalWriteContext(r.Context())
		if _, err := c.gw.withdrawAccountRetries(cleanupCtx, rec.Account, []string{rec.Tool}); err != nil {
			log.Printf("engine: withdraw retry approvals for blocked tool %q on %q: %v", rec.Tool, rec.Account, err)
		}
		cancel()
		if _, err := c.gw.ReplaceAccount(r.Context(), rec.Account); err != nil {
			// The block is saved, and calls refuse it until the tools are listed.
			notLive = newNotLiveDTO(rec.Account, toolListingFailure(err, r.Context()))
		}
		triage = "blocked"
	case "require_approval":
		if !connectionNamespaceAdministrator(actor) {
			// Connector approval policy changes a shared delivery endpoint,
			// potentially for several credential namespaces.  Keep that
			// workspace-wide policy decision with administrators.
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "workspace administration is required"})
			return
		}
		if !c.connectorsSupported(w) {
			return
		}
		account, accountFound := c.store.Account(rec.Account)
		if accountFound && accountDeliveredOnlyByExactGrant(account) {
			writeApprovalNotSupportedForDelegated(w, r)
			return
		}
		if rec.AccountIncarnationID != "" &&
			(!accountFound || account.IncarnationID != rec.AccountIncarnationID || account.OwnerSubject != rec.AccountOwnerSubject) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "connection was deleted or replaced since this flagged call"})
			return
		}
		if rec.Connector == "" {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "raw /mcp calls have no connector policy to update"})
			return
		}
		if rec.EndpointKind != "" && rec.EndpointKind != endpointKindConnector {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "only curated link calls can update connector approval policy"})
			return
		}
		connector, exists := c.connStore.VirtualConnector(r.Context(), rec.Connector)
		if !exists {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "connector no longer exists"})
			return
		}
		if rec.EndpointGeneration != "" && connector.Epoch != rec.EndpointGeneration {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "curated link was deleted or replaced since this flagged call"})
			return
		}
		if !toSet(connector.Tools[rec.Account])[rec.Tool] {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "tool is no longer exposed by that connector"})
			return
		}
		precondition := ConnectorPrecondition{Generation: connector.Epoch, Revision: connectorRevision(connector)}
		if _, err := c.gw.RequireConnectorToolApproval(r.Context(), connector.Slug, rec.Account, rec.Tool, precondition); err != nil {
			if errors.Is(err, ErrConnectorNotFound) || errors.Is(err, ErrConnectorRevision) || errors.Is(err, ErrEndpointGeneration) || errors.Is(err, ErrConnectorToolNotExposed) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		triage = "approval_required"
	case "false_positive":
		triage = "false_positive"
	}
	var saveErr error
	if cas, ok := c.triage.(AuditTriageCAS); ok {
		saveErr = cas.SetCallTriageIfUntriaged(r.Context(), id, triage)
	} else {
		saveErr = c.triage.SetCallTriage(r.Context(), id, triage)
	}
	if errors.Is(saveErr, ErrCallAlreadyTriaged) && triage != "false_positive" {
		// Another Engine recorded its decision after this one's policy was
		// applied. The policy stands, so answer for it (Platform logs only what
		// succeeds) and keep the stricter record. The same decision is already
		// logged from the other Engine.
		current, found, err := c.gw.CallDetail(r.Context(), id)
		switch {
		case err != nil:
			saveErr = err
		case found && current.Triage == triage:
		case found && current.Triage == "blocked":
			saveErr = nil
		default:
			saveErr = c.triage.SetCallTriage(r.Context(), id, triage)
		}
	}
	if errors.Is(saveErr, ErrCallAlreadyTriaged) {
		writeJSON(w, http.StatusConflict, map[string]string{
			"code":  "already_triaged",
			"error": "this flagged call was already triaged; reload the queue",
		})
		return
	}
	if saveErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": saveErr.Error()})
		return
	}
	rec.Triage = triage
	rec.Private = c.callRecordIsPrivate(rec)
	writeJSON(w, http.StatusOK, struct {
		CallRecord
		NotLive *notLiveDTO `json:"notLive,omitempty"`
	}{rec, notLive})
}

type portableAccount struct {
	Name                string                  `json:"name"`
	DisplayName         string                  `json:"displayName"`
	ConnectionNamespace string                  `json:"connectionNamespace,omitempty"`
	Group               string                  `json:"group,omitempty"` // legacy alias
	URL                 string                  `json:"url"`
	ReadOnly            bool                    `json:"readOnly"`
	DisabledTools       []string                `json:"disabledTools,omitempty"`
	ToolOverrides       map[string]ToolOverride `json:"toolOverrides,omitempty"`
}

type portableConnector struct {
	Slug                 string              `json:"slug"`
	Label                string              `json:"label"`
	Tools                map[string][]string `json:"tools"`
	Approval             map[string][]string `json:"approval,omitempty"`
	Record               bool                `json:"record"`
	MaxResultBytes       int                 `json:"maxResultBytes"`
	Redact               []string            `json:"redact,omitempty"`
	DisableInjectionScan bool                `json:"disableInjectionScan"`
}

type portableNamespace struct {
	Slug    string   `json:"slug"`
	Label   string   `json:"label"`
	Members []string `json:"members"`
}

type portableConfig struct {
	Version    int                 `json:"version"`
	Issuer     string              `json:"issuer,omitempty"`
	Accounts   []portableAccount   `json:"accounts"`
	Connectors []portableConnector `json:"connectors"`
	Namespaces []portableNamespace `json:"namespaces,omitempty"`
}

func writeNamespaceImportError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNamespaceRevision),
		errors.Is(err, ErrEndpointGeneration),
		errors.Is(err, ErrNamespaceNotFound):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "endpoint bundle changed while importing; retry the import"})
	case errors.Is(err, ErrNamespaceExists),
		errors.Is(err, ErrEndpointCollision),
		errors.Is(err, ErrPersonalAccountExposure),
		errors.Is(err, ErrCallerDelegatedAccountExposure):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
	}
}

func (c *ConsoleAPI) handlePortableConfig(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	config := portableConfig{Version: 1, Issuer: c.selfURL, Accounts: []portableAccount{}, Connectors: []portableConnector{}}
	for _, account := range c.store.Accounts() {
		if account.IsPersonal() || account.CallerDelegated {
			continue
		}
		label := account.Label
		if label == "" {
			label = account.Name
		}
		config.Accounts = append(config.Accounts, portableAccount{
			Name: account.Name, DisplayName: label,
			ConnectionNamespace: account.Group, Group: account.Group, URL: account.URL,
			ReadOnly: account.ReadOnly, DisabledTools: account.DisabledTools, ToolOverrides: account.ToolOverrides,
		})
	}
	if c.connStore != nil {
		connectors, err := c.connStore.Connectors(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		for _, connector := range connectors {
			config.Connectors = append(config.Connectors, portableConnector{
				Slug: connector.Slug, Label: connector.Label, Tools: connector.Tools, Approval: connector.Approval,
				Record: connector.Record, MaxResultBytes: connector.MaxResultBytes, Redact: connector.Redact,
				DisableInjectionScan: connector.DisableInjectionScan,
			})
		}
	}
	if c.nsStore != nil {
		namespaces, err := c.nsStore.Namespaces(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		for _, ns := range namespaces {
			config.Namespaces = append(config.Namespaces, portableNamespace{
				Slug: ns.Slug, Label: ns.Label, Members: append([]string(nil), ns.Accounts...),
			})
		}
	}
	writeJSON(w, http.StatusOK, config)
}

// handlePortableConfigImport safely merges a versioned, secret-free config.
// Existing account credentials are preserved; new accounts import disconnected
// and can be authorized afterward. Unmentioned resources are never deleted.
func (c *ConsoleAPI) handlePortableConfigImport(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !c.connectorsSupported(w) {
		return
	}
	var config portableConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&config); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if config.Version != 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported config version"})
		return
	}
	if len(config.Namespaces) > 0 && c.nsStore == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "namespaces not supported by this store"})
		return
	}
	if len(config.Accounts) > 250 || len(config.Connectors) > 250 || len(config.Namespaces) > 250 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "config exceeds the 250 account/connector/namespace limit"})
		return
	}

	knownAccounts := map[string]bool{}
	for _, account := range c.store.Accounts() {
		knownAccounts[account.Name] = true
	}
	seenAccounts := map[string]bool{}
	for i, account := range config.Accounts {
		account.Name = strings.TrimSpace(account.Name)
		account.DisplayName = strings.TrimSpace(account.DisplayName)
		account.URL = strings.TrimSpace(account.URL)
		if account.Name == "" || slugify(account.Name) != account.Name {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("accounts[%d].name must be a normalized account prefix", i)})
			return
		}
		if seenAccounts[account.Name] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "duplicate account " + strconv.Quote(account.Name)})
			return
		}
		seenAccounts[account.Name], knownAccounts[account.Name] = true, true
		if account.DisplayName == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "displayName is required for account " + strconv.Quote(account.Name)})
			return
		}
		if strings.TrimSpace(account.ConnectionNamespace) != "" &&
			strings.TrimSpace(account.Group) != "" &&
			strings.TrimSpace(account.ConnectionNamespace) != strings.TrimSpace(account.Group) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "connectionNamespace and group must match for account " + strconv.Quote(account.Name)})
			return
		}
		if err := upstreamoauth.ValidateUpstreamURL(account.URL); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "account " + strconv.Quote(account.Name) + " must use a valid https URL"})
			return
		}
		if existing, ok := c.store.Account(account.Name); ok {
			if existing.IsPersonal() {
				writeJSON(w, http.StatusConflict, map[string]string{
					"error": "cannot import over personal connection " + strconv.Quote(account.Name),
				})
				return
			}
			if accountHasStoredCredentials(existing) && !equalAccountURL(existing.URL, account.URL) {
				// Portable config intentionally contains no credentials. Never let it
				// retarget credentials already held by this Engine to another origin or
				// path; the operator must disconnect/re-authorize the account instead.
				// Keep the response generic because either URL may itself contain
				// sensitive query material in a legacy record.
				writeJSON(w, http.StatusConflict, map[string]string{
					"error": "cannot change the URL of connected account " + strconv.Quote(account.Name) + "; disconnect it first",
				})
				return
			}
		}
		disabledTools := make([]string, 0, len(account.DisabledTools))
		seenDisabled := make(map[string]bool, len(account.DisabledTools))
		for j, rawTool := range account.DisabledTools {
			tool := strings.TrimSpace(rawTool)
			if tool == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("accounts[%d].disabledTools[%d] must not be empty", i, j)})
				return
			}
			if !seenDisabled[tool] {
				seenDisabled[tool] = true
				disabledTools = append(disabledTools, tool)
			}
		}
		account.DisabledTools = disabledTools

		aliases := map[string]string{}
		var cleanOverrides map[string]ToolOverride
		if len(account.ToolOverrides) > 0 {
			cleanOverrides = make(map[string]ToolOverride, len(account.ToolOverrides))
		}
		for tool, override := range account.ToolOverrides {
			if strings.TrimSpace(tool) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tool override name must not be empty for account " + strconv.Quote(account.Name)})
				return
			}
			override.Alias = strings.TrimSpace(override.Alias)
			override.Description = strings.TrimSpace(override.Description)
			if len(override.Description) > 8000 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "description must be at most 8000 bytes for " + account.Name + "/" + tool})
				return
			}
			if override.Alias != "" && !toolAliasPattern.MatchString(override.Alias) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid alias for " + account.Name + "/" + tool})
				return
			}
			effective := override.Alias
			if effective == "" {
				effective = tool
			}
			if previous, exists := aliases[effective]; exists && previous != tool {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "duplicate effective tool name " + strconv.Quote(effective) + " in account " + strconv.Quote(account.Name)})
				return
			}
			aliases[effective] = tool
			preset, err := normalizedGovernancePreset(override.GovernancePreset)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid governance preset for " + account.Name + "/" + tool})
				return
			}
			if existing, found := c.store.Account(account.Name); found && preset.requiresApproval() && accountDeliveredOnlyByExactGrant(existing) {
				writeApprovalNotSupportedForDelegated(w, r)
				return
			}
			override.GovernancePreset = preset
			if override.Alias != "" || override.Description != "" || override.GovernancePreset != "" {
				cleanOverrides[tool] = override
			}
		}
		if len(cleanOverrides) == 0 {
			cleanOverrides = nil
		}
		account.ToolOverrides = cleanOverrides
		config.Accounts[i] = account
	}
	seenNamespaces := map[string]bool{}
	for i, namespace := range config.Namespaces {
		if namespace.Slug == "" || slugify(namespace.Slug) != namespace.Slug {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("namespaces[%d].slug must be normalized", i)})
			return
		}
		if reservedEndpointSlugs[namespace.Slug] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "that slug is reserved"})
			return
		}
		if seenNamespaces[namespace.Slug] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "duplicate namespace " + strconv.Quote(namespace.Slug)})
			return
		}
		seenNamespaces[namespace.Slug] = true
		if strings.TrimSpace(namespace.Label) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label is required for namespace " + strconv.Quote(namespace.Slug)})
			return
		}
		members := normalizedNamespaceAccounts(namespace.Members)
		for _, account := range members {
			if !knownAccounts[account] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "namespace " + strconv.Quote(namespace.Slug) + " references unknown account " + strconv.Quote(account)})
				return
			}
			if existing, found := c.store.Account(account); found && existing.IsPersonal() {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": ErrPersonalAccountExposure.Error() + ": " + strconv.Quote(account)})
				return
			}
		}
		if name, found := callerDelegatedEndpointMember(c.store, members); found {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": ErrCallerDelegatedAccountExposure.Error() + ": " + strconv.Quote(name)})
			return
		}
		if c.connStore != nil {
			if _, exists := c.connStore.VirtualConnector(r.Context(), namespace.Slug); exists {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "namespace " + strconv.Quote(namespace.Slug) + " conflicts with an existing connector"})
				return
			}
		}
	}

	seenConnectors := map[string]bool{}
	for i, connector := range config.Connectors {
		if connector.Slug == "" || slugify(connector.Slug) != connector.Slug {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("connectors[%d].slug must be normalized", i)})
			return
		}
		if reservedEndpointSlugs[connector.Slug] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "that slug is reserved"})
			return
		}
		if seenConnectors[connector.Slug] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "duplicate connector " + strconv.Quote(connector.Slug)})
			return
		}
		seenConnectors[connector.Slug] = true
		if seenNamespaces[connector.Slug] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "endpoint slug " + strconv.Quote(connector.Slug) + " is used by both a connector and namespace"})
			return
		}
		if c.nsStore != nil {
			if _, exists := c.nsStore.Namespace(r.Context(), connector.Slug); exists {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "connector " + strconv.Quote(connector.Slug) + " conflicts with an existing namespace"})
				return
			}
		}
		if strings.TrimSpace(connector.Label) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label is required for connector " + strconv.Quote(connector.Slug)})
			return
		}
		for account := range connector.Tools {
			if !knownAccounts[account] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "connector " + strconv.Quote(connector.Slug) + " references unknown account " + strconv.Quote(account)})
				return
			}
		}
		if msg, ok := validateApproval(connector.Approval, connector.Tools); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		if c.refuseCallerDelegatedConnectorPolicy(w, r, connector.Tools, connector.Approval) {
			return
		}
		for _, account := range accountNamesInToolMap(connector.Tools) {
			if existing, found := c.store.Account(account); found {
				if existing.IsPersonal() {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": ErrPersonalAccountExposure.Error() + ": " + strconv.Quote(account)})
					return
				}
				if accountDeliveredOnlyByExactGrant(existing) {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": ErrCallerDelegatedAccountExposure.Error() + ": " + strconv.Quote(account)})
					return
				}
			}
		}
		for _, account := range accountNamesInToolMap(connector.Approval) {
			if existing, found := c.store.Account(account); found {
				if existing.IsPersonal() {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": ErrPersonalAccountExposure.Error() + ": " + strconv.Quote(account)})
					return
				}
				if accountDeliveredOnlyByExactGrant(existing) {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": ErrCallerDelegatedAccountExposure.Error() + ": " + strconv.Quote(account)})
					return
				}
			}
		}
		if msg, ok := validateMaxResultBytes(connector.MaxResultBytes); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		if msg, ok := validateRedact(connector.Redact); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
	}

	var warnings []string
	for _, imported := range config.Accounts {
		update := PortableAccountConfig{
			Label: imported.DisplayName, URL: imported.URL,
			ReadOnly: imported.ReadOnly, DisabledTools: append([]string(nil), imported.DisabledTools...),
			ToolOverrides: imported.ToolOverrides,
		}
		account, exists := c.store.Account(imported.Name)
		if exists {
			before := account
			// Existing accounts must retain the ownership boundary that is
			// current at commit time. A portable export has no stable namespace
			// ID, so replaying its legacy Group against a newer account snapshot
			// could otherwise undo a concurrent move.
			updater, ok := c.store.(PortableAccountConfigStore)
			if !ok {
				writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "portable updates are not supported by this store"})
				return
			}
			var err error
			account, err = updater.UpdatePortableAccountConfig(r.Context(), imported.Name, update)
			if err != nil {
				switch {
				case errors.Is(err, ErrConnectAccountURLChanged):
					writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot change the URL of connected account " + strconv.Quote(imported.Name) + "; disconnect it first"})
				case errors.Is(err, ErrPersonalAccountExposure):
					writeJSON(w, http.StatusConflict, map[string]string{"error": "cannot import over personal connection " + strconv.Quote(imported.Name)})
				case errors.Is(err, ErrAccountNotFound), errors.Is(err, ErrAccountPolicyPrecondition):
					writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed while importing; retry the import"})
				default:
					writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not update account configuration"})
				}
				return
			}
			if account.Revision != before.Revision {
				switchedReadOnly := !before.ReadOnly && account.ReadOnly
				urlChanged := !equalAccountURL(before.URL, account.URL)
				var newlyDisabled []string
				for _, tool := range account.DisabledTools {
					if !slices.Contains(before.DisabledTools, tool) {
						newlyDisabled = append(newlyDisabled, tool)
					}
				}
				changedOverrides := map[string]bool{}
				for tool, beforeVal := range before.ToolOverrides {
					afterVal, ok := account.ToolOverrides[tool]
					if !ok || beforeVal != afterVal {
						changedOverrides[tool] = true
					}
				}
				for tool, afterVal := range account.ToolOverrides {
					beforeVal, ok := before.ToolOverrides[tool]
					if !ok || beforeVal != afterVal {
						changedOverrides[tool] = true
					}
				}
				cancelNote := "connection policy changed"
				switch {
				case switchedReadOnly:
					cancelNote = "connection switched to read-only"
				case len(newlyDisabled) > 0:
					cancelNote = "tool was disabled"
				}
				revokeAllowances := switchedReadOnly || len(newlyDisabled) > 0 || len(changedOverrides) > 0 || urlChanged
				c.gw.cleanupAccountLifecycle(
					r.Context(),
					account.Name,
					endpointCleanupActor(r.Context()),
					cancelNote,
					func(call PendingCall) bool { return call.AccountRevision < account.Revision },
					revokeAllowances,
					func(alw ApprovalAllowance) bool {
						return urlChanged ||
							(switchedReadOnly && !c.gw.accountToolIsReadOnly(account, alw.Tool)) ||
							slices.Contains(account.DisabledTools, alw.Tool) ||
							changedOverrides[alw.Tool]
					},
				)
			}
			if c.store.Token(account.Name) != "" || c.store.RefreshToken(account.Name) != "" {
				if _, err := c.gw.ReplaceAccount(r.Context(), account.Name); err != nil {
					warnings = append(warnings, account.Name+": "+err.Error())
				}
			} else {
				current, ok := c.store.Account(account.Name)
				if ok {
					c.gw.removeAccountLive(current.Name, current.IncarnationID)
					c.gw.RefreshConnectors(r.Context())
				}
			}
		} else {
			group := strings.TrimSpace(imported.ConnectionNamespace)
			if group == "" {
				group = strings.TrimSpace(imported.Group)
				if group != "" {
					NoteDeprecated("field:account.group")
				}
			}
			account = Account{
				Name: imported.Name, AuthMode: "oauth", Group: group,
				Label: update.Label, URL: update.URL, ReadOnly: update.ReadOnly,
				DisabledTools: update.DisabledTools, ToolOverrides: update.ToolOverrides,
			}
			// Create rather than Upsert so a concurrent connection is never
			// replaced by the import's stale, credential-free snapshot.
			if err := c.store.Create(r.Context(), account); err != nil {
				if errors.Is(err, ErrAccountExists) {
					writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed while importing; retry the import"})
				} else {
					writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not create account configuration"})
				}
				return
			}
			if _, found := c.store.Account(imported.Name); !found {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "account could not be read after import"})
				return
			}
		}
	}
	for _, imported := range config.Namespaces {
		if c.nsStore == nil {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "namespaces not supported by this store"})
			return
		}
		members := normalizedNamespaceAccounts(imported.Members)
		if current, ok := c.nsStore.Namespace(r.Context(), imported.Slug); ok {
			if _, err := c.gw.UpdateNamespace(r.Context(), Namespace{
				Slug: imported.Slug, Label: strings.TrimSpace(imported.Label), Accounts: members,
			}, NamespacePrecondition{
				Generation: current.Epoch,
				Revision:   current.Revision,
			}); err != nil {
				writeNamespaceImportError(w, err)
				return
			}
		} else {
			if _, err := c.gw.CreateNamespace(r.Context(), Namespace{
				Slug: imported.Slug, Label: strings.TrimSpace(imported.Label), Accounts: members,
			}); err != nil {
				writeNamespaceImportError(w, err)
				return
			}
		}
	}
	for _, imported := range config.Connectors {
		if err := c.gw.UpsertConnector(r.Context(), VirtualConnector{
			Slug: imported.Slug, Label: strings.TrimSpace(imported.Label), Tools: imported.Tools, Approval: imported.Approval,
			Record: imported.Record, MaxResultBytes: imported.MaxResultBytes, Redact: imported.Redact,
			DisableInjectionScan: imported.DisableInjectionScan,
		}); err != nil {
			writeConnectorMutationError(w, err)
			return
		}
	}
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"accountsImported": len(config.Accounts), "connectorsImported": len(config.Connectors),
		"namespacesImported": len(config.Namespaces), "warnings": warnings,
	})
}

func accountHasStoredCredentials(account Account) bool {
	return account.BearerToken != "" || account.AccessToken != "" ||
		account.RefreshToken != "" || account.ClientSecret != ""
}

func appendUnique(items []string, value string) []string {
	for _, item := range items {
		if item == value {
			return append([]string(nil), items...)
		}
	}
	return append(append([]string(nil), items...), value)
}

func without(items []string, value string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item != value {
			out = append(out, item)
		}
	}
	return out
}

func splitMarkers(markers string) []string {
	if markers == "" {
		return []string{}
	}
	return strings.Split(markers, ",")
}

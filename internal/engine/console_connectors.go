package engine

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// --- virtual connectors: curated tool subsets served at /mcp/{slug} ---

// connectorDTO is what the frontend consumes: the connector definition plus
// its public MCP URL and exposure stats (tool count + tool-definition bytes
// vs. the full aggregated set — the token-savings story).
type connectorDTO struct {
	Slug       string              `json:"slug"`
	Label      string              `json:"label"`
	URL        string              `json:"url"`
	Generation string              `json:"generation"`
	Revision   int64               `json:"revision"`
	Tools      map[string][]string `json:"tools"`
	Approval   map[string][]string `json:"approval"` // account -> BARE tools gated on human approval (⊆ tools)
	Record     bool                `json:"record"`   // flight recorder: capture call payloads on this endpoint
	// Response guardrails (connector-only; the raw /mcp endpoint has none).
	MaxResultBytes       int      `json:"maxResultBytes"` // cap on result TEXT bytes; 0 = off
	Redact               []string `json:"redact"`         // RE2 patterns replaced with "[redacted]" in result text
	DisableInjectionScan bool     `json:"disableInjectionScan"`
	ExposedTools         int      `json:"exposedTools"`
	TotalTools           int      `json:"totalTools"`
	ExposedBytes         int      `json:"exposedBytes"`
	TotalBytes           int      `json:"totalBytes"`
}

// connectorDTO renders vc with its stats from stats, the request's one
// snapshot of the shared tool surface (see endpointStatsSnapshot).
func (c *ConsoleAPI) connectorDTO(vc VirtualConnector, stats *endpointStatsSnapshot) connectorDTO {
	d := connectorDTO{Slug: vc.Slug, Label: vc.Label, URL: c.selfURL + "/mcp/" + vc.Slug, Generation: vc.Epoch, Revision: connectorRevision(vc), Tools: vc.Tools, Approval: vc.Approval, Record: vc.Record,
		MaxResultBytes: vc.MaxResultBytes, Redact: vc.Redact, DisableInjectionScan: vc.DisableInjectionScan}
	if d.Tools == nil {
		d.Tools = map[string][]string{}
	}
	if d.Approval == nil {
		d.Approval = map[string][]string{}
	}
	if d.Redact == nil {
		d.Redact = []string{}
	}
	st := stats.connector(vc)
	d.ExposedTools, d.TotalTools = st.ExposedTools, st.TotalTools
	d.ExposedBytes, d.TotalBytes = st.ExposedBytes, st.TotalBytes
	return d
}

// connectorsSupported writes the 501 and returns false when the store lacks
// connector persistence (e.g. a custom AccountStore-only implementation).
func (c *ConsoleAPI) connectorsSupported(w http.ResponseWriter) bool {
	if c.connStore == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "connectors not supported by this store"})
		return false
	}
	return true
}

// validateConnectorTools checks every account key against the store. Tool
// names are NOT validated against live toolsets — an allowlist may reference
// tools of an account that is temporarily down; unknown names simply never
// match (same forgiving semantics as DisabledTools).
func (c *ConsoleAPI) validateConnectorTools(tools map[string][]string) (string, bool) {
	for acct := range tools {
		if _, ok := c.store.Account(acct); !ok {
			return "unknown account " + strconv.Quote(acct), false
		}
	}
	return "", true
}

// validateApproval enforces approval ⊆ tools per account: a tool can only
// require approval if the connector exposes it in the first place (exclusion
// from the allowlist already denies — deny is not a policy value).
func validateApproval(approval, tools map[string][]string) (string, bool) {
	for acct, gated := range approval {
		allowed := toSet(tools[acct])
		for _, bare := range gated {
			if !allowed[bare] {
				return "approval tool " + strconv.Quote(bare) + " is not in the allowlist for account " + strconv.Quote(acct), false
			}
		}
	}
	return "", true
}

// pruneApproval drops approval entries no longer covered by tools — used when
// a PUT narrows the allowlist without resubmitting the approval map, so the
// approval ⊆ tools invariant survives without a surprise 400.
func pruneApproval(approval, tools map[string][]string) map[string][]string {
	if len(approval) == 0 {
		return approval
	}
	out := map[string][]string{}
	for acct, gated := range approval {
		allowed := toSet(tools[acct])
		var keep []string
		for _, bare := range gated {
			if allowed[bare] {
				keep = append(keep, bare)
			}
		}
		if len(keep) > 0 {
			out[acct] = keep
		}
	}
	return out
}

// maxResultBytesCeiling caps operator-supplied MaxResultBytes: a "cap" above
// 10MB is almost certainly a typo (and larger than any sane model context),
// so reject it rather than store a value that silently never fires.
const maxResultBytesCeiling = 10 << 20 // 10MB

// validateMaxResultBytes: 0 = off, negative = nonsense, absurd = typo.
func validateMaxResultBytes(n int) (string, bool) {
	if n < 0 {
		return "maxResultBytes must be >= 0 (0 disables the cap)", false
	}
	if n > maxResultBytesCeiling {
		return "maxResultBytes must be <= " + strconv.Itoa(maxResultBytesCeiling) + " (10MB)", false
	}
	return "", true
}

const (
	maxEndpointLabelRunes = 120
	maxEndpointSlugBytes  = 64
	maxRedactPatterns     = 64
	maxRedactPatternBytes = 512
)

func validateEndpointLabel(raw string) (string, error) {
	label := strings.TrimSpace(raw)
	if label == "" {
		return "", errors.New("label is required")
	}
	if utf8.RuneCountInString(label) > maxEndpointLabelRunes {
		return "", errors.New("label must be at most " + strconv.Itoa(maxEndpointLabelRunes) + " characters")
	}
	if hasDisallowedSingleLineRunes(label) {
		return "", errors.New("label must be one line without control or hidden formatting characters")
	}
	return label, nil
}

func clampSlug(slug string, maxBytes int) string {
	if len(slug) <= maxBytes {
		return slug
	}
	return strings.TrimRight(slug[:maxBytes], "_")
}

func resolveEndpointSlug(explicitSlug, label string) (string, string, bool) {
	if strings.TrimSpace(explicitSlug) != "" {
		slug := slugify(explicitSlug)
		if slug == "" {
			return "", "slug must contain letters or numbers", false
		}
		if len(slug) > maxEndpointSlugBytes {
			return "", "slug must be at most " + strconv.Itoa(maxEndpointSlugBytes) + " characters", false
		}
		if reservedEndpointSlugs[slug] {
			return "", "that slug is reserved", false
		}
		return slug, "", true
	}
	slug := clampSlug(slugify(label), maxEndpointSlugBytes)
	if slug == "" {
		return "", "slug must contain letters or numbers", false
	}
	if reservedEndpointSlugs[slug] {
		return "", "that slug is reserved", false
	}
	return slug, "", true
}

func normalizeConnectorToolMap(m map[string][]string) (map[string][]string, string, bool) {
	out := make(map[string][]string, len(m))
	for acct, rawTools := range m {
		seen := make(map[string]struct{}, len(rawTools))
		var kept []string
		for _, raw := range rawTools {
			name := strings.TrimSpace(raw)
			if name == "" {
				return nil, "tool names must not be empty", false
			}
			if hasDisallowedSingleLineRunes(name) {
				return nil, "tool name must be one line without control or hidden formatting characters", false
			}
			if _, exists := seen[name]; exists {
				continue
			}
			seen[name] = struct{}{}
			kept = append(kept, name)
		}
		if len(kept) > 0 {
			out[acct] = kept
		}
	}
	return out, "", true
}

func normalizeRedact(patterns []string) []string {
	if len(patterns) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(patterns))
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if _, exists := seen[p]; exists {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// validateRedact is the validation gate for redact patterns: every pattern
// must be non-empty, bounded, and compile as RE2 here, at create/update time,
// so the gateway's compileGuards never has to fail a connector rebuild over a
// bad pattern.
func validateRedact(patterns []string) (string, bool) {
	if len(patterns) > maxRedactPatterns {
		return "too many redact patterns (max " + strconv.Itoa(maxRedactPatterns) + ")", false
	}
	for _, p := range patterns {
		if strings.TrimSpace(p) == "" {
			return "redact patterns must not be empty", false
		}
		if len(p) > maxRedactPatternBytes {
			return "redact pattern exceeds " + strconv.Itoa(maxRedactPatternBytes) + " bytes", false
		}
		if hasDisallowedSingleLineRunes(p) {
			return "redact pattern must be one line without control or hidden formatting characters", false
		}
		if _, err := regexp.Compile(p); err != nil {
			return "invalid redact pattern " + strconv.Quote(p) + ": " + err.Error(), false
		}
	}
	return "", true
}

// writeConnectorChanged marks the one 409 that reloading the endpoint resolves.
func writeConnectorChanged(w http.ResponseWriter, message string) {
	writeJSON(w, http.StatusConflict, map[string]string{"error": message, "code": "connector_changed"})
}

func writeConnectorMutationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrConnectorRevision), errors.Is(err, ErrEndpointGeneration):
		writeConnectorChanged(w, err.Error())
	case errors.Is(err, ErrConnectorExists),
		errors.Is(err, ErrEndpointCollision),
		errors.Is(err, ErrPersonalAccountExposure),
		errors.Is(err, ErrCallerDelegatedAccountExposure):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrConnectorNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, ErrAccountNotFound):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
	}
}

func optionalConnectorPrecondition(w http.ResponseWriter, current VirtualConnector, generation *string, revision *int64) (*ConnectorPrecondition, bool) {
	if generation == nil && revision == nil {
		return nil, true
	}
	if revision == nil || *revision < 1 {
		writeConnectorChanged(w, "connector generation and revision precondition required")
		return nil, false
	}
	gen := ""
	if generation != nil {
		gen = *generation
	}
	if current.Epoch != "" && gen == "" {
		writeConnectorChanged(w, "connector generation and revision precondition required")
		return nil, false
	}
	return &ConnectorPrecondition{Generation: gen, Revision: *revision}, true
}

func requiredConnectorPrecondition(w http.ResponseWriter, current VirtualConnector, generation string, revision int64) (ConnectorPrecondition, bool) {
	if revision < 1 || (current.Epoch != "" && generation == "") {
		writeConnectorChanged(w, "connector generation and revision precondition required")
		return ConnectorPrecondition{}, false
	}
	return ConnectorPrecondition{Generation: generation, Revision: revision}, true
}

func (c *ConsoleAPI) handleConnectors(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if !c.connectorsSupported(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, err := c.connStore.Connectors(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		stats := c.gw.endpointStats()
		out := make([]connectorDTO, len(list))
		for i, vc := range list {
			out[i] = c.connectorDTO(vc, stats)
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var req struct {
			Label                string              `json:"label"`
			Slug                 string              `json:"slug"`
			Tools                map[string][]string `json:"tools"`
			Approval             map[string][]string `json:"approval"`
			Record               bool                `json:"record"`
			MaxResultBytes       int                 `json:"maxResultBytes"`
			Redact               []string            `json:"redact"`
			DisableInjectionScan bool                `json:"disableInjectionScan"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		label, err := validateEndpointLabel(req.Label)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		slug, msg, ok := resolveEndpointSlug(req.Slug, label)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		if msg, ok := c.validateConnectorTools(req.Tools); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		if msg, ok := c.validateConnectorTools(req.Approval); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		tools, msg, ok := normalizeConnectorToolMap(req.Tools)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		approval, msg, ok := normalizeConnectorToolMap(req.Approval)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		if msg, ok := validateApproval(approval, tools); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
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
		redact := normalizeRedact(req.Redact)
		if _, exists := c.connStore.VirtualConnector(r.Context(), slug); exists {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "connector " + strconv.Quote(slug) + " already exists"})
			return
		}
		if c.nsStore != nil {
			if _, exists := c.nsStore.Namespace(r.Context(), slug); exists {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "endpoint slug " + strconv.Quote(slug) + " is already used by a namespace"})
				return
			}
		}
		vc := VirtualConnector{Slug: slug, Label: label, Tools: tools, Approval: approval, Record: req.Record,
			MaxResultBytes: req.MaxResultBytes, Redact: redact, DisableInjectionScan: req.DisableInjectionScan}
		if c.refuseCallerDelegatedConnectorPolicy(w, r, vc.Tools, vc.Approval) { // exact-grant-only accounts
			return
		}
		created, err := c.gw.CreateConnector(r.Context(), vc)
		if err != nil {
			writeConnectorMutationError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, c.connectorDTO(created, c.gw.endpointStats()))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleConnectorBySlug(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if !c.connectorsSupported(w) {
		return
	}
	slug := r.PathValue("slug")
	switch r.Method {
	case http.MethodGet:
		vc, ok := c.connStore.VirtualConnector(r.Context(), slug)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		writeJSON(w, http.StatusOK, c.connectorDTO(vc, c.gw.endpointStats()))
	case http.MethodPut:
		vc, ok := c.connStore.VirtualConnector(r.Context(), slug)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		var req struct {
			Label                *string              `json:"label"`
			Tools                *map[string][]string `json:"tools"`
			Approval             *map[string][]string `json:"approval"`
			Record               *bool                `json:"record"`
			MaxResultBytes       *int                 `json:"maxResultBytes"`
			Redact               *[]string            `json:"redact"`
			DisableInjectionScan *bool                `json:"disableInjectionScan"`
			Generation           *string              `json:"generation"`
			Revision             *int64               `json:"revision"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		precondition, ok := optionalConnectorPrecondition(w, vc, req.Generation, req.Revision)
		if !ok {
			return
		}
		if precondition == nil {
			// The request is merged onto the row just read, so it may only
			// replace that row.
			precondition = &ConnectorPrecondition{Generation: vc.Epoch, Revision: connectorRevision(vc)}
		}
		if !connectorPreconditionMatches(vc, *precondition) {
			if vc.Epoch != precondition.Generation {
				writeConnectorMutationError(w, ErrEndpointGeneration)
			} else {
				writeConnectorMutationError(w, ErrConnectorRevision)
			}
			return
		}
		if req.Label != nil {
			l, err := validateEndpointLabel(*req.Label)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			vc.Label = l
		}
		if req.Tools != nil {
			if msg, ok := c.validateConnectorTools(*req.Tools); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			tools, msg, ok := normalizeConnectorToolMap(*req.Tools)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			vc.Tools = tools
		}
		if req.Approval != nil {
			if msg, ok := c.validateConnectorTools(*req.Approval); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			approval, msg, ok := normalizeConnectorToolMap(*req.Approval)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			// Explicit approval map: must be ⊆ the (possibly just-updated) tools.
			if msg, ok := validateApproval(approval, vc.Tools); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			vc.Approval = approval
		} else if req.Tools != nil {
			// Tools narrowed without resubmitting approval: prune the stored
			// approval map so the ⊆ invariant holds.
			vc.Approval = pruneApproval(vc.Approval, vc.Tools)
		}
		if req.Record != nil {
			vc.Record = *req.Record
		}
		if req.MaxResultBytes != nil {
			if msg, ok := validateMaxResultBytes(*req.MaxResultBytes); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			vc.MaxResultBytes = *req.MaxResultBytes
		}
		if req.Redact != nil {
			if msg, ok := validateRedact(*req.Redact); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			vc.Redact = normalizeRedact(*req.Redact)
		}
		if req.DisableInjectionScan != nil {
			vc.DisableInjectionScan = *req.DisableInjectionScan
		}
		if c.refuseCallerDelegatedConnectorPolicy(w, r, vc.Tools, vc.Approval) { // exact-grant-only accounts
			return
		}
		// Through the gateway, not the store: updates existing row atomically
		// (never resurrecting a concurrently deleted slug) AND rebuilds the
		// live /mcp/{slug} server immediately.
		updated, err := c.gw.UpdateConnector(r.Context(), vc, precondition)
		if err != nil {
			writeConnectorMutationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, c.connectorDTO(updated, c.gw.endpointStats()))
	case http.MethodDelete:
		current, ok := c.connStore.VirtualConnector(r.Context(), slug)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		var req struct {
			Generation *string `json:"generation"`
			Revision   *int64  `json:"revision"`
		}
		if r.Body != nil {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
				return
			}
		}
		precondition, ok := optionalConnectorPrecondition(w, current, req.Generation, req.Revision)
		if !ok {
			return
		}
		var err error
		if precondition != nil {
			err = c.gw.DeleteConnectorWithPrecondition(r.Context(), slug, *precondition)
		} else {
			err = c.gw.DeleteConnector(r.Context(), slug)
		}
		if err != nil {
			writeConnectorMutationError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleConnectorRotateTokens(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if !c.connectorsSupported(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	slug := r.PathValue("slug")
	current, ok := c.connStore.VirtualConnector(r.Context(), slug)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	var req ConnectorPrecondition
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		if errors.Is(err, io.EOF) {
			requiredConnectorPrecondition(w, current, "", 0)
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	precondition, ok := requiredConnectorPrecondition(w, current, req.Generation, req.Revision)
	if !ok {
		return
	}
	updated, err := c.gw.RotateConnectorTokens(r.Context(), slug, precondition)
	if err != nil {
		writeConnectorMutationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c.connectorDTO(updated, c.gw.endpointStats()))
}

// --- endpoint bundles: reusable provider-agnostic account collections ---
//
// Handler names retain "namespace" for source compatibility. Both the preferred
// /api/endpoints routes and legacy /api/namespaces routes call these exact
// handlers, so authentication, validation, CAS, and response schemas cannot
// drift between route families.

type namespaceDTO struct {
	Slug       string   `json:"slug"`
	Label      string   `json:"label"`
	URL        string   `json:"url"`
	Members    []string `json:"members"`
	Generation string   `json:"generation"`
	Revision   int64    `json:"revision"`
	// TokenRotation tells Web this Engine has the rotate-tokens route.
	TokenRotation bool `json:"tokenRotation"`
	ExposedTools  int  `json:"exposedTools"`
	TotalTools    int  `json:"totalTools"`
}

// namespaceDTO renders ns with its tool counts from stats, the request's one
// snapshot of the shared tool surface. The DTO shows no byte stats, so none
// are measured.
func (c *ConsoleAPI) namespaceDTO(ns Namespace, stats *endpointStatsSnapshot) namespaceDTO {
	members := append([]string(nil), ns.Accounts...)
	if members == nil {
		members = []string{}
	}
	dto := namespaceDTO{
		Slug: ns.Slug, Label: ns.Label, URL: c.selfURL + "/mcp/" + ns.Slug,
		Members: members, Generation: ns.Epoch, Revision: ns.Revision, TokenRotation: true,
	}
	dto.ExposedTools, dto.TotalTools = stats.namespaceCounts(ns)
	return dto
}

func (c *ConsoleAPI) namespacesSupported(w http.ResponseWriter) bool {
	if c.nsStore == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "namespaces not supported by this store"})
		return false
	}
	return true
}

func (c *ConsoleAPI) validateNamespaceAccounts(accounts []string) (string, bool) {
	for _, account := range normalizedNamespaceAccounts(accounts) {
		if _, ok := c.store.Account(account); !ok {
			return "unknown account " + strconv.Quote(account), false
		}
	}
	return "", true
}

func writeNamespaceMutationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNamespaceRevision), errors.Is(err, ErrEndpointGeneration):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "endpoint_changed"})
	case errors.Is(err, ErrNamespaceExists),
		errors.Is(err, ErrEndpointCollision),
		errors.Is(err, ErrPersonalAccountExposure),
		errors.Is(err, ErrCallerDelegatedAccountExposure):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrNamespaceNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrAccountNotFound):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
	}
}

func namespacePrecondition(w http.ResponseWriter, generation string, revision int64) (NamespacePrecondition, bool) {
	precondition := NamespacePrecondition{Generation: generation, Revision: revision}
	if precondition.Generation == "" || precondition.Revision < 1 {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "namespace generation and revision precondition required",
			"code":  "endpoint_changed",
		})
		return NamespacePrecondition{}, false
	}
	return precondition, true
}

func (c *ConsoleAPI) handleNamespaces(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if !c.namespacesSupported(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, err := c.nsStore.Namespaces(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		stats := c.gw.endpointStats()
		out := make([]namespaceDTO, len(list))
		for i, ns := range list {
			out[i] = c.namespaceDTO(ns, stats)
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var req struct {
			Slug    string   `json:"slug"`
			Label   string   `json:"label"`
			Members []string `json:"members"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		label, err := validateEndpointLabel(req.Label)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		slug, msg, ok := resolveEndpointSlug(req.Slug, label)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		if msg, ok := c.validateNamespaceAccounts(req.Members); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		ns, err := c.gw.CreateNamespace(r.Context(), Namespace{
			Slug: slug, Label: label, Accounts: normalizedNamespaceAccounts(req.Members),
		})
		if err != nil {
			writeNamespaceMutationError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, c.namespaceDTO(ns, c.gw.endpointStats()))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleNamespaceBySlug(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if !c.namespacesSupported(w) {
		return
	}
	slug := r.PathValue("slug")
	current, ok := c.nsStore.Namespace(r.Context(), slug)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "namespace not found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, c.namespaceDTO(current, c.gw.endpointStats()))
	case http.MethodPut:
		var req struct {
			Label      *string   `json:"label"`
			Members    *[]string `json:"members"`
			Generation string    `json:"generation"`
			Revision   int64     `json:"revision"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			if errors.Is(err, io.EOF) {
				namespacePrecondition(w, "", 0)
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		precondition, ok := namespacePrecondition(w, req.Generation, req.Revision)
		if !ok {
			return
		}
		if !namespacePreconditionMatches(current, precondition) {
			writeNamespaceMutationError(w, ErrNamespaceRevision)
			return
		}
		label := current.Label
		if req.Label != nil {
			validated, err := validateEndpointLabel(*req.Label)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			label = validated
		}
		members := current.Accounts
		if req.Members != nil {
			members = normalizedNamespaceAccounts(*req.Members)
		}
		if msg, ok := c.validateNamespaceAccounts(members); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		updated, err := c.gw.UpdateNamespace(r.Context(), Namespace{
			Slug: slug, Label: label, Accounts: members,
		}, precondition)
		if err != nil {
			writeNamespaceMutationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, c.namespaceDTO(updated, c.gw.endpointStats()))
	case http.MethodDelete:
		var req NamespacePrecondition
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			if errors.Is(err, io.EOF) {
				namespacePrecondition(w, "", 0)
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		precondition, ok := namespacePrecondition(w, req.Generation, req.Revision)
		if !ok {
			return
		}
		if !namespacePreconditionMatches(current, precondition) {
			writeNamespaceMutationError(w, ErrNamespaceRevision)
			return
		}
		if err := c.gw.DeleteNamespace(r.Context(), slug, precondition); err != nil {
			writeNamespaceMutationError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleNamespaceRotateTokens(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if !c.namespacesSupported(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	slug := r.PathValue("slug")
	current, ok := c.nsStore.Namespace(r.Context(), slug)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "namespace not found"})
		return
	}
	var req NamespacePrecondition
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		if errors.Is(err, io.EOF) {
			namespacePrecondition(w, "", 0)
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	precondition, ok := namespacePrecondition(w, req.Generation, req.Revision)
	if !ok {
		return
	}
	if !namespacePreconditionMatches(current, precondition) {
		writeNamespaceMutationError(w, ErrNamespaceRevision)
		return
	}
	updated, err := c.gw.RotateNamespaceTokens(r.Context(), slug, precondition)
	if err != nil {
		writeNamespaceMutationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c.namespaceDTO(updated, c.gw.endpointStats()))
}

func (c *ConsoleAPI) handleNamespaceAccount(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if !c.namespacesSupported(w) {
		return
	}
	slug, account := r.PathValue("slug"), r.PathValue("account")
	current, ok := c.nsStore.Namespace(r.Context(), slug)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "namespace not found"})
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req NamespacePrecondition
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		if errors.Is(err, io.EOF) {
			namespacePrecondition(w, "", 0)
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	precondition, ok := namespacePrecondition(w, req.Generation, req.Revision)
	if !ok {
		return
	}
	if !namespacePreconditionMatches(current, precondition) {
		writeNamespaceMutationError(w, ErrNamespaceRevision)
		return
	}
	if r.Method == http.MethodPut {
		if _, ok := c.store.Account(account); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown account " + strconv.Quote(account)})
			return
		}
	}
	var (
		ns  Namespace
		err error
	)
	switch r.Method {
	case http.MethodPut:
		ns, err = c.gw.AddNamespaceAccount(r.Context(), slug, account, precondition)
	case http.MethodDelete:
		ns, err = c.gw.RemoveNamespaceAccount(r.Context(), slug, account, precondition)
	}
	if err != nil {
		writeNamespaceMutationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c.namespaceDTO(ns, c.gw.endpointStats()))
}

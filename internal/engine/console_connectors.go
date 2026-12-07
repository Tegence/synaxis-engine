package engine

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// --- virtual connectors: curated tool subsets served at /mcp/{slug} ---

// connectorDTO is what the frontend consumes: the connector definition plus
// its public MCP URL and exposure stats (tool count + tool-definition bytes
// vs. the full aggregated set — the token-savings story).
type connectorDTO struct {
	Slug     string              `json:"slug"`
	Label    string              `json:"label"`
	URL      string              `json:"url"`
	Tools    map[string][]string `json:"tools"`
	Approval map[string][]string `json:"approval"` // account -> BARE tools gated on human approval (⊆ tools)
	Record   bool                `json:"record"`   // flight recorder: capture call payloads on this endpoint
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
	d := connectorDTO{Slug: vc.Slug, Label: vc.Label, URL: c.selfURL + "/mcp/" + vc.Slug, Tools: vc.Tools, Approval: vc.Approval, Record: vc.Record,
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

// validateRedact is the validation gate for redact patterns: every pattern
// must compile as RE2 here, at create/update time, so the gateway's
// compileGuards never has to fail a connector rebuild over a bad pattern.
func validateRedact(patterns []string) (string, bool) {
	for _, p := range patterns {
		if _, err := regexp.Compile(p); err != nil {
			return "invalid redact pattern " + strconv.Quote(p) + ": " + err.Error(), false
		}
	}
	return "", true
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
		label := strings.TrimSpace(req.Label)
		if label == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label is required"})
			return
		}
		slug := slugify(req.Slug)
		if slug == "" {
			slug = slugify(label)
		}
		if slug == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slug must contain letters or numbers"})
			return
		}
		if reservedEndpointSlugs[slug] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "that slug is reserved"})
			return
		}
		if msg, ok := c.validateConnectorTools(req.Tools); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
		if msg, ok := validateApproval(req.Approval, req.Tools); !ok {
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
		if req.Tools == nil {
			req.Tools = map[string][]string{}
		}
		vc := VirtualConnector{Slug: slug, Label: label, Tools: req.Tools, Approval: req.Approval, Record: req.Record,
			MaxResultBytes: req.MaxResultBytes, Redact: req.Redact, DisableInjectionScan: req.DisableInjectionScan}
		if c.refuseCallerDelegatedConnectorPolicy(w, r, vc.Tools, vc.Approval) { // exact-grant-only accounts
			return
		}
		if err := c.gw.UpsertConnector(r.Context(), vc); err != nil {
			if errors.Is(err, ErrEndpointCollision) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, c.connectorDTO(vc, c.gw.endpointStats()))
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
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if req.Label != nil {
			l := strings.TrimSpace(*req.Label)
			if l == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label cannot be empty"})
				return
			}
			vc.Label = l
		}
		if req.Tools != nil {
			tools := *req.Tools
			if msg, ok := c.validateConnectorTools(tools); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			if tools == nil {
				tools = map[string][]string{}
			}
			vc.Tools = tools
		}
		if req.Approval != nil {
			// Explicit approval map: must be ⊆ the (possibly just-updated) tools.
			if msg, ok := validateApproval(*req.Approval, vc.Tools); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
				return
			}
			vc.Approval = *req.Approval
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
			vc.Redact = *req.Redact
		}
		if req.DisableInjectionScan != nil {
			vc.DisableInjectionScan = *req.DisableInjectionScan
		}
		if c.refuseCallerDelegatedConnectorPolicy(w, r, vc.Tools, vc.Approval) { // exact-grant-only accounts
			return
		}
		// Through the gateway, not the store: persists AND rebuilds the live
		// /mcp/{slug} server so the change is visible immediately.
		if err := c.gw.UpsertConnector(r.Context(), vc); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, c.connectorDTO(vc, c.gw.endpointStats()))
	case http.MethodDelete:
		if _, ok := c.connStore.VirtualConnector(r.Context(), slug); !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		if err := c.gw.DeleteConnector(r.Context(), slug); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// --- endpoint bundles: reusable provider-agnostic account collections ---
//
// Handler names retain "namespace" for source compatibility. Both the preferred
// /api/endpoints routes and legacy /api/namespaces routes call these exact
// handlers, so authentication, validation, CAS, and response schemas cannot
// drift between route families.

type namespaceDTO struct {
	Slug         string   `json:"slug"`
	Label        string   `json:"label"`
	URL          string   `json:"url"`
	Members      []string `json:"members"`
	Generation   string   `json:"generation"`
	Revision     int64    `json:"revision"`
	ExposedTools int      `json:"exposedTools"`
	TotalTools   int      `json:"totalTools"`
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
		Members: members, Generation: ns.Epoch, Revision: ns.Revision,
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
	case errors.Is(err, ErrNamespaceExists), errors.Is(err, ErrNamespaceRevision),
		errors.Is(err, ErrEndpointCollision), errors.Is(err, ErrEndpointGeneration):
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
		label := strings.TrimSpace(req.Label)
		if label == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label is required"})
			return
		}
		slug := slugify(req.Slug)
		if slug == "" {
			slug = slugify(label)
		}
		if slug == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slug must contain letters or numbers"})
			return
		}
		if reservedEndpointSlugs[slug] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "that slug is reserved"})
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
			label = strings.TrimSpace(*req.Label)
			if label == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label cannot be empty"})
				return
			}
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
	if _, ok := c.store.Account(account); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown account " + strconv.Quote(account)})
		return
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

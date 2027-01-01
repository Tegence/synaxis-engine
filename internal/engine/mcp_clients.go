package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"narthex/backend/internal/oauthas"
)

// MCPClient is a named, subject-bound AI client registration. It deliberately
// contains no bearer credential: the OAuth/MCP delivery layer binds an
// OAuth client ID and issues resource-bound tokens separately. The durable
// Epoch changes whenever authorization-relevant state changes so that layer
// can reject a token minted before a namespace grant changed or a client was
// revoked.
//
// Slug is the stable, human-safe endpoint identifier for a scoped MCP surface
// (for example, /mcp/clients/<slug>). It is distinct from ID, which is
// opaque and remains the authority key for management requests.
type MCPClient struct {
	ID            string `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	Subject       string `json:"subject"`
	OAuthClientID string `json:"oauth_client_id,omitempty"`
	// InteractiveClientID links a workload to an existing interactive identity.
	// It grants no shared tools, skills, artifacts, or OAuth authority.
	InteractiveClientID string `json:"interactive_client_id,omitempty"`
	SourceRevision      int64  `json:"-"` // create-only source revision fence
	// RuntimeAttestorPublicKey is an optional, canonical raw-base64url
	// Ed25519 public key. It authorizes only the separate host-attestation
	// endpoint; it is neither an OAuth credential nor an MCP bearer token.
	RuntimeAttestorPublicKey string `json:"runtime_attestor_public_key,omitempty"`
	// AgentProfileBinding is an opaque, revisioned reference installed by a
	// hosting control plane. The Engine validates only its shape and never
	// interprets the policy behind it; it is not a grant, credential, or
	// capability. Any change to the bound reference rotates Epoch because the
	// external policy a client runs under is authorization-relevant.
	AgentProfileBinding *MCPClientProfileBinding `json:"agent_profile_binding,omitempty"`
	ConnectionIDs       []string                 `json:"connection_ids,omitempty"`
	// Exact grants pin account incarnations so a recreated connection needs reauthorization.
	ConnectionGrants       map[string]string `json:"connection_grants,omitempty"`
	ConnectionNamespaceIDs []string          `json:"connection_namespace_ids"`
	Kind                   MCPClientKind     `json:"kind"` // fixed at creation; empty means interactive
	Status                 MCPClientStatus   `json:"status"`
	Epoch                  string            `json:"epoch"`
	Revision               int64             `json:"revision"`
	CreatedBy              string            `json:"created_by,omitempty"`
	CreatedAt              time.Time         `json:"created_at,omitempty"`
	UpdatedAt              time.Time         `json:"updated_at,omitempty"`
	RevokedAt              *time.Time        `json:"revoked_at,omitempty"`
	RevokedBy              string            `json:"revoked_by,omitempty"`

	// LibraryProjection is LibraryProjectionFull (empty means full) or
	// LibraryProjectionPrivateOutputs; see library_projection.go. It changes
	// which first-party Library tools the client receives, so a change
	// rotates Epoch like any other delivery change.
	LibraryProjection string `json:"libraryProjection,omitempty"`
	// runtimeAttestorKeySet is an update-only presence bit. It is intentionally
	// not persisted, so an empty public key can explicitly disable attestation.
	runtimeAttestorKeySet bool `json:"-"`
	// agentProfileBindingSet is the matching presence bit for a generic
	// update. Profile bindings change only through BindMCPClientProfile and
	// UnbindMCPClientProfile; an update that sets this bit is rejected so a
	// rename can never silently install or clear a binding.
	agentProfileBindingSet bool `json:"-"`
	// libraryProjectionSet is the update-only presence bit for
	// LibraryProjection, so a rename never resets the projection.
	libraryProjectionSet bool `json:"-"`
}

// MCPClientProfileBinding is the opaque Agent Access Profile reference bound
// to one client. ProfileID and PolicyDigest are shape-validated only: the
// Engine stores exactly what the control plane asserted so a later snapshot
// can be compared by digest, and it never resolves or applies the policy.
type MCPClientProfileBinding struct {
	ProfileID       string    `json:"profile_id"`
	ProfileRevision int64     `json:"profile_revision"`
	PolicyDigest    string    `json:"policy_digest"`
	BoundAt         time.Time `json:"bound_at"`
}

type MCPClientStatus string

// MCPClientKind decides who may complete a client's OAuth binding.
//
// An interactive client is bound by its human subject through browser
// consent to one dynamic (DCR) registration. A workload client belongs to a
// non-human subject whose runs a hosting control plane executes: it never
// takes browser consent, and it binds only the reserved identity
// workload:<client id>, for which the control plane's service principal
// brokers short-lived resource tokens. Either kind is served at the same
// /mcp/clients/{slug} surface under the same epoch, grant, and tool policy.
type MCPClientKind string

const (
	MCPClientKindInteractive MCPClientKind = "interactive"
	MCPClientKindWorkload    MCPClientKind = "workload"

	// workloadOAuthClientIDPrefix reserves an OAuth client-ID namespace that
	// dynamic registration never produces (signed DCR identities use only the
	// mcp_v1 base64url alphabet, which excludes ':'). The registry refuses to
	// bind it through the consent path, so a workload identity cannot be
	// claimed by, or attached to, an interactive client.
	workloadOAuthClientIDPrefix = "workload:"
)

const (
	MCPClientStatusActive  MCPClientStatus = "active"
	MCPClientStatusRevoked MCPClientStatus = "revoked"

	// These caps bound live Engine lookup/list work without turning a revoked
	// client history into a permanent workspace lifetime cap. A future archive
	// job can compact revoked records independently of live authorization.
	maxActiveMCPClients         = 256
	maxMCPClientNamespaceGrants = 64
	maxMCPClientNameRunes       = 120
	maxMCPClientSlugBytes       = 96
	// oauthas permits DCR client IDs up to 1024 bytes. Keep the registry
	// compatible with that upper bound; a shorter limit would make a valid
	// OAuth registration impossible to bind after consent.
	maxMCPClientOAuthClientIDBytes = 1024
)

// MCPClientPrecondition is the optimistic-concurrency identity for every
// mutable client record. IDs are never reused, so ID+revision is sufficient
// to prevent a stale browser operation from undoing a revocation or grant
// update.
type MCPClientPrecondition struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

// mcpClientLifecycleLookup distinguishes a missing registration from a failed
// durable read. Lifecycle reconciliation may revoke dependent identities on
// absence, so it must never fall back to the boolean-only registry lookup.
type mcpClientLifecycleLookup interface {
	LookupMCPClient(ctx context.Context, id string) (MCPClient, bool, error)
}

// MCPClientStore is a deliberately small registry facet. Gateway/Main uses
// ActiveMCPClient and ActiveMCPClientByOAuthClientID to resolve a scoped
// endpoint and its Platform subject without learning console authorization
// details. Console mutations remain CAS-protected below.
//
// This interface does not issue tokens or install an MCP route. It is the
// durable control-plane policy consumed by those delivery pieces.
type MCPClientStore interface {
	MCPClients(ctx context.Context) ([]MCPClient, error)
	ActiveMCPClients(ctx context.Context) ([]MCPClient, error)
	MCPClient(ctx context.Context, id string) (MCPClient, bool)
	MCPClientBySlug(ctx context.Context, slug string) (MCPClient, bool)
	// ActiveMCPClient resolves either the opaque registration ID or its stable
	// endpoint slug and fails closed for revoked records.
	ActiveMCPClient(ctx context.Context, endpointIdentifier string) (MCPClient, bool)
	// ActiveMCPClientByOAuthClientID resolves a DCR identity to its one
	// endpoint. A Client ID Metadata Document URL may be bound to several
	// (sharedOAuthClientID), and then this returns one of them; resolve by
	// slug when the endpoint matters.
	ActiveMCPClientByOAuthClientID(ctx context.Context, oauthClientID string) (MCPClient, bool)
	CreateMCPClient(ctx context.Context, client MCPClient) (MCPClient, error)
	UpdateMCPClient(ctx context.Context, update MCPClient, precondition MCPClientPrecondition) (MCPClient, error)
	SetMCPClientNamespaces(ctx context.Context, id string, namespaceIDs []string, precondition MCPClientPrecondition) (MCPClient, error)
	// BindMCPClientOAuthClient atomically associates a public OAuth client ID
	// with this subject-bound registration. Replacing a DCR identity requires
	// an explicit reset first; there is never an implicit rebind.
	BindMCPClientOAuthClient(ctx context.Context, id, oauthClientID string, precondition MCPClientPrecondition, actor PlatformActor) (MCPClient, error)
	// ReplaceMCPClientOAuthClient is that explicit replacement in one
	// revision-checked write: the endpoint's own member moves an existing
	// binding to a new DCR identity ("Replace sign-in" on consent). The epoch
	// rotates, so the previous app's tokens fail closed.
	ReplaceMCPClientOAuthClient(ctx context.Context, id, oauthClientID string, precondition MCPClientPrecondition, actor PlatformActor) (MCPClient, error)
	// ResetMCPClientOAuthClient clears a stale DCR identity but keeps the
	// stable endpoint slug and namespace grants. It always rotates Epoch so
	// previously issued path tokens fail closed before a later explicit bind.
	ResetMCPClientOAuthClient(ctx context.Context, id string, precondition MCPClientPrecondition) (MCPClient, error)
	RevokeMCPClient(ctx context.Context, id, revokedBy string, precondition MCPClientPrecondition) (MCPClient, error)
	// BindMCPClientProfile installs an opaque profile reference under the
	// client's revision fence. Binding the identical (profile, revision,
	// digest) tuple is a no-op that returns the current record; any other
	// change rotates Epoch and bumps Revision.
	BindMCPClientProfile(ctx context.Context, precondition MCPClientPrecondition, binding MCPClientProfileBinding) (MCPClient, error)
	// UnbindMCPClientProfile clears the profile reference. Clearing an
	// already-unbound client is a no-op that returns the current record.
	UnbindMCPClientProfile(ctx context.Context, precondition MCPClientPrecondition) (MCPClient, error)
	// BindMCPClientWorkloadIdentity binds the reserved OAuth identity
	// workload:<id> to an active workload client. It needs no caller revision:
	// the only value it can ever install is derived from the immutable ID, so
	// an identical existing binding is a no-op returning the current record,
	// and any other existing binding is ErrMCPClientWorkloadBinding. The first
	// bind bumps Revision (a durable change) but deliberately keeps Epoch: an
	// unbound client cannot hold a valid token, because every client-bound
	// token use requires a matching binding, so there is nothing to revoke.
	// An interactive client is ErrMCPClientKind; a revoked one is
	// ErrMCPClientRevoked.
	BindMCPClientWorkloadIdentity(ctx context.Context, id string) (MCPClient, error)
}

var (
	ErrMCPClientExists           = errors.New("MCP client already exists")
	ErrMCPClientNotFound         = errors.New("MCP client not found")
	ErrMCPClientRevision         = errors.New("MCP client revision conflict")
	ErrMCPClientRevoked          = errors.New("MCP client is revoked")
	ErrMCPClientOAuthBinding     = errors.New("OAuth client ID is already bound")
	ErrMCPClientLimit            = errors.New("active MCP client limit reached")
	ErrMCPClientNamespaceLimit   = errors.New("MCP client namespace grant limit reached")
	ErrMCPClientNamespaceSubject = errors.New("MCP client subject cannot access a personal connection in this namespace")
	ErrInvalidMCPClient          = errors.New("invalid MCP client")
	// ErrMCPClientProfileBindingConflict reports that a different profile is
	// already bound and the caller did not ask to replace it.
	ErrMCPClientProfileBindingConflict = errors.New("MCP client is bound to a different agent profile")
	// ErrMCPClientKind reports an operation the client's kind does not permit,
	// such as brokering a workload token for an interactive client.
	ErrMCPClientKind = errors.New("MCP client kind does not permit this operation")
	// ErrMCPClientWorkloadBinding reports a workload client whose OAuth
	// binding is something other than its reserved workload identity.
	ErrMCPClientWorkloadBinding = errors.New("MCP client is bound to a different OAuth identity")
)

func newMCPClientID() string { return "mcpcli_" + newEpoch() }

func copyMCPClient(client MCPClient) MCPClient {
	cp := client
	cp.ConnectionNamespaceIDs = append([]string(nil), client.ConnectionNamespaceIDs...)
	cp.ConnectionIDs = append([]string(nil), client.ConnectionIDs...)
	cp.ConnectionGrants = maps.Clone(client.ConnectionGrants)
	if client.RevokedAt != nil {
		revokedAt := *client.RevokedAt
		cp.RevokedAt = &revokedAt
	}
	if client.AgentProfileBinding != nil {
		binding := *client.AgentProfileBinding
		cp.AgentProfileBinding = &binding
	}
	return cp
}

// normalizeMCPClientProfileBinding validates the opaque reference's shape
// only. The profile ID shares the actor identifier alphabet so it can travel
// in a signed control path; the digest must be a canonical SHA-256 hex value.
func normalizeMCPClientProfileBinding(binding MCPClientProfileBinding) (MCPClientProfileBinding, error) {
	binding.ProfileID = strings.TrimSpace(binding.ProfileID)
	if !validActorIdentifier(binding.ProfileID) {
		return MCPClientProfileBinding{}, fmt.Errorf("%w: profile ID is invalid", ErrInvalidMCPClient)
	}
	if binding.ProfileRevision < 1 {
		return MCPClientProfileBinding{}, fmt.Errorf("%w: profile revision must be at least 1", ErrInvalidMCPClient)
	}
	if !libraryDigestPattern.MatchString(binding.PolicyDigest) {
		return MCPClientProfileBinding{}, fmt.Errorf("%w: policy digest is invalid", ErrInvalidMCPClient)
	}
	if binding.BoundAt.IsZero() {
		binding.BoundAt = time.Now().UTC()
	}
	binding.BoundAt = binding.BoundAt.UTC()
	return binding, nil
}

// sameMCPClientProfileReference ignores BoundAt: two bindings that name the
// same profile revision and digest are the same authorization fact, so
// re-binding them must not rotate the client epoch.
func sameMCPClientProfileReference(a, b *MCPClientProfileBinding) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.ProfileID == b.ProfileID && a.ProfileRevision == b.ProfileRevision && a.PolicyDigest == b.PolicyDigest
}

func sameMCPClientProfileBinding(a, b *MCPClientProfileBinding) bool {
	if !sameMCPClientProfileReference(a, b) {
		return false
	}
	return a == nil || a.BoundAt.Equal(b.BoundAt)
}

func copyMCPClients(in []*MCPClient) []*MCPClient {
	out := make([]*MCPClient, len(in))
	for i, client := range in {
		if client == nil {
			continue
		}
		copy := copyMCPClient(*client)
		out[i] = &copy
	}
	return out
}

func normalizeMCPClientNamespaceIDs(namespaceIDs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(namespaceIDs))
	for _, namespaceID := range namespaceIDs {
		namespaceID = strings.TrimSpace(namespaceID)
		if namespaceID == "" {
			continue
		}
		seen[namespaceID] = struct{}{}
	}
	if len(seen) > maxMCPClientNamespaceGrants {
		return nil, ErrMCPClientNamespaceLimit
	}
	out := make([]string, 0, len(seen))
	for namespaceID := range seen {
		out = append(out, namespaceID)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeMCPClientSlug(value string) string {
	return normalizeConnectionNamespaceSlug(value)
}

// sharedOAuthClientID reports whether one OAuth client ID may be bound to
// several endpoints at once. A DCR ID is minted per registration, so it names
// one install and binds one endpoint. A Client ID Metadata Document URL names
// an application (every install of it uses the same URL), so each member's
// endpoint binds it independently. Tokens stay bound to their resource path
// and its epoch, and every use re-checks that endpoint's own binding, so
// sharing the ID does not let one endpoint's grant reach another.
func sharedOAuthClientID(value string) bool {
	return oauthas.IsClientIDMetadataDocumentURL(value)
}

func validMCPClientOAuthClientID(value string) bool {
	if len(value) == 0 || len(value) > maxMCPClientOAuthClientIDBytes || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func normalizeMCPClientRuntimeAttestorPublicKey(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if strings.TrimSpace(value) != value {
		return "", fmt.Errorf("%w: runtime attestor public key is invalid", ErrInvalidMCPClient)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return "", fmt.Errorf("%w: runtime attestor public key is invalid", ErrInvalidMCPClient)
	}
	return value, nil
}

func mcpClientRuntimeAttestorPublicKey(value string) (ed25519.PublicKey, bool) {
	normalized, err := normalizeMCPClientRuntimeAttestorPublicKey(value)
	if err != nil || normalized == "" {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(normalized)
	if err != nil {
		return nil, false
	}
	return ed25519.PublicKey(decoded), true
}

func validateMCPClientName(value string) error {
	if value == "" || utf8.RuneCountInString(value) > maxMCPClientNameRunes {
		return fmt.Errorf("%w: name is required and must be at most %d characters", ErrInvalidMCPClient, maxMCPClientNameRunes)
	}
	return nil
}

func validateMCPClientNameForWrite(value string) error {
	if err := validateMCPClientName(value); err != nil {
		return err
	}
	if hasDisallowedSingleLineRunes(value) {
		return fmt.Errorf("%w: name must be one line without control or hidden formatting characters", ErrInvalidMCPClient)
	}
	return nil
}

func validateMCPClientSubject(value string) error {
	if !validActorIdentifier(value) || value == platformServiceActorID {
		return fmt.Errorf("%w: subject is invalid", ErrInvalidMCPClient)
	}
	return nil
}

func normalizeMCPClientStatus(status MCPClientStatus) (MCPClientStatus, error) {
	switch MCPClientStatus(strings.ToLower(strings.TrimSpace(string(status)))) {
	case "", MCPClientStatusActive:
		return MCPClientStatusActive, nil
	case MCPClientStatusRevoked:
		return MCPClientStatusRevoked, nil
	default:
		return "", fmt.Errorf("%w: status is invalid", ErrInvalidMCPClient)
	}
}

// normalizeMCPClientKind maps the legacy empty value to interactive and
// accepts exactly the two defined kinds. It is deliberately strict (no case
// folding or trimming): kind is an authorization fact, so a near-miss value
// is rejected rather than guessed.
func normalizeMCPClientKind(kind MCPClientKind) (MCPClientKind, error) {
	switch kind {
	case "", MCPClientKindInteractive:
		return MCPClientKindInteractive, nil
	case MCPClientKindWorkload:
		return MCPClientKindWorkload, nil
	default:
		return "", fmt.Errorf("%w: kind must be %q or %q", ErrInvalidMCPClient, MCPClientKindInteractive, MCPClientKindWorkload)
	}
}

// mcpClientKind reads a record's kind with the empty-means-interactive rule,
// so a record that has not passed a store normalizer is still classified.
func mcpClientKind(client MCPClient) MCPClientKind {
	if client.Kind == MCPClientKindWorkload {
		return MCPClientKindWorkload
	}
	return MCPClientKindInteractive
}

// workloadOAuthClientID is the one OAuth identity a workload client may bind.
func workloadOAuthClientID(clientID string) string {
	return workloadOAuthClientIDPrefix + clientID
}

func isWorkloadOAuthClientID(oauthClientID string) bool {
	return strings.HasPrefix(oauthClientID, workloadOAuthClientIDPrefix)
}

// mcpClientOAuthBindingConsistent is the kind/binding invariant every store
// write upholds: a workload client is unbound or bound to its own reserved
// identity, and an interactive client never holds a reserved identity. The
// runtime token check repeats it so a corrupt or hand-edited record fails
// closed instead of authorizing through the wrong flow.
func mcpClientOAuthBindingConsistent(client MCPClient) bool {
	if client.OAuthClientID == "" {
		return true
	}
	if mcpClientKind(client) == MCPClientKindWorkload {
		return client.OAuthClientID == workloadOAuthClientID(client.ID)
	}
	return !isWorkloadOAuthClientID(client.OAuthClientID)
}

func mcpClientPreconditionMatches(client MCPClient, precondition MCPClientPrecondition) bool {
	return precondition.ID != "" && precondition.ID == client.ID && precondition.Revision >= 1 && precondition.Revision == client.Revision
}

// mcpClientDeliversAccount reports whether a client registration is eligible
// to receive an account in its scoped MCP endpoint. It intentionally models
// the durable delivery boundary rather than the live tool cache: a change in
// this result can add or remove every cached tool for the account, and must
// therefore invalidate tokens minted for the previous endpoint generation.
//
// Keep this predicate aligned with Gateway.buildMCPClient and
// Gateway.mcpClientMayUseAccount. Having it at the store layer lets an account
// move atomically rotate the affected client epochs before another Engine
// replica can project the new namespace assignment.
func mcpClientDeliversAccount(client MCPClient, account Account) bool {
	if client.Status != MCPClientStatusActive {
		return false
	}
	if accountDeliveredOnlyByExactGrant(account) {
		// A caller-delegated account acts for whoever started a job: only a
		// workload client's exact grant of this incarnation delivers it, never
		// a folder grant.
		return mcpClientKind(client) == MCPClientKindWorkload && account.IncarnationID != "" && client.ConnectionGrants[account.Name] == account.IncarnationID
	}
	if !toSet(client.ConnectionNamespaceIDs)[account.ConnectionNamespaceID] && (account.IncarnationID == "" || client.ConnectionGrants[account.Name] != account.IncarnationID) {
		return false
	}
	return !account.IsPersonal() || (client.InteractiveClientID == "" && client.Subject == account.OwnerSubject)
}

func mcpClientDeliveryChangesForAccountMove(client MCPClient, before, after Account) bool {
	return mcpClientDeliversAccount(client, before) != mcpClientDeliversAccount(client, after)
}

// accountOwnershipChanged reports whether a whole-account write changed the
// durable boundary that decides which scoped MCP clients receive the account.
// Group is intentionally absent: it is a display alias, while the namespace
// ID, scope, and personal owner are the authorization facts. Keeping this
// predicate shared by explicit moves and compatibility writes ensures a
// legacy group-only Upsert cannot sidestep scoped-client epoch rotation.
func accountOwnershipChanged(before, after Account) bool {
	return before.ConnectionNamespaceID != after.ConnectionNamespaceID ||
		before.ConnectionScope != after.ConnectionScope ||
		before.OwnerSubject != after.OwnerSubject ||
		// Exact-only delivery (caller-delegated accounts) is part of the same
		// boundary: flipping it adds or removes the account for folder clients.
		accountDeliveredOnlyByExactGrant(before) != accountDeliveredOnlyByExactGrant(after)
}

// MCPClientAllowsActor is the narrow runtime predicate for the future
// subject-bound client endpoint. A registration is never a workspace-wide
// bearer capability: a signed Platform actor must be the same subject and be
// a connection-capable member. Shared/root delivery remains a separate
// owner/admin-only decision in Gateway/OAuth wiring.
//
// It is the gate for the human consent and DCR-bind paths, so it never
// admits a workload client: that client's identity is brokered only by the
// control plane's service principal, even when a member's user ID happens to
// equal the workload subject (for example the self-hosted local admin).
func MCPClientAllowsActor(client MCPClient, actor PlatformActor) bool {
	if client.Status != MCPClientStatusActive || actor.UserID == "" || actor.UserID != client.Subject {
		return false
	}
	if mcpClientKind(client) == MCPClientKindWorkload {
		return false
	}
	switch actor.Role {
	case "owner", "admin", "operator":
		return true
	default:
		return false
	}
}

func prepareMCPClientForCreate(client *MCPClient) error {
	now := time.Now().UTC()
	client.ID = strings.TrimSpace(client.ID)
	if client.ID == "" {
		client.ID = newMCPClientID()
	}
	client.Name = strings.TrimSpace(client.Name)
	if err := validateMCPClientNameForWrite(client.Name); err != nil {
		return err
	}
	client.Slug = normalizeMCPClientSlug(client.Slug)
	if client.Slug == "" {
		client.Slug = normalizeMCPClientSlug(client.Name)
	}
	if client.Slug == "" {
		client.Slug = "client"
	}
	if len(client.Slug) > maxMCPClientSlugBytes {
		return fmt.Errorf("%w: slug is too long", ErrInvalidMCPClient)
	}
	client.Subject = strings.TrimSpace(client.Subject)
	if err := validateMCPClientSubject(client.Subject); err != nil {
		return err
	}
	kind, err := normalizeMCPClientKind(client.Kind)
	if err != nil {
		return err
	}
	client.Kind = kind
	if err := validateLinkedMCPClient(*client, true); err != nil {
		return err
	}
	var keyErr error
	client.RuntimeAttestorPublicKey, keyErr = normalizeMCPClientRuntimeAttestorPublicKey(client.RuntimeAttestorPublicKey)
	if keyErr != nil {
		return keyErr
	}
	client.CreatedBy = strings.TrimSpace(client.CreatedBy)
	if client.CreatedBy != "" && !validActorIdentifier(client.CreatedBy) {
		return fmt.Errorf("%w: creator is invalid", ErrInvalidMCPClient)
	}
	client.OAuthClientID = strings.TrimSpace(client.OAuthClientID)
	if client.OAuthClientID != "" {
		// A caller cannot smuggle a DCR identity into registration. The first
		// OAuth bind must pass through BindMCPClientOAuthClient with the signed
		// subject actor, after the registry record exists.
		return fmt.Errorf("%w: OAuth client ID must be bound explicitly", ErrInvalidMCPClient)
	}
	if client.AgentProfileBinding != nil || client.agentProfileBindingSet {
		// Likewise, a profile reference is installed only through the explicit
		// revision-fenced bind operation once the record exists.
		return fmt.Errorf("%w: agent profile binding must be bound explicitly", ErrInvalidMCPClient)
	}
	status, err := normalizeMCPClientStatus(client.Status)
	if err != nil || status != MCPClientStatusActive {
		return fmt.Errorf("%w: new clients must be active", ErrInvalidMCPClient)
	}
	client.Status = MCPClientStatusActive
	if client.LibraryProjection, err = normalizeLibraryProjection(client.LibraryProjection); err != nil {
		return err
	}
	client.libraryProjectionSet = false
	var namespaceErr error
	client.ConnectionNamespaceIDs, namespaceErr = normalizeMCPClientNamespaceIDs(client.ConnectionNamespaceIDs)
	if namespaceErr != nil {
		return namespaceErr
	}
	client.ConnectionIDs, namespaceErr = normalizeMCPClientConnectionIDs(client.ConnectionIDs)
	if namespaceErr != nil {
		return namespaceErr
	}
	client.ConnectionGrants = nil
	// Callers never choose a credential generation or CAS version.
	client.Epoch = newEpoch()
	client.Revision = 1
	client.RevokedAt = nil
	client.RevokedBy = ""
	if client.CreatedAt.IsZero() {
		client.CreatedAt = now
	}
	client.UpdatedAt = client.CreatedAt
	return nil
}

func prepareLoadedMCPClient(client *MCPClient, existingIDs, existingSlugs, existingOAuth map[string]struct{}, namespaceSafeForSubject func(string, string) bool) (changed bool, err error) {
	if client == nil {
		return false, fmt.Errorf("%w: empty stored record", ErrInvalidMCPClient)
	}
	before := copyMCPClient(*client)
	client.ID = strings.TrimSpace(client.ID)
	if client.ID == "" {
		client.ID = newMCPClientID()
	}
	if _, used := existingIDs[client.ID]; used {
		return false, fmt.Errorf("%w: duplicate stored ID", ErrMCPClientExists)
	}
	client.Name = strings.TrimSpace(client.Name)
	if err := validateMCPClientName(client.Name); err != nil {
		return false, err
	}
	client.Slug = normalizeMCPClientSlug(client.Slug)
	if client.Slug == "" {
		client.Slug = normalizeMCPClientSlug(client.Name)
	}
	if client.Slug == "" {
		client.Slug = "client"
	}
	if len(client.Slug) > maxMCPClientSlugBytes {
		return false, fmt.Errorf("%w: stored slug is too long", ErrInvalidMCPClient)
	}
	baseSlug := client.Slug
	for n := 2; ; n++ {
		if _, used := existingSlugs[client.Slug]; !used {
			break
		}
		client.Slug = fmt.Sprintf("%s-%d", baseSlug, n)
		if len(client.Slug) > maxMCPClientSlugBytes {
			return false, fmt.Errorf("%w: duplicate stored slug cannot be repaired", ErrInvalidMCPClient)
		}
	}
	client.Subject = strings.TrimSpace(client.Subject)
	if err := validateMCPClientSubject(client.Subject); err != nil {
		return false, err
	}
	// Records written before kinds existed carry no value and are interactive.
	// An unknown value fails the load closed, exactly like an unknown status:
	// guessing either kind could open or close a consent path it should not.
	client.Kind, err = normalizeMCPClientKind(client.Kind)
	if err != nil {
		return false, fmt.Errorf("%w: stored kind is invalid", ErrInvalidMCPClient)
	}
	if err := validateLinkedMCPClient(*client, false); err != nil {
		return false, err
	}
	client.RuntimeAttestorPublicKey, err = normalizeMCPClientRuntimeAttestorPublicKey(client.RuntimeAttestorPublicKey)
	if err != nil {
		return false, err
	}
	client.CreatedBy = strings.TrimSpace(client.CreatedBy)
	if client.CreatedBy != "" && !validActorIdentifier(client.CreatedBy) {
		return false, fmt.Errorf("%w: stored creator is invalid", ErrInvalidMCPClient)
	}
	status, err := normalizeMCPClientStatus(client.Status)
	if err != nil {
		return false, err
	}
	client.Status = status
	// An unreadable stored projection fails closed to the narrower surface
	// rather than blocking the whole store load.
	if client.LibraryProjection, err = normalizeLibraryProjection(client.LibraryProjection); err != nil {
		client.LibraryProjection = LibraryProjectionPrivateOutputs
	}
	client.OAuthClientID = strings.TrimSpace(client.OAuthClientID)
	if client.OAuthClientID != "" {
		if !validMCPClientOAuthClientID(client.OAuthClientID) {
			return false, fmt.Errorf("%w: stored OAuth client ID is invalid", ErrInvalidMCPClient)
		}
		if _, used := existingOAuth[client.OAuthClientID]; used && !sharedOAuthClientID(client.OAuthClientID) {
			return false, fmt.Errorf("%w: duplicate stored OAuth client ID", ErrMCPClientOAuthBinding)
		}
	}
	client.ConnectionNamespaceIDs, err = normalizeMCPClientNamespaceIDs(client.ConnectionNamespaceIDs)
	if err != nil {
		return false, err
	}
	client.ConnectionIDs = mcpClientConnectionIDs(client.ConnectionGrants)
	if client.AgentProfileBinding != nil {
		binding, err := normalizeMCPClientProfileBinding(*client.AgentProfileBinding)
		if err != nil {
			return false, fmt.Errorf("%w: stored agent profile binding is invalid", ErrInvalidMCPClient)
		}
		client.AgentProfileBinding = &binding
	}
	unsafeNamespaceGrant := false
	for _, namespaceID := range client.ConnectionNamespaceIDs {
		if !namespaceSafeForSubject(namespaceID, client.Subject) {
			unsafeNamespaceGrant = true
			break
		}
	}
	if unsafeNamespaceGrant {
		// A stale handcrafted/preview record must never become an active
		// subject grant. In particular, a folder can now contain a personal
		// connection whose owner differs from this client subject. Revoke the
		// record rather than serving it or blocking the whole Engine startup.
		client.ConnectionNamespaceIDs = nil
		client.Status = MCPClientStatusRevoked
		client.Epoch = newEpoch()
	}
	if client.Epoch == "" {
		client.Epoch = newEpoch()
	}
	if client.Revision < 1 {
		client.Revision = 1
	}
	now := time.Now().UTC()
	if client.CreatedAt.IsZero() {
		client.CreatedAt = now
	}
	if client.UpdatedAt.IsZero() {
		client.UpdatedAt = client.CreatedAt
	}
	if client.Status == MCPClientStatusRevoked && client.RevokedAt == nil {
		revokedAt := now
		client.RevokedAt = &revokedAt
	}
	if client.Status == MCPClientStatusActive {
		client.RevokedAt = nil
		client.RevokedBy = ""
	}
	existingIDs[client.ID] = struct{}{}
	existingSlugs[client.Slug] = struct{}{}
	if client.OAuthClientID != "" {
		existingOAuth[client.OAuthClientID] = struct{}{}
	}
	return !sameMCPClient(before, *client), nil
}

func sameMCPClient(a, b MCPClient) bool {
	if a.ID != b.ID || a.Slug != b.Slug || a.Name != b.Name || a.Subject != b.Subject || a.Kind != b.Kind || a.InteractiveClientID != b.InteractiveClientID ||
		a.OAuthClientID != b.OAuthClientID || a.RuntimeAttestorPublicKey != b.RuntimeAttestorPublicKey || a.Status != b.Status || a.Epoch != b.Epoch ||
		a.Revision != b.Revision || a.CreatedBy != b.CreatedBy || !a.CreatedAt.Equal(b.CreatedAt) ||
		!a.UpdatedAt.Equal(b.UpdatedAt) || a.RevokedBy != b.RevokedBy || !sameStrings(a.ConnectionNamespaceIDs, b.ConnectionNamespaceIDs) ||
		!sameMCPClientProfileBinding(a.AgentProfileBinding, b.AgentProfileBinding) ||
		!sameStrings(a.ConnectionIDs, b.ConnectionIDs) || !maps.Equal(a.ConnectionGrants, b.ConnectionGrants) ||
		a.LibraryProjection != b.LibraryProjection {
		return false
	}
	if a.RevokedAt == nil || b.RevokedAt == nil {
		return a.RevokedAt == nil && b.RevokedAt == nil
	}
	return a.RevokedAt.Equal(*b.RevokedAt)
}

func (s *FileStore) backfillMCPClientsLocked() (bool, error) {
	if len(s.mcpClients) == 0 {
		return false, nil
	}
	ids := make(map[string]struct{}, len(s.mcpClients))
	slugs := make(map[string]struct{}, len(s.mcpClients))
	oauth := make(map[string]struct{}, len(s.mcpClients))
	changed := false
	for _, client := range s.mcpClients {
		updated, err := prepareLoadedMCPClient(client, ids, slugs, oauth, func(id, subject string) bool {
			if _, ok := s.connectionNamespaceByIDLocked(id); !ok {
				return false
			}
			for _, account := range s.accounts {
				if account != nil && account.ConnectionNamespaceID == id && account.IsPersonal() && (account.OwnerSubject != subject || client.InteractiveClientID != "") {
					return false
				}
			}
			return true
		})
		if err != nil {
			return false, err
		}
		changed = changed || updated
	}
	return changed, nil
}

func (s *FileStore) mcpClientByIDLocked(id string) (*MCPClient, bool) {
	for _, client := range s.mcpClients {
		if client != nil && client.ID == id {
			return client, true
		}
	}
	return nil, false
}

func (s *FileStore) mcpClientBySlugLocked(slug string) (*MCPClient, bool) {
	for _, client := range s.mcpClients {
		if client != nil && client.Slug == slug {
			return client, true
		}
	}
	return nil, false
}

func (s *FileStore) mcpClientByOAuthIDLocked(oauthClientID string) (*MCPClient, bool) {
	for _, client := range s.mcpClients {
		if client != nil && client.OAuthClientID == oauthClientID {
			return client, true
		}
	}
	return nil, false
}

func (s *FileStore) activeMCPClientCountLocked() int {
	count := 0
	for _, client := range s.mcpClients {
		if client != nil && client.Status == MCPClientStatusActive {
			count++
		}
	}
	return count
}

func (s *FileStore) validateMCPClientNamespacesLocked(client MCPClient) error {
	for _, namespaceID := range client.ConnectionNamespaceIDs {
		if _, ok := s.connectionNamespaceByIDLocked(namespaceID); !ok {
			return fmt.Errorf("%w: %s", ErrConnectionNamespaceNotFound, namespaceID)
		}
		for _, account := range s.accounts {
			if account == nil || account.ConnectionNamespaceID != namespaceID || !account.IsPersonal() {
				continue
			}
			if account.OwnerSubject != client.Subject || client.InteractiveClientID != "" {
				return ErrMCPClientNamespaceSubject
			}
		}
	}
	return nil
}

func (s *FileStore) validatePersonalAccountMCPClientGrantsLocked(account Account) error {
	if !account.IsPersonal() {
		return nil
	}
	for _, client := range s.mcpClients {
		if client == nil || client.Status != MCPClientStatusActive || (client.Subject == account.OwnerSubject && client.InteractiveClientID == "") {
			continue
		}
		if account.IncarnationID != "" && client.ConnectionGrants[account.Name] == account.IncarnationID {
			return ErrMCPClientNamespaceSubject
		}
		for _, namespaceID := range client.ConnectionNamespaceIDs {
			if namespaceID == account.ConnectionNamespaceID {
				return ErrMCPClientNamespaceSubject
			}
		}
	}
	return nil
}

// rotateMCPClientEpochsForAccountMoveLocked invalidates only active scoped
// clients whose account-delivery boundary changes. Account.Name and endpoint
// slugs are deliberately left alone: callers keep their stable tool prefixes
// and URLs, while existing OAuth grants must refresh before observing the
// moved credential through a newly different scope.
func (s *FileStore) rotateMCPClientEpochsForAccountMoveLocked(before, after Account) {
	now := time.Now().UTC()
	for _, client := range s.mcpClients {
		if client == nil || !mcpClientDeliveryChangesForAccountMove(*client, before, after) {
			continue
		}
		client.Epoch = newEpoch()
		client.Revision++
		client.UpdatedAt = now
	}
}

// ---- FileStore: MCPClientStore ----

func (s *FileStore) MCPClients(_ context.Context) ([]MCPClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]MCPClient, 0, len(s.mcpClients))
	for _, client := range s.mcpClients {
		if client != nil {
			out = append(out, copyMCPClient(*client))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Slug == out[j].Slug {
			return out[i].ID < out[j].ID
		}
		return out[i].Slug < out[j].Slug
	})
	return out, nil
}

func (s *FileStore) ActiveMCPClients(ctx context.Context) ([]MCPClient, error) {
	clients, err := s.MCPClients(ctx)
	if err != nil {
		return nil, err
	}
	out := clients[:0]
	for _, client := range clients {
		if client.Status == MCPClientStatusActive && linkedMCPClientSourceActive(ctx, s, client) {
			out = append(out, client)
		}
	}
	return out, nil
}

func (s *FileStore) MCPClient(_ context.Context, id string) (MCPClient, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByIDLocked(strings.TrimSpace(id))
	if !ok {
		return MCPClient{}, false
	}
	return copyMCPClient(*client), true
}

func (s *FileStore) LookupMCPClient(ctx context.Context, id string) (MCPClient, bool, error) {
	if err := ctx.Err(); err != nil {
		return MCPClient{}, false, err
	}
	client, found := s.MCPClient(ctx, id)
	return client, found, nil
}

func (s *FileStore) MCPClientBySlug(_ context.Context, slug string) (MCPClient, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientBySlugLocked(normalizeMCPClientSlug(slug))
	if !ok {
		return MCPClient{}, false
	}
	return copyMCPClient(*client), true
}

func (s *FileStore) ActiveMCPClient(ctx context.Context, endpointIdentifier string) (MCPClient, bool) {
	if client, ok := s.MCPClient(ctx, endpointIdentifier); ok && client.Status == MCPClientStatusActive && linkedMCPClientSourceActive(ctx, s, client) {
		return client, true
	}
	client, ok := s.MCPClientBySlug(ctx, endpointIdentifier)
	if !ok || client.Status != MCPClientStatusActive || !linkedMCPClientSourceActive(ctx, s, client) {
		return MCPClient{}, false
	}
	return client, true
}

func (s *FileStore) LookupActiveMCPClient(ctx context.Context, slug string) (MCPClient, bool, error) {
	client, ok := s.MCPClientBySlug(ctx, slug)
	if !ok || client.Status != MCPClientStatusActive || !linkedMCPClientSourceActive(ctx, s, client) {
		return MCPClient{}, false, nil
	}
	return client, true, nil
}

func (s *FileStore) ActiveMCPClientByOAuthClientID(_ context.Context, oauthClientID string) (MCPClient, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByOAuthIDLocked(strings.TrimSpace(oauthClientID))
	if !ok || client.Status != MCPClientStatusActive {
		return MCPClient{}, false
	}
	if client.InteractiveClientID != "" {
		source, found := s.mcpClientByIDLocked(client.InteractiveClientID)
		if !found || source.Status != MCPClientStatusActive || mcpClientKind(*source) != MCPClientKindInteractive {
			return MCPClient{}, false
		}
	}
	return copyMCPClient(*client), true
}

func (s *FileStore) CreateMCPClient(_ context.Context, client MCPClient) (MCPClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := prepareMCPClientForCreate(&client); err != nil {
		return MCPClient{}, err
	}
	if _, exists := s.mcpClientByIDLocked(client.ID); exists {
		return MCPClient{}, ErrMCPClientExists
	}
	if _, exists := s.mcpClientBySlugLocked(client.Slug); exists {
		base := client.Slug
		for n := 2; ; n++ {
			candidate := fmt.Sprintf("%s-%d", base, n)
			if len(candidate) > maxMCPClientSlugBytes {
				return MCPClient{}, ErrMCPClientExists
			}
			if _, exists := s.mcpClientBySlugLocked(candidate); !exists {
				client.Slug = candidate
				break
			}
		}
	}
	if client.OAuthClientID != "" {
		if _, exists := s.mcpClientByOAuthIDLocked(client.OAuthClientID); exists {
			return MCPClient{}, ErrMCPClientOAuthBinding
		}
	}
	if err := s.validateLinkedMCPClientCreateLocked(client); err != nil {
		return MCPClient{}, err
	}
	if s.activeMCPClientCountLocked() >= maxActiveMCPClients {
		return MCPClient{}, ErrMCPClientLimit
	}
	if err := s.validateMCPClientNamespacesLocked(client); err != nil {
		return MCPClient{}, err
	}
	if err := s.captureMCPClientConnectionsLocked(&client); err != nil {
		return MCPClient{}, err
	}
	beforeSkills := cloneBuiltInLibrarySkills(s.librarySkills)
	beforeVersions := cloneBuiltInLibrarySkillVersions(s.librarySkillVersions)
	beforeBindings := copyLibrarySkillBindings(s.librarySkillBindings)
	beforeGenerations := copyLibrarySkillBindingGenerations(s.librarySkillBindingGenerations)
	copy := copyMCPClient(client)
	s.mcpClients = append(s.mcpClients, &copy)
	if _, err := s.reconcileInstalledBuiltInLibraryForNewClientLocked(); err != nil {
		s.mcpClients = s.mcpClients[:len(s.mcpClients)-1]
		s.librarySkills = beforeSkills
		s.librarySkillVersions = beforeVersions
		s.librarySkillBindings = beforeBindings
		s.librarySkillBindingGenerations = beforeGenerations
		return MCPClient{}, err
	}
	if err := s.saveLocked(); err != nil {
		s.mcpClients = s.mcpClients[:len(s.mcpClients)-1]
		s.librarySkills = beforeSkills
		s.librarySkillVersions = beforeVersions
		s.librarySkillBindings = beforeBindings
		s.librarySkillBindingGenerations = beforeGenerations
		return MCPClient{}, err
	}
	return copyMCPClient(copy), nil
}

func (s *FileStore) UpdateMCPClient(_ context.Context, update MCPClient, precondition MCPClientPrecondition) (MCPClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByIDLocked(strings.TrimSpace(update.ID))
	if !ok {
		return MCPClient{}, ErrMCPClientNotFound
	}
	if !mcpClientPreconditionMatches(*client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	name := strings.TrimSpace(update.Name)
	if name != client.Name {
		if err := validateMCPClientNameForWrite(name); err != nil {
			return MCPClient{}, err
		}
	} else if err := validateMCPClientName(name); err != nil {
		return MCPClient{}, err
	}
	if update.Subject != "" && strings.TrimSpace(update.Subject) != client.Subject {
		return MCPClient{}, fmt.Errorf("%w: subject is immutable", ErrInvalidMCPClient)
	}
	if update.Slug != "" && normalizeMCPClientSlug(update.Slug) != client.Slug {
		return MCPClient{}, fmt.Errorf("%w: endpoint slug is immutable", ErrInvalidMCPClient)
	}
	if update.Kind != "" && update.Kind != mcpClientKind(*client) {
		return MCPClient{}, fmt.Errorf("%w: kind is immutable", ErrInvalidMCPClient)
	}
	if update.InteractiveClientID != "" && update.InteractiveClientID != client.InteractiveClientID {
		return MCPClient{}, fmt.Errorf("%w: interactive link is immutable", ErrInvalidMCPClient)
	}
	if update.agentProfileBindingSet || update.AgentProfileBinding != nil {
		return MCPClient{}, fmt.Errorf("%w: agent profile binding changes require the profile-binding operation", ErrInvalidMCPClient)
	}
	key := client.RuntimeAttestorPublicKey
	if update.runtimeAttestorKeySet {
		var keyErr error
		key, keyErr = normalizeMCPClientRuntimeAttestorPublicKey(update.RuntimeAttestorPublicKey)
		if keyErr != nil {
			return MCPClient{}, keyErr
		}
	}
	projection, projectionErr := updatedMCPClientLibraryProjection(*client, update)
	if projectionErr != nil {
		return MCPClient{}, projectionErr
	}
	if name == client.Name && key == client.RuntimeAttestorPublicKey && projection == client.LibraryProjection {
		return copyMCPClient(*client), nil
	}
	before := copyMCPClient(*client)
	client.Name = name
	if key != client.RuntimeAttestorPublicKey {
		client.RuntimeAttestorPublicKey = key
		// A key rotation is an authorization boundary: pending signed receipts
		// for the old key must fail even before their expiry.
		client.Epoch = newEpoch()
	}
	if projection != client.LibraryProjection {
		client.LibraryProjection = projection
		// The projection changes the delivered tool set, so tokens and cached
		// handlers of the previous generation must fail closed.
		client.Epoch = newEpoch()
	}
	client.Revision++
	client.UpdatedAt = time.Now().UTC()
	if err := s.saveLocked(); err != nil {
		*client = before
		return MCPClient{}, err
	}
	return copyMCPClient(*client), nil
}

func (s *FileStore) SetMCPClientNamespaces(ctx context.Context, id string, namespaceIDs []string, precondition MCPClientPrecondition) (MCPClient, error) {
	return s.setMCPClientAccess(ctx, id, namespaceIDs, nil, precondition)
}

func (s *FileStore) SetMCPClientAccess(ctx context.Context, id string, namespaceIDs, connectionIDs []string, precondition MCPClientPrecondition) (MCPClient, error) {
	return s.setMCPClientAccess(ctx, id, namespaceIDs, &connectionIDs, precondition)
}

func (s *FileStore) setMCPClientAccess(_ context.Context, id string, namespaceIDs []string, connectionIDs *[]string, precondition MCPClientPrecondition) (MCPClient, error) {
	namespaceIDs, err := normalizeMCPClientNamespaceIDs(namespaceIDs)
	if err != nil {
		return MCPClient{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByIDLocked(strings.TrimSpace(id))
	if !ok {
		return MCPClient{}, ErrMCPClientNotFound
	}
	if !mcpClientPreconditionMatches(*client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	proposed := copyMCPClient(*client)
	proposed.ConnectionNamespaceIDs = namespaceIDs
	if err := s.validateMCPClientNamespacesLocked(proposed); err != nil {
		return MCPClient{}, err
	}
	if connectionIDs != nil {
		proposed.ConnectionIDs, err = normalizeMCPClientConnectionIDs(*connectionIDs)
		if err != nil {
			return MCPClient{}, err
		}
		if err := s.captureMCPClientConnectionsLocked(&proposed); err != nil {
			return MCPClient{}, err
		}
	}
	if sameStrings(client.ConnectionNamespaceIDs, namespaceIDs) && maps.Equal(client.ConnectionGrants, proposed.ConnectionGrants) {
		return copyMCPClient(*client), nil
	}
	before := copyMCPClient(*client)
	client.ConnectionNamespaceIDs = namespaceIDs
	client.ConnectionIDs = proposed.ConnectionIDs
	client.ConnectionGrants = proposed.ConnectionGrants
	client.Epoch = newEpoch()
	client.Revision++
	client.UpdatedAt = time.Now().UTC()
	if err := s.saveLocked(); err != nil {
		*client = before
		return MCPClient{}, err
	}
	return copyMCPClient(*client), nil
}

func (s *FileStore) BindMCPClientOAuthClient(_ context.Context, id, oauthClientID string, precondition MCPClientPrecondition, actor PlatformActor) (MCPClient, error) {
	return s.bindMCPClientOAuthClient(id, oauthClientID, precondition, actor, false)
}

func (s *FileStore) ReplaceMCPClientOAuthClient(_ context.Context, id, oauthClientID string, precondition MCPClientPrecondition, actor PlatformActor) (MCPClient, error) {
	return s.bindMCPClientOAuthClient(id, oauthClientID, precondition, actor, true)
}

func (s *FileStore) bindMCPClientOAuthClient(id, oauthClientID string, precondition MCPClientPrecondition, actor PlatformActor, replace bool) (MCPClient, error) {
	oauthClientID = strings.TrimSpace(oauthClientID)
	if !validMCPClientOAuthClientID(oauthClientID) {
		return MCPClient{}, fmt.Errorf("%w: OAuth client ID is invalid", ErrInvalidMCPClient)
	}
	if isWorkloadOAuthClientID(oauthClientID) {
		// The consent path binds DCR identities only; the reserved namespace is
		// installed exclusively by BindMCPClientWorkloadIdentity.
		return MCPClient{}, fmt.Errorf("%w: OAuth client ID is reserved", ErrInvalidMCPClient)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByIDLocked(strings.TrimSpace(id))
	if !ok {
		return MCPClient{}, ErrMCPClientNotFound
	}
	if !mcpClientPreconditionMatches(*client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	if !MCPClientAllowsActor(*client, actor) {
		return MCPClient{}, fmt.Errorf("%w: actor cannot bind this client", ErrInvalidMCPClient)
	}
	if client.OAuthClientID == oauthClientID {
		return copyMCPClient(*client), nil
	}
	if client.OAuthClientID != "" && !replace {
		return MCPClient{}, ErrMCPClientOAuthBinding
	}
	if existing, exists := s.mcpClientByOAuthIDLocked(oauthClientID); exists && existing.ID != client.ID &&
		!sharedOAuthClientID(oauthClientID) {
		return MCPClient{}, ErrMCPClientOAuthBinding
	}
	before := copyMCPClient(*client)
	client.OAuthClientID = oauthClientID
	client.Epoch = newEpoch()
	client.Revision++
	client.UpdatedAt = time.Now().UTC()
	if err := s.saveLocked(); err != nil {
		*client = before
		return MCPClient{}, err
	}
	return copyMCPClient(*client), nil
}

func (s *FileStore) ResetMCPClientOAuthClient(_ context.Context, id string, precondition MCPClientPrecondition) (MCPClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByIDLocked(strings.TrimSpace(id))
	if !ok {
		return MCPClient{}, ErrMCPClientNotFound
	}
	if !mcpClientPreconditionMatches(*client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	before := copyMCPClient(*client)
	now := time.Now().UTC()
	client.OAuthClientID = ""
	client.Epoch = newEpoch()
	client.Revision++
	client.UpdatedAt = now
	resetIDs := map[string]bool{client.ID: true}
	beforeCollabs := make(map[string]*libraryCollaborationState)
	for artID, collab := range s.libraryCollaborations {
		if collab == nil {
			continue
		}
		orig := cloneCollaborationState(collab)
		if revokeClientCollaborationGrants(collab, resetIDs, "engine", now) {
			beforeCollabs[artID] = &orig
		}
	}
	if err := s.saveLocked(); err != nil {
		*client = before
		for artID, orig := range beforeCollabs {
			s.libraryCollaborations[artID] = orig
		}
		return MCPClient{}, err
	}
	return copyMCPClient(*client), nil
}

func (s *FileStore) BindMCPClientWorkloadIdentity(_ context.Context, id string) (MCPClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByIDLocked(strings.TrimSpace(id))
	if !ok {
		return MCPClient{}, ErrMCPClientNotFound
	}
	// Kind is checked before status so an interactive record, revoked or not,
	// is reported identically to a caller brokering workload identities.
	if mcpClientKind(*client) != MCPClientKindWorkload {
		return MCPClient{}, ErrMCPClientKind
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	identity := workloadOAuthClientID(client.ID)
	if client.OAuthClientID == identity {
		return copyMCPClient(*client), nil
	}
	if client.OAuthClientID != "" {
		return MCPClient{}, ErrMCPClientWorkloadBinding
	}
	if !validMCPClientOAuthClientID(identity) {
		return MCPClient{}, fmt.Errorf("%w: workload identity is invalid", ErrInvalidMCPClient)
	}
	if existing, exists := s.mcpClientByOAuthIDLocked(identity); exists && existing.ID != client.ID {
		return MCPClient{}, ErrMCPClientWorkloadBinding
	}
	before := copyMCPClient(*client)
	client.OAuthClientID = identity
	// Revision, not Epoch: see MCPClientStore.BindMCPClientWorkloadIdentity.
	client.Revision++
	client.UpdatedAt = time.Now().UTC()
	if err := s.saveLocked(); err != nil {
		*client = before
		return MCPClient{}, err
	}
	return copyMCPClient(*client), nil
}

func (s *FileStore) RevokeMCPClient(_ context.Context, id, revokedBy string, precondition MCPClientPrecondition) (MCPClient, error) {
	revokedBy = strings.TrimSpace(revokedBy)
	if revokedBy != "" && !validActorIdentifier(revokedBy) {
		return MCPClient{}, fmt.Errorf("%w: revoker is invalid", ErrInvalidMCPClient)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByIDLocked(strings.TrimSpace(id))
	if !ok {
		return MCPClient{}, ErrMCPClientNotFound
	}
	if !mcpClientPreconditionMatches(*client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return copyMCPClient(*client), nil
	}
	before := make(map[*MCPClient]MCPClient)
	for _, linked := range s.mcpClients {
		if linked != nil && (linked.ID == client.ID || linked.InteractiveClientID == client.ID) && linked.Status == MCPClientStatusActive {
			before[linked] = copyMCPClient(*linked)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	revokedIDs := make(map[string]bool, len(before))
	for linked := range before {
		revokedIDs[linked.ID] = true
		linked.Status = MCPClientStatusRevoked
		linked.Epoch = newEpoch()
		linked.Revision++
		linked.UpdatedAt = now
		linked.RevokedAt = &now
		linked.RevokedBy = revokedBy
	}
	grantRevoker := revokedBy
	if grantRevoker == "" {
		grantRevoker = "engine"
	}
	ownedByRevoked := make(map[string]bool)
	for _, memory := range s.libraryMemories {
		if memory != nil && revokedIDs[memory.AgentSurfaceID] {
			ownedByRevoked[memory.ID] = true
		}
	}
	revokedGrants := make(map[*LibraryMemoryGrant]LibraryMemoryGrant)
	for _, grant := range s.libraryMemoryGrants {
		if grant != nil && grant.RevokedAt.IsZero() && (revokedIDs[grant.AgentSurfaceID] || ownedByRevoked[grant.MemoryID]) {
			revokedGrants[grant] = copyLibraryMemoryGrant(*grant)
			grant.RevokedBy = grantRevoker
			grant.RevokedAt = now
		}
	}
	revokedArtifactGrants := make(map[*LibraryArtifactGrant]LibraryArtifactGrant)
	for _, grant := range s.libraryArtifactGrants {
		if grant != nil && grant.RevokedAt.IsZero() && revokedIDs[grant.AgentSurfaceID] {
			revokedArtifactGrants[grant] = copyLibraryArtifactGrant(*grant)
			grant.RevokedBy = grantRevoker
			grant.RevokedAt = now
		}
	}
	beforeCollabs := make(map[string]*libraryCollaborationState)
	for artID, collab := range s.libraryCollaborations {
		if collab == nil {
			continue
		}
		orig := cloneCollaborationState(collab)
		if revokeClientCollaborationGrants(collab, revokedIDs, grantRevoker, now) {
			beforeCollabs[artID] = &orig
		}
	}
	beforeBindings := copyLibrarySkillBindings(s.librarySkillBindings)
	beforeBindingGenerations := copyLibrarySkillBindingGenerations(s.librarySkillBindingGenerations)
	affectedSkillSet := make(map[string]struct{})
	keptBindings := make([]*LibrarySkillBinding, 0, len(s.librarySkillBindings))
	for _, binding := range s.librarySkillBindings {
		if binding != nil && binding.ScopeKind == LibraryScopeAgentSurface && revokedIDs[binding.ScopeID] && !isBuiltInLibrarySkillID(binding.SkillID) {
			affectedSkillSet[binding.SkillID] = struct{}{}
			continue
		}
		keptBindings = append(keptBindings, binding)
	}
	beforeEgress := make(map[string]string)
	beforeEgressRevs := make(map[string]int64)
	for revokedID := range revokedIDs {
		if policy, ok := s.mcpClientEgress[revokedID]; ok {
			beforeEgress[revokedID] = policy
			delete(s.mcpClientEgress, revokedID)
		}
		if rev, ok := s.mcpClientEgressRevisions[revokedID]; ok {
			beforeEgressRevs[revokedID] = rev
			delete(s.mcpClientEgressRevisions, revokedID)
		}
	}
	restoreRevocation := func() {
		for linked, original := range before {
			*linked = original
		}
		for grant, original := range revokedGrants {
			*grant = original
		}
		for grant, original := range revokedArtifactGrants {
			*grant = original
		}
		for artID, orig := range beforeCollabs {
			s.libraryCollaborations[artID] = orig
		}
		for revokedID, policy := range beforeEgress {
			if s.mcpClientEgress == nil {
				s.mcpClientEgress = map[string]string{}
			}
			s.mcpClientEgress[revokedID] = policy
		}
		for revokedID, rev := range beforeEgressRevs {
			if s.mcpClientEgressRevisions == nil {
				s.mcpClientEgressRevisions = map[string]int64{}
			}
			s.mcpClientEgressRevisions[revokedID] = rev
		}
		s.librarySkillBindings = beforeBindings
		s.librarySkillBindingGenerations = beforeBindingGenerations
	}
	if len(affectedSkillSet) > 0 {
		s.librarySkillBindings = keptBindings
		for skillID := range affectedSkillSet {
			if _, err := s.bumpLibrarySkillBindingGenerationLocked(skillID); err != nil {
				restoreRevocation()
				return MCPClient{}, err
			}
		}
	}
	revokedLeases := make(map[*LibraryMCPClientSkillAuthoringLease]LibraryMCPClientSkillAuthoringLease)
	for _, lease := range s.libraryMCPClientSkillAuthoringLeases {
		if lease != nil && revokedIDs[lease.MCPClientID] && lease.RevokedAt == nil {
			revokedLeases[lease] = copyLibraryMCPClientSkillAuthoringLease(*lease)
			revokedAt := now
			lease.RevokedAt = &revokedAt
			lease.RevokedBy = grantRevoker
			lease.UpdatedAt = now
		}
	}
	if err := s.saveLocked(); err != nil {
		restoreRevocation()
		for lease, original := range revokedLeases {
			*lease = original
		}
		return MCPClient{}, err
	}
	return copyMCPClient(*client), nil
}

func (s *FileStore) BindMCPClientProfile(_ context.Context, precondition MCPClientPrecondition, binding MCPClientProfileBinding) (MCPClient, error) {
	binding, err := normalizeMCPClientProfileBinding(binding)
	if err != nil {
		return MCPClient{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByIDLocked(strings.TrimSpace(precondition.ID))
	if !ok {
		return MCPClient{}, ErrMCPClientNotFound
	}
	if !mcpClientPreconditionMatches(*client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	if sameMCPClientProfileReference(client.AgentProfileBinding, &binding) {
		return copyMCPClient(*client), nil
	}
	before := copyMCPClient(*client)
	now := time.Now().UTC()
	binding.BoundAt = now
	client.AgentProfileBinding = &binding
	// The bound policy reference is an authorization fact: tokens minted under
	// the previous binding must fail closed before the new one is observed.
	client.Epoch = newEpoch()
	client.Revision++
	client.UpdatedAt = now
	if err := s.saveLocked(); err != nil {
		*client = before
		return MCPClient{}, err
	}
	return copyMCPClient(*client), nil
}

func (s *FileStore) UnbindMCPClientProfile(_ context.Context, precondition MCPClientPrecondition) (MCPClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client, ok := s.mcpClientByIDLocked(strings.TrimSpace(precondition.ID))
	if !ok {
		return MCPClient{}, ErrMCPClientNotFound
	}
	if !mcpClientPreconditionMatches(*client, precondition) {
		return MCPClient{}, ErrMCPClientRevision
	}
	if client.Status == MCPClientStatusRevoked {
		return MCPClient{}, ErrMCPClientRevoked
	}
	if client.AgentProfileBinding == nil {
		return copyMCPClient(*client), nil
	}
	before := copyMCPClient(*client)
	client.AgentProfileBinding = nil
	client.Epoch = newEpoch()
	client.Revision++
	client.UpdatedAt = time.Now().UTC()
	if err := s.saveLocked(); err != nil {
		*client = before
		return MCPClient{}, err
	}
	return copyMCPClient(*client), nil
}

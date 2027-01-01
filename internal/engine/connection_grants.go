package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// ConnectionGrant delegates selected tools, never a credential or management
// authority. Recipient subjects are opaque references resolved by Platform.
// Team grants carry an auditable team reference and a current subject snapshot.
type ConnectionGrant struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	ConnectionID      string     `json:"connectionId"`
	IncarnationID     string     `json:"incarnationId"`
	SourceRevision    int64      `json:"sourceRevision"`
	OwnerSubject      string     `json:"ownerSubject"`
	CreatedBy         string     `json:"createdBy"`
	RecipientKind     string     `json:"recipientKind"`
	RecipientRef      string     `json:"recipientRef"`
	RecipientSubjects []string   `json:"recipientSubjects"`
	Tools             []string   `json:"tools"`
	ExpiresAt         time.Time  `json:"expiresAt"`
	CreatedAt         time.Time  `json:"createdAt"`
	RevokedAt         *time.Time `json:"revokedAt,omitempty"`
	Revision          int64      `json:"revision"`
	// Only the service-owned personal workload route can create this grant.
	// Its expiry follows the agent, including no expiry; delegated shares expire.
	PersonalWorkload bool `json:"personalWorkload,omitempty"`
	// Writes always require approval by someone who manages the source account.
	RequireWriteApproval bool `json:"requireWriteApproval"`
	// SourceChanged and SourceReplaced are computed on read against the live
	// account incarnation and revision; callers cannot set them.
	SourceChanged  bool `json:"sourceChanged,omitempty"`
	SourceReplaced bool `json:"sourceReplaced,omitempty"`
}

var (
	ErrConnectionGrantNotFound = errors.New("connection grant not found")
	ErrConnectionGrantRevision = errors.New("connection grant changed")
	ErrConnectionGrantInvalid  = errors.New("invalid connection grant")
	ErrConnectionGrantExists   = errors.New("recipient already has an active share for this connection")
)

type ConnectionGrantStore interface {
	ConnectionGrants(context.Context) ([]ConnectionGrant, error)
	CreateConnectionGrant(context.Context, ConnectionGrant, AccountPolicyPrecondition) (ConnectionGrant, error)
	UpdateConnectionGrant(context.Context, string, int64, []string, time.Time, AccountPolicyPrecondition) (ConnectionGrant, error)
	RevokeConnectionGrant(context.Context, string, int64) (ConnectionGrant, error)
	SetConnectionGrantRecipients(context.Context, string, int64, []string) (ConnectionGrant, error)
	SubjectAllowed(context.Context, string) (bool, error)
	SetSubjectAllowed(context.Context, string, bool) error
}

func validatePersonalNamespaceAccount(ns ConnectionNamespace, a Account) error {
	if a.IsPersonal() && a.MemberCredentials {
		return fmt.Errorf("%w: personal connections cannot use each member's own account", ErrInvalidConnectionScope)
	}
	if ns.OwnerSubject != "" && (!a.IsPersonal() || a.OwnerSubject != ns.OwnerSubject) {
		return fmt.Errorf("%w: personal folders accept only their owner's personal connections", ErrInvalidConnectionScope)
	}
	return nil
}

func normalizeGrantSubjects(subjects []string) ([]string, error) {
	if len(subjects) > 200 {
		return nil, ErrConnectionGrantInvalid
	}
	out := append([]string{}, subjects...)
	for i := range out {
		out[i] = strings.TrimSpace(out[i])
		if !validActorIdentifier(out[i]) || out[i] == "" {
			return nil, ErrConnectionGrantInvalid
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func normalizeConnectionGrantTools(tools []string) ([]string, error) {
	if len(tools) == 0 || len(tools) > 256 {
		return nil, ErrConnectionGrantInvalid
	}
	out := append([]string{}, tools...)
	for _, tool := range out {
		if strings.TrimSpace(tool) != tool || tool == "" || len(tool) > 256 || strings.ContainsAny(tool, "*\x00\r\n") {
			return nil, ErrConnectionGrantInvalid
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func normalizeConnectionGrantUpdate(tools []string, expiresAt, now time.Time) ([]string, time.Time, error) {
	normalizedTools, err := normalizeConnectionGrantTools(tools)
	if err != nil {
		return nil, time.Time{}, err
	}
	if expiresAt.IsZero() || !expiresAt.After(now) || expiresAt.After(now.Add(366*24*time.Hour)) {
		return nil, time.Time{}, ErrConnectionGrantInvalid
	}
	return normalizedTools, expiresAt.UTC(), nil
}

func activeConnectionGrantForRecipient(grants []ConnectionGrant, account Account, recipientKind, recipientRef string, now time.Time) *ConnectionGrant {
	for _, g := range grants {
		if g.PersonalWorkload || g.RevokedAt != nil || !g.ExpiresAt.After(now) {
			continue
		}
		if g.ConnectionID != account.Name || g.IncarnationID != account.IncarnationID || g.OwnerSubject != account.OwnerSubject {
			continue
		}
		if g.RecipientKind != recipientKind || g.RecipientRef != recipientRef {
			continue
		}
		if g.RecipientKind != "team" && len(g.RecipientSubjects) == 0 {
			continue
		}
		c := copyConnectionGrant(g)
		return &c
	}
	return nil
}

func normalizeConnectionGrant(g ConnectionGrant) (ConnectionGrant, error) {
	var err error
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" || len(g.Name) > 160 || !utf8.ValidString(g.Name) || hasDisallowedSingleLineRunes(g.Name) || g.ConnectionID == "" || g.IncarnationID == "" || !validActorIdentifier(g.CreatedBy) {
		return g, ErrConnectionGrantInvalid
	}
	if g.RecipientKind != "subject" && g.RecipientKind != "team" {
		return g, ErrConnectionGrantInvalid
	}
	if !validActorIdentifier(g.RecipientRef) || g.RecipientRef == "" {
		return g, ErrConnectionGrantInvalid
	}
	g.RecipientSubjects, err = normalizeGrantSubjects(g.RecipientSubjects)
	if err != nil || len(g.RecipientSubjects) == 0 {
		return g, ErrConnectionGrantInvalid
	}
	g.Tools, err = normalizeConnectionGrantTools(g.Tools)
	if err != nil {
		return g, err
	}
	now := time.Now().UTC()
	if g.PersonalWorkload && (!strings.HasPrefix(g.ID, "cgr_self_") || g.OwnerSubject == "" || g.CreatedBy != g.OwnerSubject || g.RecipientKind != "subject" || len(g.RecipientSubjects) != 1 || g.RecipientSubjects[0] != g.RecipientRef) {
		return g, ErrConnectionGrantInvalid
	}
	if (!g.ExpiresAt.IsZero() && !g.ExpiresAt.After(now)) || (!g.PersonalWorkload && (g.ExpiresAt.IsZero() || g.ExpiresAt.After(now.Add(366*24*time.Hour)))) {
		return g, ErrConnectionGrantInvalid
	}
	if !g.ExpiresAt.IsZero() {
		g.ExpiresAt = g.ExpiresAt.UTC()
	}
	if g.ID == "" {
		g.ID = "cgr_" + newEpoch()
	}
	g.CreatedAt = now
	g.Revision = 1
	g.RevokedAt = nil
	g.RequireWriteApproval = true
	g.SourceChanged = false
	g.SourceReplaced = false
	return g, nil
}

func copyConnectionGrant(g ConnectionGrant) ConnectionGrant {
	g.Tools = append([]string{}, g.Tools...)
	g.RecipientSubjects = append([]string{}, g.RecipientSubjects...)
	if g.RevokedAt != nil {
		v := *g.RevokedAt
		g.RevokedAt = &v
	}
	return g
}

func connectionGrantAllows(g ConnectionGrant, a Account, subject, tool string, now time.Time) bool {
	return g.RevokedAt == nil && (g.ExpiresAt.After(now) || (g.PersonalWorkload && g.ExpiresAt.IsZero())) && g.ConnectionID == a.Name && g.IncarnationID == a.IncarnationID && g.SourceRevision > 0 && g.SourceRevision == a.Revision &&
		g.OwnerSubject == a.OwnerSubject && slices.Contains(g.RecipientSubjects, subject) && slices.Contains(g.Tools, tool) && !a.MemberCredentials &&
		!accountDeliveredOnlyByExactGrant(a) // caller-delegated: exact client grants only
}

func (s *FileStore) ConnectionGrants(_ context.Context) ([]ConnectionGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ConnectionGrant, 0, len(s.connectionGrants))
	for _, g := range s.connectionGrants {
		if g != nil {
			out = append(out, copyConnectionGrant(*g))
		}
	}
	return out, nil
}
func (s *FileStore) CreateConnectionGrant(_ context.Context, g ConnectionGrant, p AccountPolicyPrecondition) (ConnectionGrant, error) {
	g, err := normalizeConnectionGrant(g)
	if err != nil {
		return g, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var account *Account
	for _, a := range s.accounts {
		if a != nil && a.Name == g.ConnectionID {
			account = a
			break
		}
	}
	if account == nil || !p.matches(*account) || g.IncarnationID != account.IncarnationID || g.OwnerSubject != account.OwnerSubject || account.MemberCredentials || accountDeliveredOnlyByExactGrant(*account) || (g.PersonalWorkload && !account.IsPersonal()) {
		return ConnectionGrant{}, ErrAccountPolicyPrecondition
	}
	for _, existing := range s.connectionGrants {
		if existing != nil && existing.ID == g.ID {
			return ConnectionGrant{}, ErrConnectionGrantInvalid
		}
	}
	if !g.PersonalWorkload {
		existing := make([]ConnectionGrant, 0, len(s.connectionGrants))
		for _, item := range s.connectionGrants {
			if item != nil {
				existing = append(existing, *item)
			}
		}
		if activeConnectionGrantForRecipient(existing, *account, g.RecipientKind, g.RecipientRef, time.Now().UTC()) != nil {
			return ConnectionGrant{}, ErrConnectionGrantExists
		}
	}
	g.SourceRevision = account.Revision
	cp := copyConnectionGrant(g)
	s.connectionGrants = append(s.connectionGrants, &cp)
	if err := s.saveLocked(); err != nil {
		s.connectionGrants = s.connectionGrants[:len(s.connectionGrants)-1]
		return ConnectionGrant{}, err
	}
	return copyConnectionGrant(cp), nil
}
func (s *FileStore) UpdateConnectionGrant(_ context.Context, id string, revision int64, tools []string, expiresAt time.Time, p AccountPolicyPrecondition) (ConnectionGrant, error) {
	now := time.Now().UTC()
	normalizedTools, normalizedExpiry, err := normalizeConnectionGrantUpdate(tools, expiresAt, now)
	if err != nil {
		return ConnectionGrant{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.connectionGrants {
		if g == nil || g.ID != id {
			continue
		}
		if g.PersonalWorkload {
			return ConnectionGrant{}, ErrConnectionGrantInvalid
		}
		if revision < 1 || g.Revision != revision {
			return ConnectionGrant{}, ErrConnectionGrantRevision
		}
		if g.RevokedAt != nil || !g.ExpiresAt.After(now) {
			return ConnectionGrant{}, ErrConnectionGrantRevision
		}
		var account *Account
		for _, a := range s.accounts {
			if a != nil && a.Name == g.ConnectionID {
				account = a
				break
			}
		}
		if account == nil || !p.matches(*account) || g.IncarnationID != account.IncarnationID || g.OwnerSubject != account.OwnerSubject || account.MemberCredentials || accountDeliveredOnlyByExactGrant(*account) {
			return ConnectionGrant{}, ErrAccountPolicyPrecondition
		}
		before := copyConnectionGrant(*g)
		g.Tools = normalizedTools
		g.ExpiresAt = normalizedExpiry
		g.SourceRevision = account.Revision
		g.RequireWriteApproval = true
		g.SourceChanged = false
		g.SourceReplaced = false
		g.Revision++
		if err := s.saveLocked(); err != nil {
			*g = before
			return ConnectionGrant{}, err
		}
		return copyConnectionGrant(*g), nil
	}
	return ConnectionGrant{}, ErrConnectionGrantNotFound
}
func (s *FileStore) mutateConnectionGrant(id string, revision int64, mutate func(*ConnectionGrant) error) (ConnectionGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.connectionGrants {
		if g == nil || g.ID != id {
			continue
		}
		if revision < 1 || g.Revision != revision {
			return ConnectionGrant{}, ErrConnectionGrantRevision
		}
		before := copyConnectionGrant(*g)
		if err := mutate(g); err != nil {
			return ConnectionGrant{}, err
		}
		g.Revision++
		if err := s.saveLocked(); err != nil {
			*g = before
			return ConnectionGrant{}, err
		}
		return copyConnectionGrant(*g), nil
	}
	return ConnectionGrant{}, ErrConnectionGrantNotFound
}
func (s *FileStore) RevokeConnectionGrant(_ context.Context, id string, revision int64) (ConnectionGrant, error) {
	return s.mutateConnectionGrant(id, revision, func(g *ConnectionGrant) error {
		if g.RevokedAt == nil {
			now := time.Now().UTC()
			g.RevokedAt = &now
		}
		return nil
	})
}
func (s *FileStore) SetConnectionGrantRecipients(_ context.Context, id string, revision int64, subjects []string) (ConnectionGrant, error) {
	subjects, err := normalizeGrantSubjects(subjects)
	if err != nil {
		return ConnectionGrant{}, err
	}
	return s.mutateConnectionGrant(id, revision, func(g *ConnectionGrant) error {
		if g.RevokedAt != nil {
			return ErrConnectionGrantNotFound
		}
		g.RecipientSubjects = subjects
		return nil
	})
}
func (s *FileStore) SubjectAllowed(_ context.Context, subject string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	allowed, present := s.subjectAccess[subject]
	return !present || allowed, nil
}

// RevokedConnectionNamespaceManager records a shared connection namespace
// whose delegated manager grant was revoked atomically when disabling a subject.
type RevokedConnectionNamespaceManager struct {
	ID             string `json:"id"`
	BeforeRevision int64  `json:"beforeRevision"`
	AfterRevision  int64  `json:"afterRevision"`
}

func (s *FileStore) SetSubjectAllowed(ctx context.Context, subject string, allowed bool) error {
	_, err := s.SetSubjectAllowedDetailed(ctx, subject, allowed)
	return err
}

func (s *FileStore) SetSubjectAllowedDetailed(_ context.Context, subject string, allowed bool) ([]RevokedConnectionNamespaceManager, error) {
	if subject == "" || !validActorIdentifier(subject) {
		return nil, ErrConnectionGrantInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subjectAccess == nil {
		s.subjectAccess = map[string]bool{}
	}
	before, present := s.subjectAccess[subject]
	oldClients := copyMCPClients(s.mcpClients)
	oldNamespaces := copyConnectionNamespaces(s.connectionNamespaces)
	var revoked []RevokedConnectionNamespaceManager
	if !allowed {
		if !present || before {
			for _, client := range s.mcpClients {
				if client != nil && client.Subject == subject && client.Status == MCPClientStatusActive {
					client.Epoch = newEpoch()
					client.Revision++
					client.UpdatedAt = time.Now().UTC()
				}
			}
		}
		now := time.Now().UTC()
		for _, ns := range s.connectionNamespaces {
			if ns == nil || ns.OwnerSubject != "" {
				continue
			}
			kept := make([]ConnectionNamespaceManagerGrant, 0, len(ns.ManagerGrants))
			removed := false
			for _, grant := range ns.ManagerGrants {
				if grant.Subject == subject {
					removed = true
					continue
				}
				kept = append(kept, grant)
			}
			if removed {
				beforeRev := ns.Revision
				ns.ManagerGrants = kept
				ns.Revision++
				ns.UpdatedAt = now
				revoked = append(revoked, RevokedConnectionNamespaceManager{
					ID:             ns.ID,
					BeforeRevision: beforeRev,
					AfterRevision:  ns.Revision,
				})
			}
		}
	}
	s.subjectAccess[subject] = allowed
	if err := s.saveLocked(); err != nil {
		s.mcpClients = oldClients
		s.connectionNamespaces = oldNamespaces
		if present {
			s.subjectAccess[subject] = before
		} else {
			delete(s.subjectAccess, subject)
		}
		return nil, err
	}
	return revoked, nil
}

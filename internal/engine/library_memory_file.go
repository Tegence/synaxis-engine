package engine

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
)

func (s *FileStore) libraryMemoryLocked(id string) *LibraryMemory {
	for _, memory := range s.libraryMemories {
		if memory != nil && memory.ID == id {
			return memory
		}
	}
	return nil
}

func (s *FileStore) libraryMemoryVersionLocked(memoryID, id string) *LibraryMemoryVersion {
	for _, version := range s.libraryMemoryVersions {
		if version != nil && version.MemoryID == memoryID && version.ID == id {
			return version
		}
	}
	return nil
}

func (s *FileStore) libraryMemoryGrantLocked(memoryID, id string) *LibraryMemoryGrant {
	for _, grant := range s.libraryMemoryGrants {
		if grant != nil && grant.MemoryID == memoryID && grant.ID == id {
			return grant
		}
	}
	return nil
}

func (s *FileStore) activeLibraryMemoryGrantLocked(memoryID, agentSurfaceID string) *LibraryMemoryGrant {
	for _, grant := range s.libraryMemoryGrants {
		if grant != nil && grant.MemoryID == memoryID && grant.AgentSurfaceID == agentSurfaceID && grant.RevokedAt.IsZero() {
			return grant
		}
	}
	return nil
}

func (s *FileStore) validateLibraryMemoryEvidenceLocked(version LibraryMemoryVersion) error {
	if version.SourceRunID != "" && s.libraryRunLocked(version.SourceRunID) == nil {
		return ErrLibraryRunNotFound
	}
	if version.SourceArtifactID == "" {
		return nil
	}
	if s.libraryArtifactLocked(version.SourceArtifactID) == nil {
		return ErrLibraryArtifactNotFound
	}
	source := s.libraryArtifactVersionLocked(version.SourceArtifactID, version.SourceArtifactVersionID)
	if source == nil || source.Digest != version.SourceDigest {
		return ErrLibraryArtifactVersionNotFound
	}
	return nil
}

func (s *FileStore) LibraryConsoleMemoryPage(ctx context.Context, cursor LibraryConsolePageCursor, limit int) (LibraryConsoleMemoryPage, error) {
	return s.LibraryConsoleFilteredMemoryPage(ctx, cursor, limit, LibraryMemoryFilterAll, time.Now().UTC())
}

func (s *FileStore) LibraryConsoleFilteredMemoryPage(_ context.Context, cursor LibraryConsolePageCursor, limit int, filter LibraryMemoryListFilter, now time.Time) (LibraryConsoleMemoryPage, error) {
	if err := validateLibraryConsolePageCursor(cursor); err != nil {
		return LibraryConsoleMemoryPage{}, err
	}
	limit, err := normalizeLibraryConsolePageLimit(limit)
	if err != nil {
		return LibraryConsoleMemoryPage{}, err
	}
	if !validLibraryMemoryListFilter(filter) {
		return LibraryConsoleMemoryPage{}, errors.New("invalid library memory filter")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	comesBefore := func(left, right LibraryMemory) bool {
		if !left.UpdatedAt.Equal(right.UpdatedAt) {
			return left.UpdatedAt.After(right.UpdatedAt)
		}
		return left.ID > right.ID
	}
	reviewCount := 0
	out := make([]LibraryMemory, 0, min(len(s.libraryMemories), limit+1))
	for _, memory := range s.libraryMemories {
		if memory == nil {
			continue
		}
		if libraryMemoryNeedsReview(*memory, now) {
			reviewCount++
		}
		if !libraryMemoryMatchesFilter(*memory, filter, now) {
			continue
		}
		if !cursor.Timestamp.IsZero() && (memory.UpdatedAt.After(cursor.Timestamp) || (memory.UpdatedAt.Equal(cursor.Timestamp) && memory.ID >= cursor.ID)) {
			continue
		}
		item := copyLibraryMemory(*memory)
		item.Preview = ""
		if len(out) < limit+1 {
			out = append(out, item)
			continue
		}
		worst := 0
		for index := 1; index < len(out); index++ {
			if comesBefore(out[worst], out[index]) {
				worst = index
			}
		}
		if comesBefore(item, out[worst]) {
			out[worst] = item
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return comesBefore(out[i], out[j])
	})
	page := LibraryConsoleMemoryPage{Memories: out, ReviewCount: reviewCount}
	if len(page.Memories) > limit {
		last := page.Memories[limit-1]
		page.NextCursor = LibraryConsolePageCursor{Timestamp: last.UpdatedAt, ID: last.ID}
		page.Memories = page.Memories[:limit]
	}
	// Match PgStore's privacy/resource boundary: inspect authored content only
	// for the bounded rows that will actually leave this page.
	page.Contents = make(map[string]string, len(page.Memories))
	for index := range page.Memories {
		item := &page.Memories[index]
		if version := s.libraryMemoryVersionLocked(item.ID, item.CurrentVersionID); version != nil && version.Digest == item.CurrentVersionDigest {
			item.Preview = libraryMemoryPreview(version.Content)
			page.Contents[item.ID] = version.Content
		}
	}
	return page, nil
}

func (s *FileStore) LibraryMemoryActiveForSurface(_ context.Context, agentSurfaceID string, limit int, now time.Time) (LibraryMemoryActiveSet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	active := make([]*LibraryMemory, 0)
	for _, memory := range s.libraryMemories {
		if memory != nil && memory.AgentSurfaceID == agentSurfaceID && libraryMemoryIsRecallable(*memory, now) {
			active = append(active, memory)
		}
	}
	sort.Slice(active, func(i, j int) bool {
		if !active[i].UpdatedAt.Equal(active[j].UpdatedAt) {
			return active[i].UpdatedAt.After(active[j].UpdatedAt)
		}
		return active[i].ID > active[j].ID
	})
	out := LibraryMemoryActiveSet{Complete: len(active) <= limit}
	if !out.Complete {
		active = active[:limit]
	}
	grants := make(map[string]int)
	for _, grant := range s.libraryMemoryGrants {
		if grant != nil && grant.RevokedAt.IsZero() {
			grants[grant.MemoryID]++
		}
	}
	for _, memory := range active {
		version := s.libraryMemoryVersionLocked(memory.ID, memory.CurrentVersionID)
		if version == nil || version.Digest != memory.CurrentVersionDigest {
			out.Complete = false
			continue
		}
		out.Items = append(out.Items, LibraryMemoryActiveItem{
			Memory: copyLibraryMemory(*memory), Version: copyLibraryMemoryVersion(*version), LiveGrants: grants[memory.ID],
		})
	}
	return out, nil
}

func (s *FileStore) LibraryMemory(_ context.Context, id string) (LibraryMemory, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	memory := s.libraryMemoryLocked(id)
	if memory == nil {
		return LibraryMemory{}, false
	}
	return copyLibraryMemory(*memory), true
}

func (s *FileStore) LibraryMemoryVersions(_ context.Context, memoryID string) ([]LibraryMemoryVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.libraryMemoryLocked(memoryID) == nil {
		return nil, ErrLibraryMemoryNotFound
	}
	out := make([]LibraryMemoryVersion, 0)
	for _, version := range s.libraryMemoryVersions {
		if version != nil && version.MemoryID == memoryID {
			out = append(out, copyLibraryMemoryVersion(*version))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

func (s *FileStore) LibraryMemoryVersion(_ context.Context, memoryID, id string) (LibraryMemoryVersion, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	version := s.libraryMemoryVersionLocked(memoryID, id)
	if version == nil {
		return LibraryMemoryVersion{}, false
	}
	return copyLibraryMemoryVersion(*version), true
}

func (s *FileStore) createLibraryMemoryWithInitialVersionLocked(memory LibraryMemory, version LibraryMemoryVersion) (LibraryMemory, LibraryMemoryVersion, error) {
	memory, version, err := prepareLibraryMemoryInitial(memory, version)
	if err != nil {
		return LibraryMemory{}, LibraryMemoryVersion{}, err
	}
	if s.libraryMemoryLocked(memory.ID) != nil || s.libraryMemoryVersionLocked(memory.ID, version.ID) != nil {
		return LibraryMemory{}, LibraryMemoryVersion{}, errors.New("library memory identity already exists")
	}
	client, found := s.mcpClientByIDLocked(memory.AgentSurfaceID)
	if !found {
		return LibraryMemory{}, LibraryMemoryVersion{}, ErrMCPClientNotFound
	}
	if client.Status != MCPClientStatusActive {
		return LibraryMemory{}, LibraryMemoryVersion{}, ErrMCPClientRevoked
	}
	if err := s.validateLibraryMemoryEvidenceLocked(version); err != nil {
		return LibraryMemory{}, LibraryMemoryVersion{}, err
	}
	memory.Preview = ""
	memoryCopy, versionCopy := copyLibraryMemory(memory), copyLibraryMemoryVersion(version)
	s.libraryMemories = append(s.libraryMemories, &memoryCopy)
	s.libraryMemoryVersions = append(s.libraryMemoryVersions, &versionCopy)
	if err := s.saveLocked(); err != nil {
		s.libraryMemories = s.libraryMemories[:len(s.libraryMemories)-1]
		s.libraryMemoryVersions = s.libraryMemoryVersions[:len(s.libraryMemoryVersions)-1]
		return LibraryMemory{}, LibraryMemoryVersion{}, err
	}
	return copyLibraryMemory(memoryCopy), copyLibraryMemoryVersion(versionCopy), nil
}

func (s *FileStore) CreateLibraryMemoryWithInitialVersion(_ context.Context, memory LibraryMemory, version LibraryMemoryVersion) (LibraryMemory, LibraryMemoryVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createLibraryMemoryWithInitialVersionLocked(memory, version)
}

func (s *FileStore) CreateLibraryMCPClientMemoryProposal(_ context.Context, client MCPClient, memory LibraryMemory, version LibraryMemoryVersion) (LibraryMemory, LibraryMemoryVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, found := s.mcpClientByIDLocked(client.ID)
	if !found || stored.Subject != client.Subject || stored.Epoch != client.Epoch {
		return LibraryMemory{}, LibraryMemoryVersion{}, ErrMCPClientNotFound
	}
	if stored.Status != MCPClientStatusActive {
		return LibraryMemory{}, LibraryMemoryVersion{}, ErrMCPClientRevoked
	}
	if memory.ID != "" || memory.AgentSurfaceID != "" || memory.State != "" || memory.Trust != "" || memory.CreatedBy != "" || memory.CurrentVersionID != "" || version.ID != "" || version.MemoryID != "" || version.Version != 0 || version.CreatedBy != "" {
		return LibraryMemory{}, LibraryMemoryVersion{}, errors.New("MCP memory proposal must derive identity, surface, actor, state, and trust")
	}
	memory.AgentSurfaceID = stored.ID
	memory.State = LibraryMemoryStateProposed
	memory.Trust = LibraryMemoryTrustAgentObserved
	memory.CreatedBy = stored.Subject
	version.CreatedBy = stored.Subject
	if version.SourceRunID != "" {
		run := s.libraryRunLocked(version.SourceRunID)
		if run == nil || run.Origin != LibraryRunOriginAgentDirect || run.ActorRef != stored.Subject || run.SurfaceRef != stored.ID {
			return LibraryMemory{}, LibraryMemoryVersion{}, ErrLibraryMemoryEvidenceUnavailable
		}
	}
	if version.SourceArtifactID != "" && !s.libraryMCPClientMayUseArtifactVersionLocked(version.SourceArtifactID, version.SourceArtifactVersionID, version.SourceDigest, *stored) {
		return LibraryMemory{}, LibraryMemoryVersion{}, ErrLibraryMemoryEvidenceUnavailable
	}
	return s.createLibraryMemoryWithInitialVersionLocked(memory, version)
}

func (s *FileStore) CreateLibraryMemoryVersion(ctx context.Context, memoryID string, version LibraryMemoryVersion, createdBy string) (LibraryMemory, LibraryMemoryVersion, error) {
	return s.createLibraryMemoryVersionCAS(ctx, memoryID, version, createdBy, LibraryMemoryPrecondition{})
}

func (s *FileStore) createLibraryMemoryVersionCAS(_ context.Context, memoryID string, version LibraryMemoryVersion, createdBy string, pre LibraryMemoryPrecondition) (LibraryMemory, LibraryMemoryVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	memory := s.libraryMemoryLocked(memoryID)
	if memory == nil {
		return LibraryMemory{}, LibraryMemoryVersion{}, ErrLibraryMemoryNotFound
	}
	if !libraryMemoryPreconditionMatches(*memory, pre) {
		return LibraryMemory{}, LibraryMemoryVersion{}, ErrLibraryMemoryVersionConflict
	}
	if err := validateLibraryOpaqueRef("memory version creator", createdBy, false); err != nil {
		return LibraryMemory{}, LibraryMemoryVersion{}, err
	}
	if version.ID != "" || (version.MemoryID != "" && version.MemoryID != memoryID) || version.Version != 0 || version.CreatedBy != "" {
		return LibraryMemory{}, LibraryMemoryVersion{}, errors.New("memory correction must derive immutable identity")
	}
	version.ID = newLibraryMemoryVersionID()
	version.MemoryID = memoryID
	version.CreatedBy = createdBy
	maxVersion := 0
	for _, candidate := range s.libraryMemoryVersions {
		if candidate != nil && candidate.MemoryID == memoryID && candidate.Version > maxVersion {
			maxVersion = candidate.Version
		}
	}
	version.Version = maxVersion + 1
	normalized, err := normalizeLibraryMemoryVersion(version)
	if err != nil {
		return LibraryMemory{}, LibraryMemoryVersion{}, err
	}
	if err := s.validateLibraryMemoryEvidenceLocked(normalized); err != nil {
		return LibraryMemory{}, LibraryMemoryVersion{}, err
	}
	before := copyLibraryMemory(*memory)
	memory.CurrentVersionID = normalized.ID
	memory.CurrentVersionDigest = normalized.Digest
	memory.State = LibraryMemoryStateProposed
	memory.Trust = LibraryMemoryTrustHumanConfirmed
	memory.ReviewedBy = ""
	memory.ReviewedAt = time.Time{}
	memory.SupersededByMemoryID = ""
	if !memory.ExpiresAt.IsZero() && !memory.ExpiresAt.After(normalized.CreatedAt) {
		memory.ExpiresAt = time.Time{}
	}
	if !memory.ReviewAfter.IsZero() && !memory.ReviewAfter.After(normalized.CreatedAt) {
		memory.ReviewAfter = time.Time{}
	}
	memory.UpdatedAt = normalized.CreatedAt
	versionCopy := copyLibraryMemoryVersion(normalized)
	s.libraryMemoryVersions = append(s.libraryMemoryVersions, &versionCopy)
	type revokedGrant struct {
		grant  *LibraryMemoryGrant
		before LibraryMemoryGrant
	}
	revoked := make([]revokedGrant, 0)
	for _, grant := range s.libraryMemoryGrants {
		if grant == nil || grant.MemoryID != memoryID || !grant.RevokedAt.IsZero() {
			continue
		}
		revoked = append(revoked, revokedGrant{grant: grant, before: copyLibraryMemoryGrant(*grant)})
		grant.RevokedBy = createdBy
		grant.RevokedAt = normalized.CreatedAt
	}
	if err := s.saveLocked(); err != nil {
		*memory = before
		s.libraryMemoryVersions = s.libraryMemoryVersions[:len(s.libraryMemoryVersions)-1]
		for _, rollback := range revoked {
			*rollback.grant = rollback.before
		}
		return LibraryMemory{}, LibraryMemoryVersion{}, err
	}
	return copyLibraryMemory(*memory), copyLibraryMemoryVersion(versionCopy), nil
}

func (s *FileStore) ReviewLibraryMemory(_ context.Context, memoryID string, review LibraryMemoryReview) (LibraryMemory, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	memory := s.libraryMemoryLocked(memoryID)
	if memory == nil {
		return LibraryMemory{}, ErrLibraryMemoryNotFound
	}
	version := s.libraryMemoryVersionLocked(memoryID, review.MemoryVersionID)
	if memory.CurrentVersionID != review.MemoryVersionID || version == nil || memory.CurrentVersionDigest != version.Digest || libraryMemoryReviewIsStale(*memory, review) {
		return LibraryMemory{}, ErrLibraryMemoryVersionConflict
	}
	if err := validateLibraryMemoryReviewFreshnessFlags(review); err != nil {
		return LibraryMemory{}, err
	}
	if err := validateLibraryOpaqueRef("memory reviewer", review.ReviewedBy, false); err != nil {
		return LibraryMemory{}, err
	}
	state, trust := strings.ToLower(strings.TrimSpace(review.State)), strings.ToLower(strings.TrimSpace(review.Trust))
	if !validLibraryMemoryAdministrativeReview(state, trust) {
		return LibraryMemory{}, errors.New("invalid memory review state or trust")
	}
	review.ReviewedAt = normalizeLibraryMemoryReviewTime(review.ReviewedAt)
	if state == LibraryMemoryStateActive {
		if err := s.activeMemoryOwnerLocked(memory.AgentSurfaceID); err != nil {
			return LibraryMemory{}, err
		}
	}
	if state == LibraryMemoryStateSuperseded {
		replacement := s.libraryMemoryLocked(review.SupersededByMemoryID)
		if replacement == nil || replacement.ID == memoryID || !libraryMemoryIsRecallable(*replacement, time.Now().UTC()) || s.activeMemoryOwnerLocked(replacement.AgentSurfaceID) != nil {
			return LibraryMemory{}, ErrLibraryMemorySupersessionIneligible
		}
	}
	replaced := make([]*LibraryMemory, 0, len(review.Replaces))
	if err := validateLibraryMemoryReplacements(memoryID, state, review.Replaces); err != nil {
		return LibraryMemory{}, err
	}
	for _, target := range review.Replaces {
		old := s.libraryMemoryLocked(target.MemoryID)
		if old == nil || !libraryMemoryMayBeReplaced(*memory, *old, target, time.Now().UTC()) {
			return LibraryMemory{}, ErrLibraryMemoryReplacedChanged
		}
		replaced = append(replaced, old)
	}
	before := copyLibraryMemory(*memory)
	memory.State = state
	memory.Trust = trust
	applyLibraryMemoryReviewFreshness(memory, review)
	memory.SupersededByMemoryID = review.SupersededByMemoryID
	memory.ReviewedBy = review.ReviewedBy
	memory.ReviewedAt = review.ReviewedAt
	memory.UpdatedAt = review.ReviewedAt
	type revokedGrant struct {
		grant  *LibraryMemoryGrant
		before LibraryMemoryGrant
	}
	var revoked []revokedGrant
	rollback := func() {
		*memory = before
		for _, item := range revoked {
			*item.grant = item.before
		}
	}
	if err := validateLibraryMemoryActivationFreshness(*memory, review, review.ReviewedAt); err != nil {
		rollback()
		return LibraryMemory{}, err
	}
	if err := validateLibraryMemory(*memory); err != nil {
		rollback()
		return LibraryMemory{}, err
	}
	replacedBefore := make([]LibraryMemory, len(replaced))
	inactive := map[string]bool{memoryID: state != LibraryMemoryStateActive}
	for index, old := range replaced {
		replacedBefore[index] = copyLibraryMemory(*old)
		*old = supersedeLibraryMemory(*old, *memory)
		inactive[old.ID] = true
	}
	// A memory agents can no longer recall keeps no live shares.
	for _, grant := range s.libraryMemoryGrants {
		if grant == nil || !inactive[grant.MemoryID] || !grant.RevokedAt.IsZero() {
			continue
		}
		revoked = append(revoked, revokedGrant{grant: grant, before: copyLibraryMemoryGrant(*grant)})
		grant.RevokedBy = review.ReviewedBy
		grant.RevokedAt = review.ReviewedAt
	}
	if err := s.saveLocked(); err != nil {
		rollback()
		for index, old := range replaced {
			*old = replacedBefore[index]
		}
		return LibraryMemory{}, err
	}
	return copyLibraryMemory(*memory), nil
}

func (s *FileStore) LibraryMemoryGrants(_ context.Context, memoryID string) ([]LibraryMemoryGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.libraryMemoryLocked(memoryID) == nil {
		return nil, ErrLibraryMemoryNotFound
	}
	out := make([]LibraryMemoryGrant, 0)
	for _, grant := range s.libraryMemoryGrants {
		if grant != nil && grant.MemoryID == memoryID {
			out = append(out, copyLibraryMemoryGrant(*grant))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *FileStore) CreateLibraryMemoryGrant(_ context.Context, grant LibraryMemoryGrant) (LibraryMemoryGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if grant.ID == "" {
		grant.ID = newLibraryMemoryGrantID()
	}
	grant, err := normalizeLibraryMemoryGrant(grant)
	if err != nil {
		return LibraryMemoryGrant{}, err
	}
	if !grant.RevokedAt.IsZero() {
		return LibraryMemoryGrant{}, errors.New("new memory grant must be live")
	}
	memory := s.libraryMemoryLocked(grant.MemoryID)
	if memory == nil {
		return LibraryMemoryGrant{}, ErrLibraryMemoryNotFound
	}
	if !libraryMemoryIsRecallable(*memory, time.Now().UTC()) || memory.CurrentVersionID != grant.MemoryVersionID || memory.CurrentVersionDigest != grant.MemoryVersionDigest {
		return LibraryMemoryGrant{}, ErrLibraryMemoryGrantIneligible
	}
	if err := s.activeMemoryOwnerLocked(memory.AgentSurfaceID); err != nil {
		return LibraryMemoryGrant{}, err
	}
	if memory.AgentSurfaceID == grant.AgentSurfaceID {
		return LibraryMemoryGrant{}, ErrLibraryMemoryGrantOwner
	}
	if err := s.activeMemoryOwnerLocked(grant.AgentSurfaceID); err != nil {
		return LibraryMemoryGrant{}, err
	}
	version := s.libraryMemoryVersionLocked(grant.MemoryID, grant.MemoryVersionID)
	if version == nil || version.Digest != grant.MemoryVersionDigest {
		return LibraryMemoryGrant{}, ErrLibraryMemoryVersionNotFound
	}
	if s.activeLibraryMemoryGrantLocked(grant.MemoryID, grant.AgentSurfaceID) != nil {
		return LibraryMemoryGrant{}, ErrLibraryMemoryGrantExists
	}
	copy := copyLibraryMemoryGrant(grant)
	s.libraryMemoryGrants = append(s.libraryMemoryGrants, &copy)
	if err := s.saveLocked(); err != nil {
		s.libraryMemoryGrants = s.libraryMemoryGrants[:len(s.libraryMemoryGrants)-1]
		return LibraryMemoryGrant{}, err
	}
	return copyLibraryMemoryGrant(copy), nil
}

func (s *FileStore) RevokeLibraryMemoryGrant(ctx context.Context, memoryID, grantID, revokedBy string, revokedAt time.Time) (LibraryMemoryGrant, error) {
	grant, _, err := s.revokeLibraryMemoryGrantTransition(ctx, memoryID, grantID, revokedBy, revokedAt)
	return grant, err
}

func (s *FileStore) revokeLibraryMemoryGrantTransition(_ context.Context, memoryID, grantID, revokedBy string, revokedAt time.Time) (LibraryMemoryGrant, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := validateLibraryOpaqueRef("memory grant revoker", revokedBy, false); err != nil {
		return LibraryMemoryGrant{}, false, err
	}
	if s.libraryMemoryLocked(memoryID) == nil {
		return LibraryMemoryGrant{}, false, ErrLibraryMemoryNotFound
	}
	grant := s.libraryMemoryGrantLocked(memoryID, grantID)
	if grant == nil {
		return LibraryMemoryGrant{}, false, ErrLibraryMemoryGrantNotFound
	}
	if !grant.RevokedAt.IsZero() {
		return copyLibraryMemoryGrant(*grant), false, nil
	}
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	}
	revokedAt = revokedAt.UTC().Truncate(time.Microsecond)
	before := copyLibraryMemoryGrant(*grant)
	grant.RevokedBy, grant.RevokedAt = revokedBy, revokedAt.UTC()
	if err := s.saveLocked(); err != nil {
		*grant = before
		return LibraryMemoryGrant{}, false, err
	}
	return copyLibraryMemoryGrant(*grant), true, nil
}

func (s *FileStore) activeMemoryOwnerLocked(agentSurfaceID string) error {
	client, found := s.mcpClientByIDLocked(agentSurfaceID)
	if !found {
		return ErrMCPClientNotFound
	}
	if client.Status != MCPClientStatusActive {
		return ErrMCPClientRevoked
	}
	return nil
}

func (s *FileStore) liveLibraryMemoryClientLocked(client MCPClient) (*MCPClient, error) {
	stored, found := s.mcpClientByIDLocked(client.ID)
	if !found || stored.Subject != client.Subject || stored.Epoch != client.Epoch {
		return nil, ErrMCPClientNotFound
	}
	if stored.Status != MCPClientStatusActive {
		return nil, ErrMCPClientRevoked
	}
	return stored, nil
}

func (s *FileStore) LibraryMemoryRecallSelections(_ context.Context, client MCPClient, now time.Time) ([]LibraryMemorySelection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.liveLibraryMemoryClientLocked(client)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := make([]LibraryMemorySelection, 0)
	seen := make(map[string]struct{})
	for _, memory := range s.libraryMemories {
		if memory == nil || !libraryMemoryIsRecallable(*memory, now) {
			continue
		}
		if memory.AgentSurfaceID == stored.ID {
			version := s.libraryMemoryVersionLocked(memory.ID, memory.CurrentVersionID)
			if version != nil && version.Digest == memory.CurrentVersionDigest {
				out = append(out, LibraryMemorySelection{Memory: copyLibraryMemory(*memory), Version: copyLibraryMemoryVersion(*version), Access: LibraryMemoryAccessOwnSurface})
				seen[memory.ID+"\x00"+version.ID] = struct{}{}
			}
		}
	}
	for _, grant := range s.libraryMemoryGrants {
		if grant == nil || grant.AgentSurfaceID != stored.ID || !grant.RevokedAt.IsZero() {
			continue
		}
		memory := s.libraryMemoryLocked(grant.MemoryID)
		version := s.libraryMemoryVersionLocked(grant.MemoryID, grant.MemoryVersionID)
		if memory == nil || version == nil || !libraryMemoryIsRecallable(*memory, now) || version.Digest != grant.MemoryVersionDigest || s.activeMemoryOwnerLocked(memory.AgentSurfaceID) != nil {
			continue
		}
		key := memory.ID + "\x00" + version.ID
		if _, exists := seen[key]; exists {
			continue
		}
		out = append(out, LibraryMemorySelection{Memory: copyLibraryMemory(*memory), Version: copyLibraryMemoryVersion(*version), Access: LibraryMemoryAccessGranted, GrantID: grant.ID})
		seen[key] = struct{}{}
	}
	sortLibraryMemorySelections(out)
	return out, nil
}

func (s *FileStore) LibraryMemoryReadSelection(_ context.Context, client MCPClient, memoryID, versionID string, now time.Time) (LibraryMemorySelection, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.liveLibraryMemoryClientLocked(client)
	if err != nil {
		return LibraryMemorySelection{}, false, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	memory := s.libraryMemoryLocked(memoryID)
	version := s.libraryMemoryVersionLocked(memoryID, versionID)
	if memory == nil || version == nil || !libraryMemoryIsRecallable(*memory, now) {
		return LibraryMemorySelection{}, false, nil
	}
	if memory.AgentSurfaceID == stored.ID && memory.CurrentVersionID == version.ID && memory.CurrentVersionDigest == version.Digest {
		return LibraryMemorySelection{Memory: copyLibraryMemory(*memory), Version: copyLibraryMemoryVersion(*version), Access: LibraryMemoryAccessOwnSurface}, true, nil
	}
	grant := s.activeLibraryMemoryGrantLocked(memoryID, stored.ID)
	if grant == nil || grant.MemoryVersionID != version.ID || grant.MemoryVersionDigest != version.Digest || s.activeMemoryOwnerLocked(memory.AgentSurfaceID) != nil {
		return LibraryMemorySelection{}, false, nil
	}
	return LibraryMemorySelection{Memory: copyLibraryMemory(*memory), Version: copyLibraryMemoryVersion(*version), Access: LibraryMemoryAccessGranted, GrantID: grant.ID}, true, nil
}

func (s *FileStore) ForgetLibraryMemory(ctx context.Context, memoryID string) error {
	_, err := s.forgetLibraryMemoryCAS(ctx, memoryID, LibraryMemoryPrecondition{})
	return err
}

func (s *FileStore) forgetLibraryMemoryCAS(_ context.Context, memoryID string, pre LibraryMemoryPrecondition) (LibraryMemory, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	target := s.libraryMemoryLocked(memoryID)
	if target == nil {
		return LibraryMemory{}, ErrLibraryMemoryNotFound
	}
	if !libraryMemoryPreconditionMatches(*target, pre) {
		return LibraryMemory{}, ErrLibraryMemoryVersionConflict
	}
	deleted := copyLibraryMemory(*target)
	oldMemories, oldVersions, oldGrants := s.libraryMemories, s.libraryMemoryVersions, s.libraryMemoryGrants
	memories := make([]*LibraryMemory, 0, len(oldMemories)-1)
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, memory := range oldMemories {
		if memory == nil || memory.ID == memoryID {
			continue
		}
		// A forgotten replacement must not remain named by another logical
		// card. Keep the referring card and its own authored history, but make
		// it explicitly non-recallable and clear the dangling identifier.
		copy := copyLibraryMemory(*memory)
		if copy.SupersededByMemoryID == memoryID {
			copy.State = LibraryMemoryStateExpired
			copy.SupersededByMemoryID = ""
			copy.UpdatedAt = now
		}
		memories = append(memories, &copy)
	}
	versions := make([]*LibraryMemoryVersion, 0, len(oldVersions))
	for _, version := range oldVersions {
		if version != nil && version.MemoryID != memoryID {
			versions = append(versions, version)
		}
	}
	grants := make([]*LibraryMemoryGrant, 0, len(oldGrants))
	for _, grant := range oldGrants {
		if grant != nil && grant.MemoryID != memoryID {
			grants = append(grants, grant)
		}
	}
	s.libraryMemories, s.libraryMemoryVersions, s.libraryMemoryGrants = memories, versions, grants
	if err := s.saveLocked(); err != nil {
		s.libraryMemories, s.libraryMemoryVersions, s.libraryMemoryGrants = oldMemories, oldVersions, oldGrants
		return LibraryMemory{}, err
	}
	return deleted, nil
}

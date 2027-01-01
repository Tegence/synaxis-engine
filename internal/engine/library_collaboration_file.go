package engine

import (
	"context"
	"encoding/json"
	"sort"
	"time"
)

var _ LibraryCollaborationStore = (*FileStore)(nil)

func (s *FileStore) Collaborate(_ context.Context, actor LibraryCollaborationActor, req LibraryCollaborationRequest) (LibraryCollaborationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero LibraryCollaborationResult
	if actor.Kind != "admin" && collaborationAdminOp(req.Operation) {
		return zero, ErrCollaborationForbidden
	}
	if actor.Kind == "client" {
		client, ok := s.mcpClientByIDLocked(actor.Ref)
		if !ok || !collaborationClientValid(*client, actor) {
			return zero, ErrCollaborationUnavailable
		}
	}
	var epoch string
	if req.Operation == "grant" && req.Kind == "client" {
		client, ok := s.mcpClientByIDLocked(req.Recipient)
		if !ok || client.Status != MCPClientStatusActive || client.Subject == "" || client.Epoch == "" {
			return zero, ErrCollaborationInvalid
		}
		epoch = client.Epoch
	}
	artifact := s.libraryArtifactLocked(req.ArtifactID)
	if artifact == nil {
		return zero, ErrCollaborationUnavailable
	}
	state := cloneCollaborationState(s.libraryCollaborations[artifact.ID])
	now := time.Now().UTC()
	if _, _, _, allowed := collaborationAccess(state, actor, now); !allowed {
		return zero, ErrCollaborationUnavailable
	}
	if req.Operation == "update_grant" {
		for _, g := range state.Grants {
			if g.ID == req.GrantID && g.Kind == "client" {
				client, ok := s.mcpClientByIDLocked(g.Recipient)
				if !ok || client.Status != MCPClientStatusActive || client.Epoch == "" || client.Epoch != g.ClientEpoch {
					return zero, ErrCollaborationConflict
				}
				break
			}
		}
	}
	var versions []LibraryArtifactVersion
	head := s.latestLibraryArtifactVersionLocked(artifact.ID)
	if head != nil {
		versions = append(versions, copyLibraryArtifactVersion(*head))
	}
	for _, id := range collaborationVersionIDs(state, actor, req) {
		if head != nil && id == head.ID {
			continue
		}
		if v := s.libraryArtifactVersionLocked(artifact.ID, id); v != nil {
			versions = append(versions, copyLibraryArtifactVersion(*v))
		}
	}

	result, version, changed, err := applyCollaboration(&state, *artifact, versions, actor, req, now)
	if err != nil {
		return result, err
	}
	if req.Operation == "read" && actor.Kind == "admin" {
		result.Versions = s.collaborationVersionSummariesLocked(artifact.ID)
	}
	if !changed {
		return result, nil
	}
	if epoch != "" {
		state.Grants[len(state.Grants)-1].ClientEpoch = epoch
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return zero, err
	}
	if len(encoded) > 1<<20 && req.Operation != "revoke" {
		return zero, ErrCollaborationCapacity
	}
	if s.libraryCollaborations == nil {
		s.libraryCollaborations = make(map[string]*libraryCollaborationState)
	}
	before := s.libraryCollaborations[artifact.ID]
	beforeVersions := len(s.libraryArtifactVersions)
	storedState := cloneCollaborationState(&state)
	s.libraryCollaborations[artifact.ID] = &storedState
	if version != nil {
		storedVersion := copyLibraryArtifactVersion(*version)
		s.libraryArtifactVersions = append(s.libraryArtifactVersions, &storedVersion)
	}
	if err := s.saveLocked(); err != nil {
		s.libraryCollaborations[artifact.ID] = before
		s.libraryArtifactVersions = s.libraryArtifactVersions[:beforeVersions]
		return zero, err
	}
	return result, nil
}

func (s *FileStore) CollaborationArtifacts(_ context.Context, actor LibraryCollaborationActor) ([]LibraryCollaborationSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if actor.Kind != "subject" && actor.Kind != "client" {
		return nil, ErrCollaborationForbidden
	}
	if actor.Kind == "client" {
		client, ok := s.mcpClientByIDLocked(actor.Ref)
		if !ok || !collaborationClientValid(*client, actor) {
			return nil, ErrCollaborationUnavailable
		}
	}
	out := make([]LibraryCollaborationSummary, 0)
	for _, artifact := range s.libraryArtifacts {
		state := s.libraryCollaborations[artifact.ID]
		if state == nil {
			continue
		}
		role, _, expiry, ok := collaborationAccess(*state, actor, time.Now().UTC())
		if ok {
			if expiry != nil {
				copy := *expiry
				expiry = &copy
			}
			out = append(out, LibraryCollaborationSummary{ArtifactID: artifact.ID, Title: artifact.Title, Role: role, ExpiresAt: expiry})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ArtifactID < out[j].ArtifactID })
	return out, nil
}

func (s *FileStore) collaborationVersionSummariesLocked(artifactID string) []LibraryCollaborationVersionSummary {
	summaries := make([]LibraryCollaborationVersionSummary, 0)
	for _, v := range s.libraryArtifactVersions {
		if v == nil || v.ArtifactID != artifactID {
			continue
		}
		summaries = append(summaries, LibraryCollaborationVersionSummary{
			ID:        v.ID,
			Version:   v.Version,
			Format:    v.Format,
			Digest:    v.Digest,
			SizeBytes: v.SizeBytes,
			Changelog: v.Changelog,
			CreatedAt: v.CreatedAt,
		})
	}
	sort.Slice(summaries, func(i, j int) bool {
		if summaries[i].Version != summaries[j].Version {
			return summaries[i].Version > summaries[j].Version
		}
		return summaries[i].ID > summaries[j].ID
	})
	if len(summaries) > maxCollaborationVersionSummaries {
		summaries = summaries[:maxCollaborationVersionSummaries]
	}
	return summaries
}

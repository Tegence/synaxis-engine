package engine

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	libraryMemoryKindHeader    = "X-Synaxis-Memory-Kind"
	libraryMemorySurfaceHeader = "X-Synaxis-Memory-Surface"
)

func (c *ConsoleAPI) libraryMemorySupported(w http.ResponseWriter) bool {
	if c.memoryStore == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "library memory is not supported by this store"})
		return false
	}
	return true
}

func (c *ConsoleAPI) requireLibraryMemoryAdministrator(w http.ResponseWriter, r *http.Request) (PlatformActor, bool) {
	// Every memory management response may carry private authored content,
	// provenance, or sharing metadata. Apply the cache boundary centrally so
	// success and error responses across all subresources remain non-cacheable.
	w.Header().Set("Cache-Control", "no-store")
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.libraryMemorySupported(w) {
		return PlatformActor{}, false
	}
	return actor, true
}

type libraryMemoryCreateRequest struct {
	Kind                    string     `json:"kind"`
	Content                 string     `json:"content"`
	AgentSurfaceID          string     `json:"agentSurfaceId"`
	ExpiresAt               *time.Time `json:"expiresAt"`
	ReviewAfter             *time.Time `json:"reviewAfter"`
	SourceRunID             string     `json:"sourceRunId"`
	SourceArtifactID        string     `json:"sourceArtifactId"`
	SourceArtifactVersionID string     `json:"sourceArtifactVersionId"`
	SourceDigest            string     `json:"sourceDigest"`
}

type libraryMemoryVersionCreateRequest struct {
	Content                 string     `json:"content"`
	ExpectedVersionID       string     `json:"expectedVersionId"`
	ExpectedUpdatedAt       *time.Time `json:"expectedUpdatedAt"`
	SourceRunID             string     `json:"sourceRunId"`
	SourceArtifactID        string     `json:"sourceArtifactId"`
	SourceArtifactVersionID string     `json:"sourceArtifactVersionId"`
	SourceDigest            string     `json:"sourceDigest"`
}

type libraryMemoryForgetRequest struct {
	ExpectedVersionID string     `json:"expectedVersionId"`
	ExpectedUpdatedAt *time.Time `json:"expectedUpdatedAt"`
}

type libraryMemoryGrantRevokeDTO struct {
	LibraryMemoryGrant
	Transitioned *bool `json:"transitioned,omitempty"`
}

func libraryOptionalTime(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return value.UTC()
}

func validateNewLibraryMemoryFreshness(now time.Time, expiresAt, reviewAfter *time.Time) error {
	if expiresAt != nil && !expiresAt.After(now) {
		return &libraryMemoryRequestError{"expiresAt must be in the future"}
	}
	if reviewAfter != nil && !reviewAfter.After(now) {
		return &libraryMemoryRequestError{"reviewAfter must be in the future"}
	}
	if expiresAt != nil && reviewAfter != nil && !reviewAfter.Before(*expiresAt) {
		return &libraryMemoryRequestError{"reviewAfter must be before expiresAt"}
	}
	return nil
}

type libraryMemoryRequestError struct{ message string }

func (e *libraryMemoryRequestError) Error() string { return e.message }

func (c *ConsoleAPI) handleLibraryMemories(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryMemoryAdministrator(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		cursor, limit, err := libraryConsolePageRequest(r, libraryConsolePageKindMemories)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid library memory page"})
			return
		}
		filterRaw, hasFilter, err := libraryConsolePageHeader(r, libraryConsolePageFilterHeader)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid library memory filter"})
			return
		}
		filter := LibraryMemoryFilterAll
		if hasFilter {
			filter = LibraryMemoryListFilter(strings.ToLower(filterRaw))
			if !validLibraryMemoryListFilter(filter) || filter == LibraryMemoryFilterAll {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid library memory filter"})
				return
			}
		}
		now := time.Now().UTC()
		page, err := c.memoryStore.LibraryConsoleFilteredMemoryPage(r.Context(), cursor, limit, filter, now)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		overlaps, err := c.libraryMemoryPageOverlaps(r.Context(), filter, page, now)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeLibraryConsolePageHeaders(w, page.NextCursor, libraryConsolePageKindMemories)
		w.Header().Add("Vary", libraryConsolePageFilterHeader)
		w.Header().Set(libraryConsolePageReviewCountHeader, strconv.Itoa(page.ReviewCount))
		writeJSON(w, http.StatusOK, overlaps)
	case http.MethodPost:
		var request libraryMemoryCreateRequest
		if !decodeLibraryBody(w, r, &request) {
			return
		}
		now := time.Now().UTC()
		if err := validateNewLibraryMemoryFreshness(now, request.ExpiresAt, request.ReviewAfter); err != nil {
			writeLibraryError(w, err)
			return
		}
		clientStore, supported := c.mcpClientStore()
		if !supported {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "MCP client registry is not supported by this store"})
			return
		}
		client, live := clientStore.ActiveMCPClient(r.Context(), request.AgentSurfaceID)
		if !live || client.ID != request.AgentSurfaceID {
			writeLibraryError(w, ErrMCPClientNotFound)
			return
		}
		createdBy := libraryActorRef(actor)
		memory, version, err := c.memoryStore.CreateLibraryMemoryWithInitialVersion(r.Context(), LibraryMemory{
			Kind: request.Kind, State: LibraryMemoryStateProposed, Trust: LibraryMemoryTrustHumanConfirmed,
			AgentSurfaceID: client.ID, CreatedBy: createdBy, ExpiresAt: libraryOptionalTime(request.ExpiresAt), ReviewAfter: libraryOptionalTime(request.ReviewAfter),
		}, LibraryMemoryVersion{
			Content: request.Content, SourceRunID: request.SourceRunID, SourceArtifactID: request.SourceArtifactID,
			SourceArtifactVersionID: request.SourceArtifactVersionID, SourceDigest: request.SourceDigest, CreatedBy: createdBy,
		})
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Memory  LibraryMemory        `json:"memory"`
			Version LibraryMemoryVersion `json:"version"`
		}{memory, version})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleLibraryMemoryByID(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryMemoryAdministrator(w, r); !ok {
		return
	}
	memoryID := r.PathValue("id")
	switch r.Method {
	case http.MethodGet:
		memory, found := c.memoryStore.LibraryMemory(r.Context(), memoryID)
		if !found {
			writeLibraryError(w, ErrLibraryMemoryNotFound)
			return
		}
		versions, err := c.memoryStore.LibraryMemoryVersions(r.Context(), memoryID)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Memory   LibraryMemory          `json:"memory"`
			Versions []LibraryMemoryVersion `json:"versions"`
		}{memory, versions})
	case http.MethodDelete:
		var req libraryMemoryForgetRequest
		if r.Body != nil {
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
			if err := decoder.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
				return
			} else if err == nil {
				if err := decoder.Decode(&struct{}{}); err != io.EOF {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
					return
				}
			}
		}
		pre := LibraryMemoryPrecondition{
			ExpectedVersionID: strings.TrimSpace(req.ExpectedVersionID),
			ExpectedUpdatedAt: req.ExpectedUpdatedAt,
		}
		var (
			forgotten LibraryMemory
			err       error
		)
		switch s := c.memoryStore.(type) {
		case *FileStore:
			forgotten, err = s.forgetLibraryMemoryCAS(r.Context(), memoryID, pre)
		case *PgStore:
			forgotten, err = s.forgetLibraryMemoryCAS(r.Context(), memoryID, pre)
		default:
			err = c.memoryStore.ForgetLibraryMemory(r.Context(), memoryID)
		}
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		if forgotten.Kind != "" {
			w.Header().Set(libraryMemoryKindHeader, forgotten.Kind)
		}
		if forgotten.AgentSurfaceID != "" {
			w.Header().Set(libraryMemorySurfaceHeader, forgotten.AgentSurfaceID)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleLibraryMemoryVersions(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryMemoryAdministrator(w, r)
	if !ok {
		return
	}
	memoryID := r.PathValue("id")
	switch r.Method {
	case http.MethodGet:
		versions, err := c.memoryStore.LibraryMemoryVersions(r.Context(), memoryID)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, versions)
	case http.MethodPost:
		var request libraryMemoryVersionCreateRequest
		if !decodeLibraryBody(w, r, &request) {
			return
		}
		pre := LibraryMemoryPrecondition{
			ExpectedVersionID: strings.TrimSpace(request.ExpectedVersionID),
			ExpectedUpdatedAt: request.ExpectedUpdatedAt,
		}
		nextVersion := LibraryMemoryVersion{
			Content: request.Content, SourceRunID: request.SourceRunID, SourceArtifactID: request.SourceArtifactID,
			SourceArtifactVersionID: request.SourceArtifactVersionID, SourceDigest: request.SourceDigest,
		}
		var (
			memory  LibraryMemory
			version LibraryMemoryVersion
			err     error
		)
		switch s := c.memoryStore.(type) {
		case *FileStore:
			memory, version, err = s.createLibraryMemoryVersionCAS(r.Context(), memoryID, nextVersion, libraryActorRef(actor), pre)
		case *PgStore:
			memory, version, err = s.createLibraryMemoryVersionCAS(r.Context(), memoryID, nextVersion, libraryActorRef(actor), pre)
		default:
			memory, version, err = c.memoryStore.CreateLibraryMemoryVersion(r.Context(), memoryID, nextVersion, libraryActorRef(actor))
		}
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Memory  LibraryMemory        `json:"memory"`
			Version LibraryMemoryVersion `json:"version"`
		}{memory, version})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleLibraryMemoryReview(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryMemoryAdministrator(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		MemoryVersionID      string     `json:"memoryVersionId"`
		ExpectedUpdatedAt    *time.Time `json:"expectedUpdatedAt"`
		State                string     `json:"state"`
		Trust                string     `json:"trust"`
		ExpiresAt            *time.Time `json:"expiresAt"`
		ClearExpiresAt       bool       `json:"clearExpiresAt"`
		ReviewAfter          *time.Time `json:"reviewAfter"`
		ClearReviewAfter     bool       `json:"clearReviewAfter"`
		SupersededByMemoryID string     `json:"supersededByMemoryId"`
		Replaces             []struct {
			MemoryID          string     `json:"memoryId"`
			MemoryVersionID   string     `json:"memoryVersionId"`
			ExpectedUpdatedAt *time.Time `json:"expectedUpdatedAt"`
		} `json:"replaces"`
	}
	if !decodeLibraryBody(w, r, &request) {
		return
	}
	if !validLibraryMemoryAdministrativeReview(request.State, request.Trust) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid memory review state or trust"})
		return
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	review := LibraryMemoryReview{
		MemoryVersionID:         request.MemoryVersionID,
		ExpectedUpdatedAt:       request.ExpectedUpdatedAt,
		State:                   request.State,
		Trust:                   request.Trust,
		ExpiresAt:               request.ExpiresAt,
		ClearExpiresAt:          request.ClearExpiresAt,
		ReviewAfter:             request.ReviewAfter,
		ClearReviewAfter:        request.ClearReviewAfter,
		RequireFutureActivation: true,
		SupersededByMemoryID:    request.SupersededByMemoryID,
		ReviewedBy:              libraryActorRef(actor),
		ReviewedAt:              now,
	}
	replaced := make([]string, 0, len(request.Replaces))
	for _, target := range request.Replaces {
		if target.ExpectedUpdatedAt == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "replaces requires the expectedUpdatedAt that was read"})
			return
		}
		review.Replaces = append(review.Replaces, LibraryMemoryReplacement{
			MemoryID: target.MemoryID, MemoryVersionID: target.MemoryVersionID, ExpectedUpdatedAt: *target.ExpectedUpdatedAt,
		})
		replaced = append(replaced, target.MemoryID)
	}
	if err := validateLibraryMemoryReplacements(r.PathValue("id"), strings.ToLower(strings.TrimSpace(request.State)), review.Replaces); err != nil {
		writeLibraryError(w, err)
		return
	}
	if err := validateLibraryMemoryReviewFreshnessFlags(review); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	memory, err := c.memoryStore.ReviewLibraryMemory(r.Context(), r.PathValue("id"), review)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	// Replaced confirms what this review superseded. An Engine that predates
	// replaces ignores the field, so a caller must check for it.
	writeJSON(w, http.StatusOK, struct {
		LibraryMemory
		Replaced []string `json:"replaced,omitempty"`
	}{memory, replaced})
}

func (c *ConsoleAPI) handleLibraryMemoryGrants(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryMemoryAdministrator(w, r)
	if !ok {
		return
	}
	memoryID := r.PathValue("id")
	if _, found := c.memoryStore.LibraryMemory(r.Context(), memoryID); !found {
		writeLibraryError(w, ErrLibraryMemoryNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		grants, err := c.memoryStore.LibraryMemoryGrants(r.Context(), memoryID)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, grants)
	case http.MethodPost:
		var request struct {
			MemoryVersionID string `json:"memoryVersionId"`
			AgentSurfaceID  string `json:"agentSurfaceId"`
		}
		if !decodeLibraryBody(w, r, &request) {
			return
		}
		version, found := c.memoryStore.LibraryMemoryVersion(r.Context(), memoryID, request.MemoryVersionID)
		if !found {
			writeLibraryError(w, ErrLibraryMemoryVersionNotFound)
			return
		}
		clientStore, supported := c.mcpClientStore()
		if !supported {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "MCP client registry is not supported by this store"})
			return
		}
		client, live := clientStore.ActiveMCPClient(r.Context(), request.AgentSurfaceID)
		if !live || client.ID != request.AgentSurfaceID {
			writeLibraryError(w, ErrMCPClientNotFound)
			return
		}
		grant, err := c.memoryStore.CreateLibraryMemoryGrant(r.Context(), LibraryMemoryGrant{
			MemoryID: memoryID, MemoryVersionID: version.ID, MemoryVersionDigest: version.Digest,
			AgentSurfaceID: client.ID, CreatedBy: libraryActorRef(actor),
		})
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, grant)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleLibraryMemoryGrantRevoke(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryMemoryAdministrator(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	revokedAt := time.Now().UTC()
	var (
		grant        LibraryMemoryGrant
		transitioned *bool
		err          error
	)
	switch s := c.memoryStore.(type) {
	case *FileStore:
		var changed bool
		grant, changed, err = s.revokeLibraryMemoryGrantTransition(r.Context(), r.PathValue("id"), r.PathValue("grant"), libraryActorRef(actor), revokedAt)
		transitioned = &changed
	case *PgStore:
		var changed bool
		grant, changed, err = s.revokeLibraryMemoryGrantTransition(r.Context(), r.PathValue("id"), r.PathValue("grant"), libraryActorRef(actor), revokedAt)
		transitioned = &changed
	default:
		grant, err = c.memoryStore.RevokeLibraryMemoryGrant(r.Context(), r.PathValue("id"), r.PathValue("grant"), libraryActorRef(actor), revokedAt)
	}
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, libraryMemoryGrantRevokeDTO{
		LibraryMemoryGrant: grant,
		Transitioned:       transitioned,
	})
}

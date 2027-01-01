package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	libraryConsoleBodyLimit = libraryMaxContentBytes + 32<<10
	// A bundle create carries every file inline (base64 grows bytes by a
	// third) plus SKILL.md and metadata. The cap tracks the Engine bundle
	// limit rather than the single-document limit.
	libraryConsoleBundleBodyLimit       = libraryMaxSkillBundleBytes*4/3 + libraryMaxContentBytes + 64<<10
	libraryConsolePageCursorHeader      = "X-Synaxis-Library-Cursor"
	libraryConsolePageLimitHeader       = "X-Synaxis-Library-Limit"
	libraryConsolePageFilterHeader      = "X-Synaxis-Library-Filter"
	libraryConsolePageNextCursorHeader  = "X-Synaxis-Library-Next-Cursor"
	libraryConsolePageReviewCountHeader = "X-Synaxis-Library-Review-Count"
	libraryConsolePageCursorMaxBytes    = 1024

	libraryConsolePageKindSkills    = "skills"
	libraryConsolePageKindArtifacts = "artifacts"
	libraryConsolePageKindRuns      = "runs"
	libraryConsolePageKindMemories  = "memories"

	// Drafting availability vocabulary shared with Platform's own route.
	libraryDraftingModeDirect      = "direct"
	libraryDraftingModeHosted      = "hosted"
	libraryDraftingModeUnavailable = "unavailable"
	libraryDraftingReasonPlatform  = "platform"
	libraryDraftingReasonNotConfig = "not_configured"
)

func (c *ConsoleAPI) librarySupported(w http.ResponseWriter) bool {
	if c.libraryStore == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "library is not supported by this store"})
		return false
	}
	return true
}

// Library management is administratively protected, but its records are not
// related to connection namespaces. In hosted mode Platform supplies the
// verified actor; in self-hosted mode the local administrator owns the Library.
func (c *ConsoleAPI) requireLibraryAdministrator(w http.ResponseWriter, r *http.Request) (PlatformActor, bool) {
	actor, ok := c.connectionNamespaceActor(r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "library access is not permitted"})
		return PlatformActor{}, false
	}
	if !connectionNamespaceAdministrator(actor) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "workspace administration is required"})
		return PlatformActor{}, false
	}
	return actor, true
}

func libraryActorRef(actor PlatformActor) string {
	if actor.UserID != "" {
		return actor.UserID
	}
	return "engine-admin"
}

func decodeLibraryBody(w http.ResponseWriter, r *http.Request, destination any) bool {
	return decodeLibraryBodyWithLimit(w, r, destination, libraryConsoleBodyLimit)
}

func decodeLibraryBodyWithLimit(w http.ResponseWriter, r *http.Request, destination any, limit int64) bool {
	if r.Body == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON body is required"})
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := decoder.Decode(destination); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return false
	}
	return true
}

func (c *ConsoleAPI) workspaceLibrarySkill(ctx context.Context, id string) (LibrarySkill, bool) {
	skill, found := c.libraryStore.LibrarySkill(ctx, id)
	if !found || skill.Private {
		return LibrarySkill{}, false
	}
	return skill, true
}

func writeLibraryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrLibrarySkillNotFound),
		errors.Is(err, ErrLibrarySkillVersionNotFound),
		errors.Is(err, ErrLibrarySkillDraftNotFound),
		errors.Is(err, ErrLibraryArtifactDraftNotFound),
		errors.Is(err, ErrLibraryBindingNotFound),
		errors.Is(err, ErrLibraryArtifactNotFound),
		errors.Is(err, ErrLibraryArtifactVersionNotFound),
		errors.Is(err, ErrLibrarySkillFileNotFound),
		errors.Is(err, ErrLibraryArtifactGrantNotFound),
		errors.Is(err, ErrLibraryMemoryNotFound),
		errors.Is(err, ErrLibraryMemoryVersionNotFound),
		errors.Is(err, ErrLibraryMemoryGrantNotFound),
		errors.Is(err, ErrLibraryRunNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "library resource not found"})
	case errors.Is(err, ErrLibrarySkillBundleInvalid),
		errors.Is(err, ErrLibrarySkillFileUnsupported),
		errors.Is(err, ErrLibrarySkillBlobNotFound):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrLibrarySkillBundleTooLarge):
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrLibrarySkillFilesOmitted):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrLibrarySkillExists):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "a skill with that slug already exists"})
	case errors.Is(err, ErrLibraryMemberSkillAccess):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": ErrLibraryMemberSkillAccess.Error()})
	case errors.Is(err, ErrLibraryBuiltInManaged):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "this skill is managed by Synaxis Engine"})
	case errors.Is(err, ErrLibraryBuiltInConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the built-in Library manifest conflicts with persisted state"})
	case errors.Is(err, ErrLibraryArtifactGrantExists):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "this artifact already has a live grant for that MCP client"})
	case errors.Is(err, ErrLibraryArtifactVersionConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the artifact changed before the update could be saved"})
	case errors.Is(err, ErrLibrarySkillVersionConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the skill changed before the update could be saved"})
	case errors.Is(err, ErrLibraryMemoryVersionConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the memory changed before it could be reviewed"})
	case errors.Is(err, ErrLibraryMemoryReplacedChanged):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "a memory you chose to replace changed; nothing was approved"})
	case errors.Is(err, ErrLibraryMemoryGrantExists):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "this memory already has a live grant for that MCP client"})
	case errors.Is(err, ErrLibraryMemoryGrantOwner):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the owning MCP client already has direct memory access"})
	case errors.Is(err, ErrLibraryMemoryGrantIneligible):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "only an active, unexpired current memory version can be granted"})
	case errors.Is(err, ErrLibraryMemorySupersessionIneligible):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "a replacement must be a different active, unexpired memory"})
	case errors.Is(err, ErrMCPClientNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "MCP client is unavailable"})
	case errors.Is(err, ErrMCPClientRevoked):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "MCP client is revoked"})
	case errors.Is(err, ErrLibraryDraftImportConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "draft request conflicts with an existing import"})
	case errors.Is(err, ErrLibraryArtifactSourceDigestMismatch):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the cited source version digest does not match the stored version"})
	case errors.Is(err, ErrLibraryPublicationNotReady):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the latest artifact version is not approved for publication"})
	case errors.Is(err, ErrLibraryPublicationClaimConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the artifact changed before publication could be claimed"})
	case errors.Is(err, ErrLibraryArtifactPublicationClaimed):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "a publication-claimed artifact version cannot be re-reviewed"})
	case errors.Is(err, ErrLibraryDraftGeneratorUnavailable):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "skill draft creator is not configured"})
	case errors.Is(err, ErrLibraryArtifactDraftGeneratorUnavailable):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "artifact draft creator is not configured"})
	case errors.Is(err, ErrLibraryArtifactMediaTooLarge):
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "artifact image exceeds the private media size limit"})
	case errors.Is(err, ErrLibraryArtifactMediaInvalid), errors.Is(err, ErrLibraryArtifactMediaUnsupported):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "artifact image must be canonical base64 PNG, JPEG, or safe SVG"})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
}

type libraryConsolePageCursorWire struct {
	Version   int    `json:"v"`
	Kind      string `json:"kind"`
	Timestamp string `json:"timestamp"`
	ID        string `json:"id"`
}

func libraryConsolePageHeader(r *http.Request, name string) (string, bool, error) {
	values := r.Header.Values(name)
	if len(values) == 0 {
		return "", false, nil
	}
	if len(values) != 1 || values[0] == "" || strings.TrimSpace(values[0]) != values[0] {
		return "", false, errors.New("invalid library page header")
	}
	return values[0], true, nil
}

func decodeLibraryConsolePageCursor(raw, expectedKind string) (LibraryConsolePageCursor, error) {
	if raw == "" || len(raw) > libraryConsolePageCursorMaxBytes {
		return LibraryConsolePageCursor{}, errors.New("invalid library page cursor")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return LibraryConsolePageCursor{}, err
	}
	var wire libraryConsolePageCursorWire
	if err := json.Unmarshal(data, &wire); err != nil || wire.Version != 1 || wire.Kind != expectedKind || wire.Timestamp == "" || wire.ID == "" {
		return LibraryConsolePageCursor{}, errors.New("invalid library page cursor")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, wire.Timestamp)
	if err != nil {
		return LibraryConsolePageCursor{}, err
	}
	cursor := LibraryConsolePageCursor{Timestamp: timestamp.UTC(), ID: wire.ID}
	if err := validateLibraryConsolePageCursor(cursor); err != nil {
		return LibraryConsolePageCursor{}, err
	}
	return cursor, nil
}

func encodeLibraryConsolePageCursor(cursor LibraryConsolePageCursor, kind string) string {
	if cursor.Timestamp.IsZero() || cursor.ID == "" {
		return ""
	}
	data, err := json.Marshal(libraryConsolePageCursorWire{
		Version: 1, Kind: kind, Timestamp: cursor.Timestamp.UTC().Format(time.RFC3339Nano), ID: cursor.ID,
	})
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func libraryConsolePageRequest(r *http.Request, kind string) (LibraryConsolePageCursor, int, error) {
	if r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return LibraryConsolePageCursor{}, 0, errors.New("library pages use request headers")
	}
	cursorRaw, hasCursor, err := libraryConsolePageHeader(r, libraryConsolePageCursorHeader)
	if err != nil {
		return LibraryConsolePageCursor{}, 0, err
	}
	var cursor LibraryConsolePageCursor
	if hasCursor {
		cursor, err = decodeLibraryConsolePageCursor(cursorRaw, kind)
		if err != nil {
			return LibraryConsolePageCursor{}, 0, err
		}
	}

	limitRaw, hasLimit, err := libraryConsolePageHeader(r, libraryConsolePageLimitHeader)
	if err != nil {
		return LibraryConsolePageCursor{}, 0, err
	}
	limit := 0
	if hasLimit {
		limit, err = strconv.Atoi(limitRaw)
		if err != nil || limit <= 0 {
			return LibraryConsolePageCursor{}, 0, errors.New("invalid library page limit")
		}
	}
	limit, err = normalizeLibraryConsolePageLimit(limit)
	if err != nil {
		return LibraryConsolePageCursor{}, 0, err
	}
	return cursor, limit, nil
}

func writeLibraryConsolePageHeaders(w http.ResponseWriter, cursor LibraryConsolePageCursor, kind string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", libraryConsolePageCursorHeader)
	w.Header().Add("Vary", libraryConsolePageLimitHeader)
	if next := encodeLibraryConsolePageCursor(cursor, kind); next != "" {
		w.Header().Set(libraryConsolePageNextCursorHeader, next)
	}
}

type librarySkillDTO struct {
	LibrarySkill
	LatestVersion    *librarySkillVersionSummary `json:"latestVersion,omitempty"`
	CurrentVersion   *librarySkillVersionSummary `json:"currentVersion,omitempty"`
	CurrentVersionID string                      `json:"currentVersionId,omitempty"`
	ManagedBy        string                      `json:"managedBy,omitempty"`
}

type librarySkillVersionSummary struct {
	ID                    string    `json:"id"`
	Version               int       `json:"version"`
	Digest                string    `json:"digest"`
	RequestedCapabilities []string  `json:"requestedCapabilities"`
	CreatedAt             time.Time `json:"createdAt"`
}

func librarySkillVersionSummaryFromVersion(version LibrarySkillVersion) *librarySkillVersionSummary {
	return &librarySkillVersionSummary{
		ID: version.ID, Version: version.Version, Digest: version.Digest,
		RequestedCapabilities: append([]string(nil), version.RequestedCapabilities...), CreatedAt: version.CreatedAt,
	}
}

func latestLibrarySkillVersionSummary(versions []LibrarySkillVersion) *librarySkillVersionSummary {
	var latest *LibrarySkillVersion
	for index := range versions {
		if latest == nil || versions[index].Version > latest.Version {
			latest = &versions[index]
		}
	}
	if latest == nil {
		return nil
	}
	return librarySkillVersionSummaryFromVersion(*latest)
}

// managedLibrarySkillCurrentVersion resolves the durable version marker used
// by managed bindings. The newest retained immutable version is deliberately
// not a fallback: after an Engine rollback it can be newer than the version
// currently selected for every client.
func (c *ConsoleAPI) managedLibrarySkillCurrentVersion(
	ctx context.Context,
	skillID string,
	latest *librarySkillVersionSummary,
	loaded []LibrarySkillVersion,
) (string, *librarySkillVersionSummary) {
	if !isBuiltInLibrarySkillID(skillID) {
		return "", nil
	}
	markers, ok := c.libraryStore.(BuiltInLibraryCurrentVersionStore)
	if !ok {
		return "", nil
	}
	versionID, found, err := markers.BuiltInLibraryCurrentVersion(ctx, skillID)
	if err != nil || !found || versionID == "" {
		return "", nil
	}
	if latest != nil && latest.ID == versionID {
		copy := *latest
		copy.RequestedCapabilities = append([]string(nil), latest.RequestedCapabilities...)
		return versionID, &copy
	}
	for _, version := range loaded {
		if version.ID == versionID && version.SkillID == skillID {
			return versionID, librarySkillVersionSummaryFromVersion(version)
		}
	}
	version, found := c.libraryStore.LibrarySkillVersion(ctx, skillID, versionID)
	if !found || version.ID != versionID || version.SkillID != skillID {
		return "", nil
	}
	return versionID, librarySkillVersionSummaryFromVersion(version)
}

// libraryDraftingAvailability is the browser's answer to "can I draft
// here?". A hosted Engine never generates directly; the browser asks Platform.
type libraryDraftingAvailability struct {
	Available bool   `json:"available"`
	Mode      string `json:"mode"`
	Reason    string `json:"reason"`
}

func (c *ConsoleAPI) handleLibraryDrafting(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	hosted := libraryDraftingAvailability{Available: false, Mode: libraryDraftingModeHosted, Reason: libraryDraftingReasonPlatform}
	if c.actorVerifier != nil {
		writeJSON(w, http.StatusOK, struct {
			Skills    libraryDraftingAvailability `json:"skills"`
			Artifacts libraryDraftingAvailability `json:"artifacts"`
		}{hosted, hosted})
		return
	}
	availability := func(configured bool) libraryDraftingAvailability {
		if configured {
			return libraryDraftingAvailability{Available: true, Mode: libraryDraftingModeDirect}
		}
		return libraryDraftingAvailability{Available: false, Mode: libraryDraftingModeUnavailable, Reason: libraryDraftingReasonNotConfig}
	}
	_, artifacts := c.artifactDraftGenerator()
	writeJSON(w, http.StatusOK, struct {
		Skills    libraryDraftingAvailability `json:"skills"`
		Artifacts libraryDraftingAvailability `json:"artifacts"`
	}{availability(c.draftGenerator != nil), availability(artifacts)})
}

// artifactDraftGenerator discovers output drafting on the configured skill
// generator. A skill-only generator leaves artifact drafting unavailable.
func (c *ConsoleAPI) artifactDraftGenerator() (ArtifactDraftGenerator, bool) {
	if c.draftGenerator == nil {
		return nil, false
	}
	generator, ok := c.draftGenerator.(ArtifactDraftGenerator)
	return generator, ok
}

// librarySkillVersionProvenanceForRequest derives a new version's provenance
// from a stored draft when one is named, otherwise from the caller's claimed
// origin. A caller can never claim "generated" without a draft.
func (c *ConsoleAPI) librarySkillVersionProvenanceForRequest(ctx context.Context, draftID, origin string) (*LibrarySkillDraft, *LibraryVersionProvenance, error) {
	if draftID != "" {
		draft, found := c.libraryStore.LibrarySkillDraft(ctx, draftID)
		if !found {
			return nil, nil, ErrLibrarySkillDraftNotFound
		}
		return &draft, libraryVersionProvenanceFromSkillDraft(draft), nil
	}
	provenance, err := libraryVersionProvenanceFromOrigin(origin)
	if err != nil {
		return nil, nil, err
	}
	return nil, provenance, nil
}

func (c *ConsoleAPI) libraryArtifactVersionProvenanceForRequest(ctx context.Context, draftID, origin string) (*LibraryArtifactDraft, *LibraryVersionProvenance, error) {
	if draftID != "" {
		draft, found := c.libraryStore.LibraryArtifactDraft(ctx, draftID)
		if !found {
			return nil, nil, ErrLibraryArtifactDraftNotFound
		}
		return &draft, libraryVersionProvenanceFromArtifactDraft(draft), nil
	}
	provenance, err := libraryVersionProvenanceFromOrigin(origin)
	if err != nil {
		return nil, nil, err
	}
	return nil, provenance, nil
}

func (c *ConsoleAPI) handleLibrarySkills(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		cursor, limit, err := libraryConsolePageRequest(r, libraryConsolePageKindSkills)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid library skill page"})
			return
		}
		page, err := c.libraryStore.LibraryConsoleSkillPage(r.Context(), cursor, limit)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		out := make([]librarySkillDTO, 0, len(page.Skills))
		for _, skill := range page.Skills {
			dto := librarySkillDTO{LibrarySkill: skill.Skill, ManagedBy: librarySkillManagedBy(skill.Skill.ID)}
			if latest := skill.LatestVersion; latest != nil {
				dto.LatestVersion = librarySkillVersionSummaryFromVersion(LibrarySkillVersion{
					ID: latest.ID, SkillID: skill.Skill.ID, Version: latest.Version, Digest: latest.Digest,
					RequestedCapabilities: latest.RequestedCapabilities, CreatedAt: latest.CreatedAt,
				})
			}
			dto.CurrentVersionID, dto.CurrentVersion = c.managedLibrarySkillCurrentVersion(
				r.Context(), skill.Skill.ID, dto.LatestVersion, nil,
			)
			out = append(out, dto)
		}
		writeLibraryConsolePageHeaders(w, page.NextCursor, libraryConsolePageKindSkills)
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var request struct {
			Name                  string   `json:"name"`
			Slug                  string   `json:"slug"`
			Description           string   `json:"description"`
			Content               string   `json:"content"`
			RequestedCapabilities []string `json:"requestedCapabilities"`
			DraftID               string   `json:"draftId"`
			Changelog             string   `json:"changelog"`
			Origin                string   `json:"origin"`
			// Files (inline only) or BundleBase64 (a .skill zip) make the first
			// version a bundle. Staged blob references are an MCP-lease concept
			// and are rejected here.
			Files        []LibrarySkillFileInput `json:"files"`
			BundleBase64 string                  `json:"bundleBase64"`
		}
		if !decodeLibraryBodyWithLimit(w, r, &request, libraryConsoleBundleBodyLimit) {
			return
		}
		draft, provenance, err := c.librarySkillVersionProvenanceForRequest(r.Context(), request.DraftID, request.Origin)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		if draft != nil {
			if request.Name == "" {
				request.Name = draft.Name
			}
			if request.Description == "" {
				request.Description = draft.Description
			}
			if request.Content == "" {
				request.Content = draft.Content
			}
			if len(request.RequestedCapabilities) == 0 {
				request.RequestedCapabilities = draft.RequestedCapabilities
			}
		}
		files, bundleAuthored, err := libraryConsoleSkillFiles(request.Files, request.BundleBase64)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		var skill LibrarySkill
		var version LibrarySkillVersion
		if bundleAuthored {
			// Assign, never redeclare, err here: the store call below reports
			// through the err checked after this branch.
			var content string
			var bundle LibrarySkillBundle
			content, bundle, err = normalizeLibrarySkillBundle(request.Content, files)
			if err != nil {
				writeLibraryError(w, err)
				return
			}
			applyLibrarySkillFrontMatterDefaults(&request.Name, &request.Description, content)
			if request.Slug == "" {
				request.Slug = librarySlugFromName(request.Name)
			}
			skillRecord := LibrarySkill{Slug: request.Slug, Name: request.Name, Description: request.Description, CreatedBy: libraryActorRef(actor)}
			if err := validateLibrarySkillFrontMatter(skillRecord, content, true); err != nil {
				writeLibraryError(w, err)
				return
			}
			bundleStore, supported := c.libraryStore.(LibrarySkillBundleStore)
			if !supported {
				writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "skill bundles are not supported by this store"})
				return
			}
			skill, version, err = bundleStore.CreateLibrarySkillWithInitialBundle(r.Context(), skillRecord, LibrarySkillVersion{
				Content: content, RequestedCapabilities: request.RequestedCapabilities,
				Changelog: request.Changelog, Provenance: provenance, CreatedBy: libraryActorRef(actor),
			}, bundle)
		} else {
			if request.Slug == "" {
				request.Slug = librarySlugFromName(request.Name)
			}
			skillRecord := LibrarySkill{Slug: request.Slug, Name: request.Name, Description: request.Description, CreatedBy: libraryActorRef(actor)}
			if err := validateLibrarySkillFrontMatter(skillRecord, request.Content, false); err != nil {
				writeLibraryError(w, err)
				return
			}
			skill, version, err = c.libraryStore.CreateLibrarySkillWithInitialVersion(r.Context(), skillRecord, LibrarySkillVersion{
				Content: request.Content, RequestedCapabilities: request.RequestedCapabilities,
				Changelog: request.Changelog, Provenance: provenance, CreatedBy: libraryActorRef(actor),
			})
		}
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Skill   LibrarySkill        `json:"skill"`
			Version LibrarySkillVersion `json:"version"`
		}{skill, version})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// handleLibraryResolve is the protected HTTP counterpart of the read-only MCP
// resolver. It intentionally uses POST for a logically read-only operation:
// hosted Platform actor assertions bind a JSON body and reject query strings.
// Platform or a self-hosted administrator may supply opaque runtime context,
// but this endpoint neither executes a skill nor turns a binding into a
// credential or permission grant.
func (c *ConsoleAPI) handleLibraryResolve(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var request LibrarySkillResolutionRequest
	if !decodeLibraryBody(w, r, &request) {
		return
	}
	resolution, err := ResolveLibrarySkills(r.Context(), c.libraryStore, request)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resolution)
}

func (c *ConsoleAPI) handleLibrarySkillByID(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method == http.MethodPatch {
		if _, found := c.workspaceLibrarySkill(r.Context(), r.PathValue("id")); !found {
			writeLibraryError(w, ErrLibrarySkillNotFound)
			return
		}
		// The only editable skill metadata is the description. It is the
		// display-safe "when to use" text that SKILL.md front matter must agree
		// with; name, slug, versions, bindings, and authority are not touched.
		var request struct {
			Description       *string `json:"description"`
			ExpectedUpdatedAt string  `json:"expectedUpdatedAt"`
		}
		if !decodeLibraryBody(w, r, &request) {
			return
		}
		if request.Description == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "description is required"})
			return
		}
		var expectedUpdatedAt *time.Time
		if raw := strings.TrimSpace(request.ExpectedUpdatedAt); raw != "" {
			parsed, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expectedUpdatedAt must be a valid RFC3339 timestamp"})
				return
			}
			utc := parsed.UTC()
			expectedUpdatedAt = &utc
		}
		bundleStore, supported := c.libraryStore.(LibrarySkillBundleStore)
		if !supported {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "skill metadata edits are not supported by this store"})
			return
		}
		var skill LibrarySkill
		var err error
		description := strings.TrimSpace(*request.Description)
		switch s := c.libraryStore.(type) {
		case *FileStore:
			skill, err = s.updateLibrarySkillDescriptionCAS(r.Context(), r.PathValue("id"), description, expectedUpdatedAt)
		case *PgStore:
			skill, err = s.updateLibrarySkillDescriptionCAS(r.Context(), r.PathValue("id"), description, expectedUpdatedAt)
		default:
			skill, err = bundleStore.UpdateLibrarySkillDescription(r.Context(), r.PathValue("id"), description)
		}
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, librarySkillDTO{LibrarySkill: skill, ManagedBy: librarySkillManagedBy(skill.ID)})
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	skill, found := c.workspaceLibrarySkill(r.Context(), r.PathValue("id"))
	if !found {
		writeLibraryError(w, ErrLibrarySkillNotFound)
		return
	}
	versions, err := c.libraryStore.LibrarySkillVersions(r.Context(), skill.ID)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	bindings, err := c.libraryStore.LibrarySkillBindings(r.Context(), skill.ID)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	evaluations, err := c.libraryStore.LibrarySkillEvaluations(r.Context(), skill.ID)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	latestVersion := latestLibrarySkillVersionSummary(versions)
	currentVersionID, currentVersion := c.managedLibrarySkillCurrentVersion(r.Context(), skill.ID, latestVersion, versions)
	writeJSON(w, http.StatusOK, struct {
		LibrarySkill
		Versions         []LibrarySkillVersion       `json:"versions"`
		Bindings         []LibrarySkillBinding       `json:"bindings"`
		Evaluations      []LibrarySkillEvaluation    `json:"evaluations"`
		LatestVersion    *librarySkillVersionSummary `json:"latestVersion,omitempty"`
		CurrentVersion   *librarySkillVersionSummary `json:"currentVersion,omitempty"`
		CurrentVersionID string                      `json:"currentVersionId,omitempty"`
		ManagedBy        string                      `json:"managedBy,omitempty"`
	}{
		LibrarySkill: skill, Versions: versions, Bindings: bindings, Evaluations: evaluations,
		LatestVersion: latestVersion, CurrentVersion: currentVersion, CurrentVersionID: currentVersionID,
		ManagedBy: librarySkillManagedBy(skill.ID),
	})
}

func (c *ConsoleAPI) handleLibrarySkillVersions(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	skillID := r.PathValue("id")
	skill, found := c.workspaceLibrarySkill(r.Context(), skillID)
	if !found {
		writeLibraryError(w, ErrLibrarySkillNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		versions, err := c.libraryStore.LibrarySkillVersions(r.Context(), skillID)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, versions)
	case http.MethodPost:
		var request struct {
			Content               string                  `json:"content"`
			RequestedCapabilities []string                `json:"requestedCapabilities"`
			DraftID               string                  `json:"draftId"`
			Changelog             string                  `json:"changelog"`
			Origin                string                  `json:"origin"`
			Files                 []LibrarySkillFileInput `json:"files"`
			BundleBase64          string                  `json:"bundleBase64"`
			// Description, when present and different, updates the skill record
			// in the same write as the version so SKILL.md front matter and the
			// record can be revised together.
			Description             *string `json:"description"`
			ExpectedLatestVersionID string  `json:"expectedLatestVersionId"`
		}
		if !decodeLibraryBodyWithLimit(w, r, &request, libraryConsoleBundleBodyLimit) {
			return
		}
		expectedLatestVersionID := strings.TrimSpace(request.ExpectedLatestVersionID)
		draft, provenance, err := c.librarySkillVersionProvenanceForRequest(r.Context(), request.DraftID, request.Origin)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		if draft != nil {
			if request.Content == "" {
				request.Content = draft.Content
			}
			if len(request.RequestedCapabilities) == 0 {
				request.RequestedCapabilities = draft.RequestedCapabilities
			}
		}
		files, bundleAuthored, err := libraryConsoleSkillFiles(request.Files, request.BundleBase64)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		var descriptionUpdate *string
		if request.Description != nil {
			if trimmed := strings.TrimSpace(*request.Description); trimmed != skill.Description {
				descriptionUpdate = &trimmed
				skill.Description = trimmed
			}
		}
		// A files key, even an empty list, declares the complete manifest; an
		// omitted one is refused by the store when the head has bundle files.
		filesDeclared := bundleAuthored || request.Files != nil
		var version LibrarySkillVersion
		if filesDeclared || descriptionUpdate != nil {
			// Assign, never redeclare, err here: the store call below reports
			// through the err checked after this branch.
			var content string
			var bundle LibrarySkillBundle
			content, bundle, err = normalizeLibrarySkillBundle(request.Content, files)
			if err != nil {
				writeLibraryError(w, err)
				return
			}
			if err := validateLibrarySkillFrontMatter(skill, content, bundleAuthored); err != nil {
				writeLibraryError(w, err)
				return
			}
			bundleStore, supported := c.libraryStore.(LibrarySkillBundleStore)
			if !supported {
				writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "skill bundles are not supported by this store"})
				return
			}
			bundle.SkillDescription = descriptionUpdate
			bundle.FilesDeclared = filesDeclared
			versionInput := LibrarySkillVersion{
				SkillID: skillID, Content: content, RequestedCapabilities: request.RequestedCapabilities,
				Changelog: request.Changelog, Provenance: provenance, CreatedBy: libraryActorRef(actor),
			}
			switch s := c.libraryStore.(type) {
			case *FileStore:
				version, err = s.createLibrarySkillVersionCAS(r.Context(), versionInput, &bundle, expectedLatestVersionID)
			case *PgStore:
				version, err = s.createLibrarySkillVersionCAS(r.Context(), versionInput, &bundle, expectedLatestVersionID)
			default:
				version, err = bundleStore.CreateLibrarySkillBundleVersion(r.Context(), versionInput, bundle)
			}
		} else {
			if err := validateLibrarySkillFrontMatter(skill, request.Content, false); err != nil {
				writeLibraryError(w, err)
				return
			}
			versionInput := LibrarySkillVersion{
				SkillID: skillID, Content: request.Content, RequestedCapabilities: request.RequestedCapabilities,
				Changelog: request.Changelog, Provenance: provenance, CreatedBy: libraryActorRef(actor),
			}
			switch s := c.libraryStore.(type) {
			case *FileStore:
				version, err = s.createLibrarySkillVersionCAS(r.Context(), versionInput, nil, expectedLatestVersionID)
			case *PgStore:
				version, err = s.createLibrarySkillVersionCAS(r.Context(), versionInput, nil, expectedLatestVersionID)
			default:
				version, err = c.libraryStore.CreateLibrarySkillVersion(r.Context(), versionInput)
			}
		}
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, version)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// librarySkillEvidenceCorrelationDTO is the camelCase Console view of a run
// correlation: the observed claim, never the signature or raw body.
type librarySkillEvidenceCorrelationDTO struct {
	RunID        string    `json:"runId"`
	ClientID     string    `json:"clientId"`
	ClientEpoch  string    `json:"clientEpoch"`
	BundleDigest string    `json:"bundleDigest"`
	CreatedAt    time.Time `json:"createdAt"`
}

// handleLibrarySkillEvidence shows what the Engine observed about a skill's
// use: its newest skill_run records and any host run claims naming them.
// It is evidence for an administrator, not proof of execution.
func (c *ConsoleAPI) handleLibrarySkillEvidence(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	skillID := r.PathValue("id")
	if _, found := c.workspaceLibrarySkill(r.Context(), skillID); !found {
		writeLibraryError(w, ErrLibrarySkillNotFound)
		return
	}
	runs, err := c.libraryStore.LibrarySkillRuns(r.Context(), skillID, librarySkillEvidenceRunLimit)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	if runs == nil {
		runs = []LibraryRun{}
	}
	correlations := make([]librarySkillEvidenceCorrelationDTO, 0)
	if correlationStore, ok := c.libraryStore.(LibraryRunCorrelationStore); ok && len(runs) > 0 {
		runIDs := make([]string, 0, len(runs))
		for _, run := range runs {
			runIDs = append(runIDs, run.ID)
		}
		records, err := correlationStore.LibraryRunCorrelationsForRuns(r.Context(), runIDs)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		for _, record := range records {
			correlations = append(correlations, librarySkillEvidenceCorrelationDTO{
				RunID: record.RunID, ClientID: record.ClientID, ClientEpoch: record.ClientEpoch,
				BundleDigest: record.BundleDigest, CreatedAt: record.CreatedAt,
			})
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		Runs         []LibraryRun                         `json:"runs"`
		Correlations []librarySkillEvidenceCorrelationDTO `json:"correlations"`
	}{runs, correlations})
}

func (c *ConsoleAPI) handleLibrarySkillBindings(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	skillID := r.PathValue("id")
	if _, found := c.workspaceLibrarySkill(r.Context(), skillID); !found {
		writeLibraryError(w, ErrLibrarySkillNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		bindings, err := c.libraryStore.LibrarySkillBindings(r.Context(), skillID)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, bindings)
	case http.MethodPost:
		var request struct {
			ScopeKind         string   `json:"scopeKind"`
			ScopeID           string   `json:"scopeId"`
			Mode              string   `json:"mode"`
			PinnedVersionID   string   `json:"pinnedVersionId"`
			CapabilityCeiling []string `json:"capabilityCeiling"`
			Priority          int      `json:"priority"`
		}
		if !decodeLibraryBody(w, r, &request) {
			return
		}
		binding, err := c.libraryStore.UpsertLibrarySkillBinding(r.Context(), LibrarySkillBinding{
			SkillID: skillID, ScopeKind: request.ScopeKind, ScopeID: request.ScopeID, Mode: request.Mode,
			PinnedVersionID: request.PinnedVersionID, CapabilityCeiling: request.CapabilityCeiling, Priority: request.Priority, CreatedBy: libraryActorRef(actor),
		})
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, binding)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleLibrarySkillBindingByID(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, found := c.workspaceLibrarySkill(r.Context(), r.PathValue("id")); !found {
		writeLibraryError(w, ErrLibrarySkillNotFound)
		return
	}
	if err := c.libraryStore.DeleteLibrarySkillBinding(r.Context(), r.PathValue("id"), r.PathValue("binding")); err != nil {
		writeLibraryError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (c *ConsoleAPI) handleLibrarySkillEvaluations(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	skillID := r.PathValue("id")
	if _, found := c.workspaceLibrarySkill(r.Context(), skillID); !found {
		writeLibraryError(w, ErrLibrarySkillNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		evaluations, err := c.libraryStore.LibrarySkillEvaluations(r.Context(), skillID)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, evaluations)
	case http.MethodPost:
		var request struct {
			SkillVersionID string `json:"skillVersionId"`
			Evaluator      string `json:"evaluator"`
			Score          int    `json:"score"`
			Passed         bool   `json:"passed"`
			Summary        string `json:"summary"`
			EvidenceDigest string `json:"evidenceDigest"`
		}
		if !decodeLibraryBody(w, r, &request) {
			return
		}
		evaluation, err := c.libraryStore.CreateLibrarySkillEvaluation(r.Context(), LibrarySkillEvaluation{
			SkillID: skillID, SkillVersionID: request.SkillVersionID, Evaluator: request.Evaluator, Score: request.Score,
			Passed: request.Passed, Summary: request.Summary, EvidenceDigest: request.EvidenceDigest, CreatedBy: libraryActorRef(actor),
		})
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, evaluation)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func validDraftRequestSingleLineText(value string, maxBytes int) bool {
	if len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

func validDraftRequestMultilineText(value string, maxBytes int) bool {
	return len(value) <= maxBytes && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func (c *ConsoleAPI) handleLibrarySkillDrafts(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	// Hosted Engines never call an LLM provider directly. The Platform broker
	// owns provider credentials and invokes the separately asserted import
	// route, preventing a tenant Engine environment from becoming a second
	// provider-key trust boundary.
	if c.actorVerifier != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "hosted skill drafting is provided by the Platform"})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if c.draftGenerator == nil {
		writeLibraryError(w, ErrLibraryDraftGeneratorUnavailable)
		return
	}
	var request struct {
		Name                  string   `json:"name"`
		Description           string   `json:"description"`
		Prompt                string   `json:"prompt"`
		RequestedCapabilities []string `json:"requestedCapabilities"`
	}
	if !decodeLibraryBody(w, r, &request) {
		return
	}
	if !validDraftRequestSingleLineText(request.Name, libraryMaxNameBytes) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "draft name is invalid"})
		return
	}
	if !validDraftRequestMultilineText(request.Description, libraryMaxDescriptionBytes) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "draft description is invalid"})
		return
	}
	if len(strings.TrimSpace(request.Prompt)) == 0 || !validDraftRequestMultilineText(request.Prompt, libraryMaxContentBytes) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a bounded draft prompt is required"})
		return
	}
	capabilities, err := normalizeLibraryCapabilities(request.RequestedCapabilities)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "requested capabilities are invalid"})
		return
	}
	generation, err := c.draftGenerator.GenerateSkillDraft(r.Context(), SkillDraftGenerationRequest{
		Name: request.Name, Description: request.Description, Prompt: request.Prompt, RequestedCapabilities: capabilities,
	})
	if err != nil {
		if errors.Is(err, ErrLibraryDraftGeneratorUnavailable) {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "skill draft generation failed"})
		return
	}
	draft, err := c.libraryStore.CreateLibrarySkillDraft(r.Context(), LibrarySkillDraft{
		Name: generation.Name, Description: generation.Description, Content: generation.Content,
		RequestedCapabilities: generation.RequestedCapabilities, Rationale: generation.Rationale, Assumptions: generation.Assumptions,
		Origin: LibraryDraftOriginGenerated, Generator: generation.Generator, Model: generation.Model,
		PromptDigest: libraryDigest(request.Prompt), CreatedBy: libraryActorRef(actor),
	})
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, draft)
}

// validateLibraryConsoleSourceCitation proves a caller's exact source tuple
// against the Library before a create. An unknown version is a bad request; a
// version whose digest moved on is a conflict the caller must re-read.
func (c *ConsoleAPI) validateLibraryConsoleSourceCitation(ctx context.Context, artifactID, versionID, digest string) (LibraryArtifactVersion, error) {
	if err := validateLibraryArtifactSourceReference(artifactID, versionID, digest, true); err != nil {
		return LibraryArtifactVersion{}, err
	}
	if artifactID == "" {
		return LibraryArtifactVersion{}, nil
	}
	version, found := c.libraryStore.LibraryArtifactVersion(ctx, artifactID, versionID)
	if !found {
		return LibraryArtifactVersion{}, errors.New("source artifact version was not found")
	}
	if version.Digest != digest {
		return LibraryArtifactVersion{}, ErrLibraryArtifactSourceDigestMismatch
	}
	return version, nil
}

// handleLibraryArtifactDrafts is the output counterpart of skill drafts. The
// same hosted boundary applies: a hosted Engine never calls a provider.
func (c *ConsoleAPI) handleLibraryArtifactDrafts(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	if c.actorVerifier != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "hosted artifact drafting is provided by the Platform"})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	generator, ok := c.artifactDraftGenerator()
	if !ok {
		writeLibraryError(w, ErrLibraryArtifactDraftGeneratorUnavailable)
		return
	}
	var request struct {
		Title                   string `json:"title"`
		Summary                 string `json:"summary"`
		Prompt                  string `json:"prompt"`
		Format                  string `json:"format"`
		SourceArtifactID        string `json:"sourceArtifactId"`
		SourceArtifactVersionID string `json:"sourceArtifactVersionId"`
		SourceArtifactDigest    string `json:"sourceArtifactDigest"`
	}
	if !decodeLibraryBody(w, r, &request) {
		return
	}
	if !validDraftRequestSingleLineText(request.Title, libraryMaxNameBytes) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "draft title is invalid"})
		return
	}
	if !validDraftRequestMultilineText(request.Summary, libraryMaxDescriptionBytes) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "draft summary is invalid"})
		return
	}
	if len(strings.TrimSpace(request.Prompt)) == 0 || !validDraftRequestMultilineText(request.Prompt, libraryMaxContentBytes) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a bounded draft prompt is required"})
		return
	}
	request.SourceArtifactDigest = normalizeLibraryDigestInput(request.SourceArtifactDigest)
	if request.Format == "" {
		request.Format = LibraryArtifactFormatMarkdown
	}
	if request.Format != LibraryArtifactFormatMarkdown && request.Format != LibraryArtifactFormatText {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "draft format must be markdown or text"})
		return
	}
	source, err := c.validateLibraryConsoleSourceCitation(r.Context(), request.SourceArtifactID, request.SourceArtifactVersionID, request.SourceArtifactDigest)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	generation := ArtifactDraftGenerationRequest{Title: request.Title, Summary: request.Summary, Prompt: request.Prompt, Format: request.Format}
	if request.SourceArtifactID != "" {
		// Only a text source can be shown to a generator, and only within the
		// context bound; an oversize body is refused rather than cut.
		if source.Format == LibraryArtifactFormatImage {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "an image version cannot be used as drafting context"})
			return
		}
		if len(source.Body) > libraryArtifactDraftSourceContextMaxBytes {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "source artifact version is too large to use as drafting context"})
			return
		}
		sourceArtifact, found := c.libraryStore.LibraryArtifact(r.Context(), request.SourceArtifactID)
		if !found {
			writeLibraryError(w, ErrLibraryArtifactNotFound)
			return
		}
		generation.SourceTitle, generation.SourceBody = sourceArtifact.Title, source.Body
	}
	result, err := generator.GenerateArtifactDraft(r.Context(), generation)
	if err != nil {
		if errors.Is(err, ErrLibraryArtifactDraftGeneratorUnavailable) {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "artifact draft generation failed"})
		return
	}
	format := request.Format
	if result.Format != "" && result.Format != request.Format {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "artifact draft generator returned an unexpected format"})
		return
	}
	draft, err := c.libraryStore.CreateLibraryArtifactDraft(r.Context(), LibraryArtifactDraft{
		Title: result.Title, Summary: result.Summary, Content: result.Content, Format: format,
		Rationale: result.Rationale, Assumptions: result.Assumptions,
		Origin: LibraryDraftOriginGenerated, Generator: result.Generator, Model: result.Model,
		PromptDigest:     libraryDigest(request.Prompt),
		SourceArtifactID: request.SourceArtifactID, SourceArtifactVersionID: request.SourceArtifactVersionID, SourceArtifactDigest: request.SourceArtifactDigest,
		CreatedBy: libraryActorRef(actor),
	})
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, draft)
}

// libraryArtifactDTO is the Console list row. AgentSurfaceID is a structural
// projection key (which registered client made this), exposed here because
// the administrator already sees every client; generic APIs keep omitting it.
type libraryArtifactDTO struct {
	LibraryArtifact
	AgentSurfaceID  string                         `json:"agentSurfaceId,omitempty"`
	Format          string                         `json:"format,omitempty"`
	MIMEType        string                         `json:"mimeType,omitempty"`
	LatestVersion   *libraryArtifactVersionSummary `json:"latestVersion,omitempty"`
	LatestVersionID string                         `json:"latestVersionId,omitempty"`
	RedactionStatus string                         `json:"redactionStatus,omitempty"`
	ReviewedAt      time.Time                      `json:"reviewedAt,omitzero"`
	UpdatedAt       time.Time                      `json:"updatedAt"`
}

type libraryArtifactVersionSummary struct {
	ID              string    `json:"id"`
	Version         int       `json:"version"`
	Format          string    `json:"format"`
	MIMEType        string    `json:"mimeType,omitempty"`
	Digest          string    `json:"digest"`
	SizeBytes       int64     `json:"sizeBytes"`
	RedactionStatus string    `json:"redactionStatus"`
	ReviewedAt      time.Time `json:"reviewedAt,omitzero"`
	CreatedAt       time.Time `json:"createdAt"`
}

func libraryArtifactDTOFromConsole(item LibraryConsoleArtifact) libraryArtifactDTO {
	dto := libraryArtifactDTO{LibraryArtifact: item.Artifact, AgentSurfaceID: item.Artifact.AgentSurfaceID, UpdatedAt: item.Artifact.CreatedAt}
	if latest := item.LatestVersion; latest != nil {
		dto.LatestVersion = &libraryArtifactVersionSummary{
			ID: latest.ID, Version: latest.Version, Format: latest.Format, MIMEType: latest.MIMEType, Digest: latest.Digest,
			SizeBytes: latest.SizeBytes, RedactionStatus: latest.RedactionStatus, ReviewedAt: latest.ReviewedAt, CreatedAt: latest.CreatedAt,
		}
		dto.LatestVersionID, dto.Format, dto.MIMEType, dto.RedactionStatus, dto.ReviewedAt = latest.ID, latest.Format, latest.MIMEType, latest.RedactionStatus, latest.ReviewedAt
		if latest.CreatedAt.After(dto.UpdatedAt) {
			dto.UpdatedAt = latest.CreatedAt
		}
	}
	return dto
}

func (c *ConsoleAPI) handleLibraryArtifacts(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		cursor, limit, err := libraryConsolePageRequest(r, libraryConsolePageKindArtifacts)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid library artifact page"})
			return
		}
		page, err := c.libraryStore.LibraryConsoleArtifactPage(r.Context(), cursor, limit)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		out := make([]libraryArtifactDTO, 0, len(page.Artifacts))
		for _, item := range page.Artifacts {
			out = append(out, libraryArtifactDTOFromConsole(item))
		}
		writeLibraryConsolePageHeaders(w, page.NextCursor, libraryConsolePageKindArtifacts)
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		c.createLibraryArtifact(w, r, actor)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// createLibraryArtifact accepts three shapes on one route: a text body (with
// optional draft, changelog, and exact source citation), a canonical image,
// or the legacy provenance-ledger form that names an existing run. Only the
// human origin may cite a source or carry an image, and the Engine derives
// that human run itself.
func (c *ConsoleAPI) createLibraryArtifact(w http.ResponseWriter, r *http.Request, actor PlatformActor) {
	var request struct {
		Title                   string `json:"title"`
		Summary                 string `json:"summary"`
		Origin                  string `json:"origin"`
		RunID                   string `json:"runId"`
		SkillID                 string `json:"skillId"`
		SkillVersionID          string `json:"skillVersionId"`
		BindingID               string `json:"bindingId"`
		Format                  string `json:"format"`
		Body                    string `json:"body"`
		DraftID                 string `json:"draftId"`
		Changelog               string `json:"changelog"`
		SourceArtifactID        string `json:"sourceArtifactId"`
		SourceArtifactVersionID string `json:"sourceArtifactVersionId"`
		SourceArtifactDigest    string `json:"sourceArtifactDigest"`
		MIMEType                string `json:"mimeType"`
		DataBase64              string `json:"dataBase64"`
		AltText                 string `json:"altText"`
	}
	if !decodeLibraryBody(w, r, &request) {
		return
	}
	actorRef := libraryActorRef(actor)
	if request.Origin == "" {
		request.Origin = LibraryArtifactOriginHuman
	}
	request.SourceArtifactDigest = normalizeLibraryDigestInput(request.SourceArtifactDigest)
	isImage := request.MIMEType != "" || request.DataBase64 != ""
	if isImage {
		if request.Body != "" || (request.Format != "" && request.Format != LibraryArtifactFormatImage) || request.DraftID != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "an image artifact carries image bytes only, not a text body or draft"})
			return
		}
		if request.Origin != LibraryArtifactOriginHuman || request.RunID != "" || request.SkillID != "" || request.SkillVersionID != "" || request.BindingID != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "console image artifacts are recorded with human provenance"})
			return
		}
		mediaStore, supported := c.libraryStore.(LibraryArtifactMediaStore)
		if !supported {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "artifact media is not supported by this store"})
			return
		}
		image, err := normalizeLibraryArtifactImage(request.MIMEType, request.DataBase64)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		altText, err := normalizeLibraryArtifactImageAltText(request.AltText)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		if _, err := c.validateLibraryConsoleSourceCitation(r.Context(), request.SourceArtifactID, request.SourceArtifactVersionID, request.SourceArtifactDigest); err != nil {
			writeLibraryError(w, err)
			return
		}
		_, artifact, version, err := mediaStore.CreateLibraryHumanImageArtifactWithInitialVersion(r.Context(), LibraryArtifact{
			Title: request.Title, Summary: request.Summary, Origin: LibraryArtifactOriginHuman,
			SourceArtifactID: request.SourceArtifactID, SourceArtifactVersionID: request.SourceArtifactVersionID, SourceArtifactDigest: request.SourceArtifactDigest,
			CreatedBy: actorRef,
		}, image, altText)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Artifact LibraryArtifact        `json:"artifact"`
			Version  LibraryArtifactVersion `json:"version"`
		}{artifact, version})
		return
	}

	draft, provenance, err := c.libraryArtifactVersionProvenanceForRequest(r.Context(), request.DraftID, "")
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	if draft != nil {
		if request.Title == "" {
			request.Title = draft.Title
		}
		if request.Summary == "" {
			request.Summary = draft.Summary
		}
		if request.Body == "" {
			request.Body = draft.Content
		}
		if request.Format == "" {
			request.Format = draft.Format
		}
		if request.SourceArtifactID == "" && request.SourceArtifactVersionID == "" && request.SourceArtifactDigest == "" {
			request.SourceArtifactID, request.SourceArtifactVersionID, request.SourceArtifactDigest = draft.SourceArtifactID, draft.SourceArtifactVersionID, draft.SourceArtifactDigest
		}
	}
	version := LibraryArtifactVersion{Format: request.Format, Body: request.Body, Changelog: request.Changelog, Provenance: provenance, CreatedBy: actorRef}
	hasSource := request.SourceArtifactID != "" || request.SourceArtifactVersionID != "" || request.SourceArtifactDigest != ""
	if hasSource {
		if request.Origin != LibraryArtifactOriginHuman || request.RunID != "" || request.SkillID != "" || request.SkillVersionID != "" || request.BindingID != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a console source citation is recorded on a derived human run"})
			return
		}
		if _, err := c.validateLibraryConsoleSourceCitation(r.Context(), request.SourceArtifactID, request.SourceArtifactVersionID, request.SourceArtifactDigest); err != nil {
			writeLibraryError(w, err)
			return
		}
		_, artifact, created, err := c.libraryStore.CreateLibraryHumanArtifactWithInitialVersion(r.Context(), LibraryArtifact{
			Title: request.Title, Summary: request.Summary, Origin: LibraryArtifactOriginHuman,
			SourceArtifactID: request.SourceArtifactID, SourceArtifactVersionID: request.SourceArtifactVersionID, SourceArtifactDigest: request.SourceArtifactDigest,
			CreatedBy: actorRef,
		}, version)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			Artifact LibraryArtifact        `json:"artifact"`
			Version  LibraryArtifactVersion `json:"version"`
		}{artifact, created})
		return
	}
	artifact, created, err := c.libraryStore.CreateLibraryArtifactWithInitialVersion(r.Context(), LibraryArtifact{
		Title: request.Title, Summary: request.Summary, Origin: request.Origin, RunID: request.RunID,
		SkillID: request.SkillID, SkillVersionID: request.SkillVersionID, BindingID: request.BindingID, CreatedBy: actorRef,
	}, version)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Artifact LibraryArtifact        `json:"artifact"`
		Version  LibraryArtifactVersion `json:"version"`
	}{artifact, created})
}

func (c *ConsoleAPI) handleLibraryArtifactByID(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	artifact, found := c.libraryStore.LibraryArtifact(r.Context(), r.PathValue("id"))
	if !found {
		writeLibraryError(w, ErrLibraryArtifactNotFound)
		return
	}
	versions, err := c.libraryStore.LibraryArtifactVersions(r.Context(), artifact.ID)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	if versions == nil {
		versions = []LibraryArtifactVersion{}
	}
	citedBy, err := c.libraryStore.LibraryArtifactCitations(r.Context(), artifact.ID, libraryArtifactCitedByLimit)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	if citedBy == nil {
		citedBy = []LibraryArtifactCitation{}
	}
	writeJSON(w, http.StatusOK, struct {
		LibraryArtifact
		AgentSurfaceID string                    `json:"agentSurfaceId,omitempty"`
		Versions       []LibraryArtifactVersion  `json:"versions"`
		CitedBy        []LibraryArtifactCitation `json:"citedBy"`
	}{artifact, artifact.AgentSurfaceID, versions, citedBy})
}

func (c *ConsoleAPI) handleLibraryArtifactVersions(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	artifactID := r.PathValue("id")
	if _, found := c.libraryStore.LibraryArtifact(r.Context(), artifactID); !found {
		writeLibraryError(w, ErrLibraryArtifactNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		versions, err := c.libraryStore.LibraryArtifactVersions(r.Context(), artifactID)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, versions)
	case http.MethodPost:
		var request struct {
			Format                  string `json:"format"`
			Body                    string `json:"body"`
			DraftID                 string `json:"draftId"`
			Changelog               string `json:"changelog"`
			Origin                  string `json:"origin"`
			MIMEType                string `json:"mimeType"`
			DataBase64              string `json:"dataBase64"`
			AltText                 string `json:"altText"`
			ExpectedLatestVersionID string `json:"expectedLatestVersionId"`
		}
		if !decodeLibraryBody(w, r, &request) {
			return
		}
		expectedLatestVersionID := strings.TrimSpace(request.ExpectedLatestVersionID)
		draft, provenance, err := c.libraryArtifactVersionProvenanceForRequest(r.Context(), request.DraftID, request.Origin)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		if request.MIMEType != "" || request.DataBase64 != "" {
			if request.Body != "" || (request.Format != "" && request.Format != LibraryArtifactFormatImage) || draft != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "an image version carries image bytes only, not a text body or draft"})
				return
			}
			mediaStore, supported := c.libraryStore.(LibraryArtifactMediaStore)
			if !supported {
				writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "artifact media is not supported by this store"})
				return
			}
			image, err := normalizeLibraryArtifactImage(request.MIMEType, request.DataBase64)
			if err != nil {
				writeLibraryError(w, err)
				return
			}
			version, err := mediaStore.CreateLibraryHumanImageArtifactVersion(r.Context(), LibraryHumanImageArtifactVersionCreateRequest{
				ArtifactID: artifactID, Image: image, AltText: request.AltText, CreatedBy: libraryActorRef(actor),
				Changelog: request.Changelog, Provenance: provenance,
				ExpectedLatestVersionID: expectedLatestVersionID,
			})
			if err != nil {
				writeLibraryError(w, err)
				return
			}
			writeJSON(w, http.StatusCreated, version)
			return
		}
		if draft != nil {
			if request.Body == "" {
				request.Body = draft.Content
			}
			if request.Format == "" {
				request.Format = draft.Format
			}
		}
		versionInput := LibraryArtifactVersion{
			ArtifactID: artifactID, Format: request.Format, Body: request.Body,
			Changelog: request.Changelog, Provenance: provenance, CreatedBy: libraryActorRef(actor),
		}
		var version LibraryArtifactVersion
		switch s := c.libraryStore.(type) {
		case *FileStore:
			version, err = s.createLibraryArtifactVersionCAS(r.Context(), versionInput, expectedLatestVersionID)
		case *PgStore:
			version, err = s.createLibraryArtifactVersionCAS(r.Context(), versionInput, expectedLatestVersionID)
		default:
			version, err = c.libraryStore.CreateLibraryArtifactVersion(r.Context(), versionInput)
		}
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, version)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// handleLibraryArtifactMedia returns one image version's canonical bytes to
// the administrator Console. Authorization is the parent artifact/version,
// never a blob locator. PNG/JPEG render inline; SVG is always an attachment
// under a no-script policy so the Console never executes stored markup.
func (c *ConsoleAPI) handleLibraryArtifactMedia(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	mediaStore, supported := c.libraryStore.(LibraryArtifactMediaStore)
	if !supported {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "artifact media is not supported by this store"})
		return
	}
	artifactID, versionID := r.PathValue("id"), r.PathValue("versionId")
	if _, found := c.libraryStore.LibraryArtifact(r.Context(), artifactID); !found {
		writeLibraryError(w, ErrLibraryArtifactNotFound)
		return
	}
	version, found := c.libraryStore.LibraryArtifactVersion(r.Context(), artifactID, versionID)
	if !found || version.Format != LibraryArtifactFormatImage {
		writeLibraryError(w, ErrLibraryArtifactVersionNotFound)
		return
	}
	media, found, err := mediaStore.LibraryArtifactMedia(r.Context(), artifactID, versionID)
	if err != nil || !found || validateLibraryArtifactMediaForVersion(version, media) != nil {
		writeLibraryError(w, libraryArtifactMediaUnavailableError(err))
		return
	}
	bytes, found, err := mediaStore.LibraryArtifactImageBytes(r.Context(), artifactID, versionID)
	if err != nil || !found || validateLibraryArtifactMediaBytes(media, bytes) != nil {
		writeLibraryError(w, libraryArtifactMediaUnavailableError(err))
		return
	}
	filename := version.ID + libraryArtifactMediaExtension(media.MIMEType)
	disposition := "inline"
	if media.DeliveryMode == libraryArtifactImageDeliveryDownloadOnly {
		disposition = "attachment"
	}
	w.Header().Set("Content-Type", media.MIMEType)
	w.Header().Set("Content-Length", strconv.Itoa(len(bytes)))
	w.Header().Set("Content-Disposition", disposition+`; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bytes)
}

func libraryArtifactMediaExtension(mimeType string) string {
	switch mimeType {
	case libraryArtifactImageMIMEPNG:
		return ".png"
	case libraryArtifactImageMIMEJPEG:
		return ".jpg"
	case libraryArtifactImageMIMESVG:
		return ".svg"
	default:
		return ""
	}
}

// handleLibraryArtifactGrants manages delegated private reads for a durable,
// subject-bound MCP client. A browser supplies an exact artifact version ID;
// the Engine reads and stores its digest, so a grant can never mean "latest".
func (c *ConsoleAPI) handleLibraryArtifactGrants(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	artifactID := r.PathValue("id")
	artifact, found := c.libraryStore.LibraryArtifact(r.Context(), artifactID)
	if !found || artifact.ContentKind == LibraryContentChatReply {
		writeLibraryError(w, ErrLibraryArtifactNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		grants, err := c.libraryStore.LibraryArtifactGrants(r.Context(), artifactID)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, grants)
	case http.MethodPost:
		var request struct {
			ArtifactVersionID string `json:"artifactVersionId"`
			AgentSurfaceID    string `json:"agentSurfaceId"`
		}
		if !decodeLibraryBody(w, r, &request) {
			return
		}
		version, found := c.libraryStore.LibraryArtifactVersion(r.Context(), artifactID, request.ArtifactVersionID)
		if !found {
			writeLibraryError(w, ErrLibraryArtifactVersionNotFound)
			return
		}
		// The durable store repeats this check transactionally. The console
		// makes the external contract explicit: a target must be the exact
		// opaque registration ID, never a public endpoint slug or a subject.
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
		grant, err := c.libraryStore.CreateLibraryArtifactGrant(r.Context(), LibraryArtifactGrant{
			ArtifactID: artifactID, ArtifactVersionID: version.ID, ArtifactVersionDigest: version.Digest,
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

func (c *ConsoleAPI) handleLibraryArtifactGrantRevoke(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	grant, err := c.libraryStore.RevokeLibraryArtifactGrant(r.Context(), r.PathValue("id"), r.PathValue("grant"), libraryActorRef(actor), time.Now().UTC())
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grant)
}

func (c *ConsoleAPI) handleLibraryArtifactReview(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		ArtifactVersionID       string `json:"artifactVersionId"`
		Status                  string `json:"status"`
		Comment                 string `json:"comment"`
		ExpectedLatestVersionID string `json:"expectedLatestVersionId"`
		ExpectedRedactionStatus string `json:"expectedRedactionStatus"`
	}
	if !decodeLibraryBody(w, r, &request) {
		return
	}
	expectedLatestVersionID := strings.TrimSpace(request.ExpectedLatestVersionID)
	expectedRedactionStatus := strings.TrimSpace(request.ExpectedRedactionStatus)
	switch expectedRedactionStatus {
	case "", LibraryRedactionPending, LibraryRedactionApproved, LibraryRedactionRejected:
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expectedRedactionStatus must be pending, approved, or rejected"})
		return
	}
	var (
		version LibraryArtifactVersion
		err     error
	)
	now := time.Now().UTC()
	switch s := c.libraryStore.(type) {
	case *FileStore:
		version, err = s.reviewLibraryArtifactVersionCAS(r.Context(), r.PathValue("id"), request.ArtifactVersionID, request.Status, libraryActorRef(actor), request.Comment, now, expectedLatestVersionID, expectedRedactionStatus)
	case *PgStore:
		version, err = s.reviewLibraryArtifactVersionCAS(r.Context(), r.PathValue("id"), request.ArtifactVersionID, request.Status, libraryActorRef(actor), request.Comment, now, expectedLatestVersionID, expectedRedactionStatus)
	default:
		version, err = c.libraryStore.ReviewLibraryArtifactVersionWithComment(r.Context(), r.PathValue("id"), request.ArtifactVersionID, request.Status, libraryActorRef(actor), request.Comment, now)
	}
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, version)
}

func (c *ConsoleAPI) handleLibraryPublicationCandidate(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// A hosted candidate contains the artifact body after it has passed the
	// Engine review gate. It is an Engine-to-Platform handoff, never a browser
	// management read: Platform alone decides whether to mint or revoke a
	// public link. Self-hosted engines retain their local-admin behavior.
	if c.actorVerifier != nil && (actor.Role != "service" || actor.UserID != platformServiceActorID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "publication candidates require the Platform service"})
		return
	}
	candidate, err := c.libraryStore.LibraryPublicationCandidate(r.Context(), r.PathValue("id"))
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, candidate)
}

func (c *ConsoleAPI) handleLibraryPublicationClaim(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// This is deliberately narrower than a general Platform Library write.
	// The service may only compare-and-claim the version/digest it just read
	// through the candidate route, then receive the safe snapshot to persist.
	if c.actorVerifier != nil && (actor.Role != "service" || actor.UserID != platformServiceActorID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "publication claims require the Platform service"})
		return
	}
	var request struct {
		ArtifactVersionID string `json:"artifactVersionId"`
		Digest            string `json:"digest"`
	}
	if !decodeLibraryBody(w, r, &request) {
		return
	}
	request.ArtifactVersionID = strings.TrimSpace(request.ArtifactVersionID)
	request.Digest = strings.TrimSpace(request.Digest)
	if request.ArtifactVersionID == "" || request.Digest == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "artifactVersionId and digest are required"})
		return
	}
	candidate, err := c.libraryStore.ClaimLibraryPublicationCandidate(
		r.Context(),
		r.PathValue("id"),
		request.ArtifactVersionID,
		request.Digest,
	)
	if err != nil {
		writeLibraryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, candidate)
}

func (c *ConsoleAPI) handleLibraryRuns(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireLibraryAdministrator(w, r)
	if !ok || !c.librarySupported(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		cursor, limit, err := libraryConsolePageRequest(r, libraryConsolePageKindRuns)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid library run page"})
			return
		}
		page, err := c.libraryStore.LibraryConsoleRunPage(r.Context(), cursor, limit)
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeLibraryConsolePageHeaders(w, page.NextCursor, libraryConsolePageKindRuns)
		writeJSON(w, http.StatusOK, page.Runs)
	case http.MethodPost:
		var request struct {
			Origin                string   `json:"origin"`
			SkillID               string   `json:"skillId"`
			SkillVersionID        string   `json:"skillVersionId"`
			BindingID             string   `json:"bindingId"`
			SurfaceRef            string   `json:"surfaceRef"`
			EffectiveCapabilities []string `json:"effectiveCapabilities"`
			Status                string   `json:"status"`
			InputDigest           string   `json:"inputDigest"`
			OutputDigest          string   `json:"outputDigest"`
		}
		if !decodeLibraryBody(w, r, &request) {
			return
		}
		// This browser/admin endpoint is a manual provenance ledger, not an
		// execution runtime. In particular, accepting a caller-supplied
		// skill/version/binding tuple here would let an administrator fabricate
		// a trusted skill execution record. A future runtime adapter must have
		// a distinct, authenticated ingestion boundary before it may create
		// skill_run provenance.
		switch request.Origin {
		case LibraryRunOriginHuman, LibraryRunOriginAutomation:
			// These source classes are useful for recording a manual action or
			// an external automation, but they are not a claim about a Library
			// skill or a credential-bearing runtime.
		case LibraryRunOriginSkillRun, LibraryRunOriginAgentDirect:
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "this run provenance is reserved for a trusted runtime"})
			return
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "run origin must be human or automation"})
			return
		}
		if request.SkillID != "" || request.SkillVersionID != "" || request.BindingID != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "manual runs cannot claim skill provenance"})
			return
		}
		if len(request.EffectiveCapabilities) != 0 {
			// Effective capabilities are evidence from a trusted runtime that
			// independently authorized each action. A browser/API caller has no
			// such authority, so rejecting rather than silently dropping them
			// makes the provenance boundary explicit.
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "manual runs cannot claim effective capabilities"})
			return
		}
		run, err := c.libraryStore.CreateLibraryRun(r.Context(), LibraryRun{
			Origin: request.Origin, SkillID: request.SkillID, SkillVersionID: request.SkillVersionID, BindingID: request.BindingID,
			ActorRef: libraryActorRef(actor), SurfaceRef: request.SurfaceRef,
			Status: request.Status, InputDigest: request.InputDigest, OutputDigest: request.OutputDigest,
		})
		if err != nil {
			writeLibraryError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, run)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (c *ConsoleAPI) handleLibraryRunByID(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	run, found := c.libraryStore.LibraryRun(r.Context(), r.PathValue("id"))
	if !found {
		writeLibraryError(w, ErrLibraryRunNotFound)
		return
	}
	writeJSON(w, http.StatusOK, run)
}

// libraryConsoleSkillFiles decodes the Console's bundle inputs: inline files
// or one .skill zip, never both, and never a staged blob reference (which is
// an MCP-lease concept). It reports whether the caller authored a bundle.
func libraryConsoleSkillFiles(inputs []LibrarySkillFileInput, bundleBase64 string) ([]LibrarySkillFileContent, bool, error) {
	bundleBase64 = strings.TrimSpace(bundleBase64)
	if bundleBase64 != "" && len(inputs) > 0 {
		return nil, false, fmt.Errorf("%w: supply files or bundleBase64, not both", ErrLibrarySkillBundleInvalid)
	}
	if bundleBase64 != "" {
		if len(bundleBase64) > base64.StdEncoding.EncodedLen(libraryMaxSkillBundleZipBytes)+4 {
			return nil, false, fmt.Errorf("%w: bundle exceeds %d bytes", ErrLibrarySkillBundleTooLarge, libraryMaxSkillBundleZipBytes)
		}
		archive, err := base64.StdEncoding.DecodeString(bundleBase64)
		if err != nil {
			return nil, false, fmt.Errorf("%w: bundleBase64 is not standard base64", ErrLibrarySkillBundleInvalid)
		}
		files, err := parseLibrarySkillBundleZip(archive)
		if err != nil {
			return nil, false, err
		}
		return files, true, nil
	}
	if len(inputs) == 0 {
		return nil, false, nil
	}
	inline, refs, err := decodeLibrarySkillFileInputs(inputs)
	if err != nil {
		return nil, false, err
	}
	if len(refs) > 0 {
		return nil, false, fmt.Errorf("%w: blobId references are accepted only through the MCP authoring lease", ErrLibrarySkillBundleInvalid)
	}
	return inline, true, nil
}

// handleLibrarySkillVersionFile returns one bundle file of one immutable
// version as an attachment. Every file, including Markdown and SVG, is
// delivered under nosniff and a no-script CSP: the Console never renders a
// bundle file, it only lets an administrator download or diff it.
func (c *ConsoleAPI) handleLibrarySkillVersionFile(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	bundleStore, supported := c.libraryStore.(LibrarySkillBundleStore)
	if !supported {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "skill bundles are not supported by this store"})
		return
	}
	skillID, versionID := r.PathValue("id"), r.PathValue("versionId")
	if _, found := c.workspaceLibrarySkill(r.Context(), skillID); !found {
		writeLibraryError(w, ErrLibrarySkillNotFound)
		return
	}
	filePath, err := normalizeLibrarySkillPath(r.PathValue("path"))
	if err != nil {
		writeLibraryError(w, ErrLibrarySkillFileNotFound)
		return
	}
	if _, found := c.libraryStore.LibrarySkillVersion(r.Context(), skillID, versionID); !found {
		writeLibraryError(w, ErrLibrarySkillVersionNotFound)
		return
	}
	data, file, found, err := bundleStore.LibrarySkillFileBytes(r.Context(), skillID, versionID, filePath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "skill file is unavailable"})
		return
	}
	if !found {
		writeLibraryError(w, ErrLibrarySkillFileNotFound)
		return
	}
	contentType := file.ContentType
	if LibrarySkillFileIsText(contentType) {
		contentType += "; charset=utf-8"
	}
	w.Header().Set("X-Synaxis-File-Digest", file.Digest)
	writeLibraryAttachment(w, contentType, path.Base(file.Path), data)
}

// handleLibrarySkillVersionBundle returns a deterministic .skill zip of one
// immutable version. Repeated downloads of the same version are identical and
// every entry's bytes match the stored manifest digests.
func (c *ConsoleAPI) handleLibrarySkillVersionBundle(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireLibraryAdministrator(w, r); !ok || !c.librarySupported(w) {
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	bundleStore, supported := c.libraryStore.(LibrarySkillBundleStore)
	if !supported {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "skill bundles are not supported by this store"})
		return
	}
	skillID, versionID := r.PathValue("id"), r.PathValue("versionId")
	skill, found := c.workspaceLibrarySkill(r.Context(), skillID)
	if !found {
		writeLibraryError(w, ErrLibrarySkillNotFound)
		return
	}
	version, found := c.libraryStore.LibrarySkillVersion(r.Context(), skillID, versionID)
	if !found {
		writeLibraryError(w, ErrLibrarySkillVersionNotFound)
		return
	}
	archive, err := buildLibrarySkillBundleZip(skill.Slug, version, func(file LibrarySkillFile) ([]byte, error) {
		data, _, found, err := bundleStore.LibrarySkillFileBytes(r.Context(), skillID, versionID, file.Path)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, ErrLibrarySkillFileNotFound
		}
		return data, nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "skill bundle is unavailable"})
		return
	}
	w.Header().Set("X-Synaxis-Manifest-Digest", version.ManifestDigest)
	writeLibraryAttachment(w, "application/zip", skill.Slug+".skill", archive)
}

func writeLibraryAttachment(w http.ResponseWriter, contentType, filename string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(filename, `"`, "")+`"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

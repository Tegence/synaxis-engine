package engine

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxToolReviewAccepts    = 2000
	maxToolReviewFieldBytes = 256
)

type toolReviewDTO struct {
	Connection      string          `json:"connection"`
	ConnectionScope ConnectionScope `json:"connectionScope,omitempty"`
	Revision        int64           `json:"revision,omitempty"`
	Hold            bool            `json:"hold"`
	ListedAt        time.Time       `json:"listedAt"`
	ReviewedAt      time.Time       `json:"reviewedAt"`
	// HoldChanged and AcceptedChanges answer a decision: what it really
	// changed, so Platform logs no row for a repeat.
	HoldChanged     *bool       `json:"holdChanged,omitempty"`
	AcceptedChanges *int        `json:"acceptedChanges,omitempty"`
	NotLive         *notLiveDTO `json:"notLive,omitempty"`
	// Changes stays last: it can be long, and Platform reads only the start.
	Changes []ToolChange `json:"changes"`
}

// notLiveDTO says that a decision is saved but the connection's tools could
// not be listed again, so agents do not see its effect yet. The projection
// sync retries.
type notLiveDTO struct {
	Error    string `json:"error"`
	Code     string `json:"code"`
	Recovery string `json:"recovery"`
}

func newNotLiveDTO(account string, err error) *notLiveDTO {
	_, code, sentence, recovery := toolListingFailurePresentation(account, err)
	return &notLiveDTO{Error: sentence, Code: code, Recovery: recovery}
}

func newToolReviewDTO(r ToolReview) toolReviewDTO {
	return toolReviewDTO{Connection: r.Account, Hold: r.Hold, ListedAt: r.SeenAt, ReviewedAt: r.ReviewedAt, Changes: r.changes()}
}

func (d toolReviewDTO) withAccount(a Account) toolReviewDTO {
	if a.Name != "" {
		// An old connection stores no scope and is shared; say so. One that
		// cannot be read stays absent, which Platform reads as private.
		d.ConnectionScope, _ = normalizedConnectionScope(a.ConnectionScope)
		d.Revision = a.Revision
	}
	return d
}

// toolReviewSummary is one connection's row in GET /api/tool-reviews.
type toolReviewSummary struct {
	Connection string `json:"connection"`
	Hold       bool   `json:"hold"`
	Added      int    `json:"added"`
	Changed    int    `json:"changed"`
	Removed    int    `json:"removed"`
	Suspicious int    `json:"suspicious"`
}

// handleToolReviews answers GET /api/tool-reviews: the unreviewed counts of
// every connection the actor manages. It reads durable state only.
func (c *ConsoleAPI) handleToolReviews(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	out := []toolReviewSummary{}
	reviews, ok := c.store.(ToolReviewStore)
	if !ok {
		writeJSON(w, http.StatusOK, out)
		return
	}
	stored, err := reviews.ToolReviews(r.Context())
	if err != nil {
		log.Printf("engine: list tool reviews: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not read tool reviews"})
		return
	}
	accounts := map[string]Account{}
	for _, a := range c.store.Accounts() {
		accounts[a.Name] = a
	}
	for _, review := range stored {
		a, live := accounts[review.Account]
		if !live || a.IncarnationID != review.IncarnationID || !c.canManageAccount(r.Context(), actor, a) {
			continue
		}
		row := toolReviewSummary{Connection: review.Account, Hold: review.Hold}
		for _, change := range review.changes() {
			switch change.Kind {
			case toolChangeAdded:
				row.Added++
			case toolChangeChanged:
				row.Changed++
			case toolChangeRemoved:
				row.Removed++
			}
			if change.After != nil && len(change.After.Suspicious) > 0 {
				row.Suspicious++
			}
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, out)
}

// handleToolReview serves /api/servers/{id}/tool-review. GET returns what
// changed since the last review. POST {accept: [{tool, fingerprint}], hold}
// applies both parts together; a fingerprint that is no longer the listed one
// answers 409 and changes nothing.
func (c *ConsoleAPI) handleToolReview(w http.ResponseWriter, r *http.Request) {
	account, _, ok := c.managedAccount(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	reviews, ok := c.store.(ToolReviewStore)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "tool review is not supported by this store"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		review, found, err := c.gw.toolReview(r.Context(), account)
		if err != nil {
			writeToolReviewError(w, account.Name, err)
			return
		}
		if !found {
			writeToolReviewError(w, account.Name, ErrToolReviewMissing)
			return
		}
		writeJSON(w, http.StatusOK, newToolReviewDTO(review).withAccount(account))
	case http.MethodPost:
		var req struct {
			Accept []ToolAcceptance `json:"accept"`
			Hold   *bool            `json:"hold"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if len(req.Accept) == 0 && req.Hold == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "accept or hold is required"})
			return
		}
		if len(req.Accept) > maxToolReviewAccepts {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many tool review acceptances"})
			return
		}
		seenTools := make(map[string]bool, len(req.Accept))
		normalizedAccept := make([]ToolAcceptance, 0, len(req.Accept))
		for _, accept := range req.Accept {
			if hasDisallowedSingleLineRunes(accept.Tool) || hasDisallowedSingleLineRunes(accept.Fingerprint) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid tool review acceptance"})
				return
			}
			toolName := strings.TrimSpace(accept.Tool)
			fingerprint := strings.TrimSpace(accept.Fingerprint)
			if toolName == "" || len(toolName) > maxToolReviewFieldBytes || !utf8.ValidString(toolName) ||
				fingerprint == "" || len(fingerprint) > maxToolReviewFieldBytes || !utf8.ValidString(fingerprint) ||
				seenTools[toolName] {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid tool review acceptance"})
				return
			}
			seenTools[toolName] = true
			normalizedAccept = append(normalizedAccept, ToolAcceptance{Tool: toolName, Fingerprint: fingerprint})
		}
		review, err := reviews.DecideToolReview(r.Context(), account.Name, account.IncarnationID, ToolReviewDecision{
			Accept: normalizedAccept,
			Hold:   req.Hold,
			At:     time.Now().UTC().Truncate(time.Microsecond),
		})
		if err != nil {
			writeToolReviewError(w, account.Name, err)
			return
		}
		holdChanged, acceptedChanges := review.holdChanged, review.acceptedChanges
		answer := func(review ToolReview, account Account, notLive *notLiveDTO) {
			dto := newToolReviewDTO(review).withAccount(account)
			dto.HoldChanged, dto.AcceptedChanges, dto.NotLive = &holdChanged, &acceptedChanges, notLive
			writeJSON(w, http.StatusOK, dto)
		}
		stored, live := c.store.Account(account.Name)
		if live && review.Hold {
			if held := review.heldTools(); len(held) > 0 {
				c.gw.cleanupAccountLifecycle(
					r.Context(),
					stored.Name,
					endpointCleanupActor(r.Context()),
					"tool was placed on hold pending review",
					func(call PendingCall) bool { return held[call.Tool] },
					false,
					nil,
				)
				cleanupCtx, cancel := approvalWriteContext(r.Context())
				if _, err := c.gw.withdrawAccountRetries(cleanupCtx, stored.Name, slices.Collect(maps.Keys(held))); err != nil {
					log.Printf("engine: withdraw retry approvals for held tools on %q: %v", stored.Name, err)
				}
				cancel()
			}
		}
		// Only holding makes the live tools depend on the decision. Following
		// the account's own state lets a retry repair a listing that failed.
		if live && (review.Hold || req.Hold != nil) && !c.gw.accountProjected(stored) {
			if err := c.gw.refreshAccountTools(r.Context(), account.Name); err != nil {
				if review.Hold && c.gw.reprojectCachedAccountTools(r.Context(), stored) {
					log.Printf("engine: tool review account=%q: live refresh failed (%v); reprojected cached snapshot to enforce hold", account.Name, err)
					if refreshed, ok := c.store.Account(account.Name); ok {
						stored = refreshed
					}
					if latest, found, err := c.gw.toolReview(r.Context(), stored); err == nil && found {
						review = latest
					}
					answer(review, stored, nil)
					return
				}
				answer(review, stored, newNotLiveDTO(account.Name, err))
				return
			}
			if refreshed, ok := c.store.Account(account.Name); ok {
				stored = refreshed
			}
			if latest, found, err := c.gw.toolReview(r.Context(), stored); err == nil && found {
				review = latest // the refresh listed the provider again
			}
		}
		resultAccount := account
		if live {
			resultAccount = stored
		}
		answer(review, resultAccount, nil)
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func writeToolReviewError(w http.ResponseWriter, account string, err error) {
	switch {
	case errors.Is(err, ErrToolReviewStale):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "The provider changed this tool again. Review the latest version.", "code": "tool_review_stale"})
	case errors.Is(err, ErrAccountIncarnation):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; refresh and try again"})
	case errors.Is(err, ErrToolReviewMissing):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "This connection's tools have not been listed yet.", "code": "tool_review_missing"})
	default:
		log.Printf("engine: tool review account=%q: %v", account, err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not save or read the tool review"})
	}
}

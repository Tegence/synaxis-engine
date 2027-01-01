package engine

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"
)

// Console API for standing allowances (allowances.go):
//
//	GET  /api/approval-allowances               active allowances the actor manages
//	POST /api/approvals/{id}/always-allow        grant from a parked call, then approve it
//	POST /api/approval-allowances/{id}/revoke    revoke; the next call parks again
//
// Authority is the same as deciding the call: a workspace administrator, or
// an operator who manages the allowance's account. It is checked directly
// against the account, not through approval visibility, because a timed-out
// row switches to caller-ownership visibility while its gate is unchanged.
// Unmanaged rows answer 404 so accounts cannot be probed.

// approvalAllowanceDTO names the scope; the binding identifiers stay in the
// Engine.
type approvalAllowanceDTO struct {
	ID               string     `json:"id"`
	Connector        string     `json:"connector"`
	EndpointKind     string     `json:"endpointKind"`
	Account          string     `json:"account"`
	Tool             string     `json:"tool"`
	GrantedAt        time.Time  `json:"grantedAt"`
	GrantedBy        string     `json:"grantedBy"`
	GrantedVia       string     `json:"grantedVia"`
	SourceApprovalID string     `json:"sourceApprovalId,omitempty"`
	Calls            int64      `json:"calls"`
	LastUsedAt       *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt        *time.Time `json:"revokedAt,omitempty"`
	// Live is false when the account or endpoint the allowance was bound to
	// has changed. Such an allowance is inert; revoke it to tidy up.
	Live bool `json:"live"`
	// Paused is true when a not-live allowance still matches its binding but a
	// workspace policy, an egress hold, an unreviewed tool change or a failed
	// read keeps it from applying. It works again once that lifts, so it is not
	// one to tidy up.
	Paused bool `json:"paused,omitempty"`
	// PausedReason names a specific review hold (such as "tool_changed").
	PausedReason string `json:"pausedReason,omitempty"`
	// Transitioned is set on revoke responses so Platform records one audit
	// event per active->revoked transition.
	Transitioned *bool `json:"transitioned,omitempty"`
}

func newApprovalAllowanceDTO(a ApprovalAllowance, live bool) approvalAllowanceDTO {
	return approvalAllowanceDTO{
		ID: a.ID, Connector: a.Connector, EndpointKind: a.EndpointKind, Account: a.Account, Tool: a.Tool,
		GrantedAt: a.GrantedAt, GrantedBy: a.GrantedBy, GrantedVia: a.GrantedVia, SourceApprovalID: a.SourceApprovalID,
		Calls: a.Calls, LastUsedAt: a.LastUsedAt, RevokedAt: a.RevokedAt, Live: live,
	}
}

func (c *ConsoleAPI) canManageAllowance(ctx context.Context, actor PlatformActor, accountName string) bool {
	if connectionNamespaceAdministrator(actor) {
		return true
	}
	account, found := c.store.Account(accountName)
	return found && c.canManageAccount(ctx, actor, account)
}

func (c *ConsoleAPI) allowancesSupported(w http.ResponseWriter) (ApprovalAllowanceStore, bool) {
	store, ok := c.gw.allowanceStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": errAllowancesUnsupported.Error()})
	}
	return store, ok
}

func (c *ConsoleAPI) handleApprovalAllowances(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	store, ok := c.allowancesSupported(w)
	if !ok {
		return
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	all, err := store.ApprovalAllowances(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "standing allowances unavailable"})
		return
	}
	out := make([]approvalAllowanceDTO, 0, len(all))
	for _, a := range all {
		if c.canManageAllowance(r.Context(), actor, a.Account) {
			state, reason := c.gw.allowanceStateWithReason(r.Context(), a)
			dto := newApprovalAllowanceDTO(a, state == allowanceStateLive)
			dto.Paused = state == allowanceStatePaused
			if dto.Paused {
				dto.PausedReason = reason
			}
			out = append(out, dto)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *ConsoleAPI) handleApprovalAlwaysAllow(w http.ResponseWriter, r *http.Request) {
	if !c.approvalsSupported(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, ok := c.allowancesSupported(w); !ok {
		return
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	lifecycle, ok := c.apprLog.(ApprovalLifecycle)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "durable approvals are not supported by this store"})
		return
	}
	id := internalApprovalID(r.PathValue("id"))
	if id == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
		return
	}
	call, found, err := lifecycle.ApprovalCall(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "approval record unavailable"})
		return
	}
	if !found || !c.canManageAllowance(r.Context(), actor, call.Account) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
		return
	}
	// A personal connection's calls are decided only by its owner (see
	// managedApprovalRecord); nobody else may relax its gate either. This is
	// the account-level check, so it holds for timed-out rows too.
	if call.PrivateOwnerSubject != "" || c.privateToolPayload(actor, call.Account) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the personal connection owner can decide this call"})
		return
	}
	if call.Status == ApprovalDenied || call.Status == ApprovalCancelled {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "pending call already decided (status " + strconv.Quote(call.Status) + ")"})
		return
	}
	decider := c.approvalDecisionActor(r)
	// Save the allowance BEFORE releasing the call: a refused or failed grant
	// then leaves the call waiting instead of running it behind an error. Other
	// parked calls for this tool stay in the queue: their arguments have not
	// been reviewed.
	allowance, allowanceCreated, err := c.gw.GrantAllowanceFromApprovalWithStatus(r.Context(), call, decider, actor.UserID)
	if err != nil {
		writeAllowanceError(w, err)
		return
	}
	status := call.Status
	approvalTransitioned := false
	if call.Status == ApprovalPending && c.visibleApproval(r.Context(), actor, call) && !c.privateApprovalPayload(actor, call) {
		decided, transitioned, decideErr := c.gw.DecideWithMetadataTransition(r.Context(), id, ApprovalDecision{
			Status: ApprovalApproved, Actor: decider, Note: "approved with a standing allowance",
		})
		if decideErr != nil && !errors.Is(decideErr, ErrApprovalExpired) && allowanceCreated {
			// The call was denied or cancelled meanwhile, or the decision was
			// not recorded: take back only the allowance this request created.
			// An allowance returned idempotently from an earlier grant stays.
			revokeCtx, cancel := approvalWriteContext(r.Context())
			if _, err := c.gw.RevokeAllowance(revokeCtx, allowance.ID, decider, actor.UserID); err != nil {
				log.Printf("engine: allowance %s could not be revoked after its call was not approved: %v", allowance.ID, err)
			}
			cancel()
		}
		switch {
		case decideErr == nil:
			status = decided.Status
			approvalTransitioned = transitioned
		case errors.Is(decideErr, ErrApprovalExpired):
			status = ApprovalExpired
		case errors.Is(decideErr, ErrApprovalNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
			return
		case errors.Is(decideErr, ErrApprovalToolHeld):
			writeJSON(w, http.StatusConflict, map[string]string{
				"code":  "tool_held",
				"error": "this tool changed and is on hold pending review; review the tool change before approving",
			})
			return
		case errors.Is(decideErr, ErrApprovalNotPending):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "pending call already decided (status " + strconv.Quote(decided.Status) + ")"})
			return
		default:
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not record approval decision"})
			return
		}
	}
	state, reason := c.gw.allowanceStateWithReason(r.Context(), allowance)
	dto := newApprovalAllowanceDTO(allowance, state == allowanceStateLive)
	dto.Paused = state == allowanceStatePaused
	if dto.Paused {
		dto.PausedReason = reason
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"allowance":            dto,
		"approval":             map[string]string{"id": call.ID, "status": status},
		"allowanceCreated":     allowanceCreated,
		"approvalTransitioned": approvalTransitioned,
	})
}

func (c *ConsoleAPI) handleApprovalAllowanceRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	store, ok := c.allowancesSupported(w)
	if !ok {
		return
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	existing, found, err := store.ApprovalAllowance(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "standing allowance unavailable"})
		return
	}
	if !found || !c.canManageAllowance(r.Context(), actor, existing.Account) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": ErrAllowanceNotFound.Error()})
		return
	}
	revoked, changed, err := c.gw.RevokeAllowanceWithStatus(r.Context(), id, c.approvalDecisionActor(r), actor.UserID)
	if err != nil {
		writeAllowanceError(w, err)
		return
	}
	dto := newApprovalAllowanceDTO(revoked, false)
	dto.Transitioned = &changed
	writeJSON(w, http.StatusOK, dto)
}

func writeAllowanceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAllowanceNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrAllowanceNotEligible), errors.Is(err, ErrAllowanceGoverned),
		errors.Is(err, ErrAllowanceStale), errors.Is(err, ErrAllowanceToolChanged), errors.Is(err, ErrAllowanceCapacity):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, errAllowancesUnsupported):
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": err.Error()})
	default:
		// Store errors can carry database detail; never echo them.
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not update standing allowances"})
	}
}

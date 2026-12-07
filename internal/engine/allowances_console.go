package engine

import (
	"context"
	"errors"
	"net/http"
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
			out = append(out, newApprovalAllowanceDTO(a, c.gw.allowanceLive(r.Context(), a)))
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
	id := r.PathValue("id")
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
	decider := c.approvalDecisionActor(r)
	allowance, err := c.gw.GrantAllowanceFromApproval(r.Context(), call, decider, actor.UserID)
	if err != nil {
		writeAllowanceError(w, err)
		return
	}
	// Release the call the allowance was granted from, through the same
	// conditional decision path as Approve. Other parked calls for this tool
	// stay in the queue: their arguments have not been reviewed.
	status := call.Status
	if call.Status == ApprovalPending && c.visibleApproval(r.Context(), actor, call) && !c.privateApprovalPayload(actor, call) {
		decided, decideErr := c.gw.DecideWithMetadata(r.Context(), id, ApprovalDecision{
			Status: ApprovalApproved, Actor: decider, Note: "approved with a standing allowance",
		})
		if decideErr == nil || decided.Status != "" {
			status = decided.Status
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"allowance": newApprovalAllowanceDTO(allowance, true),
		"approval":  map[string]string{"id": call.ID, "status": status},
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
	revoked, err := c.gw.RevokeAllowance(r.Context(), id, c.approvalDecisionActor(r), actor.UserID)
	if err != nil {
		writeAllowanceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, newApprovalAllowanceDTO(revoked, false))
}

func writeAllowanceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAllowanceNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrAllowanceNotEligible), errors.Is(err, ErrAllowanceGoverned),
		errors.Is(err, ErrAllowanceStale), errors.Is(err, ErrAllowanceCapacity):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, errAllowancesUnsupported):
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": err.Error()})
	default:
		// Store errors can carry database detail; never echo them.
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not update standing allowances"})
	}
}

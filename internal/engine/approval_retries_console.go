package engine

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
)

// Console API for one-time retry approvals (approval_retries.go):
//
//	POST /api/approvals/{id}/approve-retry    {"argsDigest": "..."} approve the next identical call
//	POST /api/approvals/{id}/withdraw-retry   take back an unused approval
//
// GET /api/approvals carries the state of each call as "retry". Authority is
// that of deciding the call while it waited: a workspace administrator, or an
// operator who manages the account; a personal connection's owner only.

func (c *ConsoleAPI) retryRecord(w http.ResponseWriter, r *http.Request) (PendingCall, PlatformActor, bool) {
	if !c.approvalsSupported(w) {
		return PendingCall{}, PlatformActor{}, false
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return PendingCall{}, PlatformActor{}, false
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return PendingCall{}, PlatformActor{}, false
	}
	call, found, err := c.gw.ApprovalByID(r.Context(), internalApprovalID(r.PathValue("id")))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "approval record unavailable"})
		return PendingCall{}, PlatformActor{}, false
	}
	if !found || !c.canManageAllowance(r.Context(), actor, call.Account) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
		return PendingCall{}, PlatformActor{}, false
	}
	if call.PrivateOwnerSubject != "" || c.privateToolPayload(actor, call.Account) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the personal connection owner can decide this call"})
		return PendingCall{}, PlatformActor{}, false
	}
	return call, actor, true
}

func (c *ConsoleAPI) handleApproveRetry(w http.ResponseWriter, r *http.Request) {
	call, actor, ok := c.retryRecord(w, r)
	if !ok {
		return
	}
	var input struct {
		ArgsDigest string `json:"argsDigest"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid retry approval body"})
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid retry approval body"})
		return
	}
	if call.Status == ApprovalApproved || call.Status == ApprovalDenied {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "pending call already decided (status " + strconv.Quote(call.Status) + ")"})
		return
	}
	approved, transitioned, err := c.gw.ApproveRetryWithStatus(r.Context(), call, input.ArgsDigest, c.approvalDecisionActor(r), actor.UserID)
	c.writeRetry(w, approved, transitioned, err)
}

func (c *ConsoleAPI) handleWithdrawRetry(w http.ResponseWriter, r *http.Request) {
	call, actor, ok := c.retryRecord(w, r)
	if !ok {
		return
	}
	withdrawn, transitioned, err := c.gw.WithdrawRetryWithStatus(r.Context(), call.ID, actor.UserID)
	c.writeRetry(w, withdrawn, transitioned, err)
}

func (c *ConsoleAPI) writeRetry(w http.ResponseWriter, p PendingCall, transitioned bool, err error) {
	switch {
	case err == nil:
		retry := ApprovalRetry{State: ApprovalRetryAvailable}
		if p.Retry.ApprovedAt != nil {
			retry = ApprovalRetry{State: ApprovalRetryApproved, ApprovedAt: p.Retry.ApprovedAt, ApprovedBy: p.Retry.ApprovedBy, ExpiresAt: p.Retry.ExpiresAt}
		}
		isPrivate := p.PrivateOwnerSubject != ""
		if !isPrivate {
			if acc, found := c.store.Account(p.Account); found && acc.IsPersonal() {
				isPrivate = true
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":           p.ID,
			"retry":        retry,
			"tool":         p.Tool,
			"account":      p.Account,
			"connector":    p.Connector,
			"private":      isPrivate,
			"transitioned": transitioned,
		})
	case errors.Is(err, ErrApprovalNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
	case errors.Is(err, ErrRetryToolChanged):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "tool_review_pending"})
	case errors.Is(err, ErrRetryNotEligible), errors.Is(err, ErrRetryTooLate), errors.Is(err, ErrRetryArguments),
		errors.Is(err, ErrRetryStale), errors.Is(err, ErrRetryWaiting), errors.Is(err, ErrRetryHandled), errors.Is(err, ErrRetryUsed):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, errRetriesUnsupported):
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": err.Error()})
	default:
		// Store errors can carry database detail; never echo them.
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not record the retry approval"})
	}
}

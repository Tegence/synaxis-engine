package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Control routes for the egress mark and a workload client's own approvals
// (egress_policy.go). Only the Platform service actor may call them. A client
// is named by its ID; the approvals are those the client parked (the row's
// caller subject is the client's subject), so a control plane can show,
// decide and withdraw them for the person it trusts with that client.
//
//	GET  /control/v1/mcp-clients/{id}/egress-policy        {"egressPolicy"}
//	PUT  /control/v1/mcp-clients/{id}/egress-policy        {"egressPolicy":""|"approval_required_egress"}
//	GET  /control/v1/mcp-clients/{id}/approvals            {"approvals":[PendingCall]} (pending, not expired)
//	POST /control/v1/mcp-clients/{id}/approvals/{approval}/approve|deny {"actor","note"}
//	POST /control/v1/mcp-clients/{id}/approvals/cancel     {"actor","note"} → {"cancelled":n}
//
// A decision goes through DecideWithMetadata, the same compare-and-set the
// console uses: a repeat of the same decision answers 200, a contradictory
// one 409, so a call is decided once whichever side decides first.

func (c *ConsoleAPI) registerEgressControlRoutes(mux consoleMux) {
	mux.HandleFunc("/control/v1/mcp-clients/{id}/egress-policy", c.controlV1(c.handleControlClientEgressPolicy))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/approvals", c.controlV1(c.handleControlClientApprovals))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/approvals/cancel", c.controlV1(c.handleControlClientApprovalsCancel))
	mux.HandleFunc("/control/v1/mcp-clients/{id}/approvals/{approval}/{decision}", c.controlV1(c.handleControlClientApprovalDecision))
}

// serviceWorkloadClient answers the route's workload client for the
// Platform service actor, or writes the refusal.
func (c *ConsoleAPI) serviceWorkloadClient(w http.ResponseWriter, r *http.Request) (MCPClient, bool) {
	actor, ok := c.connectionNamespaceActor(r)
	if !ok || actor.Role != "service" || actor.UserID != platformServiceActorID {
		w.WriteHeader(http.StatusForbidden)
		return MCPClient{}, false
	}
	clients, ok := c.mcpClientStore()
	if !ok {
		w.WriteHeader(http.StatusNotImplemented)
		return MCPClient{}, false
	}
	client, found := clients.MCPClient(r.Context(), r.PathValue("id"))
	if !found || mcpClientKind(client) != MCPClientKindWorkload {
		w.WriteHeader(http.StatusNotFound)
		return MCPClient{}, false
	}
	return client, true
}

func (c *ConsoleAPI) handleControlClientEgressPolicy(w http.ResponseWriter, r *http.Request) {
	client, ok := c.serviceWorkloadClient(w, r)
	if !ok {
		return
	}
	store, ok := c.store.(MCPClientEgressStore)
	if !ok {
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	casStore, hasCAS := store.(MCPClientEgressCASStore)
	switch r.Method {
	case http.MethodGet:
		if hasCAS {
			state, err := casStore.MCPClientEgressPolicyWithRevision(r.Context(), client.ID)
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "egress policy unavailable"})
				return
			}
			writeJSON(w, http.StatusOK, state)
			return
		}
	case http.MethodPut:
		var in struct {
			EgressPolicy     string `json:"egressPolicy"`
			ExpectedRevision *int64 `json:"expectedRevision,omitempty"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || !validEgressPolicy(in.EgressPolicy) {
			writeControlProblem(w, http.StatusBadRequest, controlCodeValidationFailed, "egressPolicy must be empty or approval_required_egress")
			return
		}
		if hasCAS {
			state, err := casStore.SetMCPClientEgressPolicyWithRevision(r.Context(), client.ID, in.EgressPolicy, in.ExpectedRevision)
			if errors.Is(err, errEgressPolicyRevisionMismatch) {
				writeControlProblem(w, http.StatusConflict, controlCodeRevisionMismatch, "egress policy changed; reload and try again")
				return
			}
			if err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "egress policy could not be saved"})
				return
			}
			writeJSON(w, http.StatusOK, state)
			return
		}
		if in.ExpectedRevision != nil {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		if err := store.SetMCPClientEgressPolicy(r.Context(), client.ID, in.EgressPolicy); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "egress policy could not be saved"})
			return
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	policy, err := store.MCPClientEgressPolicy(r.Context(), client.ID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "egress policy unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"egressPolicy": policy})
}

func (c *ConsoleAPI) handleControlClientApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	client, ok := c.serviceWorkloadClient(w, r)
	if !ok || !c.approvalsSupported(w) {
		return
	}
	calls, err := c.gw.PendingClientApprovals(r.Context(), client.Subject)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "approval records unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": calls})
}

type controlApprovalActionRequest struct {
	Actor string `json:"actor"`
	Note  string `json:"note"`
}

func decodeControlApprovalAction(w http.ResponseWriter, r *http.Request) (controlApprovalActionRequest, bool) {
	var in controlApprovalActionRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, int64(maxApprovalNoteBytes)+1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || strings.TrimSpace(in.Actor) == "" || len(in.Actor) > maxApprovalActorBytes || len(in.Note) > maxApprovalNoteBytes {
		writeControlProblem(w, http.StatusBadRequest, controlCodeValidationFailed, "actor is required")
		return in, false
	}
	in.Actor = strings.TrimSpace(in.Actor)
	return in, true
}

func (c *ConsoleAPI) handleControlClientApprovalDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	status := map[string]string{"approve": ApprovalApproved, "deny": ApprovalDenied}[r.PathValue("decision")]
	if status == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	client, ok := c.serviceWorkloadClient(w, r)
	if !ok || !c.approvalsSupported(w) {
		return
	}
	in, ok := decodeControlApprovalAction(w, r)
	if !ok {
		return
	}
	lifecycle, ok := c.gw.approvalLifecycle()
	if !ok {
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	id := r.PathValue("approval")
	call, found, err := lifecycle.ApprovalCall(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "approval record unavailable"})
		return
	}
	// Another client's approval does not exist for this one.
	if !found || call.CallerSubject == "" || call.CallerSubject != client.Subject {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
		return
	}
	p, transitioned, err := c.gw.DecideWithMetadataTransition(r.Context(), id, ApprovalDecision{Status: status, Actor: in.Actor, Note: in.Note})
	if err != nil {
		switch {
		case errors.Is(err, ErrApprovalNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "pending call not found"})
		case errors.Is(err, ErrApprovalToolHeld):
			writeJSON(w, http.StatusConflict, map[string]string{
				"code":   "tool_held",
				"status": ApprovalCancelled,
				"error":  "this tool changed and is on hold pending review; review the tool change before approving",
			})
		case errors.Is(err, ErrApprovalExpired):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "pending call already decided (status \"expired\")", "status": ApprovalExpired})
		case errors.Is(err, ErrApprovalNotPending):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "pending call already decided (status " + strconv.Quote(p.Status) + ")", "status": p.Status})
		default:
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "could not record approval decision"})
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": p.ID, "status": p.Status, "decided_by": p.DecidedBy, "transitioned": transitioned})
}

func (c *ConsoleAPI) handleControlClientApprovalsCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	client, ok := c.serviceWorkloadClient(w, r)
	if !ok || !c.approvalsSupported(w) {
		return
	}
	in, ok := decodeControlApprovalAction(w, r)
	if !ok {
		return
	}
	n, err := c.gw.CancelClientApprovals(r.Context(), client.Subject, in.Actor, in.Note)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "approvals could not all be withdrawn", "cancelled": n})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"cancelled": n})
}

// PendingClientApprovals lists the still-decidable calls one caller subject
// parked, oldest first.
func (g *Gateway) PendingClientApprovals(ctx context.Context, subject string) ([]PendingCall, error) {
	al, ok := g.approvalLifecycle()
	if !ok || subject == "" {
		return []PendingCall{}, nil
	}
	calls, err := al.PendingCalls(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := []PendingCall{}
	for _, call := range calls {
		if call.CallerSubject == subject && call.Status == ApprovalPending && !approvalIsDue(call, now) {
			out = append(out, copyPendingCall(call))
		}
	}
	slices.Reverse(out)
	return out, nil
}

// CancelClientApprovals withdraws every pending call one caller subject
// parked and wakes their local waiters (a waiter elsewhere sees the durable
// cancellation at its next poll). Rows decided meanwhile are skipped. It also
// withdraws every approval still waiting for that caller's next try. The
// count covers both, and one failing does not stop the other.
func (g *Gateway) CancelClientApprovals(ctx context.Context, subject, actor, note string) (int, error) {
	al, ok := g.approvalLifecycle()
	if !ok || subject == "" {
		return 0, nil
	}
	writeCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	n, retryErr := g.withdrawCallerRetries(writeCtx, subject)
	calls, err := al.PendingCalls(ctx)
	if err != nil {
		return n, errors.Join(retryErr, err)
	}
	for _, call := range calls {
		if call.CallerSubject != subject || call.Status != ApprovalPending {
			continue
		}
		cancelled, err := al.CancelPending(writeCtx, call.ID, actor, note)
		switch {
		case err == nil:
			n++
			if ch, live := g.takeWait(call.ID); live {
				ch <- cancelled.Status
			}
		case errors.Is(err, ErrApprovalNotPending), errors.Is(err, ErrApprovalExpired), errors.Is(err, ErrApprovalNotFound):
		default:
			return n, errors.Join(retryErr, err)
		}
	}
	return n, retryErr
}

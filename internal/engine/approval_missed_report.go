package engine

// approval_missed_report.go tells a hosted Platform about calls nobody
// decided whose next try can still be approved (approval_retries.go), so it
// can email the people able to do that. The events go only to the Platform,
// never to ALERT_WEBHOOK_URL, which already hears call.timed_out.
//
//	call.missed   a try ended undecided; first_id is the call's oldest one
//	call.settled  a person has since dealt with the call whose first_id is id
//
// A lost event costs an email, or sends one too many. The Inbox reads the
// approval rows and stays right either way.

import (
	"context"
	"encoding/json"
	"log"
	"time"
)

const (
	eventCallMissed  = "call.missed"
	eventCallSettled = "call.settled"

	// missedReportTimeout is the most an agent's answer waits for a report.
	missedReportTimeout = 5 * time.Second
)

type missedCallReport struct {
	Event     string `json:"event"`
	ID        string `json:"id"`
	FirstID   string `json:"first_id,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Account   string `json:"account,omitempty"`
	Connector string `json:"connector,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// reportMissedCall starts saying that p ended undecided. The caller runs wait
// before it answers: a throttled Engine may not get to finish work it leaves
// behind.
func (g *Gateway) reportMissedCall(ctx context.Context, p PendingCall) (wait func()) {
	return g.reportCall(ctx, p, func(ctx context.Context, same []PendingCall) (missedCallReport, bool) {
		retry := g.approvalRetries(ctx, same)[p.ID]
		if retry == nil || retry.State != ApprovalRetryAvailable {
			return missedCallReport{}, false
		}
		return missedCallReport{
			Event: eventCallMissed, ID: approvalPublicID(p.ID), FirstID: approvalPublicID(firstMissed(same)),
			Tool: truncateRunes(p.Tool, maxReportedNameRunes), Account: truncateRunes(accountDisplay(g.store, p.Account), maxReportedNameRunes),
			Connector: truncateRunes(connectorField(p.Connector), maxReportedNameRunes), ExpiresAt: formatExpiresAt(retry.ExpiresAt),
		}, true
	})
}

// reportSettledCall starts saying that a person dealt with p's call: they
// approved its next try, or decided a later one directly. wait is as for
// reportMissedCall.
func (g *Gateway) reportSettledCall(ctx context.Context, p PendingCall) (wait func()) {
	return g.reportCall(ctx, p, func(_ context.Context, same []PendingCall) (missedCallReport, bool) {
		first := firstMissed(same)
		return missedCallReport{Event: eventCallSettled, ID: approvalPublicID(first)}, first != ""
	})
}

// reportCall never fails its caller. wait returns when the report is sent or
// given up, at most missedReportTimeout after the start. The report outlives a
// request that has already ended.
func (g *Gateway) reportCall(ctx context.Context, p PendingCall, build func(context.Context, []PendingCall) (missedCallReport, bool)) (wait func()) {
	lifecycle, durable := g.approvalLifecycle()
	identity, retryable := p.retryIdentity()
	if g.platformEventsURL == "" || !durable || !retryable || !g.approvalIsWorkspaceNotifiable(p) {
		return func() {}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), missedReportTimeout)
	go func() {
		defer cancel()
		calls, err := lifecycle.PendingCalls(ctx)
		if err != nil {
			log.Printf("engine: missed call %s not reported to the Platform: %v", p.ID, err)
			return
		}
		byCall, _ := sameCalls(calls)
		report, ok := build(ctx, byCall[identity])
		if !ok {
			return
		}
		body, err := json.Marshal(report)
		if err != nil {
			log.Printf("engine: encode missed call report: %v", err)
			return
		}
		if err := g.reportToPlatform(ctx, body); err != nil {
			log.Printf("engine: %s for call %s not reported to the Platform: %v", report.Event, p.ID, err)
		}
	}()
	// Not every store read heeds ctx, so this waits on ctx: it ends with the
	// report or at the limit, whichever is first.
	return func() { <-ctx.Done() }
}

// firstMissed is the oldest undecided try among the rows of one call. It
// names the call to the Platform for as long as that row is kept.
func firstMissed(same []PendingCall) string {
	var first PendingCall
	for _, p := range same {
		if p.undecided() && (first.ID == "" || p.TS.Before(first.TS) || p.TS.Equal(first.TS) && p.ID < first.ID) {
			first = p
		}
	}
	return first.ID
}

func truncateRunes(value string, limit int) string {
	if runes := []rune(value); len(runes) > limit {
		return string(runes[:limit])
	}
	return value
}

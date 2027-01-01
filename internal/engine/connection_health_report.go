package engine

// connection_health_report.go tells a hosted Platform which connections are
// not working, so it can email the people able to fix them. It is a snapshot
// of every outstanding alert, sent after each health sweep: a report that is
// lost, or a connection deleted while down, is put right by the next one,
// which a stream of down and recovered events could not promise.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"
)

const (
	eventConnectionsHealth = "connections.health"
	// maxReportedConnections and maxReportedNameRunes keep a report within
	// the Platform's body limit.
	// ponytail: past the cap the rest wait for the first ones to be fixed.
	maxReportedConnections = 300
	maxReportedNameRunes   = 120
)

// connectionHealthReport goes only to the Platform, never to
// ALERT_WEBHOOK_URL: it names the owners of personal connections.
type connectionHealthReport struct {
	Event       string               `json:"event"`
	ID          string               `json:"id"`
	Connections []reportedConnection `json:"connections"`
}

type reportedConnection struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Status       string          `json:"status"`
	Scope        ConnectionScope `json:"scope"`
	OwnerSubject string          `json:"owner_subject,omitempty"`
}

// healthReport lists the outstanding alerts with the status each connection
// has in rows. ok is false when the alert state is unknown: an empty report
// would say that everything works.
func (g *Gateway) healthReport(rows []AccountHealth) (report connectionHealthReport, ok bool) {
	g.alertMu.Lock()
	defer g.alertMu.Unlock()
	if g.alertState == nil {
		return report, false
	}
	report = connectionHealthReport{Event: eventConnectionsHealth, ID: "sweep", Connections: []reportedConnection{}}
	for _, h := range rows {
		status, _, _ := healthPresentation(h.Status)
		// Never authorized is not a breakage: someone is still setting it up.
		if g.alertState[h.UUID] == "" || status == healthStatusOK || status == healthStatusNeedsAuth {
			continue
		}
		account, found := g.store.Account(h.UUID)
		scope, err := normalizedConnectionScope(account.ConnectionScope)
		if !found || err != nil {
			continue
		}
		name := truncateRunes(accountDisplay(g.store, h.UUID), maxReportedNameRunes)
		row := reportedConnection{ID: h.UUID, Name: name, Status: status, Scope: scope}
		if scope == ConnectionScopePersonal {
			row.OwnerSubject = account.OwnerSubject
		}
		report.Connections = append(report.Connections, row)
	}
	slices.SortFunc(report.Connections, func(a, b reportedConnection) int { return cmp.Compare(a.ID, b.ID) })
	report.Connections = report.Connections[:min(len(report.Connections), maxReportedConnections)]
	return report, true
}

// reportConnectionHealth sends the report to the Platform, if there is one.
// It waits for the answer: a throttled Engine may not get to finish work it
// leaves behind.
func (g *Gateway) reportConnectionHealth(ctx context.Context, rows []AccountHealth) {
	if g.platformEventsURL == "" {
		return
	}
	report, ok := g.healthReport(rows)
	if !ok {
		return
	}
	body, err := json.Marshal(report)
	if err != nil {
		log.Printf("engine: encode connection health report: %v", err)
		return
	}
	if err := g.reportToPlatform(ctx, body); err != nil {
		log.Printf("engine: connection health not reported to the Platform; the next sweep reports again: %v", err)
	}
}

// reportToPlatform posts one event and waits for the answer, trying a failure
// that may pass up to three times.
func (g *Gateway) reportToPlatform(ctx context.Context, body []byte) error {
	for attempt := 1; ; attempt++ {
		again, err := g.postPlatformReport(ctx, body)
		if err == nil || !again || attempt == 3 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt) * time.Second):
		}
	}
}

func (g *Gateway) postPlatformReport(ctx context.Context, body []byte) (again bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.platformEventsURL, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if g.platformEventsToken != "" {
		req.Header.Set("Authorization", "Bearer "+g.platformEventsToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return true, err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		// A Platform older than the event answers 400 to every one.
		return resp.StatusCode >= 500, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return false, nil
}

// fireHealthEvent is fireEvent for one connection's health. A personal
// connection is its owner's business, so the workspace webhook never hears of
// it, as with approvals (approvalIsWorkspaceNotifiable).
func (g *Gateway) fireHealthEvent(evt WebhookEvent) {
	if account, ok := g.store.Account(evt.ID); ok && account.IsPersonal() {
		log.Printf("ALERT: %s", evt.Text)
		return
	}
	g.fireEvent(evt)
}

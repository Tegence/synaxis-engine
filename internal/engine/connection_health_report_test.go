package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type failingAlertStore struct{ AccountStore }

func (failingAlertStore) HealthAlerts(context.Context) (map[string]string, error) {
	return nil, errors.New("store down")
}
func (failingAlertStore) SetHealthAlert(context.Context, string, string) error { return nil }

func TestConnectionHealthReportListsOutstandingAlerts(t *testing.T) {
	g := newConnectorTestGateway(t, map[string][]string{"linear": nil, "mail": nil, "fresh": nil, "fine": nil})
	mail, _ := g.store.Account("mail")
	mail.ConnectionScope, mail.OwnerSubject, mail.Label = ConnectionScopePersonal, "usr_ada", "Ada's mail"
	if err := g.store.Upsert(t.Context(), mail); err != nil {
		t.Fatal(err)
	}
	var token, sent string
	var reports []connectionHealthReport
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		sent = string(body)
		var report connectionHealthReport
		if err := json.Unmarshal(body, &report); err != nil {
			t.Error(err)
		}
		reports = append(reports, report)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer platform.Close()
	g.SetPlatformEvents(platform.URL, "admin-token")

	sweep := func(rows ...AccountHealth) []reportedConnection {
		t.Helper()
		g.evalAlerts(t.Context(), rows)
		g.reportConnectionHealth(t.Context(), rows)
		if len(reports) == 0 {
			t.Fatal("nothing was reported")
		}
		last := reports[len(reports)-1]
		if last.Event != "connections.health" || last.ID == "" || last.Connections == nil || token != "Bearer admin-token" {
			t.Fatalf("report = %+v token=%q", last, token)
		}
		return last.Connections
	}
	// Alerts are stored already, so no upstream.down races with the report.
	for _, name := range []string{"linear", "mail", "fresh"} {
		if err := g.store.(HealthAlertStore).SetHealthAlert(t.Context(), name, healthStatusUnreachable); err != nil {
			t.Fatal(err)
		}
	}
	got := sweep(
		AccountHealth{UUID: "mail", Status: healthStatusAuthExpired}, AccountHealth{UUID: "linear", Status: healthStatusUnreachable, Detail: "secret"},
		AccountHealth{UUID: "fresh", Status: healthStatusNeedsAuth}, AccountHealth{UUID: "fine", Status: healthStatusTimeout},
	)
	want := []reportedConnection{
		{ID: "linear", Name: "linear", Status: "unreachable", Scope: ConnectionScopeShared},
		{ID: "mail", Name: "Ada's mail · General", Status: "auth_expired", Scope: ConnectionScopePersonal, OwnerSubject: "usr_ada"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reported %+v, want %+v", got, want)
	}
	// The Platform's TestConnectionHealthReportContract reads this exact body.
	const wire = `{"event":"connections.health","id":"sweep","connections":[` +
		`{"id":"linear","name":"linear","status":"unreachable","scope":"shared"},` +
		`{"id":"mail","name":"Ada's mail · General","status":"auth_expired","scope":"personal","owner_subject":"usr_ada"}]}`
	if sent != wire {
		t.Fatalf("sent %s\nwant %s", sent, wire)
	}
	// A deleted connection leaves the next report by itself.
	if got := sweep(AccountHealth{UUID: "mail", Status: healthStatusAuthExpired}); len(got) != 1 || got[0].ID != "mail" {
		t.Fatalf("after a deletion: %+v", got)
	}
}

func TestConnectionHealthReportRetriesAndNeverGuesses(t *testing.T) {
	var calls atomic.Int32
	status := http.StatusBadGateway
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) > 1 && status == http.StatusBadGateway {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(status)
	}))
	defer platform.Close()

	g := newConnectorTestGateway(t, nil)
	g.SetPlatformEvents(platform.URL, "")
	g.reportConnectionHealth(t.Context(), nil)
	if calls.Load() != 0 {
		t.Fatal("reported before any sweep was evaluated")
	}
	g.evalAlerts(t.Context(), nil)
	g.reportConnectionHealth(t.Context(), nil)
	if n := calls.Load(); n != 2 {
		t.Fatalf("a failed report was sent %d times, want 2", n)
	}
	calls.Store(0)
	status = http.StatusBadRequest // an older Platform
	g.reportConnectionHealth(t.Context(), nil)
	if n := calls.Load(); n != 1 {
		t.Fatalf("a refused report was sent %d times, want 1", n)
	}

	calls.Store(0)
	g.alertState = nil
	g.store = failingAlertStore{g.store}
	g.evalAlerts(t.Context(), nil)
	g.reportConnectionHealth(t.Context(), nil)
	if calls.Load() != 0 {
		t.Fatal("reported that everything works without knowing the alert state")
	}
}

func TestPersonalConnectionHealthStaysOffTheWorkspaceWebhook(t *testing.T) {
	g := newConnectorTestGateway(t, map[string][]string{"mail": nil, "linear": nil})
	mail, _ := g.store.Account("mail")
	mail.ConnectionScope, mail.OwnerSubject = ConnectionScopePersonal, "usr_ada"
	if err := g.store.Upsert(t.Context(), mail); err != nil {
		t.Fatal(err)
	}
	webhook, events := captureWebhook(t)
	defer webhook.Close()
	g.SetAlertWebhook(webhook.URL)
	for _, status := range []string{healthStatusAuthExpired, healthStatusOK} {
		g.evalAlerts(t.Context(), []AccountHealth{{UUID: "mail", Status: status}, {UUID: "linear", Status: status}})
	}
	for range 2 {
		select {
		case evt := <-events:
			if evt.ID != "linear" || strings.Contains(evt.Text, "mail") {
				t.Fatalf("event = %+v", evt)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the shared connection's events were not sent")
		}
	}
	select {
	case evt := <-events:
		t.Fatalf("a personal connection reached the workspace webhook: %+v", evt)
	case <-time.After(100 * time.Millisecond):
	}
}

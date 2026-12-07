package engine

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWithRequestObservabilityPreservesValidRequestID(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	var ctxID string
	h := WithRequestObservability(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctxID = RequestIDFromContext(r.Context())
		w.WriteHeader(http.StatusCreated)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		} else {
			t.Error("wrapped ResponseWriter does not implement http.Flusher")
		}
		if rc := http.NewResponseController(w); rc == nil {
			t.Error("ResponseController failed to unwrap ResponseWriter")
		}
	}))

	req := httptest.NewRequest(http.MethodPost, "/mcp?token=secret-query-value", nil)
	req.Header.Set("X-Request-ID", "req_abc-123.XYZ")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	if got := rec.Header().Get("X-Request-ID"); got != "req_abc-123.XYZ" {
		t.Fatalf("response X-Request-ID = %q, want req_abc-123.XYZ", got)
	}
	if ctxID != "req_abc-123.XYZ" {
		t.Fatalf("context request ID = %q, want req_abc-123.XYZ", ctxID)
	}
	logged := buf.String()
	if strings.Contains(logged, "secret-query-value") {
		t.Fatalf("structured access log leaked query string: %s", logged)
	}
	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("unmarshal slog JSON: %v (raw=%q)", err, logged)
	}
	if record["request_id"] != "req_abc-123.XYZ" || record["path"] != "/mcp" {
		t.Fatalf("unexpected log record: %+v", record)
	}
}

func TestWithRequestObservabilityRejectsUnsafeInboundRequestID(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	h := WithRequestObservability(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, unsafe := range []string{"bad value", "line1\nline2", strings.Repeat("a", 129)} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.Header.Set("X-Request-ID", unsafe)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		got := rec.Header().Get("X-Request-ID")
		if got == "" || got == unsafe {
			t.Fatalf("unsafe inbound X-Request-ID %q was not replaced (got %q)", unsafe, got)
		}
		if len(got) != 32 {
			t.Fatalf("generated X-Request-ID %q length = %d, want 32 hex chars", got, len(got))
		}
	}
}

// One-time approval links are capabilities: the access log must not carry
// the id, whether or not the path matched a route.
func TestWithRequestObservabilityDoesNotLogCapabilityPaths(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	mux := http.NewServeMux()
	mux.HandleFunc("/a/{id}/approve", func(http.ResponseWriter, *http.Request) {})
	h := WithRequestObservability(mux)
	for _, path := range []string{"/a/secret-approval-id/approve", "/a/secret-approval-id/unknown"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	logged := buf.String()
	if strings.Contains(logged, "secret-approval-id") {
		t.Fatalf("access log leaked a capability id:\n%s", logged)
	}
	if !strings.Contains(logged, `"path":"/a/{id}/approve"`) {
		t.Fatalf("access log missing the route pattern:\n%s", logged)
	}
}

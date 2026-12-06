package engine

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

const (
	requestIDHeader    = "X-Request-ID"
	maxRequestIDLength = 128
)

type requestIDContextKey struct{}

var requestIDFallbackSeq atomic.Uint64

// RequestIDFromContext returns the safe correlation ID attached by
// WithRequestObservability, or "" outside an observed HTTP request.
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(requestIDContextKey{}).(string)
	return id
}

// WithRequestObservability propagates or mints an X-Request-ID header, echoes it
// on the response, and emits a structured slog access record containing only the
// method, escaped URL path, status code, and duration (never query strings,
// headers, cookies, or bodies).
func WithRequestObservability(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := sanitizeInboundRequestID(r.Header.Get(requestIDHeader))
		if requestID == "" {
			requestID = newEngineRequestID()
		}
		w.Header().Set(requestIDHeader, requestID)

		ctx := context.WithValue(r.Context(), requestIDContextKey{}, requestID)
		r = r.Clone(ctx)
		r.Header.Set(requestIDHeader, requestID)

		startedAt := time.Now()
		rw := &observabilityResponseWriter{ResponseWriter: w}
		defer func() {
			slog.Default().Info(
				"HTTP request completed",
				"request_id", requestID,
				"method", r.Method,
				"path", requestLogPath(r),
				"status", rw.statusCode(),
				"duration_ms", float64(time.Since(startedAt))/float64(time.Millisecond),
			)
		}()

		next.ServeHTTP(rw, r)
	})
}

func sanitizeInboundRequestID(raw string) string {
	if raw == "" || len(raw) > maxRequestIDLength {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return ""
	}
	return raw
}

func newEngineRequestID() string {
	var random [16]byte
	if _, err := cryptorand.Read(random[:]); err == nil {
		return hex.EncodeToString(random[:])
	}
	return fmt.Sprintf("fallback-%x-%x", time.Now().UnixNano(), requestIDFallbackSeq.Add(1))
}

// requestLogPath logs the matched route pattern, never the raw path: some
// paths are capabilities (the one-time approval links /a/{id}/approve), so a
// log reader must not be able to replay them. Unmatched paths keep only their
// first segment.
func requestLogPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return "/"
	}
	if r.Pattern != "" {
		return r.Pattern
	}
	p := strings.TrimPrefix(r.URL.EscapedPath(), "/")
	if p == "" {
		return "/"
	}
	if first, _, more := strings.Cut(p, "/"); more {
		return "/" + first + "/…"
	}
	return "/" + p
}

type observabilityResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *observabilityResponseWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.status = status
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *observabilityResponseWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *observabilityResponseWriter) ReadFrom(source io.Reader) (int64, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(source)
	}
	return io.Copy(w.ResponseWriter, source)
}

func (w *observabilityResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *observabilityResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *observabilityResponseWriter) statusCode() int {
	if !w.wroteHeader {
		return http.StatusOK
	}
	return w.status
}

// EngineMetrics holds lightweight atomic operational counters for an Engine
// Gateway process.
type EngineMetrics struct {
	UpstreamCalls     atomic.Int64
	UpstreamRefreshes atomic.Int64
	UpstreamErrors    atomic.Int64
	ApprovalsParked   atomic.Int64
	ApprovalsDecided  atomic.Int64
}

// EngineMetricsSnapshot is a point-in-time copy of EngineMetrics.
type EngineMetricsSnapshot struct {
	UpstreamCalls     int64 `json:"upstream_calls"`
	UpstreamRefreshes int64 `json:"upstream_refreshes"`
	UpstreamErrors    int64 `json:"upstream_errors"`
	ApprovalsParked   int64 `json:"approvals_parked"`
	ApprovalsDecided  int64 `json:"approvals_decided"`
}

func (m *EngineMetrics) snapshot() EngineMetricsSnapshot {
	return EngineMetricsSnapshot{
		UpstreamCalls:     m.UpstreamCalls.Load(),
		UpstreamRefreshes: m.UpstreamRefreshes.Load(),
		UpstreamErrors:    m.UpstreamErrors.Load(),
		ApprovalsParked:   m.ApprovalsParked.Load(),
		ApprovalsDecided:  m.ApprovalsDecided.Load(),
	}
}

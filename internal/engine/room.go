package engine

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// One workspace has one Engine instance, and the host hands it a fixed number
// of requests at a time (platform provision, managedEngineRequestConcurrency).
// Every connected AI app keeps one listening stream open for as long as it
// runs, so without limits of its own an office with many apps would use up the
// host's number and nobody's tool calls would arrive. Together these stay
// below that number, so that the Engine always gets to answer.
const (
	// maxListeningStreams is for all apps of the workspace. An idle stream
	// costs about 70 KiB.
	maxListeningStreams = 600
	// maxListeningStreamsPerPerson keeps one app that opens streams without
	// closing them from taking the others' room.
	maxListeningStreamsPerPerson = 40
	// maxWorkingRequests is for everything else: tool calls, those that wait
	// for an approval too, and the console.
	maxWorkingRequests = 250
	// workingRequestWait is how long a request waits for room before it is
	// asked to come back.
	workingRequestWait = 3 * time.Second
	// fullLogInterval keeps a full Engine from filling its log.
	fullLogInterval = time.Minute
)

// listeningRoom counts the open listening streams of this process.
type listeningRoom struct {
	mu        sync.Mutex
	total     int
	perPerson int
	open      int
	byPerson  map[string]int
	loggedAt  time.Time
}

func newListeningRoom(total, perPerson int) *listeningRoom {
	return &listeningRoom{total: total, perPerson: perPerson, byPerson: map[string]int{}}
}

// mcpListeners is a var so tests can shrink it.
var mcpListeners = newListeningRoom(maxListeningStreams, maxListeningStreamsPerPerson)

// listenerOf names whose number a listening stream counts for: the person, or
// the app's own access token at the addresses that belong to the workspace.
func listenerOf(r *http.Request) string {
	if person := auditCallerSubject(r.Context()); person != "" {
		return person
	}
	if token := r.Header.Get("Authorization"); token != "" {
		sum := sha256.Sum256([]byte(token))
		return "token:" + string(sum[:])
	}
	return ""
}

// enter takes a place for one stream. person is empty when nobody is known;
// only the total counts then.
func (l *listeningRoom) enter(person string) (leave func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open >= l.total {
		if now := time.Now(); now.Sub(l.loggedAt) >= fullLogInterval {
			l.loggedAt = now
			slog.Warn("no room for another listening app; it works on without news of changed tools",
				"event", "engine_listeners_full", "open", l.open)
		}
		return nil, false
	}
	if person != "" && l.byPerson[person] >= l.perPerson {
		return nil, false
	}
	l.open++
	if person != "" {
		l.byPerson[person]++
	}
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.open--
		if person == "" {
			return
		}
		if l.byPerson[person]--; l.byPerson[person] <= 0 {
			delete(l.byPerson, person)
		}
	}), true
}

// workingRoom admits requests other than listening streams.
type workingRoom struct {
	places   chan struct{}
	wait     time.Duration
	mu       sync.Mutex
	loggedAt time.Time
}

func newWorkingRoom(places int, wait time.Duration) *workingRoom {
	return &workingRoom{places: make(chan struct{}, places), wait: wait}
}

func (w *workingRoom) enter(ctx context.Context) bool {
	select {
	case w.places <- struct{}{}:
		return true
	default:
	}
	timer := time.NewTimer(w.wait)
	defer timer.Stop()
	select {
	case w.places <- struct{}{}:
		return true
	case <-timer.C:
	case <-ctx.Done():
	}
	return false
}

func (w *workingRoom) leave() { <-w.places }

func (w *workingRoom) logFull() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now := time.Now(); now.Sub(w.loggedAt) >= fullLogInterval {
		w.loggedAt = now
		slog.Warn("the Engine is full and turned a request away", "event", "engine_full", "working", cap(w.places))
	}
}

// WithRoomForRequests bounds the requests that work at the same time. Health
// probes always pass, or a busy Engine would be restarted, and listening
// streams have limits of their own in the MCP transport.
func WithRoomForRequests(next http.Handler) http.Handler {
	return withRoom(newWorkingRoom(maxWorkingRequests, workingRequestWait), next)
}

func withRoom(room *workingRoom, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || isListening(r) {
			next.ServeHTTP(w, r)
			return
		}
		if !room.enter(r.Context()) {
			if r.Context().Err() == nil {
				room.logFull()
			}
			w.Header().Set("Retry-After", "2")
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "this workspace is very busy; try again in a few seconds"})
			return
		}
		defer room.leave()
		next.ServeHTTP(w, r)
	})
}

// isListening says whether a request asks for a listening stream at an MCP
// address, by its method and headers alone.
func isListening(r *http.Request) bool {
	if r.URL.Path != "/mcp" && !strings.HasPrefix(r.URL.Path, "/mcp/") {
		return false
	}
	return r.Method == http.MethodGet || isModernListen(r)
}

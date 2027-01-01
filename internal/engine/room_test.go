package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func shrinkListeningRoom(t *testing.T, total, perPerson int) {
	t.Helper()
	previous := mcpListeners
	mcpListeners = newListeningRoom(total, perPerson)
	t.Cleanup(func() { mcpListeners = previous })
}

func TestListeningRoomCountsPeopleAndEverybody(t *testing.T) {
	room := newListeningRoom(3, 2)
	leave, ok := room.enter("ada")
	if !ok {
		t.Fatal("the first stream was refused")
	}
	if _, ok := room.enter("ada"); !ok {
		t.Fatal("the second stream of a person was refused")
	}
	if _, ok := room.enter("ada"); ok {
		t.Fatal("a person got more than their number")
	}
	if _, ok := room.enter("bola"); !ok {
		t.Fatal("somebody else was refused because of the first person")
	}
	if _, ok := room.enter("chidi"); ok {
		t.Fatal("the workspace got more than its number")
	}
	leave()
	leave() // a second call must not free a second place
	if _, ok := room.enter("chidi"); !ok {
		t.Fatal("a place that was left stayed taken")
	}
	if _, ok := room.enter(""); ok {
		t.Fatal("a caller without a person passed the total")
	}
}

func TestListenerIsThePersonOrTheApp(t *testing.T) {
	request := func(token string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		return r
	}
	person := request("one")
	person = person.WithContext(withMemberCaller(person.Context(), memberCaller{subject: "ada"}))
	if got := listenerOf(person); got != "ada" {
		t.Fatalf("a person's stream counts for %q", got)
	}
	one, two := listenerOf(request("one")), listenerOf(request("two"))
	if one == "" || one == two || strings.Contains(one, "one") {
		t.Fatal("apps without a person must be told apart, without keeping their token")
	}
	if got := listenerOf(request("")); got != "" {
		t.Fatalf("an unknown caller counts for %q", got)
	}
}

// An app without a listening stream must still be able to work: the protocol
// reads 405 as "no stream here", and any other answer as a failure.
func TestFullListeningRoomLeavesToolCallsWorking(t *testing.T) {
	shrinkListeningRoom(t, 1, 1)
	mcpServer := server.NewMCPServer("room-test", "1.0", server.WithToolCapabilities(true))
	endpoint := httptest.NewServer(NewStreamableMCPHandler(mcpServer, "/mcp"))
	defer endpoint.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	listen := func(ctx context.Context) *http.Response {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.URL+"/mcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Accept", "text/event-stream")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { response.Body.Close() })
		return response
	}
	firstCtx, stopFirst := context.WithCancel(ctx)
	defer stopFirst()
	if first := listen(firstCtx); first.StatusCode != http.StatusOK {
		t.Fatalf("first stream: status %d", first.StatusCode)
	}
	second := listen(ctx)
	if second.StatusCode != http.StatusMethodNotAllowed || second.Header.Get("Allow") == "" {
		t.Fatalf("second stream: status %d, Allow %q", second.StatusCode, second.Header.Get("Allow"))
	}
	modern, err := http.DefaultClient.Do(modernMCPRequest(t, ctx, endpoint.URL+"/mcp", mcp.MethodSubscriptionsListen, map[string]any{
		"notifications": map[string]any{"toolsListChanged": true},
	}))
	if err != nil {
		t.Fatal(err)
	}
	modern.Body.Close()
	if modern.StatusCode != http.StatusTooManyRequests || modern.Header.Get("Retry-After") == "" {
		t.Fatalf("modern stream: status %d, Retry-After %q", modern.StatusCode, modern.Header.Get("Retry-After"))
	}
	response, err := http.Post(endpoint.URL+"/mcp", "application/json", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("a call beside a full room: status %d: %s", response.StatusCode, body)
	}
	stopFirst()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if again := listen(ctx); again.StatusCode == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a closed stream kept its place")
		}
	}
}

func TestWorkingRoomWaitsThenAsksToComeBack(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	handler := withRoom(newWorkingRoom(1, 60*time.Millisecond), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			started <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}))
	ask := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	done := make(chan struct{})
	go func() { defer close(done); ask(http.MethodPost, "/slow") }()
	<-started

	if w := ask(http.MethodPost, "/mcp"); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Fatalf("a full Engine answered %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	// A restart or a lost stream would make a busy Engine worse.
	for _, path := range []string{"/healthz", "/readyz", "/mcp", "/mcp/clients/ada"} {
		if w := ask(http.MethodGet, path); w.Code != http.StatusOK {
			t.Fatalf("GET %s answered %d while the Engine was full", path, w.Code)
		}
	}
	if w := ask(http.MethodGet, "/mcpx"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /mcpx passed as a listening stream: %d", w.Code)
	}
	close(release)
	<-done
	if w := ask(http.MethodPost, "/mcp"); w.Code != http.StatusOK {
		t.Fatalf("a free Engine answered %d", w.Code)
	}
}

package engine

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"

	"narthex/backend/internal/upstreamoauth"
)

func TestFileStoreRefusesASecondEngineProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("flock guard is unix-only")
	}
	path := filepath.Join(t.TempDir(), "accounts.json")
	release, err := LockFileStore(path)
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	// flock conflicts between open file descriptions, so a second open in
	// this process stands in for a second Engine process.
	if _, err := LockFileStore(path); !errors.Is(err, ErrFileStoreInUse) {
		t.Fatalf("second lock = %v, want ErrFileStoreInUse", err)
	}
	release()
	again, err := LockFileStore(path)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	again()
}

func TestMultiInstanceBlockersReportFileStore(t *testing.T) {
	s := lifecycleFileStore(t)
	got := MultiInstanceBlockers(s, false)
	if len(got) != 1 || got[0] != "file_store" {
		t.Fatalf("FileStore blockers = %v, want [file_store]", got)
	}
}

func TestFileStoreCoordinationStaysInProcess(t *testing.T) {
	s := lifecycleFileStore(t)
	g := NewGateway(s, server.NewMCPServer("t", "0", server.WithToolCapabilities(true)))
	held, err := g.lockCredential(context.Background(), "acct")
	if err != nil {
		t.Fatalf("lockCredential: %v", err)
	}
	locked := make(chan struct{})
	go func() {
		second, err := g.lockCredential(context.Background(), "acct")
		if err == nil {
			second.unlock()
		}
		close(locked)
	}()
	select {
	case <-locked:
		t.Fatal("a second writer entered a held credential lock")
	case <-time.After(30 * time.Millisecond):
	}
	held.unlock()
	<-locked
	if !g.holdWatchLease(context.Background()) || !claimLeaseWindow(context.Background(), s, "x", time.Minute) {
		t.Fatal("a single-instance store must always lead")
	}
	// Pending connects on FileStore are kept in its file (they survive a
	// restart) and are single-use.
	c := NewConnector(s, g)
	if err := c.putPending(context.Background(), "st", &pendingConnect{name: "n", meta: &upstreamoauth.Metadata{}, created: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.takePending(context.Background(), "st"); err != nil {
		t.Fatalf("takePending: %v", err)
	}
	if _, err := c.takePending(context.Background(), "st"); err == nil {
		t.Fatal("pending connect consumed twice")
	}
}

func TestPendingConnectRecordRoundTrips(t *testing.T) {
	p := &pendingConnect{
		name: "n", label: "L", group: "G", url: "https://u", clientID: "c", clientSecret: "s", verifier: "v",
		scope: "sc", meta: &upstreamoauth.Metadata{Resource: "r", TokenEndpoint: "te", TokenEndpointAuthMethodsSupported: []string{"none"}},
		redirectURI: "https://cb", created: time.Unix(100, 0).UTC(), accountExisted: true,
		accountPrecondition: OAuthCompletionPrecondition{IncarnationID: "i", URL: "https://u", ConnectionScope: "shared"},
		staticClient:        true, memberSubject: "m", incarnationID: "i2",
	}
	got := p.record().pending()
	if got.name != p.name || got.clientSecret != p.clientSecret || got.verifier != p.verifier || got.meta.TokenEndpoint != "te" ||
		got.meta.TokenEndpointAuthMethodsSupported[0] != "none" || got.accountPrecondition != p.accountPrecondition ||
		!got.staticClient || got.memberSubject != "m" || got.incarnationID != "i2" || !got.created.Equal(p.created) || got.persistedScope() != "sc" {
		t.Fatalf("round trip lost fields: %+v", got)
	}
}

package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"narthex/backend/internal/upstreamoauth"
)

func newOAuthLifecycleHarness(t *testing.T, managedJSON string, tools map[string][]string) (*http.ServeMux, *FileStore, *Gateway, *Connector, ed25519.PrivateKey, time.Time) {
	t.Helper()
	store, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	gw := newConnectorTestGateway(t, tools)
	gw.store = store
	conn := NewConnector(store, gw)
	conn.discover = func(_ context.Context, upstreamURL string) (*upstreamoauth.Metadata, error) {
		return &upstreamoauth.Metadata{
			Resource:              upstreamURL,
			AuthorizationEndpoint: "https://accounts.example/authorize",
			TokenEndpoint:         "https://accounts.example/token",
		}, nil
	}
	verifier, priv, now := newActorVerifier(t)
	opts := []ConsoleOption{
		WithAdminToken("machine-token"),
		WithLocalAdminAuth(false),
		WithPlatformActorVerifier(verifier),
	}
	if managedJSON != "" {
		managedSvc, err := NewManagedMCPOAuth(managedJSON, "https://synaxis.tools")
		if err != nil {
			t.Fatal(err)
		}
		gw.SetManagedMCPOAuth(managedSvc)
		conn.SetManagedMCPOAuth(managedSvc)
		opts = append(opts, WithManagedMCPOAuth(managedSvc))
	}
	api := NewConsoleAPI(
		store, gw, conn, "pw", "test-secret",
		"https://engine.example", "https://synaxis.tools", "https://synaxis.tools",
		opts...,
	)
	mux := http.NewServeMux()
	api.Routes(mux)
	return mux, store, gw, conn, priv, now
}

func TestFinishManagedConnectChecksPreconditionsBeforeExchange(t *testing.T) {
	const gmailScope = "https://www.googleapis.com/auth/gmail.readonly"
	const driveScope = "https://www.googleapis.com/auth/drive.readonly"
	ctx := context.Background()

	t.Run("moved single account rejects before exchange", func(t *testing.T) {
		mux, store, _, conn, priv, now := newOAuthLifecycleHarness(t, "", map[string][]string{"team_gmail": {"list"}})
		res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers",
			`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthClientId":"cid-a","oauthClientSecret":"sec-a","oauthScope":"`+gmailScope+`"}`)
		if res.Code != http.StatusCreated {
			t.Fatalf("create = %d %s", res.Code, res.Body.String())
		}
		startRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect", "")
		var start ConnectStartResult
		_ = json.Unmarshal(startRes.Body.Bytes(), &start)

		ns, err := store.CreateConnectionNamespace(ctx, ConnectionNamespace{Label: "Moved"})
		if err != nil {
			t.Fatal(err)
		}
		acct, _ := store.Account("team_gmail")
		if _, err := store.MoveAccountToConnectionNamespace(ctx, acct.Name, acct.IncarnationID, AccountConnectionAssignment{
			ConnectionNamespaceID: ns.ID, Scope: ConnectionScopeShared,
		}, acct.Revision); err != nil {
			t.Fatal(err)
		}
		exchanges := 0
		conn.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
			exchanges++
			return &upstreamoauth.Tokens{AccessToken: "a"}, nil
		}
		done := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
			`{"state":"`+start.State+`","browserProof":"`+start.BrowserProof+`","code":"code"}`)
		if done.Code != http.StatusConflict || !strings.Contains(done.Body.String(), `"changed"`) || exchanges != 0 {
			t.Fatalf("moved complete = %d %s exchanges=%d, want 409 changed with 0 exchanges", done.Code, done.Body.String(), exchanges)
		}
	})

	t.Run("switched to token rejects before exchange", func(t *testing.T) {
		mux, store, _, conn, priv, now := newOAuthLifecycleHarness(t, "", map[string][]string{"team_gmail": {"list"}})
		hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers",
			`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthClientId":"cid-a","oauthClientSecret":"sec-a","oauthScope":"`+gmailScope+`"}`)
		startRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect", "")
		var start ConnectStartResult
		_ = json.Unmarshal(startRes.Body.Bytes(), &start)

		acct, _ := store.Account("team_gmail")
		if _, err := store.SetBearerToken(ctx, acct.Name, acct.IncarnationID, "bearer-now", "usr_owner", acct.Revision); err != nil {
			t.Fatal(err)
		}
		exchanges := 0
		conn.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
			exchanges++
			return &upstreamoauth.Tokens{AccessToken: "a"}, nil
		}
		done := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
			`{"state":"`+start.State+`","browserProof":"`+start.BrowserProof+`","code":"code"}`)
		if done.Code != http.StatusConflict || !strings.Contains(done.Body.String(), `"changed"`) || exchanges != 0 {
			t.Fatalf("token-switched complete = %d %s exchanges=%d, want 409 changed with 0 exchanges", done.Code, done.Body.String(), exchanges)
		}
	})

	t.Run("replaced bundle target rejects before exchange", func(t *testing.T) {
		mux, store, _, conn, priv, now := newOAuthLifecycleHarness(t, "", map[string][]string{"team_gmail": {"list"}, "team_drive": {"list"}})
		driveBody := `{"name":"Drive","toolPrefix":"team_drive","url":"https://drivemcp.googleapis.com/mcp/v1","oauthClientSourceAccountId":"team_gmail","oauthScope":"` + driveScope + `"}`
		hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers",
			`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthClientId":"cid-a","oauthClientSecret":"sec-a","oauthScope":"`+gmailScope+`"}`)
		hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers", driveBody)

		bundleRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/bundle-connect",
			`{"accountIds":["team_gmail","team_drive"]}`)
		var start ConnectStartResult
		_ = json.Unmarshal(bundleRes.Body.Bytes(), &start)

		drive, _ := store.Account("team_drive")
		if err := store.Delete(ctx, drive.Name, drive.IncarnationID, drive.Revision); err != nil {
			t.Fatal(err)
		}
		hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers", driveBody)

		exchanges := 0
		conn.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
			exchanges++
			return &upstreamoauth.Tokens{AccessToken: "a"}, nil
		}
		done := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
			`{"state":"`+start.State+`","browserProof":"`+start.BrowserProof+`","code":"code"}`)
		if done.Code != http.StatusConflict || !strings.Contains(done.Body.String(), `"changed"`) || exchanges != 0 {
			t.Fatalf("bundle replaced complete = %d %s exchanges=%d, want 409 changed with 0 exchanges", done.Code, done.Body.String(), exchanges)
		}
	})

	t.Run("member connect rejects before exchange after client ID change", func(t *testing.T) {
		mux, store, _, conn, priv, now := newOAuthLifecycleHarness(t, "", map[string][]string{"team_gmail": {"list"}})
		hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers",
			`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthClientId":"cid-a","oauthClientSecret":"sec-a","oauthScope":"`+gmailScope+`"}`)
		acct, _ := store.Account("team_gmail")
		if _, err := store.UpdateAccountPolicy(ctx, acct.Name, accountPolicyPrecondition(acct), AccountPolicyMutation{MemberCredentials: new(true)}); err != nil {
			t.Fatal(err)
		}
		acct, _ = store.Account("team_gmail")
		memberStart, err := conn.StartMemberConnect(ctx, acct, "usr_member", "https://engine.example/api/oauth/callback")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.SaveStaticOAuthConfig(ctx, acct.Name, oauthCompletionPreconditionForAccount(acct), StaticOAuthConfig{
			ClientID: "cid-b", ClientSecret: "sec-b", Scope: gmailScope,
		}); err != nil {
			t.Fatal(err)
		}
		exchanges := 0
		conn.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
			exchanges++
			return &upstreamoauth.Tokens{AccessToken: "a"}, nil
		}
		done := hostedNamespaceRequest(t, mux, priv, now, "usr_member", "operator", http.MethodPost, "/api/oauth/complete",
			`{"state":"`+memberStart.State+`","browserProof":"`+memberStart.BrowserProof+`","code":"code"}`)
		if done.Code != http.StatusConflict || !strings.Contains(done.Body.String(), `"changed"`) || exchanges != 0 {
			t.Fatalf("member complete after client switch = %d %s exchanges=%d, want 409 changed with 0 exchanges", done.Code, done.Body.String(), exchanges)
		}
	})
}

func TestOAuthClientSwitchAndBearerTokenPurgeMemberCredentialsFileStore(t *testing.T) {
	const gmailScope = "https://www.googleapis.com/auth/gmail.readonly"
	const sendScope = "https://www.googleapis.com/auth/gmail.send"
	ctx := context.Background()

	mux, store, _, conn, priv, now := newOAuthLifecycleHarness(t,
		`{"google-workspace":{"clientId":"managed-cid","clientSecret":"managed-secret"}}`,
		map[string][]string{"team_gmail": {"list"}},
	)
	hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers",
		`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthClientId":"byo-cid","oauthClientSecret":"byo-secret","oauthScope":"`+gmailScope+`"}`)
	acct, _ := store.Account("team_gmail")
	if _, err := store.UpdateAccountPolicy(ctx, acct.Name, accountPolicyPrecondition(acct), AccountPolicyMutation{MemberCredentials: new(true)}); err != nil {
		t.Fatal(err)
	}
	acct, _ = store.Account("team_gmail")
	seedMember := func(token string) {
		t.Helper()
		if err := store.PutMemberCredential(ctx, MemberCredential{
			Account: acct.Name, IncarnationID: acct.IncarnationID, Subject: "usr_member",
			AccessToken: token, RefreshToken: "rt-" + token, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Same-client scope update preserves member credentials.
	seedMember("keep-me")
	if _, err := store.SaveStaticOAuthConfig(ctx, acct.Name, oauthCompletionPreconditionForAccount(acct), StaticOAuthConfig{
		ClientID: "byo-cid", ClientSecret: "byo-secret", Scope: gmailScope + " " + sendScope,
	}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.MemberCredential(ctx, acct.Name, "usr_member"); err != nil || !found {
		t.Fatalf("same-client SaveStaticOAuthConfig purged member credential: found=%v err=%v", found, err)
	}

	// Switching BYO -> different BYO client purges member credentials and pending member flows.
	memberFlow, err := conn.StartMemberConnect(ctx, acct, "usr_member", "https://engine.example/api/oauth/callback")
	if err != nil {
		t.Fatal(err)
	}
	res := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect",
		`{"clientId":"byo-cid-2","clientSecret":"byo-secret-2","scope":"`+gmailScope+`"}`)
	if res.Code != http.StatusOK {
		t.Fatalf("switch client connect = %d %s", res.Code, res.Body.String())
	}
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_member"); found {
		t.Fatal("SaveStaticOAuthConfig client switch did not purge member credential")
	}
	if _, err := conn.takePending(ctx, memberFlow.State); !errors.Is(err, errPendingConnectUnknown) {
		t.Fatalf("pending member flow survived client switch: err=%v", err)
	}

	// Switching BYO -> managed via CompleteOAuth purges member credentials and pending member flows.
	seedMember("purge-on-managed")
	acct, _ = store.Account("team_gmail")
	memberFlow2, err := conn.StartMemberConnect(ctx, acct, "usr_member", "https://engine.example/api/oauth/callback")
	if err != nil {
		t.Fatal(err)
	}
	startManagedRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect",
		`{"managed":true,"scope":"`+gmailScope+`"}`)
	var startManaged ConnectStartResult
	_ = json.Unmarshal(startManagedRes.Body.Bytes(), &startManaged)
	conn.exchange = func(context.Context, *upstreamoauth.Metadata, string, string, string, string, string) (*upstreamoauth.Tokens, error) {
		return &upstreamoauth.Tokens{AccessToken: "m-access", RefreshToken: "m-refresh", Scope: gmailScope}, nil
	}
	completeRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/oauth/complete",
		`{"state":"`+startManaged.State+`","browserProof":"`+startManaged.BrowserProof+`","code":"ok"}`)
	if completeRes.Code != http.StatusOK {
		t.Fatalf("managed complete = %d %s", completeRes.Code, completeRes.Body.String())
	}
	if completeRes.Header().Get(headerConnectionScope) != "shared" || completeRes.Header().Get(headerConnectionRevision) == "" {
		t.Fatalf("missing oauth complete headers: scope=%q rev=%q", completeRes.Header().Get(headerConnectionScope), completeRes.Header().Get(headerConnectionRevision))
	}
	if !strings.Contains(completeRes.Body.String(), `"authMethod":"managed"`) || !strings.Contains(completeRes.Body.String(), `"connectionScope":"shared"`) {
		t.Fatalf("unexpected oauth complete body: %s", completeRes.Body.String())
	}
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_member"); found {
		t.Fatal("CompleteOAuth client switch did not purge member credential")
	}
	if _, err := conn.takePending(ctx, memberFlow2.State); !errors.Is(err, errPendingConnectUnknown) {
		t.Fatalf("pending member flow survived CompleteOAuth client switch: err=%v", err)
	}

	// OAuth -> Bearer token clears OAuth secrets + member credentials + pending member flows.
	seedMember("purge-on-bearer")
	acct, _ = store.Account("team_gmail")
	memberFlow3, err := conn.StartManagedMemberConnect(ctx, acct, "usr_member")
	if err != nil {
		t.Fatal(err)
	}
	tokRes := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPut, "/api/servers/team_gmail/token",
		`{"token":"fresh-bearer-secret","revision":`+itoa64(acct.Revision)+`}`)
	if tokRes.Code != http.StatusOK {
		t.Fatalf("PUT token = %d %s", tokRes.Code, tokRes.Body.String())
	}
	afterTok, _ := store.Account("team_gmail")
	if afterTok.AuthMode != "token" || afterTok.BearerToken != "fresh-bearer-secret" ||
		afterTok.AccessToken != "" || afterTok.RefreshToken != "" || afterTok.ClientID != "" ||
		afterTok.ClientSecret != "" || afterTok.TokenEndpoint != "" || afterTok.Resource != "" || afterTok.Scope != "" {
		t.Fatalf("SetBearerToken did not clear OAuth fields: %+v", afterTok)
	}
	if _, found, _ := store.MemberCredential(ctx, acct.Name, "usr_member"); found {
		t.Fatal("SetBearerToken did not purge member credential")
	}
	if _, err := conn.takePending(ctx, memberFlow3.State); !errors.Is(err, errPendingConnectUnknown) {
		t.Fatalf("pending member flow survived OAuth->token transition: err=%v", err)
	}
}

func TestConnectRevisionCASBundleActorAndTokenSavedNotLive(t *testing.T) {
	const gmailScope = "https://www.googleapis.com/auth/gmail.readonly"
	mux, store, gw, conn, priv, now := newOAuthLifecycleHarness(t, "", map[string][]string{"team_gmail": {"list"}})

	hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers",
		`{"name":"Gmail","toolPrefix":"team_gmail","url":"https://gmailmcp.googleapis.com/mcp/v1","oauthClientId":"cid-a","oauthClientSecret":"sec-a","oauthScope":"`+gmailScope+`"}`)
	acct, _ := store.Account("team_gmail")

	// connect revision CAS checks.
	if rec := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect", `{"revision":0}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("connect revision 0 = %d %s, want 400", rec.Code, rec.Body.String())
	}
	if rec := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect", `{"revision":`+itoa64(acct.Revision+5)+`}`); rec.Code != http.StatusConflict {
		t.Fatalf("connect stale revision = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if rec := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPost, "/api/servers/team_gmail/connect", `{"revision":`+itoa64(acct.Revision)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("connect matching revision = %d %s, want 200", rec.Code, rec.Body.String())
	}

	// Empty actor user ID refused on bundle-connect when a Platform actor verifier is active.
	verifier, _, _ := newActorVerifier(t)
	bundleAPI := NewConsoleAPI(store, gw, conn, "pw", "test-secret", "https://engine.example", "https://synaxis.tools", "https://synaxis.tools",
		WithAdminToken("machine-token"), WithLocalAdminAuth(false), WithPlatformActorVerifier(verifier))
	req := httptest.NewRequest(http.MethodPost, "/api/oauth/bundle-connect", strings.NewReader(`{"accountIds":["team_gmail"]}`))
	req = req.WithContext(withPlatformActor(req.Context(), PlatformActor{Role: "owner"}))
	rec := httptest.NewRecorder()
	bundleAPI.handleBundleConnect(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bundle-connect empty actor = %d %s, want 403", rec.Code, rec.Body.String())
	}

	// PUT /token saved-not-live surfaces 502 with policy-saved headers and sanitized error.
	gw.listTools = func(context.Context, Account) ([]mcp.Tool, error) {
		return nil, errors.New("RAW_TOKEN_UPSTREAM_LEAK_777")
	}
	tokRec := hostedNamespaceRequest(t, mux, priv, now, "usr_owner", "owner", http.MethodPut, "/api/servers/team_gmail/token",
		`{"token":"SUPER_SECRET_BEARER_888","revision":`+itoa64(acct.Revision)+`}`)
	if tokRec.Code != http.StatusBadGateway {
		t.Fatalf("token saved-not-live = %d %s, want 502", tokRec.Code, tokRec.Body.String())
	}
	if tokRec.Header().Get(headerPolicySaved) != "true" ||
		tokRec.Header().Get(headerConnectionScope) != "shared" ||
		tokRec.Header().Get(headerConnectionRevision) != itoa64(acct.Revision+1) {
		t.Fatalf("unexpected token saved-not-live headers: %v", tokRec.Header())
	}
	body := tokRec.Body.String()
	if strings.Contains(body, "RAW_TOKEN_UPSTREAM_LEAK_777") || strings.Contains(body, "SUPER_SECRET_BEARER_888") {
		t.Fatalf("token saved-not-live leaked secret/raw error: %s", body)
	}
	var payload map[string]string
	if err := json.Unmarshal(tokRec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(payload["error"], tokenSavedNotLive) {
		t.Fatalf("token error = %q, want prefix %q", payload["error"], tokenSavedNotLive)
	}
	// Ensure CallerDelegated SetBearerToken preserves OAuth exchange configuration.
	delegatedStore := newFileConnectionsStore(t)
	h := newConnectionsTestHarness(t, delegatedStore)
	created := h.mustCreate()
	beforeDelegated, _ := delegatedStore.Account(h.name)
	updatedDelegated, err := delegatedStore.SetBearerToken(context.Background(), h.name, beforeDelegated.IncarnationID, "listing-token-2", "usr_owner", created.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if updatedDelegated.ClientID == "" || updatedDelegated.ClientSecret == "" || updatedDelegated.TokenEndpoint == "" || updatedDelegated.Resource == "" {
		t.Fatalf("SetBearerToken cleared CallerDelegated OAuth fields: %+v", updatedDelegated)
	}

	// Silence unused import check when running minimal builds.
	_ = server.NewMCPServer
}

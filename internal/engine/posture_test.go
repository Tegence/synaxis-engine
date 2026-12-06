package engine

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
)

// Sentinel secrets: none of these, nor any encoding or digest of them, may
// appear in a posture response.
const (
	postureTestPassword   = "posture-password-sentinel-0123456789"
	postureTestSecret     = "posture-signing-secret-sentinel"
	postureTestWebhookURL = "https://hooks.example.test/services/T000/B000/posture-webhook-sentinel"
)

func assertNoSecretMaterial(t *testing.T, body string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		digest := sha256.Sum256([]byte(secret))
		for _, form := range []string{
			secret,
			hex.EncodeToString([]byte(secret)),
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.RawURLEncoding.EncodeToString([]byte(secret)),
			hex.EncodeToString(digest[:]),
			base64.StdEncoding.EncodeToString(digest[:]),
			base64.RawURLEncoding.EncodeToString(digest[:]),
		} {
			if strings.Contains(body, form) {
				t.Fatalf("posture leaked secret material %q: %s", form, body)
			}
		}
	}
	// The password length is a class, never a number.
	if strings.Contains(body, ":"+strconv.Itoa(len(postureTestPassword))) {
		t.Fatalf("posture carries the exact password length: %s", body)
	}
	for _, needle := range []string{"hooks.example.test", "sentinel"} {
		if strings.Contains(body, needle) {
			t.Fatalf("posture leaked %q: %s", needle, body)
		}
	}
}

func postureConsole(t *testing.T, password, secret string) (*http.ServeMux, string, *Gateway, *FileStore) {
	t.Helper()
	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	g := NewGateway(fs, server.NewMCPServer("test", "0.0.0", server.WithToolCapabilities(true)))
	g.SetAudit(fs)
	api := NewConsoleAPI(fs, g, nil, password, secret, "https://engine.example", "http://localhost:3000", "")
	mux := http.NewServeMux()
	api.Routes(mux)
	return mux, api.signToken(), g, fs
}

func TestConsolePostureReportsFactsWithoutSecrets(t *testing.T) {
	mux, token, g, fs := postureConsole(t, postureTestPassword, postureTestSecret)
	g.SetAlertWebhook(postureTestWebhookURL)
	g.SetRecordPayloads(true)
	g.SetAuditRetention(30 * 24 * time.Hour)
	ctx := context.Background()
	const bearer = "posture-bearer-sentinel"
	if err := fs.Upsert(ctx, Account{
		Name: "linear", URL: "https://linear.example/mcp", AuthMode: "token", BearerToken: bearer,
		ToolOverrides: map[string]ToolOverride{
			"save_issue":   {GovernancePreset: GovernancePresetHighRisk},
			"list_issues":  {GovernancePreset: GovernancePresetReadOnly},
			"delete_issue": {GovernancePreset: GovernancePresetHighRisk},
		},
	}); err != nil {
		t.Fatal(err)
	}
	for _, vc := range []VirtualConnector{
		{Slug: "writing", Label: "Writing", Epoch: newEpoch(), Record: true},
		{Slug: "research", Label: "Research", Epoch: newEpoch()},
	} {
		if err := fs.UpsertConnector(ctx, vc); err != nil {
			t.Fatal(err)
		}
	}

	if rec := requestStatus(mux, http.MethodGet, "/api/posture", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/posture without auth = %d, want 401", rec.Code)
	}
	if rec, _ := doJSON(t, mux, token, http.MethodPost, "/api/posture", "{}"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/posture = %d, want 405", rec.Code)
	}
	rec, _ := doJSON(t, mux, token, http.MethodGet, "/api/posture", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/posture = %d: %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	assertNoSecretMaterial(t, body, postureTestPassword, postureTestSecret, postureTestWebhookURL, bearer)

	var got securityPosture
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Encryption != (postureEncryption{Store: "file"}) {
		t.Fatalf("encryption = %+v, want the file store's plaintext posture", got.Encryption)
	}
	if p := got.ConsolePassword; !p.Applicable || !p.Configured || p.LengthClass != passwordLengthLong || p.ReusedAsSigningKey || p.AgeKnown {
		t.Fatalf("console password = %+v", p)
	}
	if r := got.PayloadRecording; !r.DefaultEndpoint || r.ConnectorsRecording != 1 || r.ConnectorsTotal != 2 || r.HighRiskTools != 2 || r.RetentionDays != 30 || !r.RetentionEnforced {
		t.Fatalf("payload recording = %+v", r)
	}
	if !got.AlertWebhook.Configured || got.AlertWebhook.PlatformNotifications {
		t.Fatalf("alert webhook = %+v", got.AlertWebhook)
	}
	if !got.Instance.SingleInstanceOnly || len(got.Instance.ProcessLocalState) == 0 {
		t.Fatalf("instance = %+v, want the single-instance fact", got.Instance)
	}
}

func TestConsolePostureFlagsWeakSetups(t *testing.T) {
	const shared = "short-pw" // also used as ENGINE_SECRET
	mux, token, _, _ := postureConsole(t, shared, shared)
	rec, _ := doJSON(t, mux, token, http.MethodGet, "/api/posture", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/posture = %d: %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), shared) {
		t.Fatalf("posture leaked the password: %s", rec.Body)
	}
	var got securityPosture
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if p := got.ConsolePassword; p.LengthClass != passwordLengthShort || !p.ReusedAsSigningKey {
		t.Fatalf("console password = %+v, want short and reused", p)
	}
	if got.AlertWebhook.Configured || got.PayloadRecording.DefaultEndpoint || got.PayloadRecording.RetentionEnforced {
		t.Fatalf("unconfigured Engine reported protections: %+v", got)
	}
}

func TestConsolePasswordLengthClasses(t *testing.T) {
	for password, want := range map[string]string{
		"":                      "",
		"elevenchars":           passwordLengthShort,
		"twelve-chars":          passwordLengthMedium,
		strings.Repeat("x", 19): passwordLengthMedium,
		strings.Repeat("x", 20): passwordLengthLong,
		strings.Repeat("é", 12): passwordLengthMedium, // characters, not bytes
	} {
		facts := consolePasswordFactsFor(password, "secret")
		if facts.lengthClass != want || facts.configured != (password != "") {
			t.Errorf("password of %d chars: %+v, want class %q", len([]rune(password)), facts, want)
		}
	}
}

func TestHostedPostureIsAdministratorOnlyAndHasNoPassword(t *testing.T) {
	mux, _, key, now, _ := countingNamespaceConsole(t)
	for _, role := range []string{"operator", "viewer"} {
		if response := hostedNamespaceRequest(t, mux, key, now, "usr_"+role, role, http.MethodGet, "/api/posture", ""); response.Code != http.StatusForbidden {
			t.Fatalf("%s GET /api/posture = %d, want 403", role, response.Code)
		}
	}
	response := hostedNamespaceRequest(t, mux, key, now, "usr_owner", "owner", http.MethodGet, "/api/posture", "")
	if response.Code != http.StatusOK {
		t.Fatalf("owner GET /api/posture = %d: %s", response.Code, response.Body)
	}
	var got securityPosture
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ConsolePassword != (posturePassword{}) {
		t.Fatalf("Platform-managed Engine reported console password facts: %+v", got.ConsolePassword)
	}
}

func TestAtRestEncryptionFollowsTheStoreCipher(t *testing.T) {
	cipher, err := NewCipher(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if (&PgStore{}).AtRestEncryption() {
		t.Fatal("PgStore without a cipher reported encryption")
	}
	if !(&PgStore{cipher: cipher}).AtRestEncryption() {
		t.Fatal("PgStore with a cipher reported no encryption")
	}
}

func TestPgStorePostureReportsEncryptionWithoutKeyMaterial(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres integration test")
	}
	ctx := context.Background()
	store, err := NewPgStore(ctx, dsn)
	if err != nil {
		t.Fatalf("NewPgStore: %v", err)
	}
	defer store.Close()
	key := base64.StdEncoding.EncodeToString([]byte("posture-key-sentinel-32-bytes!!!"))
	cipher, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	store.SetCipher(cipher)
	g := NewGateway(store, server.NewMCPServer("test", "0.0.0"))
	api := NewConsoleAPI(store, g, nil, postureTestPassword, postureTestSecret, "https://engine.example", "http://localhost:3000", "")
	mux := http.NewServeMux()
	api.Routes(mux)
	token := api.signToken()
	rec, _ := doJSON(t, mux, token, http.MethodGet, "/api/posture", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/posture = %d: %s", rec.Code, rec.Body)
	}
	assertNoSecretMaterial(t, rec.Body.String(), postureTestPassword, postureTestSecret, key, "posture-key-sentinel-32-bytes!!!")
	var got securityPosture
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Encryption != (postureEncryption{Store: "postgres", AtRest: true}) {
		t.Fatalf("encryption = %+v, want postgres at rest", got.Encryption)
	}
}

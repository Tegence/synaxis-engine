package engine

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"sort"
	"strings"
)

const ManagedMCPProviderGoogleWorkspace = "google-workspace"

var errManagedMCPOAuthConfig = errors.New("managed MCP OAuth configuration is invalid")

type managedMCPOAuthApp struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
}

// ManagedMCPOAuth holds platform-provisioned OAuth application credentials
// for first-party MCP providers that support a fixed callback on CONSOLE_URL.
// Secrets remain in memory inside the Engine and are never written to the
// durable account store or returned in management DTOs.
type ManagedMCPOAuth struct {
	apps   map[string]managedMCPOAuthApp
	origin string
}

// NewManagedMCPOAuth parses MANAGED_MCP_OAUTH_CONFIG and pins callbacks to
// consoleURL's origin (/oauth/mcp/callback). Empty configuration returns an
// empty service without error.
func NewManagedMCPOAuth(raw, consoleURL string) (*ManagedMCPOAuth, error) {
	origin := ""
	if u, err := url.Parse(strings.TrimSpace(consoleURL)); err == nil &&
		u.Host != "" &&
		u.User == nil &&
		(u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
		origin = u.Scheme + "://" + u.Host
	}
	service := &ManagedMCPOAuth{
		apps:   map[string]managedMCPOAuthApp{},
		origin: origin,
	}
	if strings.TrimSpace(raw) == "" {
		return service, nil
	}
	if origin == "" || len(raw) > 64<<10 {
		return nil, errManagedMCPOAuthConfig
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&service.apps) != nil || service.apps == nil || decoder.Decode(&struct{}{}) != io.EOF {
		return nil, errManagedMCPOAuthConfig
	}
	for id, app := range service.apps {
		if id != ManagedMCPProviderGoogleWorkspace {
			return nil, errManagedMCPOAuthConfig
		}
		clientID := strings.TrimSpace(app.ClientID)
		clientSecret := strings.TrimSpace(app.ClientSecret)
		if clientID == "" || clientSecret == "" || len(clientID) > 1024 || len(clientSecret) > 4096 {
			return nil, errManagedMCPOAuthConfig
		}
		service.apps[id] = managedMCPOAuthApp{
			ClientID:     clientID,
			ClientSecret: clientSecret,
		}
	}
	return service, nil
}

// WithManagedMCPOAuth attaches platform-managed MCP OAuth credentials to
// ConsoleAPI.
func WithManagedMCPOAuth(service *ManagedMCPOAuth) ConsoleOption {
	return func(c *ConsoleAPI) { c.managedMCPOAuth = service }
}

// ManagedMCPProviderForURL identifies the managed OAuth provider family for a
// supported first-party MCP server URL, or "" if none applies.
func ManagedMCPProviderForURL(upstreamURL string) string {
	if isGoogleWorkspaceMCPURL(upstreamURL) {
		return ManagedMCPProviderGoogleWorkspace
	}
	return ""
}

// isManagedMCPAccount reports whether an account uses a Synaxis-managed OAuth
// application. Managed accounts persist ClientID and Scope but intentionally
// never persist ClientSecret in the database or accounts file.
func isManagedMCPAccount(a Account) bool {
	return a.AuthMode == "oauth" &&
		a.ClientID != "" &&
		a.Scope != "" &&
		a.ClientSecret == "" &&
		ManagedMCPProviderForURL(a.URL) != ""
}

// managedMCPScopes lists the scopes each Workspace MCP server may request
// through the shared Synaxis client. One client serves every workspace, so an
// unexpected scope could get it restricted by Google for all of them. Servers
// without an entry cannot use the managed client; they can still use the
// workspace's own OAuth app. Keep aligned with the Web scope catalog.
var managedMCPScopes = map[string][]string{
	"gmailmcp.googleapis.com":    {"gmail.readonly", "gmail.compose", "gmail.send", "gmail.modify"},
	"drivemcp.googleapis.com":    {"drive.readonly", "drive.file", "drive"},
	"sheetsmcp.googleapis.com":   {"spreadsheets.readonly", "spreadsheets", "drive.readonly"},
	"docsmcp.googleapis.com":     {"documents.readonly", "documents", "drive.readonly"},
	"calendarmcp.googleapis.com": {"calendar.readonly", "calendar.events"},
}

const googleScopePrefix = "https://www.googleapis.com/auth/"

var errManagedMCPScope = errors.New("a requested permission is not available with the Synaxis Google app; use your own OAuth app for it")

// validateManagedMCPScope rejects any scope outside upstreamURL's allowlist.
func validateManagedMCPScope(upstreamURL, scope string) error {
	u, err := url.Parse(strings.TrimSpace(upstreamURL))
	if err != nil {
		return errManagedMCPScope
	}
	allowed := managedMCPScopes[strings.ToLower(u.Hostname())]
	fields := strings.Fields(scope)
	if len(fields) == 0 {
		return errManagedMCPScope
	}
	for _, value := range fields {
		name, ok := strings.CutPrefix(value, googleScopePrefix)
		if !ok || !slices.Contains(allowed, name) {
			return errManagedMCPScope
		}
	}
	return nil
}

// RedirectURI returns the fixed console callback URL for managed MCP OAuth
// flows, or "" when no valid console origin is configured.
func (m *ManagedMCPOAuth) RedirectURI() string {
	if m == nil || m.origin == "" {
		return ""
	}
	return m.origin + "/oauth/mcp/callback"
}

// ProviderIDs returns sorted provider identifiers configured in this service.
func (m *ManagedMCPOAuth) ProviderIDs() []string {
	if m == nil || len(m.apps) == 0 {
		return nil
	}
	ids := make([]string, 0, len(m.apps))
	for id := range m.apps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// AppForProvider returns the configured OAuth app credentials for provider.
func (m *ManagedMCPOAuth) AppForProvider(provider string) (managedMCPOAuthApp, bool) {
	if m == nil {
		return managedMCPOAuthApp{}, false
	}
	app, ok := m.apps[provider]
	return app, ok
}

// AppForURL returns the managed provider identifier and configured app for
// upstreamURL.
func (m *ManagedMCPOAuth) AppForURL(upstreamURL string) (string, managedMCPOAuthApp, bool) {
	provider := ManagedMCPProviderForURL(upstreamURL)
	if provider == "" {
		return "", managedMCPOAuthApp{}, false
	}
	app, ok := m.AppForProvider(provider)
	if !ok {
		return provider, managedMCPOAuthApp{}, false
	}
	return provider, app, true
}

// RefreshCredentialsForAccount returns the OAuth client ID and secret to use
// when refreshing an account's tokens, plus whether the account is managed and
// whether matching managed credentials are currently available.
func (m *ManagedMCPOAuth) RefreshCredentialsForAccount(a Account) (clientID, clientSecret string, managed, ok bool) {
	if !isManagedMCPAccount(a) {
		return a.ClientID, a.ClientSecret, false, true
	}
	if m == nil {
		return "", "", true, false
	}
	_, app, configured := m.AppForURL(a.URL)
	return app.ClientID, app.ClientSecret, true, configured && app.ClientID == a.ClientID
}

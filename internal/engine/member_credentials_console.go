package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// "Your sign-in for this server": the console side of member credentials. A
// member sees each account in member-credential mode that one of their own
// MCP clients may use, or that they manage, and connects or disconnects their
// own credential for it. Nobody reads or changes another member's credential.

type memberCredentialDTO struct {
	Account             string     `json:"account"`
	DisplayName         string     `json:"displayName"`
	AuthMode            string     `json:"authMode"`
	Connected           bool       `json:"connected"`
	UpdatedAt           *time.Time `json:"updatedAt,omitempty"`
	HasRefreshToken     bool       `json:"hasRefreshToken,omitempty"`
	ConnectionNamespace string     `json:"connectionNamespace,omitempty"`
	AccountRevision     int64      `json:"accountRevision,omitempty"`
	CanManage           bool       `json:"canManage,omitempty"`
}

// memberAccounts lists the member-credential accounts actor's agents can use.
func (c *ConsoleAPI) memberAccounts(ctx context.Context, actor PlatformActor) ([]Account, error) {
	accounts, _, err := c.memberAccountsWithNamespaces(ctx, actor)
	return accounts, err
}

func (c *ConsoleAPI) memberAccountsWithNamespaces(ctx context.Context, actor PlatformActor) ([]Account, *namespaceCache, error) {
	if strings.TrimSpace(actor.UserID) == "" {
		return nil, nil, nil
	}
	var accounts []Account
	for _, a := range c.store.Accounts() {
		if a.MemberCredentials && !a.IsPersonal() {
			accounts = append(accounts, a)
		}
	}
	if len(accounts) == 0 {
		return nil, nil, nil
	}
	available := map[string]bool{}
	if clients, ok := c.store.(MCPClientStore); ok {
		active, err := clients.ActiveMCPClients(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, client := range active {
			if client.Subject == actor.UserID && client.Kind != MCPClientKindWorkload {
				for _, account := range accounts {
					if mcpClientDeliversAccount(client, account) {
						available[account.Name] = true
					}
				}
			}
		}
	}
	namespaces := newNamespaceCache()
	c.loadOwnershipNamespaces(ctx, namespaces, accounts)
	out := accounts[:0]
	for _, a := range accounts {
		if available[a.Name] || canManageAccountPreloaded(actor, a, namespaces.byID) {
			out = append(out, a)
		}
	}
	return out, namespaces, nil
}

func (c *ConsoleAPI) memberCredentialDTO(ctx context.Context, store MemberCredentialStore, a Account, subject string, canManage bool) memberCredentialDTO {
	dto := memberCredentialDTO{
		Account:             a.Name,
		DisplayName:         a.Label,
		AuthMode:            a.AuthMode,
		ConnectionNamespace: a.Group,
		AccountRevision:     a.Revision,
		CanManage:           canManage,
	}
	if dto.DisplayName == "" {
		dto.DisplayName = a.Name
	}
	if stored, found, err := store.MemberCredential(ctx, a.Name, subject); err == nil && found && stored.IncarnationID == a.IncarnationID {
		dto.Connected = true
		dto.UpdatedAt = &stored.UpdatedAt
		dto.HasRefreshToken = stored.RefreshToken != ""
	}
	return dto
}

// memberAccount resolves {id} to one account actor's agents can use, with
// the store that holds actor's credential for it.
func (c *ConsoleAPI) memberAccount(w http.ResponseWriter, r *http.Request) (Account, PlatformActor, MemberCredentialStore, bool) {
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return Account{}, PlatformActor{}, nil, false
	}
	store, ok := c.store.(MemberCredentialStore)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "member credentials are not supported by this store"})
		return Account{}, PlatformActor{}, nil, false
	}
	accounts, err := c.memberAccounts(r.Context(), actor)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not load connections"})
		return Account{}, PlatformActor{}, nil, false
	}
	for _, a := range accounts {
		if a.Name == r.PathValue("id") {
			return a, actor, store, true
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "connection not found"})
	return Account{}, PlatformActor{}, nil, false
}

func (c *ConsoleAPI) handleMemberCredentials(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	actor, ok := c.requireConnectionNamespaceActor(w, r)
	if !ok {
		return
	}
	store, ok := c.store.(MemberCredentialStore)
	if !ok {
		writeJSON(w, http.StatusOK, []memberCredentialDTO{})
		return
	}
	accounts, namespaces, err := c.memberAccountsWithNamespaces(r.Context(), actor)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not load connections"})
		return
	}
	out := make([]memberCredentialDTO, 0, len(accounts))
	for _, a := range accounts {
		canManage := namespaces != nil && canManageAccountPreloaded(actor, a, namespaces.byID)
		out = append(out, c.memberCredentialDTO(r.Context(), store, a, actor.UserID, canManage))
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *ConsoleAPI) cancelMemberPendingConnects(ctx context.Context, account, subject string) {
	if account == "" && subject == "" {
		return
	}
	if canceller, ok := c.conn.(interface {
		CancelMemberPendingConnects(context.Context, string, string)
	}); ok {
		canceller.CancelMemberPendingConnects(ctx, account, subject)
	}
	if cleaner, ok := c.store.(PendingConnectCleaner); ok {
		cleanupCtx, cancel := approvalWriteContext(ctx)
		defer cancel()
		if _, err := deleteMemberPendingConnects(cleanupCtx, cleaner, account, subject); err != nil {
			log.Printf("engine: delete pending member connects for %q: %v", account, err)
		}
	}
}

func decodeOptionalExpectedRevision(w http.ResponseWriter, r *http.Request) (*int64, bool) {
	if r.Body == nil {
		return nil, true
	}
	var req struct {
		ExpectedRevision *int64 `json:"expectedRevision"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	err := dec.Decode(&req)
	if errors.Is(err, io.EOF) {
		return nil, true
	}
	if err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return nil, false
	}
	if req.ExpectedRevision != nil && *req.ExpectedRevision < 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expectedRevision must be a positive integer"})
		return nil, false
	}
	return req.ExpectedRevision, true
}

// handleMemberCredential disconnects actor's own credential.
func (c *ConsoleAPI) handleMemberCredential(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", http.MethodDelete)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	a, actor, store, ok := c.memberAccount(w, r)
	if !ok {
		return
	}
	expectedRevision, ok := decodeOptionalExpectedRevision(w, r)
	if !ok {
		return
	}
	if expectedRevision != nil && a.Revision != *expectedRevision {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; refresh and try again"})
		return
	}
	var err error
	if c.gw != nil {
		err = c.gw.DeleteMemberCredentialLocked(r.Context(), a.Name, actor.UserID)
	} else {
		err = store.DeleteMemberCredential(r.Context(), a.Name, actor.UserID)
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not disconnect your account"})
		return
	}
	if c.gw != nil {
		c.gw.cleanupMemberCredentialAccess(r.Context(), a.Name, actor.UserID, endpointCleanupActor(r.Context()), "member disconnected their personal sign-in")
	}
	c.cancelMemberPendingConnects(r.Context(), a.Name, actor.UserID)
	w.WriteHeader(http.StatusNoContent)
}

func (c *ConsoleAPI) handleMemberCredentialConnect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	a, actor, _, ok := c.memberAccount(w, r)
	if !ok {
		return
	}
	expectedRevision, ok := decodeOptionalExpectedRevision(w, r)
	if !ok {
		return
	}
	if expectedRevision != nil && a.Revision != *expectedRevision {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; refresh and try again"})
		return
	}
	if a.AuthMode == "token" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "this connection uses access tokens; add your own token instead"})
		return
	}
	if a.AuthMode != "oauth" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "this connection does not support OAuth sign-in"})
		return
	}
	if c.conn == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "OAuth connector is unavailable"})
		return
	}
	if isManagedMCPAccount(a) {
		mc, ok := c.conn.(managedConnector)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "managed OAuth is not supported by this connector"})
			return
		}
		result, err := mc.StartManagedMemberConnect(r.Context(), a, actor.UserID)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	result, err := c.conn.StartMemberConnect(r.Context(), a, actor.UserID, c.selfURL+"/api/oauth/callback")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, result)
}

func (c *ConsoleAPI) handleMemberCredentialToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	a, actor, store, ok := c.memberAccount(w, r)
	if !ok {
		return
	}
	if a.AuthMode != "token" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "this connection uses OAuth; connect your account instead"})
		return
	}
	var req struct {
		Token            string `json:"token"`
		ExpectedRevision *int64 `json:"expectedRevision"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	validatedToken, err := validateBearerToken(req.Token)
	if err != nil {
		if strings.TrimSpace(req.Token) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token is required"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": controlCodeValidationFailed, "error": err.Error()})
		return
	}
	if req.ExpectedRevision != nil {
		if *req.ExpectedRevision < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expectedRevision must be a positive integer"})
			return
		}
		if a.Revision != *req.ExpectedRevision {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; refresh and try again"})
			return
		}
	}
	cred := MemberCredential{
		Account: a.Name, IncarnationID: a.IncarnationID, Subject: actor.UserID,
		BearerToken: validatedToken,
	}
	if c.gw != nil {
		err = c.gw.PutMemberCredentialLocked(r.Context(), cred)
	} else {
		cred.UpdatedAt = time.Now().UTC()
		err = store.PutMemberCredential(r.Context(), cred)
	}
	if errors.Is(err, ErrAccountIncarnation) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "connection changed; refresh and try again"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "could not save your token"})
		return
	}
	c.cancelMemberPendingConnects(r.Context(), a.Name, actor.UserID)
	canManage := c.canManageAccount(r.Context(), actor, a)
	writeJSON(w, http.StatusOK, c.memberCredentialDTO(r.Context(), store, a, actor.UserID, canManage))
}

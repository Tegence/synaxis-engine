package engine

import (
	"context"
	"errors"
	"log"
	"time"
)

// Member credentials: an account in MemberCredentials mode calls its upstream
// with the calling member's own credential, so each member's actions upstream
// are theirs rather than the account owner's. Only a subject-bound MCP
// client knows who is calling; every other endpoint fails closed.

// ErrMemberCredentialMissing means the calling member has not connected
// their own account yet.
var ErrMemberCredentialMissing = errors.New("member credential missing")

// memberCaller is who a subject-bound MCP client call acts for. clientID is
// the calling client's durable registration ID (MCPClient.ID), which a caller
// grant names as act.client.
type memberCaller struct {
	subject  string
	workload bool
	clientID string
}

type memberCallerKey struct{}

func withMemberCaller(ctx context.Context, caller memberCaller) context.Context {
	return context.WithValue(ctx, memberCallerKey{}, caller)
}

func memberCallerFrom(ctx context.Context) (memberCaller, bool) {
	caller, ok := ctx.Value(memberCallerKey{}).(memberCaller)
	return caller, ok && caller.subject != ""
}

func (g *Gateway) memberCredentialStore() (MemberCredentialStore, bool) {
	store, ok := g.store.(MemberCredentialStore)
	return store, ok
}

// memberUpstream builds the Upstream one member's call uses for account a.
// When there is none, it returns the tool error the agent sees instead.
func (g *Gateway) memberUpstream(ctx context.Context, a Account) (*Upstream, string) {
	label := a.Label
	if label == "" {
		label = a.Name
	}
	caller, ok := memberCallerFrom(ctx)
	switch {
	case !ok:
		return nil, "This " + label + " connection uses each member's own account. Call it from your own MCP client."
	case caller.workload:
		return nil, "This " + label + " connection uses each member's own account, which jobs cannot use yet."
	}
	store, ok := g.memberCredentialStore()
	if !ok {
		return nil, "This " + label + " connection uses each member's own account, which this Engine cannot store."
	}
	connect := "Connect your own " + label + " account in Synaxis (Connections, MCP servers, Your sign-in for this server), then try again."
	stored, found, err := store.MemberCredential(ctx, a.Name, caller.subject)
	if err != nil {
		return nil, "Your " + label + " account could not be loaded. Try again."
	}
	if !found || stored.IncarnationID != a.IncarnationID {
		return nil, connect
	}
	credential := func() (string, error) {
		if !g.accountSnapshotLive(a.Name, a.IncarnationID, a.Revision, a.URL) {
			return "", ErrAccountIncarnation
		}
		current, found, err := store.MemberCredential(context.WithoutCancel(ctx), a.Name, caller.subject)
		if err != nil {
			return "", err
		}
		if !found || current.IncarnationID != a.IncarnationID {
			return "", ErrMemberCredentialMissing
		}
		if a.AuthMode == "token" {
			return current.BearerToken, nil
		}
		return current.AccessToken, nil
	}
	up := &Upstream{
		Name:       a.Name,
		URL:        a.URL,
		Credential: credential,
		Available: func() bool {
			_, err := credential()
			return err == nil
		},
		Token: func() string {
			token, _ := credential()
			return token
		},
	}
	if a.AuthMode == "oauth" && stored.RefreshToken != "" {
		up.Refresh = func(ctx context.Context) error {
			return g.refreshAccount(ctx, a.Name, a.IncarnationID, caller.subject)
		}
	}
	return up, ""
}

// PutMemberCredentialLocked stores a member's credential under the same lock
// as that member's token refresh, so a refresh already in flight cannot
// overwrite a fresh authorization with its older token family.
func (g *Gateway) PutMemberCredentialLocked(ctx context.Context, credential MemberCredential) error {
	store, ok := g.memberCredentialStore()
	if !ok {
		return errors.New("member credentials are not supported by this store")
	}
	lock, err := g.lockCredential(ctx, refreshLockKey(credential.Account, credential.Subject))
	if err != nil {
		return err
	}
	defer lock.unlock()
	if credential.UpdatedAt.IsZero() {
		credential.UpdatedAt = time.Now().UTC()
	}
	return store.PutMemberCredential(ctx, credential)
}

// DeleteMemberCredentialLocked deletes a member's credential under the same
// lock as that member's token refresh, so a refresh already in flight cannot
// resurrect a disconnected credential.
func (g *Gateway) DeleteMemberCredentialLocked(ctx context.Context, account, subject string) error {
	store, ok := g.memberCredentialStore()
	if !ok {
		return errors.New("member credentials are not supported by this store")
	}
	lock, err := g.lockCredential(ctx, refreshLockKey(account, subject))
	if err != nil {
		return err
	}
	defer lock.unlock()
	return store.DeleteMemberCredential(ctx, account, subject)
}

// cleanupMemberCredentialAccess cancels parked tool calls, revokes client
// standing allowances, and withdraws active one-time retry approvals tied to
// subject's credential for accountName so reconnecting later requires fresh
// consent.
func (g *Gateway) cleanupMemberCredentialAccess(ctx context.Context, accountName, subject, actor, cancelNote string) {
	if accountName == "" || subject == "" {
		return
	}
	cleanupCtx, cancel := approvalWriteContext(ctx)
	defer cancel()
	if actor == "" {
		actor = endpointCleanupActor(ctx)
	}
	if clientsStore, ok := g.mcpClientStore(); ok {
		clients, err := clientsStore.MCPClients(cleanupCtx)
		if err != nil {
			log.Printf("engine: list MCP clients for member credential cleanup on %q: %v", accountName, err)
		} else {
			for _, client := range clients {
				if client.Subject != subject || client.Slug == "" {
					continue
				}
				if _, err := g.CancelEndpointApprovalsWhere(cleanupCtx, client.Slug, actor, cancelNote, func(call PendingCall) bool {
					return call.Account == accountName
				}); err != nil {
					log.Printf("engine: cancel pending approvals for %s/%s: %v", client.Slug, accountName, err)
				}
				if err := g.revokeAccountAllowances(cleanupCtx, accountName, func(a ApprovalAllowance) bool {
					return a.EndpointKind == endpointKindClient && a.Connector == client.Slug
				}); err != nil {
					log.Printf("engine: revoke standing allowances for %s/%s: %v", client.Slug, accountName, err)
				}
			}
		}
	}
	if _, err := g.CancelAccountApprovalsWhere(cleanupCtx, accountName, actor, cancelNote, func(call PendingCall) bool {
		return call.CallerSubject == subject
	}); err != nil {
		log.Printf("engine: cancel caller pending approvals for %q: %v", accountName, err)
	}
	if withdrawer, ok := g.store.(callerAccountRetryWithdrawer); ok {
		if _, err := withdrawer.WithdrawCallerAccountRetries(cleanupCtx, subject, accountName, time.Now().UTC()); err != nil {
			log.Printf("engine: withdraw retry approvals for %q: %v", accountName, err)
		}
	}
}

// refreshLockKey is the account's own lock for its credential, and a
// separate one for each member's.
func refreshLockKey(account, subject string) string {
	if subject == "" {
		return account
	}
	return account + "\x00member\x00" + subject
}

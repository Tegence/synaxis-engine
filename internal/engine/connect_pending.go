package engine

// Pending upstream OAuth connects. StartConnect and FinishConnect are two
// requests a browser makes minutes apart, and on more than one Engine
// instance they rarely land on the same process. On a store with the
// PendingConnectStore facet the pending flow — PKCE verifier, the OAuth
// client and its secret, the account precondition — is stored under a hash
// of the state and consumed exactly once: sealed in Postgres on PgStore, in
// the accounts file on FileStore (so a callback survives a restart). A store
// without the facet keeps flows in the Connector's memory.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"narthex/backend/internal/upstreamoauth"
)

// PendingConnectStore keeps pending upstream OAuth connects durable and
// single-use across Engine instances. The payload is sensitive (it carries
// the PKCE verifier and the OAuth client secret); implementations must seal
// it at rest.
type PendingConnectStore interface {
	PutPendingConnect(ctx context.Context, stateHash string, payload []byte, expiresAt time.Time) error
	// TakePendingConnect atomically removes and returns an unexpired flow.
	// found=false covers unknown, already consumed and expired states.
	TakePendingConnect(ctx context.Context, stateHash string) (payload []byte, found bool, err error)
}

// pendingConnectRecord is pendingConnect's durable form. Field names are a
// stored format: add fields, never rename them.
type pendingConnectRecord struct {
	Name                string                      `json:"name"`
	Label               string                      `json:"label,omitempty"`
	Group               string                      `json:"group,omitempty"`
	URL                 string                      `json:"url"`
	ClientID            string                      `json:"client_id"`
	ClientSecret        string                      `json:"client_secret,omitempty"`
	Verifier            string                      `json:"verifier"`
	Scope               string                      `json:"scope,omitempty"`
	Meta                upstreamoauth.Metadata      `json:"meta"`
	RedirectURI         string                      `json:"redirect_uri"`
	Created             time.Time                   `json:"created"`
	AccountExisted      bool                        `json:"account_existed,omitempty"`
	AccountPrecondition OAuthCompletionPrecondition `json:"account_precondition"`
	StaticClient        bool                        `json:"static_client,omitempty"`
	MemberSubject       string                      `json:"member_subject,omitempty"`
	IncarnationID       string                      `json:"incarnation_id,omitempty"`
}

func pendingConnectStateHash(state string) string {
	sum := sha256.Sum256([]byte("synaxis-upstream-connect|v1|" + state))
	return hex.EncodeToString(sum[:])
}

func (p *pendingConnect) record() pendingConnectRecord {
	r := pendingConnectRecord{
		Name: p.name, Label: p.label, Group: p.group, URL: p.url,
		ClientID: p.clientID, ClientSecret: p.clientSecret, Verifier: p.verifier,
		Scope: p.scope, RedirectURI: p.redirectURI, Created: p.created,
		AccountExisted: p.accountExisted, AccountPrecondition: p.accountPrecondition,
		StaticClient: p.staticClient, MemberSubject: p.memberSubject, IncarnationID: p.incarnationID,
	}
	if p.meta != nil {
		r.Meta = *p.meta
	}
	return r
}

func (r pendingConnectRecord) pending() *pendingConnect {
	meta := r.Meta
	return &pendingConnect{
		name: r.Name, label: r.Label, group: r.Group, url: r.URL,
		clientID: r.ClientID, clientSecret: r.ClientSecret, verifier: r.Verifier,
		scope: r.Scope, meta: &meta, redirectURI: r.RedirectURI, created: r.Created,
		accountExisted: r.AccountExisted, accountPrecondition: r.AccountPrecondition,
		staticClient: r.StaticClient, memberSubject: r.MemberSubject, incarnationID: r.IncarnationID,
	}
}

// putPending records a started flow: in the store when it is durable, else in
// this process's memory (pruning expired entries as before).
func (c *Connector) putPending(ctx context.Context, state string, p *pendingConnect) error {
	if shared, ok := c.store.(PendingConnectStore); ok {
		raw, err := json.Marshal(p.record())
		if err != nil {
			return err
		}
		return shared.PutPendingConnect(ctx, pendingConnectStateHash(state), raw, p.created.Add(pendingConnectTTL))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.pend {
		if time.Since(v.created) > pendingConnectTTL {
			delete(c.pend, k)
		}
	}
	c.pend[state] = p
	return nil
}

var errPendingConnectUnknown = errors.New("unknown or expired connect state")

// takePending consumes a flow exactly once. A durable store is the only
// authority when present; nil, nil never happens.
func (c *Connector) takePending(ctx context.Context, state string) (*pendingConnect, error) {
	var p *pendingConnect
	if shared, ok := c.store.(PendingConnectStore); ok {
		raw, found, err := shared.TakePendingConnect(ctx, pendingConnectStateHash(state))
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, errPendingConnectUnknown
		}
		var r pendingConnectRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, errPendingConnectUnknown
		}
		p = r.pending()
	} else {
		c.mu.Lock()
		p = c.pend[state]
		delete(c.pend, state)
		c.mu.Unlock()
	}
	if p == nil || p.created.IsZero() || time.Since(p.created) > pendingConnectTTL {
		return nil, errPendingConnectUnknown
	}
	return p, nil
}

package engine

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"time"
)

// controlClientConnectionDTO is one connection a client's endpoint delivers,
// by its own access or a grant, and whether its tools can be called now. Status is "unknown" until the
// connection has been checked with its present credentials.
type controlClientConnectionDTO struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	ConnectionScope ConnectionScope `json:"connectionScope"`
	OwnerSubject    string          `json:"ownerSubject,omitempty"`
	Status          string          `json:"status"`
}

const clientConnectionStatusUnknown = "unknown"

// clientConnections lists what client's endpoint delivers with the last
// recorded health of each. It never waits for a provider: a run asks for it as
// it starts.
func (g *Gateway) clientConnections(ctx context.Context, client MCPClient) ([]controlClientConnectionDTO, error) {
	accounts, err := g.listAccounts(ctx)
	if err != nil {
		return nil, err
	}
	var grants []ConnectionGrant
	if store, ok := g.store.(ConnectionGrantStore); ok {
		if grants, err = store.ConnectionGrants(ctx); err != nil {
			return nil, err
		}
	}
	out := []controlClientConnectionDTO{}
	for _, account := range accounts {
		if !mcpClientDeliversAccount(client, account) && !clientGrantedAccount(client, account, grants) {
			continue
		}
		scope, err := normalizedConnectionScope(account.ConnectionScope)
		if err != nil {
			continue
		}
		row := controlClientConnectionDTO{ID: account.Name, Name: account.Label, ConnectionScope: scope}
		if row.Name == "" {
			row.Name = account.Name
		}
		if scope == ConnectionScopePersonal {
			row.OwnerSubject = account.OwnerSubject
		}
		row.Status = g.clientConnectionStatus(account)
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b controlClientConnectionDTO) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// clientGrantedAccount reports whether a grant, rather than the client's own
// access, lets client call some tool of account.
func clientGrantedAccount(client MCPClient, account Account, grants []ConnectionGrant) bool {
	now := time.Now()
	return client.Status == MCPClientStatusActive && slices.ContainsFunc(grants, func(grant ConnectionGrant) bool {
		return slices.ContainsFunc(grant.Tools, func(tool string) bool {
			return connectionGrantAllows(grant, account, client.Subject, tool, now)
		})
	})
}

func (g *Gateway) clientConnectionStatus(account Account) string {
	if accountNeverAuthorized(account) {
		return healthStatusNeedsAuth
	}
	if entry, ok := g.cachedHealth(account); ok {
		status, _, _ := healthPresentation(entry.row.Status)
		return status
	}
	return clientConnectionStatusUnknown
}

// missingConnectionsMetaKey is the _meta key of a workload client's tools/list
// result that names the connections whose tools the list should hold and does
// not, because this Engine could not list them. Without it an agent works as if
// it never had them, and an unattended run succeeds at nothing.
const missingConnectionsMetaKey = "io.synaxis/missing-connections"

type missingConnection struct {
	Name     string `json:"name"`
	Status   string `json:"status"`
	Personal bool   `json:"personal,omitempty"`
}

// missingConnections describes accounts, those a client endpoint was built
// without, with their health now.
func (g *Gateway) missingConnections(accounts []Account) []missingConnection {
	out := make([]missingConnection, 0, len(accounts))
	for _, account := range accounts {
		out = append(out, missingConnection{
			Name: cmp.Or(account.Label, account.Name), Status: g.clientConnectionStatus(account), Personal: account.IsPersonal(),
		})
	}
	return out
}

// handleControlMCPClientConnections serves the Platform's service actor only,
// like lifecycle-state: the Platform decides who may see an agent.
func (c *ConsoleAPI) handleControlMCPClientConnections(w http.ResponseWriter, r *http.Request) {
	client, ok := c.serviceMCPClient(w, r)
	if !ok {
		return
	}
	connections, err := c.gw.clientConnections(r.Context(), client)
	if err != nil {
		controlWire.writeFailure(w, newConsoleFailure(http.StatusServiceUnavailable, controlCodeEngineUnavailable, "connections are temporarily unavailable"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": connections})
}

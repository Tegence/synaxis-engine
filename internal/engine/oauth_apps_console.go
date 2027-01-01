package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"narthex/backend/internal/oauthas"
)

// OAuthApps lists the outside apps connected to the Engine's shared endpoints
// and disconnects one of them. oauthas.Server implements it.
type OAuthApps interface {
	ConnectedApps(context.Context) ([]oauthas.ConnectedApp, error)
	DisconnectApp(ctx context.Context, id string) (oauthas.ConnectedApp, error)
}

func WithOAuthApps(apps OAuthApps) ConsoleOption {
	return func(c *ConsoleAPI) { c.oauthApps = apps }
}

// Like /api/oauth/revoke-all, both routes are only reachable with the Engine's
// machine token (hosted: from Platform's service actor, which has checked that
// an owner or admin asked) or a self-hosted administrator's session.
func (c *ConsoleAPI) handleOAuthApps(w http.ResponseWriter, r *http.Request) {
	if c.oauthApps == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "connected apps unavailable"})
		return
	}
	apps, err := c.oauthApps.ConnectedApps(r.Context())
	if err != nil {
		c.oauthAppsFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
}

func (c *ConsoleAPI) handleOAuthAppDisconnect(w http.ResponseWriter, r *http.Request) {
	if c.oauthApps == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "connected apps unavailable"})
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil || body.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id is required"})
		return
	}
	app, err := c.oauthApps.DisconnectApp(r.Context(), body.ID)
	if err != nil {
		c.oauthAppsFailed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"app": app})
}

func (c *ConsoleAPI) oauthAppsFailed(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, oauthas.ErrAppNotFound):
		// 410, because Platform reads 404 as "this Engine has no such route".
		writeJSON(w, http.StatusGone, map[string]string{"error": "app is not connected"})
	case errors.Is(err, oauthas.ErrAppsUnavailable):
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "connected apps unavailable"})
	default:
		slog.Error("connected apps", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "connected apps unavailable"})
	}
}

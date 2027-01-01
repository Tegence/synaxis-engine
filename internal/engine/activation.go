package engine

import "net/http"

// activationSnapshotDTO contains only an aggregate count. It is intentionally
// separate from /api/servers so the hosted Platform can measure activation
// without receiving account names, provider URLs, credential state, or
// namespace membership.
type activationSnapshotDTO struct {
	ConnectionCount int `json:"connectionCount"`
}

func (c *ConsoleAPI) handleActivation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	count := 0
	if c.store != nil {
		count = len(c.store.Accounts())
	}
	writeJSON(w, http.StatusOK, activationSnapshotDTO{ConnectionCount: count})
}

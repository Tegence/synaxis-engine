package engine

import (
	"net/http"
	"slices"
	"strings"
)

// holdsCredential reports whether the account can sign in to its provider now.
func holdsCredential(a Account) bool {
	if a.AuthMode == "token" {
		return a.BearerToken != ""
	}
	return a.AccessToken != "" || a.RefreshToken != ""
}

// credentialPerson is who signed in to the account or pasted its token, when
// that is recorded and was a person.
func credentialPerson(a Account) string {
	if a.CredentialSubject == platformServiceActorID || !holdsCredential(a) {
		return ""
	}
	return a.CredentialSubject
}

type subjectConnectionDTO struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// handleSubjectConnections serves GET /control/v1/subjects/{subject}/connections:
// the shared connections that run on this person's sign-in or token. They go
// on doing so after the person has left, so whoever removes them has to know.
// unrecorded counts the shared connections whose credential is older than the
// record, any of which may be theirs too.
func (c *ConsoleAPI) handleSubjectConnections(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.requireConnectionNamespaceAdministrator(w, r); !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	accounts := c.store.Accounts()
	if lister, ok := c.store.(accountLister); ok {
		// Accounts() answers a failed read like an empty workspace.
		var err error
		if accounts, err = lister.ListAccounts(r.Context()); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "connections are unavailable"})
			return
		}
	}
	theirs, unrecorded := []subjectConnectionDTO{}, 0
	for _, a := range accounts {
		// A personal connection goes with its owner, and nobody signs in to a
		// caller-delegated one.
		if a.IsPersonal() || a.CallerDelegated || !holdsCredential(a) {
			continue
		}
		switch a.CredentialSubject {
		case "":
			unrecorded++
		case r.PathValue("subject"):
			name := a.Label
			if name == "" {
				name = a.Name
			}
			theirs = append(theirs, subjectConnectionDTO{ID: a.Name, Name: name})
		}
	}
	slices.SortFunc(theirs, func(a, b subjectConnectionDTO) int { return strings.Compare(a.Name+"\x00"+a.ID, b.Name+"\x00"+b.ID) })
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"connections": theirs, "unrecorded": unrecorded})
}

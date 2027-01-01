package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
)

// SubjectAccountEraser deletes every account a person linked for themselves:
// tokens, provider sign-ins and saved website sessions. Only their owner can
// see or remove these, so nobody could once that person has left. Both
// built-in stores implement it.
type SubjectAccountEraser interface {
	EraseSubjectLinkedAccounts(ctx context.Context, subject string) (int, error)
}

// eraseLeavingSubject deletes the credentials that belong to a person who
// leaves the workspace: their linked accounts, their unfinished sign-ins and
// their personal connections and folders. What the workspace shares stays.
// The caller has already denied the subject, so nothing new can be added. It
// returns an error for anything that kept a credential, and can be repeated.
func (c *ConsoleAPI) eraseLeavingSubject(ctx context.Context, subject, actor string) error {
	const note = "member left the workspace"
	c.endLeavingSignIns(ctx, subject)
	c.browserSignIn.revokeBrowserRuns(ctx, subject, "", "", "", note)
	if eraser, ok := c.store.(SubjectAccountEraser); ok {
		if _, err := eraser.EraseSubjectLinkedAccounts(ctx, subject); err != nil {
			return fmt.Errorf("delete linked accounts: %w", err)
		}
	}
	accounts := c.store.Accounts()
	if lister, ok := c.store.(accountLister); ok {
		// Accounts() answers a failed read like an empty workspace.
		var err error
		if accounts, err = lister.ListAccounts(ctx); err != nil {
			return fmt.Errorf("list connections: %w", err)
		}
	}
	for _, account := range accounts {
		if account.OwnerSubject != subject {
			continue
		}
		if err := c.store.Delete(ctx, account.Name, account.IncarnationID, account.Revision); err != nil {
			return fmt.Errorf("delete personal connection: %w", err)
		}
		if c.gw != nil {
			c.gw.cleanupAccountLifecycle(ctx, account.Name, actor, note, nil, true, nil)
			c.gw.RemoveAccount(account.Name, account.IncarnationID)
		}
	}
	namespaces, ok := c.store.(ConnectionNamespaceStore)
	if !ok {
		return nil
	}
	folders, err := namespaces.ConnectionNamespaces(ctx)
	if err != nil {
		return fmt.Errorf("list folders: %w", err)
	}
	for _, folder := range folders {
		if folder.OwnerSubject != subject {
			continue
		}
		err := namespaces.DeleteConnectionNamespace(ctx, folder.ID, ConnectionNamespacePrecondition{ID: folder.ID, Revision: folder.Revision})
		// An empty folder holds no credential. One that an app of theirs still
		// names stays until an administrator removes it.
		if err != nil && !errors.Is(err, ErrConnectionNamespaceInUse) && !errors.Is(err, ErrConnectionNamespaceNotFound) {
			return fmt.Errorf("delete personal folder: %w", err)
		}
	}
	return nil
}

// endLeavingSignIns stops sign-ins that are still open. The reconciler then
// deletes the provider's session and profile, as it does for a saved profile
// whose account is gone. It is best effort: only the person themselves can
// finish a sign-in, they are denied by now, and it expires within minutes.
func (c *ConsoleAPI) endLeavingSignIns(ctx context.Context, subject string) {
	flows, ok := c.store.(BrowserSignInStore)
	if !ok {
		return
	}
	rows, err := flows.BrowserSignIns(ctx)
	if err != nil {
		log.Printf("engine: list sign-ins of a leaving member: %v", err)
		return
	}
	for _, f := range rows {
		if f.OwnerSubject != subject || !browserFlowPending(f) {
			continue
		}
		revision := f.Revision
		f.State = "cleanup"
		if _, err := flows.WriteBrowserSignIn(ctx, f, revision); err != nil {
			log.Printf("engine: end a sign-in of a leaving member: %v", err)
		}
	}
}

func (s *FileStore) EraseSubjectLinkedAccounts(_ context.Context, subject string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	linked, websites, integrations, flows := s.linkedAccounts, s.websiteAccounts, s.integrationAccounts, s.linkedOAuthFlows
	theirs := func(r *LinkedAccountRecord) bool { return r != nil && r.OwnerSubject == subject }
	s.linkedAccounts = slices.DeleteFunc(slices.Clone(linked), theirs)
	s.websiteAccounts = slices.DeleteFunc(slices.Clone(websites), theirs)
	s.integrationAccounts = slices.DeleteFunc(slices.Clone(integrations), theirs)
	s.linkedOAuthFlows = slices.DeleteFunc(slices.Clone(flows), func(f LinkedOAuthFlow) bool { return f.Subject == subject })
	erased := len(linked) + len(websites) + len(integrations) - len(s.linkedAccounts) - len(s.websiteAccounts) - len(s.integrationAccounts)
	if erased == 0 && len(flows) == len(s.linkedOAuthFlows) {
		return 0, nil
	}
	if err := s.saveLocked(); err != nil {
		s.linkedAccounts, s.websiteAccounts, s.integrationAccounts, s.linkedOAuthFlows = linked, websites, integrations, flows
		return 0, err
	}
	return erased, nil
}

func (s *PgStore) EraseSubjectLinkedAccounts(ctx context.Context, subject string) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM narthex_linked_oauth_flows WHERE owner_subject=$1`, subject); err != nil {
		return 0, err
	}
	erased := 0
	for _, table := range []string{"narthex_linked_accounts", "narthex_website_accounts", "narthex_integration_accounts"} {
		tag, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE owner_subject=$1`, subject)
		if err != nil {
			return 0, err
		}
		erased += int(tag.RowsAffected())
	}
	return erased, tx.Commit(ctx)
}

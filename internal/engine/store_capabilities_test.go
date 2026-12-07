package engine

import (
	"path/filepath"
	"testing"
)

func TestResolveStoreCapabilitiesCoversBuiltInStores(t *testing.T) {
	if got := resolveStoreCapabilities(nil); got != (StoreCapabilities{}) {
		t.Fatalf("resolveStoreCapabilities(nil) = %+v, want zero", got)
	}

	fs, err := LoadFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatalf("LoadFileStore: %v", err)
	}
	fsCaps := resolveStoreCapabilities(fs)
	if fsCaps.Connectors == nil || fsCaps.Namespaces == nil || fsCaps.Approvals == nil ||
		fsCaps.ApprovalLifecycle == nil || fsCaps.Audit == nil || fsCaps.Triage == nil ||
		fsCaps.Skills == nil || fsCaps.Library == nil || fsCaps.Memory == nil ||
		fsCaps.PendingConnects == nil || fsCaps.MemberCredentials == nil || fsCaps.HealthAlerts == nil {
		t.Fatalf("FileStore missing resolved capability: %+v", fsCaps)
	}

	var pg *PgStore
	pgCaps := resolveStoreCapabilities(pg)
	if pgCaps.Connectors == nil || pgCaps.Namespaces == nil || pgCaps.Approvals == nil ||
		pgCaps.ApprovalLifecycle == nil || pgCaps.Audit == nil || pgCaps.Triage == nil ||
		pgCaps.Skills == nil || pgCaps.Library == nil || pgCaps.Memory == nil ||
		pgCaps.PendingConnects == nil || pgCaps.MemberCredentials == nil || pgCaps.HealthAlerts == nil {
		t.Fatalf("PgStore missing resolved capability: %+v", pgCaps)
	}
}

package engine

// StoreCapabilities collects the optional storage facets an AccountStore
// implementation may satisfy, resolving them once at wiring time.
type StoreCapabilities struct {
	Connectors        ConnectorStore
	Namespaces        NamespaceStore
	Approvals         ApprovalLog
	ApprovalLifecycle ApprovalLifecycle
	Audit             AuditSink
	Triage            AuditTriage
	Skills            SkillStore
	Library           LibraryStore
	Memory            LibraryMemoryStore
	PendingConnects   PendingConnectStore
	MemberCredentials MemberCredentialStore
	HealthAlerts      HealthAlertStore
}

func resolveStoreCapabilities(store AccountStore) StoreCapabilities {
	if store == nil {
		return StoreCapabilities{}
	}
	var caps StoreCapabilities
	caps.Connectors, _ = store.(ConnectorStore)
	caps.Namespaces, _ = store.(NamespaceStore)
	caps.Approvals, _ = store.(ApprovalLog)
	caps.ApprovalLifecycle, _ = store.(ApprovalLifecycle)
	caps.Audit, _ = store.(AuditSink)
	caps.Triage, _ = store.(AuditTriage)
	caps.Skills, _ = store.(SkillStore)
	caps.Library, _ = store.(LibraryStore)
	caps.Memory, _ = store.(LibraryMemoryStore)
	caps.PendingConnects, _ = store.(PendingConnectStore)
	caps.MemberCredentials, _ = store.(MemberCredentialStore)
	caps.HealthAlerts, _ = store.(HealthAlertStore)
	return caps
}

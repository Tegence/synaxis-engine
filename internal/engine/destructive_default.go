package engine

import (
	"maps"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
)

// Ask before destructive tools.
//
// A connection can ask a person before any tool that deletes or destroys
// runs, including a tool its provider adds later. The console turns this on
// for every new connection; connections made before it, or by a client that
// does not ask for it, keep running such tools without asking.
//
// The setting lives in Account.ToolOverrides under destructiveDefaultKey, a
// name no console route can address, so both stores, revisions and portable
// configuration carry it like any other tool policy, and an older Engine
// ignores it. It fills in for a tool without a preset of its own; a preset
// always wins, and GovernancePresetStandard says "do not ask for this one".

const destructiveDefaultKey = "*destructive"

// destructiveVerbs name an irreversible action. They count only for a tool
// whose provider gives no destructiveHint.
var destructiveVerbs = map[string]bool{
	"delete": true, "remove": true, "destroy": true, "drop": true,
	"purge": true, "wipe": true, "erase": true, "truncate": true,
}

func destructiveName(bare string) bool {
	for _, token := range nameTokens(bare) {
		if destructiveVerbs[token] {
			return true
		}
	}
	return false
}

func destructiveTool(t mcp.Tool, bare string) bool {
	// The hint means something only for a tool that is not read-only.
	if hint := t.Annotations.ReadOnlyHint; hint != nil && *hint {
		return false
	}
	if hint := t.Annotations.DestructiveHint; hint != nil {
		return *hint
	}
	return !readOnlyTool(t, bare) && destructiveName(bare)
}

// AsksBeforeDestructive reports whether this connection asks first. A
// caller-delegated account never does: its approvals happen at its upstream.
func (a Account) AsksBeforeDestructive() bool {
	return !accountDeliveredOnlyByExactGrant(a) && a.ToolOverrides[destructiveDefaultKey].GovernancePreset.requiresApproval()
}

// withDestructiveDefault returns the overrides with the setting on or off.
func withDestructiveDefault(overrides map[string]ToolOverride, ask bool) map[string]ToolOverride {
	out := maps.Clone(overrides)
	if out == nil {
		out = map[string]ToolOverride{}
	}
	if ask {
		out[destructiveDefaultKey] = ToolOverride{GovernancePreset: GovernancePresetSafeWrite}
	} else {
		delete(out, destructiveDefaultKey)
	}
	return out
}

// toolGovernance is the preset that applies to one tool: its own, else the
// connection's answer for destructive tools.
func (a Account) toolGovernance(bare string, destructive bool) (GovernancePreset, error) {
	preset, err := normalizedGovernancePreset(a.ToolOverrides[bare].GovernancePreset)
	if err == nil && preset == "" && destructive && a.AsksBeforeDestructive() {
		return GovernancePresetSafeWrite, nil
	}
	return preset, err
}

// liveToolGovernance is toolGovernance for a caller that has only the tool's
// name. A tool the provider no longer lists counts as destructive.
func (g *Gateway) liveToolGovernance(account Account, bare string) (GovernancePreset, error) {
	destructive := false
	if account.AsksBeforeDestructive() {
		tool, found := g.knownAccountTool(account, bare)
		destructive = !found || destructiveTool(tool, bare)
	}
	return account.toolGovernance(bare, destructive)
}

// knownAccountTool finds a tool in what the provider last listed.
func (g *Gateway) knownAccountTool(account Account, bare string) (mcp.Tool, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if snap, ok := g.toolSnapshots[account.Name]; ok &&
		account.IncarnationID != "" && snap.incarnationID == account.IncarnationID &&
		equalAccountSnapshotURL(snap.url, account.URL) {
		for _, tool := range snap.tools {
			if strings.TrimPrefix(tool.Name, account.Name+"__") == bare {
				return tool, true
			}
		}
	}
	for _, ct := range g.cached[account.Name] {
		if ct.sourceName == bare && ct.accountIncarnationID == account.IncarnationID &&
			equalAccountSnapshotURL(ct.accountURL, account.URL) {
			return ct.tool, true
		}
	}
	return mcp.Tool{}, false
}

package engine

import (
	"encoding/json"

	"github.com/mark3labs/mcp-go/mcp"
)

// advertisedTool rewrites one upstream tool (t, whose bare upstream name is
// bare) into the definition every MCP surface advertises for account a: the
// prefixed name with any alias, the override description, and the account
// label stamped into the display title, so multiple accounts of the same
// provider (e.g. two Notion workspaces) are distinguishable in a client UI
// that shows Title, not the prefixed Name.
func advertisedTool(a Account, t mcp.Tool, bare string) mcp.Tool {
	label := a.Label
	if label == "" {
		label = a.Name
	}
	override := a.ToolOverrides[bare]
	exposedName := bare
	if override.Alias != "" {
		exposedName = override.Alias
	}
	t.Name = a.Name + "__" + exposedName
	if override.Description != "" {
		t.Description = override.Description
	}
	display := t.Title
	if display == "" {
		display = t.Annotations.Title
	}
	if display == "" {
		display = bare
	}
	t.Title = label + " · " + display
	t.Annotations.Title = t.Title
	return t
}

// advertisedToolSize is len(json.Marshal(advertisedTool(a, t, bare))): what
// the tool's definition costs every client that lists it. -1 when it does
// not marshal.
func advertisedToolSize(a Account, t mcp.Tool, bare string) int {
	encoded, err := json.Marshal(advertisedTool(a, t, bare))
	if err != nil {
		return -1
	}
	return len(encoded)
}

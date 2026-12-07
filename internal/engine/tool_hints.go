package engine

import (
	"encoding/json"

	"github.com/mark3labs/mcp-go/mcp"
)

// ToolHints carries the four MCP behaviour annotations an upstream server
// declared on a tool definition. Each is tri-state: nil means the upstream
// said nothing, which is different from an explicit false.
//
// These are UNTRUSTED hints from the upstream server. The Engine surfaces them
// so the console can show a better risk label than a guess from the tool name;
// they never relax a gate. In particular readOnlyHint never skips an approval:
// a tool is parked or not according to the connector/workspace policy alone.
// Only the four booleans are carried; the free-text annotation title is not.
type ToolHints struct {
	ReadOnly    *bool `json:"readOnlyHint,omitempty"`
	Destructive *bool `json:"destructiveHint,omitempty"`
	Idempotent  *bool `json:"idempotentHint,omitempty"`
	OpenWorld   *bool `json:"openWorldHint,omitempty"`
}

func (h *ToolHints) empty() bool {
	return h == nil || (h.ReadOnly == nil && h.Destructive == nil && h.Idempotent == nil && h.OpenWorld == nil)
}

func copyHint(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

// toolHintsFrom copies the declared hints off an upstream tool definition.
// It returns nil when the upstream declared none, so JSON omits the field and
// the console falls back to its labelled estimate.
func toolHintsFrom(t mcp.Tool) *ToolHints {
	h := &ToolHints{
		ReadOnly:    copyHint(t.Annotations.ReadOnlyHint),
		Destructive: copyHint(t.Annotations.DestructiveHint),
		Idempotent:  copyHint(t.Annotations.IdempotentHint),
		OpenWorld:   copyHint(t.Annotations.OpenWorldHint),
	}
	if h.empty() {
		return nil
	}
	return h
}

// encodeToolHints is the PgStore column form: "" for no hints, else compact
// JSON. The hints are not sensitive (they come from a public tool listing),
// so the column is not encrypted.
func encodeToolHints(h *ToolHints) string {
	if h.empty() {
		return ""
	}
	b, err := json.Marshal(h)
	if err != nil {
		return ""
	}
	return string(b)
}

// decodeToolHints reads the column back. A malformed value reads as "no
// hints" rather than failing the row: the hints are display-only, and the
// console then shows its estimate.
func decodeToolHints(s string) *ToolHints {
	if s == "" {
		return nil
	}
	var h ToolHints
	if err := json.Unmarshal([]byte(s), &h); err != nil || h.empty() {
		return nil
	}
	return &h
}

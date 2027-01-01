package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
)

// Tool review keeps, per connection, the tool definitions someone accepted
// and the ones its provider listed last. A provider can add a tool, or
// rewrite the description an agent reads, at any time and without telling
// anyone; comparing the two sets is how the Engine notices. The first
// non-empty listing is accepted as it is. With Hold on, a tool that is new or
// changed since is not registered on any endpoint until it is accepted.

const (
	// Stored text is for a reviewer to read. The digests cover the whole
	// definition, so a change past these limits is still noticed.
	maxReviewDescriptionBytes = 8000
	maxReviewSchemaBytes      = 32 << 10

	toolChangeAdded   = "added"
	toolChangeChanged = "changed"
	toolChangeRemoved = "removed"
)

var (
	// ErrToolReviewStale means the provider's definition moved on from the one
	// the reviewer accepted.
	ErrToolReviewStale = errors.New("tool definition changed since it was reviewed")
	// ErrToolReviewMissing means the connection's tools were never listed.
	ErrToolReviewMissing = errors.New("connection has no listed tools to review")
)

// ToolDefinition is one upstream tool definition as the provider sent it,
// before any alias or description override.
type ToolDefinition struct {
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Hints       *ToolHints      `json:"hints,omitempty"`
	// Truncated reports that the description or schema was too long to store
	// whole.
	Truncated bool `json:"truncated,omitempty"`
	// Suspicious holds phrases that read as instructions to the agent, found in
	// the whole definition before anything was cut. It informs the reviewer and
	// decides nothing.
	Suspicious []string `json:"suspicious,omitempty"`
	// Digests covers the parts a reviewer is told about separately.
	Digests ToolDefinitionDigests `json:"digests"`
}

type ToolDefinitionDigests struct {
	Description string `json:"description"`
	Parameters  string `json:"parameters"`
	Behavior    string `json:"behavior"`
	Result      string `json:"result"`
}

// Fingerprint identifies the whole definition.
func (d ToolDefinition) Fingerprint() string {
	return shortDigest([]byte(d.Digests.Description + d.Digests.Parameters + d.Digests.Behavior + d.Digests.Result))
}

// ToolReview is one connection's review state.
type ToolReview struct {
	Account       string                    `json:"account"`
	IncarnationID string                    `json:"incarnation_id"`
	Hold          bool                      `json:"hold,omitempty"`
	Accepted      map[string]ToolDefinition `json:"accepted"`
	Seen          map[string]ToolDefinition `json:"seen"`
	SeenAt        time.Time                 `json:"seen_at"`
	ReviewedAt    time.Time                 `json:"reviewed_at"`

	// What the decision that returned this review really changed. Set by
	// decide, never stored.
	holdChanged     bool
	acceptedChanges int
}

// ToolAcceptance accepts one change. Fingerprint is the definition the
// reviewer read; for a removed tool, the accepted one that goes away.
type ToolAcceptance struct {
	Tool        string `json:"tool"`
	Fingerprint string `json:"fingerprint"`
}

type ToolReviewDecision struct {
	Accept []ToolAcceptance
	Hold   *bool
	At     time.Time
}

// ToolReviewStore persists tool reviews. Both built-in stores implement it;
// without it the Engine neither records nor holds changes.
type ToolReviewStore interface {
	ToolReview(ctx context.Context, account string) (ToolReview, bool, error)
	ToolReviews(ctx context.Context) ([]ToolReview, error)
	// ObserveTools records a provider listing and returns the review. The
	// first one for an account incarnation is accepted whole. When it makes
	// Hold withhold another tool, the account's revision advances with it.
	ObserveTools(ctx context.Context, account, incarnationID string, tools map[string]ToolDefinition, at time.Time) (ToolReview, error)
	// DecideToolReview applies a decision whole or not at all. It advances the
	// account's revision when held tools are or were withheld, so every
	// instance projects the account again.
	DecideToolReview(ctx context.Context, account, incarnationID string, decision ToolReviewDecision) (ToolReview, error)
}

// decide applies decision to a copy of r. reproject reports whether the set
// of registered tools may differ afterwards.
func (r ToolReview) decide(decision ToolReviewDecision) (next ToolReview, reproject bool, err error) {
	next = r
	next.holdChanged, next.acceptedChanges = false, 0
	next.Accepted = maps.Clone(r.Accepted)
	if next.Accepted == nil {
		next.Accepted = map[string]ToolDefinition{}
	}
	acceptedListedChange := false
	for _, accept := range decision.Accept {
		seen, listed := r.Seen[accept.Tool]
		accepted, known := r.Accepted[accept.Tool]
		switch {
		case listed && seen.Fingerprint() == accept.Fingerprint:
			if r.changeOf(accept.Tool, seen) != "" {
				next.acceptedChanges++
				acceptedListedChange = true
			}
			next.Accepted[accept.Tool] = seen
		case !listed && known && accepted.Fingerprint() == accept.Fingerprint:
			next.acceptedChanges++
			delete(next.Accepted, accept.Tool)
		default:
			return ToolReview{}, false, ErrToolReviewStale
		}
	}
	if next.acceptedChanges > 0 {
		next.ReviewedAt = decision.At.UTC().Truncate(time.Microsecond)
	}
	if decision.Hold != nil {
		next.Hold = *decision.Hold
		next.holdChanged = next.Hold != r.Hold
	}
	return next, next.holdChanged || (r.Hold && acceptedListedChange), nil
}

// holds reports whether Hold withholds this listed definition.
func (r ToolReview) holds(tool string, listed ToolDefinition) bool {
	return r.Hold && r.changeOf(tool, listed) != ""
}

// hasUnreviewedChange reports whether tool differs from its accepted
// definition (added, changed, or removed from the latest listing).
func (r ToolReview) hasUnreviewedChange(tool string) bool {
	if seen, listed := r.Seen[tool]; listed {
		return r.changeOf(tool, seen) != ""
	}
	_, known := r.Accepted[tool]
	return known
}

// holdsTool reports whether Hold currently withholds tool.
func (r ToolReview) holdsTool(tool string) bool {
	if !r.Hold {
		return false
	}
	seen, listed := r.Seen[tool]
	return listed && r.holds(tool, seen)
}

// heldTools returns the set of bare tool names currently withheld by Hold.
func (r ToolReview) heldTools() map[string]bool {
	if !r.Hold {
		return nil
	}
	var held map[string]bool
	for name, seen := range r.Seen {
		if r.holds(name, seen) {
			if held == nil {
				held = map[string]bool{}
			}
			held[name] = true
		}
	}
	return held
}

// observe records a listing on a copy of r. withheld reports that Hold keeps
// back a tool it did not before: the account must then change revision, so
// other instances and calls already waiting for approval stop using it.
func (r ToolReview) observe(tools map[string]ToolDefinition, at time.Time) (next ToolReview, withheld bool) {
	next = r
	next.Seen, next.SeenAt = tools, at
	for name, listed := range tools {
		if !r.holds(name, listed) {
			continue
		}
		if before, ok := r.Seen[name]; !ok || !r.holds(name, before) {
			return next, true
		}
	}
	return next, false
}

// changeOf classifies one listed definition: added, changed, or "" when it is
// the accepted one.
func (r ToolReview) changeOf(tool string, listed ToolDefinition) string {
	accepted, known := r.Accepted[tool]
	switch {
	case !known:
		return toolChangeAdded
	case accepted.Digests != listed.Digests:
		return toolChangeChanged
	default:
		return ""
	}
}

// ToolChange is one difference between the accepted and last listed tools.
type ToolChange struct {
	Tool        string `json:"tool"`
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
	Held        bool   `json:"held"`
	// Parts names what differs in a changed tool: description, parameters,
	// behavior, result.
	Parts  []string        `json:"parts,omitempty"`
	Before *ToolDefinition `json:"before,omitempty"`
	After  *ToolDefinition `json:"after,omitempty"`
}

// changes lists the differences by tool name.
func (r ToolReview) changes() []ToolChange {
	out := []ToolChange{}
	for name, seen := range r.Seen {
		kind := r.changeOf(name, seen)
		if kind == "" {
			continue
		}
		change := ToolChange{
			Tool: name, Kind: kind, Fingerprint: seen.Fingerprint(), Held: r.Hold, After: &seen,
		}
		if accepted, known := r.Accepted[name]; known {
			change.Before = &accepted
			change.Parts = accepted.Digests.differences(seen.Digests)
		}
		out = append(out, change)
	}
	for name, accepted := range r.Accepted {
		if _, listed := r.Seen[name]; !listed {
			out = append(out, ToolChange{Tool: name, Kind: toolChangeRemoved, Fingerprint: accepted.Fingerprint(), Before: &accepted})
		}
	}
	slices.SortFunc(out, func(a, b ToolChange) int { return strings.Compare(a.Tool, b.Tool) })
	return out
}

func (d ToolDefinitionDigests) differences(other ToolDefinitionDigests) []string {
	var parts []string
	for _, part := range []struct{ name, before, after string }{
		{"description", d.Description, other.Description},
		{"parameters", d.Parameters, other.Parameters},
		{"behavior", d.Behavior, other.Behavior},
		{"result", d.Result, other.Result},
	} {
		if part.before != part.after {
			parts = append(parts, part.name)
		}
	}
	return parts
}

// newToolDefinition reduces an upstream tool to what review compares. _meta
// and icons are left out: agents do not read them, and providers put
// per-request values there.
func newToolDefinition(t mcp.Tool) ToolDefinition {
	input, _ := t.InputSchemaJSON()
	input = canonicalJSON(input)
	output, _ := t.OutputSchemaJSON()
	title := t.Title
	if title == "" {
		title = t.Annotations.Title
	}
	d := ToolDefinition{
		Title: title, Description: t.Description, InputSchema: input, Hints: toolHintsFrom(t),
		Suspicious: findInjectionMatches(title + "\n" + t.Description + "\n" + string(input)),
		Digests: ToolDefinitionDigests{
			Description: shortDigest([]byte(title + "\x00" + t.Description)),
			Parameters:  shortDigest(input),
			Behavior:    shortDigest([]byte(encodeToolHints(toolHintsFrom(t)))),
			Result:      shortDigest(canonicalJSON(output)),
		},
	}
	if len(d.Title) > maxReviewDescriptionBytes {
		d.Title, d.Truncated = strings.ToValidUTF8(d.Title[:maxReviewDescriptionBytes], ""), true
	}
	if len(d.Description) > maxReviewDescriptionBytes {
		d.Description, d.Truncated = strings.ToValidUTF8(d.Description[:maxReviewDescriptionBytes], ""), true
	}
	if len(d.InputSchema) > maxReviewSchemaBytes {
		d.InputSchema, d.Truncated = nil, true
	}
	return d
}

func toolDefinitions(a Account, tools []mcp.Tool) map[string]ToolDefinition {
	out := make(map[string]ToolDefinition, len(tools))
	for _, t := range tools {
		out[strings.TrimPrefix(t.Name, a.Name+"__")] = newToolDefinition(t)
	}
	return out
}

func sameToolDefinitions(a, b map[string]ToolDefinition) bool {
	return maps.EqualFunc(a, b, func(x, y ToolDefinition) bool { return x.Digests == y.Digests })
}

// canonicalJSON re-encodes raw with sorted keys, so a provider that builds a
// schema in random key order does not look changed on every listing.
func canonicalJSON(raw []byte) json.RawMessage {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return nil
	}
	// Unescaped, so the injection patterns see "<system>" as written.
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return nil
	}
	return bytes.TrimSpace(out.Bytes())
}

func shortDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// observeTools records a fresh listing of a and returns the review that
// governs its projection. A store failure is an error: the caller cannot know
// whether the connection holds changes, so it must not register the listing.
func (g *Gateway) observeTools(ctx context.Context, a Account, listed map[string]ToolDefinition, at time.Time) (ToolReview, error) {
	reviews, ok := g.store.(ToolReviewStore)
	if !ok || a.IncarnationID == "" || len(listed) == 0 {
		return ToolReview{}, nil
	}
	return reviews.ObserveTools(ctx, a.Name, a.IncarnationID, listed, at)
}

// noticeToolChanges projects a listing a health probe already fetched when it
// differs from the one the live tools were built from. Without it a running
// Engine would keep serving, and never report, whatever it listed at startup.
// An empty answer is left alone: it is more often a provider starting up than
// one that withdrew every tool.
func (g *Gateway) noticeToolChanges(a Account, tools []mcp.Tool, begun time.Time) {
	g.mu.Lock()
	live, ok := g.toolSnapshots[a.Name]
	g.mu.Unlock()
	if !ok || len(tools) == 0 || !live.matches(a) || begun.Before(live.storedAt) || !g.accountProjected(a) ||
		sameToolDefinitions(toolDefinitions(a, live.tools), toolDefinitions(a, tools)) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), projectionTimeout)
	defer cancel()
	if _, err := g.projectAccountTools(ctx, a, tools, begun); err != nil {
		log.Printf("engine: apply changed tools of %q: %v", a.Name, err)
		return
	}
	g.RefreshConnectors(ctx)
}

// toolReview reads a's review; reviewed is false when the store keeps none or
// a's tools were never listed.
func (g *Gateway) toolReview(ctx context.Context, a Account) (review ToolReview, reviewed bool, err error) {
	reviews, ok := g.store.(ToolReviewStore)
	if !ok {
		return ToolReview{}, false, nil
	}
	review, found, err := reviews.ToolReview(ctx, a.Name)
	if err != nil || !found || review.IncarnationID != a.IncarnationID {
		return ToolReview{}, false, err
	}
	return review, true, nil
}

// toolHasUnreviewedChange fails closed when tool review cannot be read so an
// unreadable ledger never lets a standing allowance auto-approve a call.
func (g *Gateway) toolHasUnreviewedChange(ctx context.Context, a Account, tool string) bool {
	if _, ok := g.store.(ToolReviewStore); !ok {
		return false
	}
	review, found, err := g.toolReview(ctx, a)
	if err != nil {
		return true
	}
	if !found {
		return false
	}
	return review.hasUnreviewedChange(tool)
}

// toolHeldByReview fails closed when tool review cannot be read so an
// unreadable ledger never replays a potentially held tool.
func (g *Gateway) toolHeldByReview(ctx context.Context, a Account, tool string) bool {
	if _, ok := g.store.(ToolReviewStore); !ok {
		return false
	}
	review, found, err := g.toolReview(ctx, a)
	if err != nil {
		return true
	}
	if !found {
		return false
	}
	return review.holdsTool(tool)
}

// reprojectCachedAccountTools rebuilds live tool registrations from the
// cached raw snapshot for the same incarnation and URL when an upstream is
// unreachable during a hold-on decision.
func (g *Gateway) reprojectCachedAccountTools(ctx context.Context, a Account) bool {
	g.mu.Lock()
	snap, ok := g.toolSnapshots[a.Name]
	if !ok || a.IncarnationID == "" || snap.incarnationID != a.IncarnationID ||
		!equalAccountSnapshotURL(snap.url, a.URL) || len(snap.tools) == 0 {
		g.mu.Unlock()
		return false
	}
	tools := append([]mcp.Tool(nil), snap.tools...)
	begun := snap.storedAt
	g.mu.Unlock()
	if _, err := g.projectAccountTools(ctx, a, tools, begun); err != nil {
		return false
	}
	g.RefreshConnectors(ctx)
	return true
}

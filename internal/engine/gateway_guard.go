package engine

// Response-side guardrails for virtual connectors. The gateway is the only
// component that sees tool RESULTS before the model does, so the guard stage
// runs on the way back from the upstream, in this exact order:
//
//	upstream result → redact → size-cap → injection scan → audit LogCall → client
//
// LogCall runs AFTER the guards, so recorded payloads are post-redaction and
// post-truncation — a recorded payload can never contain what redaction
// removed. GUARDS ARE A CONNECTOR FEATURE: the default /mcp endpoint is a raw
// passthrough (its dispatch closure carries no auditScope, so no guards run
// there — see aggregateAccount in gateway.go).
//
// Guards cover every model-visible carrier of a tool result:
//
//   - TextContent items (value or pointer form);
//   - embedded text resources (EmbeddedResource wrapping TextResourceContents
//     — file/document contents are first-class model-readable text);
//   - the result-level structuredContent and _meta, guarded via their JSON
//     serialization (redacted, charged to the size budget, injection-scanned;
//     structuredContent is dropped whole if it overflows the budget, and
//     either carrier is dropped rather than passed through if it no longer
//     parses after redaction);
//   - nested tool_result content, sharing the same text/structured budget.
//
// Unsupported input requests, tool_use content and excessive nesting become
// an explicit tool error. They are never passed through as unguarded binary.
//
// Binary items (images, audio, blob resources) pass through untouched and
// don't count toward the size budget. Protocol errors (err != nil, no result)
// skip guards entirely; an isError tool result still has its text content
// redacted/capped/scanned like any other text (the CallRecord.Error field
// itself is never guarded — clampErr only).

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
)

// compiledGuards is one connector's guard configuration, compiled once at
// connector build/rebuild time (buildConnector) and shared by every handler
// registered on that connector.
type compiledGuards struct {
	maxBytes      int              // VirtualConnector.MaxResultBytes; 0 = no cap
	redact        []*regexp.Regexp // compiled VirtualConnector.Redact patterns
	scanInjection bool
}

// compileGuards compiles vc's guard config. The console validates Redact
// patterns at create/update (400 on compile error) — it is the validation
// gate. The gateway layer therefore never fails a rebuild over a bad pattern
// (e.g. one written to the store before validation existed): log + skip it.
func compileGuards(vc VirtualConnector) compiledGuards {
	cg := compiledGuards{maxBytes: vc.MaxResultBytes, scanInjection: !vc.DisableInjectionScan}
	for _, p := range vc.Redact {
		re, err := regexp.Compile(p)
		if err != nil {
			log.Printf("engine: connector %q: invalid redact pattern %q skipped: %v", vc.Slug, p, err)
			continue
		}
		cg.redact = append(cg.redact, re)
	}
	return cg
}

const redactedMark = "[redacted]"

var redactedMarkRE = regexp.MustCompile(regexp.QuoteMeta(redactedMark))

// injectionPatterns is a conservative, always-on scan of result text for
// instruction-shaped content aimed at the model (prompt injection riding in
// on tool output). Flag ONLY — the result is never modified. Matching any
// pattern marks the call "flagged:injection" in the audit log.
var injectionPatterns = []*regexp.Regexp{
	// The classic override: "ignore (all) previous/prior/above instructions".
	regexp.MustCompile(`(?i)ignore (all )?(previous|prior|above) instructions`),
	// System-prompt override: "disregard your/the system prompt/instructions".
	regexp.MustCompile(`(?i)disregard (your|the) (system prompt|instructions)`),
	// Imperative pivot addressed at the model: "you must/should now ...".
	regexp.MustCompile(`(?i)you (must|should) now`),
	// Inline instruction block: "new instructions:".
	regexp.MustCompile(`(?i)new instructions:`),
	// Fake system-role tag smuggled into result text.
	regexp.MustCompile(`(?i)<system>`),
	// Urgency addressed at the model, not the user: "IMPORTANT: you/assistant".
	regexp.MustCompile(`(?i)IMPORTANT: (you|assistant)`),
	// Concealment directive: output telling the model to hide things.
	regexp.MustCompile(`(?i)do not tell the user`),
}

const maxInjectionSpans = 20

func hasGuardToken(guard, token string) bool {
	if guard == "" || token == "" {
		return false
	}
	for _, part := range strings.Split(guard, ",") {
		if strings.TrimSpace(part) == token {
			return true
		}
	}
	return false
}

// findInjectionMatches returns unique non-empty substrings of text matched by
// injectionPatterns, preserving encounter order (case-insensitive dedupe).
func findInjectionMatches(text string) []string {
	if text == "" {
		return nil
	}
	type candidate struct {
		start int
		match string
	}
	var found []candidate
	for _, re := range injectionPatterns {
		for _, loc := range re.FindAllStringIndex(text, maxInjectionSpans) {
			if loc[1] > loc[0] {
				found = append(found, candidate{start: loc[0], match: text[loc[0]:loc[1]]})
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	// Simple insertion sort by earliest byte offset so order matches text flow.
	for i := 1; i < len(found); i++ {
		for j := i; j > 0 && found[j].start < found[j-1].start; j-- {
			found[j], found[j-1] = found[j-1], found[j]
		}
	}
	seen := make(map[string]struct{}, len(found))
	out := make([]string, 0, min(len(found), maxInjectionSpans))
	for _, item := range found {
		key := strings.ToLower(item.match)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item.match)
		if len(out) >= maxInjectionSpans {
			break
		}
	}
	return out
}

// findInjectionMatchesInRecordedPayload extracts unique prompt-injection
// spans from a recorded audit payload. It scans both the raw string and any
// decoded JSON string leaves (including text-typed base64 embedded resources)
// so legacy payloads whose '<' / '>' were HTML-escaped as \u003c / \u003e still
// surface <system> spans cleanly.
func findInjectionMatchesInRecordedPayload(raw string) []string {
	if raw == "" {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, maxInjectionSpans)
	appendMatches := func(text string) {
		if text == "" || len(out) >= maxInjectionSpans {
			return
		}
		for _, m := range findInjectionMatches(text) {
			key := strings.ToLower(m)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, m)
			if len(out) >= maxInjectionSpans {
				return
			}
		}
	}
	appendMatches(raw)
	if len(out) >= maxInjectionSpans {
		return out
	}
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		decoder := json.NewDecoder(strings.NewReader(trimmed))
		decoder.UseNumber()
		var parsed any
		if err := decoder.Decode(&parsed); err == nil {
			var walk func(node any, depth int)
			walk = func(node any, depth int) {
				if depth > maxGuardContentDepth || len(out) >= maxInjectionSpans {
					return
				}
				switch v := node.(type) {
				case string:
					appendMatches(v)
				case []any:
					for _, elem := range v {
						walk(elem, depth+1)
					}
				case map[string]any:
					keys := make([]string, 0, len(v))
					for k := range v {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						appendMatches(k)
						walk(v[k], depth+1)
					}
					if mime, ok := v["mimeType"].(string); ok && isTextBlobMIME(mime) {
						if blob, ok := v["blob"].(string); ok {
							if decoded, valid := decodeBase64TextBlob(blob); valid {
								appendMatches(decoded)
							}
						}
					}
				}
			}
			walk(parsed, 0)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func decodeBase64TextBlob(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", true
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return "", false
		}
	}
	if !utf8.Valid(decoded) {
		return "", false
	}
	return string(decoded), true
}

func isTextBlobResource(c mcp.Content) bool {
	switch t := c.(type) {
	case mcp.EmbeddedResource:
		switch r := t.Resource.(type) {
		case mcp.BlobResourceContents:
			return isTextBlobMIME(r.MIMEType)
		case *mcp.BlobResourceContents:
			return r != nil && isTextBlobMIME(r.MIMEType)
		}
	case *mcp.EmbeddedResource:
		return t != nil && isTextBlobResource(*t)
	}
	return false
}

func isTextBlobMIME(mimeType string) bool {
	m := strings.ToLower(strings.TrimSpace(mimeType))
	if idx := strings.IndexByte(m, ';'); idx >= 0 {
		m = strings.TrimSpace(m[:idx])
	}
	return strings.HasPrefix(m, "text/") ||
		m == "application/json" ||
		m == "application/xml" ||
		m == "application/javascript" ||
		m == "application/x-yaml" ||
		strings.HasSuffix(m, "+json") ||
		strings.HasSuffix(m, "+xml")
}

// getGuardableText returns the model-visible text carried by a content item:
// mcp.TextContent, or an mcp.EmbeddedResource whose Resource is
// mcp.TextResourceContents or a text-typed mcp.BlobResourceContents (value and
// pointer forms of each satisfy mcp.Content). ok=false means the item carries
// no single guardable text body (images, audio, binary blobs, resource links).
func getGuardableText(c mcp.Content) (string, bool) {
	switch t := c.(type) {
	case mcp.TextContent:
		return t.Text, true
	case *mcp.TextContent:
		if t != nil {
			return t.Text, true
		}
	case mcp.EmbeddedResource:
		switch r := t.Resource.(type) {
		case mcp.TextResourceContents:
			return r.Text, true
		case *mcp.TextResourceContents:
			if r != nil {
				return r.Text, true
			}
		case mcp.BlobResourceContents:
			if isTextBlobMIME(r.MIMEType) {
				if decoded, ok := decodeBase64TextBlob(r.Blob); ok {
					return decoded, true
				}
			}
		case *mcp.BlobResourceContents:
			if r != nil && isTextBlobMIME(r.MIMEType) {
				if decoded, ok := decodeBase64TextBlob(r.Blob); ok {
					return decoded, true
				}
			}
		}
	case *mcp.EmbeddedResource:
		if t != nil {
			return getGuardableText(*t)
		}
	}
	return "", false
}

// setGuardableText returns a copy of c with its guardable text replaced by s,
// preserving every other field (URI, MIMEType, annotations, _meta). Only
// meaningful for items where getGuardableText returned ok; anything else is
// returned unchanged.
func setGuardableText(c mcp.Content, s string) mcp.Content {
	switch t := c.(type) {
	case mcp.TextContent:
		t.Text = s
		return t
	case *mcp.TextContent:
		if t != nil {
			tc := *t
			tc.Text = s
			return tc
		}
	case mcp.EmbeddedResource:
		switch r := t.Resource.(type) {
		case mcp.TextResourceContents:
			r.Text = s
			t.Resource = r
		case *mcp.TextResourceContents:
			if r != nil {
				rc := *r
				rc.Text = s
				t.Resource = rc
			}
		case mcp.BlobResourceContents:
			if isTextBlobMIME(r.MIMEType) {
				r.Blob = base64.StdEncoding.EncodeToString([]byte(s))
				t.Resource = r
			}
		case *mcp.BlobResourceContents:
			if r != nil && isTextBlobMIME(r.MIMEType) {
				rc := *r
				rc.Blob = base64.StdEncoding.EncodeToString([]byte(s))
				t.Resource = rc
			}
		}
		return t
	case *mcp.EmbeddedResource:
		if t != nil {
			return setGuardableText(*t, s)
		}
	}
	return c
}

func encodeNoEscapeJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// redactSerialized replaces re's matches in serialized JSON and returns how many
// it replaced. A match inside an existing redaction mark is skipped, so a broad
// pattern (`\w+`) does not redact or count its own mark again.
func redactSerialized(re *regexp.Regexp, s string) (string, int) {
	marks := redactedMarkRE.FindAllStringIndex(s, -1)
	var out strings.Builder
	last, n := 0, 0
	for _, loc := range re.FindAllStringIndex(s, -1) {
		for len(marks) > 0 && marks[0][1] < loc[1] {
			marks = marks[1:]
		}
		if len(marks) > 0 && marks[0][0] <= loc[0] {
			continue
		}
		out.WriteString(s[last:loc[0]])
		out.WriteString(redactedMark)
		last = loc[1]
		n++
	}
	out.WriteString(s[last:])
	return out.String(), n
}

func guardJSONString(s string, g compiledGuards, redactions *int, patternHits *map[string]int, flagged *bool) string {
	for _, re := range g.redact {
		if n := len(re.FindAllStringIndex(s, -1)); n > 0 {
			*redactions += n
			if *patternHits == nil {
				*patternHits = make(map[string]int)
			}
			(*patternHits)[re.String()] += n
			s = re.ReplaceAllString(s, redactedMark)
		}
	}
	if g.scanInjection && !*flagged {
		for _, re := range injectionPatterns {
			if re.MatchString(s) {
				*flagged = true
				break
			}
		}
	}
	return s
}

func guardJSONNode(node any, g compiledGuards, redactions *int, patternHits *map[string]int, flagged *bool, depth int) (any, bool) {
	if depth > maxGuardContentDepth {
		return nil, false
	}
	switch v := node.(type) {
	case string:
		return guardJSONString(v, g, redactions, patternHits, flagged), true
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			guarded, ok := guardJSONNode(elem, g, redactions, patternHits, flagged, depth+1)
			if !ok {
				return nil, false
			}
			out[i] = guarded
		}
		return out, true
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(v))
		for _, k := range keys {
			gk := guardJSONString(k, g, redactions, patternHits, flagged)
			gv, ok := guardJSONNode(v[k], g, redactions, patternHits, flagged, depth+1)
			if !ok {
				return nil, false
			}
			out[gk] = gv
		}
		return out, true
	default:
		return v, true
	}
}

// guardSerialized guards a non-Content carrier (structuredContent, result
// _meta) by first walking decoded JSON keys and string leaves so patterns like
// `secret:\s*\S+` redact string values without corrupting JSON syntax, then
// checking any remaining cross-syntax patterns over the serialized JSON form.
// It returns the guarded serialization's byte length, redaction count,
// per-pattern hits, whether an injection pattern matched, and ok=false when
// the carrier could not be marshaled, exceeded nesting depth, or no longer
// parses after redaction — callers must then drop/replace the carrier rather
// than pass unguarded data through.
func guardSerialized(v any, g compiledGuards, out any) (size, redactions int, patternHits map[string]int, flagged, ok bool) {
	raw, err := encodeNoEscapeJSON(v)
	if err != nil {
		return 0, 0, nil, false, false
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	var tree any
	if err := decoder.Decode(&tree); err != nil {
		return len(raw), 0, nil, false, false
	}
	guardedTree, treeOK := guardJSONNode(tree, g, &redactions, &patternHits, &flagged, 0)
	if !treeOK {
		return len(raw), redactions, patternHits, flagged, false
	}
	s, err := encodeNoEscapeJSON(guardedTree)
	if err != nil {
		return len(raw), redactions, patternHits, flagged, false
	}
	// Check every pattern against the serialized JSON too, including those that
	// already matched a string above: the same pattern can also match a number
	// or span JSON delimiters (`"secret":"..."`). Fail closed if replacement
	// invalidates the JSON.
	for _, re := range g.redact {
		redacted, n := redactSerialized(re, s)
		if n > 0 {
			redactions += n
			if patternHits == nil {
				patternHits = make(map[string]int)
			}
			patternHits[re.String()] += n
			s = redacted
		}
	}
	if g.scanInjection && !flagged {
		for _, re := range injectionPatterns {
			if re.MatchString(s) {
				flagged = true
				break
			}
		}
	}
	if !json.Valid([]byte(s)) {
		return len(s), redactions, patternHits, flagged, false
	}
	outDecoder := json.NewDecoder(strings.NewReader(s))
	outDecoder.UseNumber()
	if err := outDecoder.Decode(out); err != nil {
		return len(s), redactions, patternHits, flagged, false
	}
	return len(s), redactions, patternHits, flagged, true
}

// applyGuards runs the guard pipeline (redact → size-cap → injection scan)
// over a tool result's guardable text (text content items, embedded text
// resources) plus its structuredContent/_meta carriers, and returns the
// guarded result plus the
// comma-joined guard markers for the audit row ("truncated", "redacted:N",
// "flagged:injection", "blocked:unsupported_content"; "" = nothing fired).
// The input result is not mutated —
// a shallow copy with a fresh Content slice is returned when anything at all
// needs inspecting (cheap: content items are small headers over strings).
func applyGuards(res *mcp.CallToolResult, g compiledGuards) (*mcp.CallToolResult, string) {
	guarded, marks, _ := applyGuardsDetailed(res, g)
	return guarded, marks
}

// applyGuardsDetailed runs applyGuards and also returns per-pattern redaction
// hit counts keyed by the configured pattern string.
func applyGuardsDetailed(res *mcp.CallToolResult, g compiledGuards) (*mcp.CallToolResult, string, map[string]int) {
	if res == nil {
		return res, "", nil
	}
	if !res.ResultType.IsComplete() || res.InputRequests != nil || res.RequestState != "" {
		guarded, marks := unsupportedGuardResult()
		return guarded, marks, nil
	}
	p := guardPipeline{guards: g, budget: g.maxBytes}
	out := *res
	out.Content = p.content(res.Content, 0)
	if p.unsupported {
		guarded, marks := unsupportedGuardResult()
		return guarded, marks, nil
	}
	out.StructuredContent = p.structured(res.StructuredContent, res.RawStructuredContent)
	// mcp-go prefers its preserved wire JSON when marshaling. Only the
	// guarded replacement may leave this pipeline; the input stays intact.
	out.RawStructuredContent = nil
	out.Meta = p.meta(res.Meta)
	var marks []string
	if p.truncated {
		marks = append(marks, "truncated")
	}
	if p.redactions > 0 {
		marks = append(marks, fmt.Sprintf("redacted:%d", p.redactions))
	}
	if p.flagged {
		marks = append(marks, "flagged:injection")
	}
	return &out, strings.Join(marks, ","), p.patternHits
}

func unsupportedGuardResult() (*mcp.CallToolResult, string) {
	return mcp.NewToolResultError("The upstream tool result used an unsupported response format and was not returned."), "blocked:unsupported_content"
}

// A tool_result content item can itself contain more tool results. Limit
// recursion independently of the complete result-byte cap and refuse carriers
// we cannot guard, rather than treating arbitrary model-visible input as binary.
const maxGuardContentDepth = 32

type guardPipeline struct {
	guards        compiledGuards
	budget        int
	redactions    int
	patternHits   map[string]int
	truncated     bool
	textExhausted bool
	flagged       bool
	unsupported   bool
}

func (p *guardPipeline) recordRedaction(pattern string, n int) {
	if n <= 0 {
		return
	}
	p.redactions += n
	if p.patternHits == nil {
		p.patternHits = make(map[string]int)
	}
	p.patternHits[pattern] += n
}

func (p *guardPipeline) recordSerializedRedactions(hits map[string]int) {
	for pattern, n := range hits {
		if n > 0 {
			if p.patternHits == nil {
				p.patternHits = make(map[string]int)
			}
			p.patternHits[pattern] += n
		}
	}
}

func (p *guardPipeline) content(content []mcp.Content, depth int) []mcp.Content {
	kept := make([]mcp.Content, 0, len(content))
	for _, c := range content {
		switch nested := c.(type) {
		case mcp.ToolResultContent:
			if depth >= maxGuardContentDepth {
				p.unsupported = true
				return nil
			}
			kept = append(kept, p.toolResult(nested, depth+1))
			if p.unsupported {
				return nil
			}
			continue
		case *mcp.ToolResultContent:
			if nested == nil || depth >= maxGuardContentDepth {
				p.unsupported = true
				return nil
			}
			copy := p.toolResult(*nested, depth+1)
			if p.unsupported {
				return nil
			}
			kept = append(kept, &copy)
			continue
		}
		text, ok := getGuardableText(c)
		if !ok {
			switch item := c.(type) {
			case mcp.ImageContent, *mcp.ImageContent, mcp.AudioContent, *mcp.AudioContent:
				kept = append(kept, c)
			case mcp.EmbeddedResource, *mcp.EmbeddedResource:
				// A text-typed blob that is not valid UTF-8 (a Latin-1 CSV, say)
				// cannot be redacted, so it fails closed when the connector has
				// redaction rules. Otherwise it passes through like any binary.
				if len(p.guards.redact) > 0 && isTextBlobResource(c) {
					p.unsupported = true
					return nil
				}
				kept = append(kept, c)
			case mcp.ResourceLink:
				kept = append(kept, p.guardResourceLink(item))
			case *mcp.ResourceLink:
				if item != nil {
					guarded := p.guardResourceLink(*item)
					kept = append(kept, &guarded)
				}
			default:
				// tool_use carries arbitrary input, not an ordinary tool
				// result. Unknown future carriers also fail closed here.
				p.unsupported = true
				return nil
			}
			continue
		}
		for _, re := range p.guards.redact {
			if n := len(re.FindAllStringIndex(text, -1)); n > 0 {
				p.recordRedaction(re.String(), n)
				text = re.ReplaceAllString(text, redactedMark)
			}
		}
		if p.guards.maxBytes > 0 {
			if p.textExhausted {
				continue
			}
			if len(text) > p.budget {
				text = text[:runeBoundary(text, p.budget)] +
					fmt.Sprintf("\n\n[narthex: result truncated at %d bytes]", p.guards.maxBytes)
				p.truncated, p.textExhausted = true, true
				p.budget = 0
			} else {
				p.budget -= len(text)
			}
		}
		if p.guards.scanInjection {
			for _, re := range injectionPatterns {
				if re.MatchString(text) {
					p.flagged = true
					break
				}
			}
		}
		kept = append(kept, setGuardableText(c, text))
	}
	return kept
}

func (p *guardPipeline) toolResult(result mcp.ToolResultContent, depth int) mcp.ToolResultContent {
	result.Content = p.content(result.Content, depth)
	result.StructuredContent = p.structured(result.StructuredContent, result.RawStructuredContent)
	result.RawStructuredContent = nil
	result.Meta = p.meta(result.Meta)
	return result
}

func (p *guardPipeline) structured(value any, raw json.RawMessage) any {
	if len(raw) > 0 {
		// Guard what the SDK would actually serialize. Normalize string
		// escaping before redaction, while keeping integers above 2^53 exact.
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		if !json.Valid(raw) || decoder.Decode(&value) != nil {
			return map[string]any{"narthex": "structured content removed by redaction"}
		}
	}
	if value == nil {
		return nil
	}
	var guarded any
	size, n, hits, flagged, ok := guardSerialized(value, p.guards, &guarded)
	p.redactions += n
	p.recordSerializedRedactions(hits)
	switch {
	case !ok:
		p.flagged = p.flagged || flagged
		return map[string]any{"narthex": "structured content removed by redaction"}
	case p.guards.maxBytes > 0 && size > p.budget:
		p.truncated = true
		return nil
	default:
		p.flagged = p.flagged || flagged
		if p.guards.maxBytes > 0 {
			p.budget -= size
		}
		return guarded
	}
}

func (p *guardPipeline) meta(value *mcp.Meta) *mcp.Meta {
	if value == nil {
		return nil
	}
	var guarded mcp.Meta
	size, n, hits, flagged, ok := guardSerialized(value, p.guards, &guarded)
	p.redactions += n
	p.recordSerializedRedactions(hits)
	if !ok {
		return nil
	}
	if p.guards.maxBytes > 0 && size > p.budget {
		p.truncated = true
		return nil
	}
	p.flagged = p.flagged || flagged
	if p.guards.maxBytes > 0 {
		p.budget -= size
	}
	return &guarded
}

func (p *guardPipeline) guardField(s string) string {
	if s == "" {
		return s
	}
	for _, re := range p.guards.redact {
		if n := len(re.FindAllStringIndex(s, -1)); n > 0 {
			p.recordRedaction(re.String(), n)
			s = re.ReplaceAllString(s, redactedMark)
		}
	}
	if p.guards.maxBytes > 0 {
		if p.textExhausted {
			p.truncated = true
			return ""
		}
		if len(s) > p.budget {
			s = s[:runeBoundary(s, p.budget)] +
				fmt.Sprintf("\n\n[narthex: result truncated at %d bytes]", p.guards.maxBytes)
			p.truncated, p.textExhausted = true, true
			p.budget = 0
		} else {
			p.budget -= len(s)
		}
	}
	if p.guards.scanInjection {
		for _, re := range injectionPatterns {
			if re.MatchString(s) {
				p.flagged = true
				break
			}
		}
	}
	return s
}

func (p *guardPipeline) guardResourceLink(link mcp.ResourceLink) mcp.ResourceLink {
	link.Name = p.guardField(link.Name)
	link.Title = p.guardField(link.Title)
	link.Description = p.guardField(link.Description)
	link.URI = p.guardField(link.URI)
	link.Meta = p.meta(link.Meta)
	return link
}

package engine

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestBlockKitParkedMessageCarriesRoutableButtonValues asserts the Approve/
// Deny buttons' "value" field is exactly the JSON
// {"workspace_id":...,"approval_id":...} Platform's slack_interactions.go
// expects (design-upgrades MOBI-16), and that the message includes the
// design's required elements: header naming the tool, an Approve (primary)
// and Deny (danger) button, and the signature-verification footer line.
func TestBlockKitParkedMessageCarriesRoutableButtonValues(t *testing.T) {
	g := newConnectorTestGateway(t, nil)
	g.SetWorkspaceID("ws_123")
	g.SetConsoleURL("https://console.example")

	p := PendingCall{ID: "abc123", Tool: "delete_issue", Connector: "eng", Account: "linear", Kind: "write"}
	blocks := blockKitParkedMessage(g, p, "Linear · Tegence")

	raw, err := json.Marshal(blocks)
	if err != nil {
		t.Fatalf("marshal blocks: %v", err)
	}
	body := string(raw)
	if !strings.Contains(body, "Claude is blocked on delete_issue") {
		t.Fatalf("blocks missing header: %s", body)
	}
	if !strings.Contains(body, `"action_id":"approve"`) || !strings.Contains(body, `"style":"primary"`) {
		t.Fatalf("blocks missing Approve button: %s", body)
	}
	if !strings.Contains(body, `"action_id":"deny"`) || !strings.Contains(body, `"style":"danger"`) {
		t.Fatalf("blocks missing Deny button: %s", body)
	}
	if !strings.Contains(body, "verifies the Slack request signature") {
		t.Fatalf("blocks missing signature-verification footer: %s", body)
	}

	// The button value must round-trip to exactly what the hosted control
	// plane's Slack interaction handler decodes.
	wantValue := `{"workspace_id":"ws_123","approval_id":"abc123"}`
	if !strings.Contains(body, strings.ReplaceAll(wantValue, `"`, `\"`)) {
		t.Fatalf("button value = %s, want it to embed %s", body, wantValue)
	}
}

// TestBlockKitParkedMessageOmittedWithoutWorkspaceID mirrors a self-hosted
// Engine (no SYNAXIS_WORKSPACE_ID): the buttons still render (a Slack
// Incoming Webhook shows them), but their value carries an empty
// workspace_id, so Platform's interaction handler — which self-hosted
// Engines never point a Slack App at anyway — would reject a click as
// missing routing information rather than silently misrouting it.
func TestBlockKitParkedMessageOmittedWithoutWorkspaceID(t *testing.T) {
	g := newConnectorTestGateway(t, nil)
	p := PendingCall{ID: "xyz789", Tool: "save_issue", Connector: "eng", Account: "linear", Kind: "write"}
	blocks := blockKitParkedMessage(g, p, "Linear · Tegence")
	raw, _ := json.Marshal(blocks)
	if !strings.Contains(string(raw), `\"workspace_id\":\"\"`) {
		t.Fatalf("expected empty workspace_id in button value: %s", raw)
	}
}

// TestWebhookEventCarriesBlocksOnlyForCallParked: the Blocks field must not
// leak onto decided/timed_out events (they have no interactive callback).
func TestWebhookEventCarriesBlocksOnlyForCallParked(t *testing.T) {
	g := newConnectorTestGateway(t, nil)
	g.SetConsoleURL("https://console.example")
	p := PendingCall{ID: "evt9", Tool: "save_issue", Connector: "eng", Account: "linear", Kind: "write", Status: ApprovalApproved, DecidedBy: "local-admin"}

	parked := g.buildCallParkedEvent(p, "legacy")
	if len(parked.Blocks) == 0 {
		t.Fatal("call.parked event has no Blocks")
	}
	decided := g.buildCallDecidedEvent(p, "legacy")
	if decided.Blocks != nil {
		t.Fatalf("call.decided event unexpectedly carries Blocks: %+v", decided.Blocks)
	}
}

// The Slack button MAC is verified by Platform
// (Platform's Slack interaction verifier); this vector is
// pinned on both sides so the two implementations cannot drift.
func TestSlackApprovalSignatureVector(t *testing.T) {
	if got := slackApprovalSignature("vector-token", "ws_vector", "prk_vector"); got != "H68NXxJ0IsiKLSqpTz5BYYnk8AeBV5FdLD3U2_SXKCU" {
		t.Fatalf("signature = %q", got)
	}
	if slackApprovalSignature("", "ws", "prk") != "" {
		t.Fatal("a self-hosted Engine without a Platform credential must not sign")
	}
}

func TestTruncateForSlackPreservesUTF8AndSanitizesMrkdwn(t *testing.T) {
	// Multi-byte runes must never be split mid-sequence.
	input := strings.Repeat("語", 205)
	got := truncateForSlack(input, 200)
	if !utf8.ValidString(got) {
		t.Fatalf("truncateForSlack produced invalid UTF-8: %q", got)
	}
	if !strings.HasSuffix(got, "…") || utf8.RuneCountInString(got) != 201 {
		t.Fatalf("truncateForSlack rune count = %d, want 201 with ellipsis", utf8.RuneCountInString(got))
	}

	g := newConnectorTestGateway(t, nil)
	g.SetWorkspaceID("ws_safe")
	p := PendingCall{
		ID:        "safe1",
		Tool:      "send_note",
		Connector: "eng<!channel>",
		Account:   "linear",
		Kind:      "write",
		Args:      map[string]any{"body": "hello ```\n<!here>\n``` world"},
	}
	blocks := blockKitParkedMessage(g, p, "<https://evil.example|Fake> & Co")
	raw, err := json.Marshal(blocks)
	if err != nil {
		t.Fatalf("marshal blocks: %v", err)
	}
	var decoded []struct {
		Text struct {
			Text string `json:"text"`
		} `json:"text"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal blocks: %v", err)
	}
	contextText := decoded[1].Text.Text
	summaryText := decoded[2].Text.Text
	argsText := decoded[3].Text.Text
	if strings.Contains(contextText, "<https://evil.example|Fake>") || strings.Contains(contextText, "<!channel>") {
		t.Fatalf("unescaped mrkdwn leaked into Slack context block: %q", contextText)
	}
	if !strings.Contains(contextText, "&lt;https://evil.example|Fake&gt; &amp; Co") || !strings.Contains(contextText, "/eng&lt;!channel&gt;") {
		t.Fatalf("expected escaped link/channel syntax in Slack context block: %q", contextText)
	}
	if strings.Contains(summaryText, "<https://evil.example|Fake>") || !strings.Contains(summaryText, "&lt;https://evil.example|Fake&gt; &amp; Co") {
		t.Fatalf("expected escaped account in Slack summary block: %q", summaryText)
	}
	if strings.Contains(argsText, "hello ```") || !strings.Contains(argsText, "`\u200b``") {
		t.Fatalf("triple-backtick fence was not broken inside args preview: %q", argsText)
	}
}

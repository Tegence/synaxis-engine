package engine

// notify_slack.go builds the Slack Block Kit message for a parked call
// (design-upgrades MOBI-16, transcribed from Figma node 93:3 —
// docs/design-upgrades/10-mobile-notifications.md). It rides on the SAME
// webhook-v2 POST as every other event (notify.go's WebhookEvent.Blocks) —
// an operator's existing ALERT_WEBHOOK_URL, if pointed at a Slack Incoming
// Webhook, already renders an included "blocks" array, so this upgrades
// that existing integration with no new configuration. The Approve/Deny
// buttons' click callback is handled by the hosted control plane's
// signature-verified Slack interaction webhook, which is why the button
// "value" below carries enough to route there.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// slackActionValue is the exact JSON the Approve/Deny button's "value"
// carries. Platform's slack_interactions.go decodes this same shape.
type slackActionValue struct {
	WorkspaceID string `json:"workspace_id"`
	ApprovalID  string `json:"approval_id"`
	Signature   string `json:"sig,omitempty"`
}

// slackApprovalSignature binds a button to this workspace and approval with
// the Engine's own admin credential, which Platform holds sealed per
// workspace. Slack's request signature only proves the click came through
// the shared Synaxis Slack app — any tenant that installed it can post a
// button naming another workspace's approval. Platform's
// slack_interactions.go recomputes this exact MAC before deciding.
func slackApprovalSignature(token, workspaceID, publicApprovalID string) string {
	if token == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("synaxis/slack-approval/v1\n" + workspaceID + "\n" + publicApprovalID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func slackButtonValue(workspaceID, publicApprovalID, token string) string {
	b, _ := json.Marshal(slackActionValue{
		WorkspaceID: workspaceID, ApprovalID: publicApprovalID,
		Signature: slackApprovalSignature(token, workspaceID, publicApprovalID),
	})
	return string(b)
}

// blockKitParkedMessage builds the Block Kit array per frame 93:3: header +
// context (account/connector/kind) + a warning-toned consequence callout +
// a one-line arguments preview + an actions row (Approve / Deny / Open in
// console) + a footer disclosing the signature-verification/expiry
// contract. Slack Block Kit has no colored-callout primitive, so the
// consequence line uses a warning-triangle glyph the same way the design's
// other plain-text surfaces (fireAlert's ⚠️/⏸️/✅) already do.
func blockKitParkedMessage(g *Gateway, p PendingCall, account string) []any {
	argsPreview := sanitizeSlackCodeBlock(truncateForSlack(marshalPayload(p.Args), 200))
	safeAccount := escapeSlackMrkdwn(account)
	safeConnector := escapeSlackMrkdwn(connectorField(p.Connector))
	safeKind := escapeSlackMrkdwn(p.Kind)
	safeSummary := escapeSlackMrkdwn(approvalSummary(p.Kind, p.Tool, account))
	actions := []any{
		map[string]any{
			"type": "button", "action_id": "approve", "style": "primary",
			"text":  map[string]any{"type": "plain_text", "text": "Approve", "emoji": true},
			"value": slackButtonValue(g.workspaceID, p.ID, g.platformEventsToken),
		},
		map[string]any{
			"type": "button", "action_id": "deny", "style": "danger",
			"text":  map[string]any{"type": "plain_text", "text": "Deny", "emoji": true},
			"value": slackButtonValue(g.workspaceID, p.ID, g.platformEventsToken),
		},
	}
	if g.consoleURL != "" {
		actions = append(actions, map[string]any{
			"type": "button", "action_id": "open_in_console",
			"text": map[string]any{"type": "plain_text", "text": "Open in console", "emoji": true},
			"url":  g.consoleURL,
		})
	}
	blocks := []any{
		map[string]any{
			"type": "header",
			"text": map[string]any{"type": "plain_text", "text": "Claude is blocked on " + p.Tool, "emoji": true},
		},
		map[string]any{
			"type": "section",
			"text": map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("%s · %s · %s", safeAccount, safeConnector, safeKind)},
		},
		map[string]any{
			"type": "section",
			"text": map[string]any{"type": "mrkdwn", "text": ":warning: " + safeSummary},
		},
	}
	if argsPreview != "" {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]any{"type": "mrkdwn", "text": "```" + argsPreview + "```"},
		})
	}
	blocks = append(blocks,
		map[string]any{"type": "actions", "elements": actions},
		map[string]any{
			"type": "context",
			"elements": []any{
				map[string]any{"type": "mrkdwn", "text": "Synaxis verifies the Slack request signature before it acts. Buttons stop working when the window closes."},
			},
		},
	)
	return blocks
}

// escapeSlackMrkdwn neutralizes Slack's special link and mention syntax
// (&, <, >) so untrusted tool, connection, or endpoint names cannot inject
// spoofed links or channel mentions (<!channel>).
func escapeSlackMrkdwn(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// sanitizeSlackCodeBlock breaks triple-backtick fences and drops NUL bytes so
// tool arguments cannot escape the preview code block.
func sanitizeSlackCodeBlock(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.ReplaceAll(s, "```", "`\u200b``")
}

// truncateForSlack keeps a single-line preview short — counting UTF-8 runes so
// multi-byte characters are never split mid-sequence.
func truncateForSlack(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max]) + "…"
}

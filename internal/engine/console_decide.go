package engine

// console_decide.go: the unauthenticated one-time decide link (MOBI-15),
// GET /a/{id} + POST /a/{id}/approve|deny. This is what the structured
// webhook v2 event's decide_url (notify.go) resolves to, and it is also the
// mechanism the approval email's "Approve this call" / "Deny" buttons use
// (docs/design-upgrades/10-mobile-notifications.md, frame 94:2).
//
// Security model: the id is the capability. PendingCall ids are 128 bits of
// crypto/rand hex (newApprovalID) — unguessable, same trust model as any
// other magic/unsubscribe link. There is no bearer token requirement here by
// design: a channel recipient (email inbox, Slack message) is not expected
// to hold a console session. The CAS decision path (DecideWithMetadata) is
// exactly the one the authenticated console uses, so idempotency/expiry/
// contradiction semantics are identical.

import (
	"errors"
	"html"
	"net/http"
	"strings"
	"time"
)

// isPrivateOneTimeDecide reports whether a parked call belongs to an
// owner-scoped private surface (standalone browser account or personal MCP
// connection) that must never be viewable or decidable via a bearer-less
// one-time link.
func (c *ConsoleAPI) isPrivateOneTimeDecide(p PendingCall) bool {
	return !c.gw.approvalIsWorkspaceNotifiable(p)
}

// handleOneTimeDecide renders a small, self-contained confirmation page. It
// never mutates state — only the POST actions below do — so an email
// security scanner's GET prefetch of the link is harmless. Optional
// ?intent=approve|deny highlights the recipient's intended button without
// committing any change.
func (c *ConsoleAPI) handleOneTimeDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := internalApprovalID(r.PathValue("id"))
	p, found, err := c.gw.ApprovalByID(r.Context(), id)
	if err != nil || !found || c.isPrivateOneTimeDecide(p) {
		writeDecidePage(w, http.StatusNotFound, decidePage{
			Title: "Link not found", Badge: "Unavailable", BadgeTone: "error",
			Body:       "This link is invalid, or the request it pointed to no longer exists.",
			ConsoleURL: c.gw.consoleURL,
		})
		return
	}
	toolHeld := p.Status == ApprovalPending && !approvalIsDue(p, time.Now()) && c.gw.pendingCallToolHeld(r.Context(), p)
	page := decideStatusPage(c.store, p, toolHeld, c.gw.consoleURL)
	switch r.URL.Query().Get("intent") {
	case "approve", "deny":
		page.Intent = r.URL.Query().Get("intent")
	}
	writeDecidePage(w, http.StatusOK, page)
}

// handleOneTimeDecideAction commits the decision through the SAME durable
// compare-and-swap path as the authenticated console (POST
// /api/approvals/{id}/approve|deny) — idempotent retry, 409 on
// contradiction, 404 unknown id, expiry-aware.
func (c *ConsoleAPI) handleOneTimeDecideAction(w http.ResponseWriter, r *http.Request, status string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); site != "" && site != "same-origin" && site != "none" {
		writeDecidePage(w, http.StatusForbidden, decidePage{
			Title: "Cross-site request blocked", Badge: "Blocked", BadgeTone: "error",
			Body:       "Open the approval link directly from your email or decide this request in Synaxis.",
			ConsoleURL: c.gw.consoleURL,
		})
		return
	}
	if !c.approvalsSupported(w) {
		return
	}
	id := internalApprovalID(r.PathValue("id"))
	existing, found, readErr := c.gw.ApprovalByID(r.Context(), id)
	if readErr != nil {
		writeDecidePage(w, http.StatusBadGateway, decidePage{
			Title: "Something went wrong", Badge: "Error", BadgeTone: "error",
			Body:       "The decision could not be recorded. Please try again, or use the console.",
			ConsoleURL: c.gw.consoleURL,
		})
		return
	}
	if !found || c.isPrivateOneTimeDecide(existing) {
		writeDecidePage(w, http.StatusNotFound, decidePage{
			Title: "Link not found", Badge: "Unavailable", BadgeTone: "error",
			Body:       "This link is invalid, or the request it pointed to no longer exists.",
			ConsoleURL: c.gw.consoleURL,
		})
		return
	}
	p, err := c.gw.DecideWithMetadata(r.Context(), id, ApprovalDecision{
		Status: status,
		Actor:  "one-time-link",
	})
	switch {
	case err == nil, errors.Is(err, ErrApprovalNotPending), errors.Is(err, ErrApprovalExpired):
		// Idempotent retry or a contradiction/expiry that already resolved the
		// row: render whatever the durable state now says rather than a raw
		// error, since the person clicking a stale button just wants to know
		// what happened.
		writeDecidePage(w, http.StatusOK, decideStatusPage(c.store, p, false, c.gw.consoleURL))
	case errors.Is(err, ErrApprovalToolHeld):
		page := decideStatusPage(c.store, p, true, c.gw.consoleURL)
		page.ShowForm = false
		page.DenyOnly = false
		writeDecidePage(w, http.StatusConflict, page)
	case errors.Is(err, ErrApprovalNotFound):
		writeDecidePage(w, http.StatusNotFound, decidePage{
			Title: "Link not found", Badge: "Unavailable", BadgeTone: "error",
			Body:       "This link is invalid, or the request it pointed to no longer exists.",
			ConsoleURL: c.gw.consoleURL,
		})
	default:
		writeDecidePage(w, http.StatusBadGateway, decidePage{
			Title: "Something went wrong", Badge: "Error", BadgeTone: "error",
			Body:       "The decision could not be recorded. Please try again, or use the console.",
			ConsoleURL: c.gw.consoleURL,
		})
	}
}

type decidePage struct {
	Title      string
	Badge      string
	BadgeTone  string // "neutral" | "success" | "warning" | "error"
	Body       string
	ShowForm   bool
	DenyOnly   bool
	ID         string // internal (unprefixed) id, used to build the form action
	Tool       string
	Account    string
	Connector  string
	Kind       string
	ExpiresUTC string
	Summary    string
	Intent     string // optional "approve" or "deny" from email CTA
	ConsoleURL string
}

// decideStatusPage maps a PendingCall's current durable status to the page
// copy. Pending + not yet due is the only state that renders the
// Approve/Deny forms; every terminal state (or a pending row past its own
// deadline but not yet swept) is display-only, matching the design's "This
// link works once and expires with the 180 second window" contract.
func decideStatusPage(store AccountStore, p PendingCall, toolHeld bool, consoleURL string) decidePage {
	base := decidePage{
		ID:         p.ID,
		Tool:       p.Tool,
		Account:    accountDisplay(store, p.Account),
		Connector:  connectorField(p.Connector),
		Kind:       p.Kind,
		ConsoleURL: consoleURL,
	}
	if p.ExpiresAt != nil && !p.ExpiresAt.IsZero() {
		base.ExpiresUTC = p.ExpiresAt.UTC().Format("2 Jan 2006, 15:04 UTC")
	}
	switch {
	case toolHeld:
		base.Title = "Tool changed — review required"
		base.Badge = "On hold"
		base.BadgeTone = "warning"
		base.Body = "This tool's definition changed after the call parked and is on hold pending review. Review the change in Synaxis before approving, or deny this call now."
		base.ShowForm = true
		base.DenyOnly = true
	case p.Status == ApprovalPending && !approvalIsDue(p, time.Now()):
		base.Title = "Decide: " + p.Tool
		base.Badge = "Waiting"
		base.BadgeTone = "warning"
		base.Body = approvalSummary(p.Kind, p.Tool, base.Account)
		base.Summary = base.Body
		base.ShowForm = true
	case p.Status == ApprovalPending: // due but not yet swept by the sweeper/waiter
		base.Title = "This request expired"
		base.Badge = "Expired"
		base.BadgeTone = "neutral"
		base.Body = undecidedBody("Nobody decided in time. Claude already received an error — there is nothing left to approve or deny", p)
	case p.Status == ApprovalApproved:
		base.Title = "Already approved"
		base.Badge = "Approved"
		base.BadgeTone = "success"
		base.Body = "This call was approved" + decidedBySuffix(p) + ". The link has done its job."
	case p.Status == ApprovalDenied:
		base.Title = "Already denied"
		base.Badge = "Denied"
		base.BadgeTone = "error"
		base.Body = "This call was denied" + decidedBySuffix(p) + ". The link has done its job."
	case p.Status == ApprovalExpired:
		base.Title = "This request expired"
		base.Badge = "Expired"
		base.BadgeTone = "neutral"
		base.Body = undecidedBody("Nobody decided in time. Claude already received an error — there is nothing left to approve or deny", p)
	case p.Status == ApprovalCancelled:
		base.Title = "This request was cancelled"
		base.Badge = "Cancelled"
		base.BadgeTone = "neutral"
		base.Body = undecidedBody("The original request ended before anyone decided — there is nothing left to approve or deny", p)
	default:
		base.Title = "Unknown status"
		base.Badge = "Unknown"
		base.BadgeTone = "neutral"
		base.Body = "This request is in an unexpected state. Use the console instead."
	}
	return base
}

// undecidedBody points at the console while the next try of the call can still
// be approved there. This page never offers it: the link's one decision is over.
func undecidedBody(text string, p PendingCall) string {
	if _, ok := p.retryIdentity(); ok && (p.Status == ApprovalPending || p.undecided()) && p.TS.Add(approvalRetryWindow).After(time.Now()) {
		return text + " here. Sign in to Synaxis and open approvals to approve the agent's next try."
	}
	return text + "."
}

func decidedBySuffix(p PendingCall) string {
	if p.DecidedBy == "" {
		return ""
	}
	return " by " + p.DecidedBy
}

// writeDecidePage renders a calm, zero-script confirmation card matching
// Synaxis's light and dark surface tokens. Security headers keep the
// capability URL out of referrers, frames, and third-party contexts.
func writeDecidePage(w http.ResponseWriter, statusCode int, page decidePage) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(statusCode)
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">")
	b.WriteString("<title>" + html.EscapeString(page.Title) + " — Synaxis</title>")
	b.WriteString(`<style>
:root{color-scheme:light dark;--bg:#fafaf8;--card:#ffffff;--subtle:#f4f3ef;--ink:#1a1816;--mid:#3d3a35;--muted:#6e6b65;--border:#e5e3dc;--accent:#1d3b6e;--accent-hover:#162e57;--danger:#b42318;--danger-hover:#912018;--ok-bg:#edf7f1;--ok-text:#1c5f3a;--ok-border:#b7e1c7;--warn-bg:#fef6e7;--warn-text:#8a5200;--warn-border:#f5d59c;--err-bg:#fdf2f2;--err-text:#991b1b;--err-border:#f5c2c2;--neutral-bg:#f2f1ed;--neutral-text:#504d47;--neutral-border:#dedcd4}
@media (prefers-color-scheme:dark){:root{--bg:#121316;--card:#1a1c21;--subtle:#22252c;--ink:#f3f4f6;--mid:#d1d5db;--muted:#9ca3af;--border:#2d313a;--accent:#4c7cd4;--accent-hover:#6290e0;--danger:#d9483b;--danger-hover:#e55c50;--ok-bg:#122b1e;--ok-text:#7ad3a0;--ok-border:#235139;--warn-bg:#2d2210;--warn-text:#f6c56f;--warn-border:#59411b;--err-bg:#2e1616;--err-text:#f49999;--err-border:#5c2828;--neutral-bg:#24272e;--neutral-text:#c4c8d0;--neutral-border:#363a44}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;padding:48px 20px;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:var(--bg);color:var(--ink)}
main{width:100%;max-width:480px;background:var(--card);border:1px solid var(--border);border-radius:16px;padding:28px;box-shadow:0 8px 30px rgba(0,0,0,.05)}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px}
.brand{font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.badge{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--neutral-border);background:var(--neutral-bg);color:var(--neutral-text)}
.badge--success{background:var(--ok-bg);color:var(--ok-text);border-color:var(--ok-border)}
.badge--warning{background:var(--warn-bg);color:var(--warn-text);border-color:var(--warn-border)}
.badge--error{background:var(--err-bg);color:var(--err-text);border-color:var(--err-border)}
h1{margin:0 0 10px;font-size:22px;font-weight:600;line-height:1.25;overflow-wrap:anywhere}
p{margin:0 0 14px;font-size:14px;line-height:1.55;color:var(--mid)}
.facts{margin:16px 0;padding:14px 16px;border-radius:10px;background:var(--subtle);border:1px solid var(--border);display:grid;grid-template-columns:96px minmax(0,1fr);gap:8px 12px;font-size:13px}
.facts dt{margin:0;color:var(--muted);font-weight:600}
.facts dd{margin:0;color:var(--ink);overflow-wrap:anywhere}
.facts code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.actions{display:flex;gap:10px;margin-top:20px;flex-wrap:wrap}
.actions form{flex:1;min-width:140px;margin:0}
button,.link-btn{width:100%;display:inline-flex;align-items:center;justify-content:center;min-height:42px;padding:10px 14px;border-radius:8px;font:600 14px/1.2 inherit;cursor:pointer;text-decoration:none;border:1px solid transparent}
.approve{background:var(--accent);color:#fff}
.approve:hover{background:var(--accent-hover)}
.deny{background:var(--danger);color:#fff}
.deny:hover{background:var(--danger-hover)}
.link-btn{background:transparent;color:var(--ink);border-color:var(--border);margin-top:10px}
.link-btn:hover{background:var(--subtle)}
.secondary{opacity:.8}
.note{margin:16px 0 0;font-size:12px;line-height:1.5;color:var(--muted)}
details{margin-top:18px;border-top:1px solid var(--border);padding-top:14px}
summary{font-size:13px;font-weight:600;color:var(--muted);cursor:pointer;list-style:revert}
details p{margin:10px 0 0;font-size:12px;color:var(--muted)}
</style></head><body><main>`)
	b.WriteString(`<div class=top><span class=brand>Synaxis</span>`)
	if page.Badge != "" {
		tone := page.BadgeTone
		if tone != "success" && tone != "warning" && tone != "error" {
			tone = "neutral"
		}
		b.WriteString(`<span class="badge badge--` + tone + `">` + html.EscapeString(page.Badge) + `</span>`)
	}
	b.WriteString(`</div>`)
	b.WriteString("<h1>" + html.EscapeString(page.Title) + "</h1>")
	if page.Account != "" || page.Tool != "" {
		b.WriteString(`<dl class=facts>`)
		if page.Tool != "" {
			b.WriteString(`<dt>Tool</dt><dd><code>` + html.EscapeString(page.Tool) + `</code></dd>`)
		}
		if page.Account != "" {
			b.WriteString(`<dt>Connection</dt><dd>` + html.EscapeString(page.Account) + `</dd>`)
		}
		if page.Connector != "" {
			b.WriteString(`<dt>Endpoint</dt><dd><code>` + html.EscapeString(page.Connector) + `</code></dd>`)
		}
		if page.Kind != "" {
			b.WriteString(`<dt>Action</dt><dd>` + html.EscapeString(page.Kind) + `</dd>`)
		}
		if page.ShowForm && page.ExpiresUTC != "" {
			b.WriteString(`<dt>Expires</dt><dd>` + html.EscapeString(page.ExpiresUTC) + `</dd>`)
		}
		b.WriteString(`</dl>`)
	}
	b.WriteString("<p>" + html.EscapeString(page.Body) + "</p>")
	if page.ShowForm {
		id := html.EscapeString(page.ID)
		denyLabel, approveLabel := "Deny", "Approve"
		denyClass, approveClass := "deny", "approve"
		if page.Intent == "approve" {
			approveLabel = "Confirm approval"
			denyClass = "deny secondary"
		} else if page.Intent == "deny" {
			denyLabel = "Confirm denial"
			approveClass = "approve secondary"
		}
		b.WriteString(`<div class=actions>`)
		b.WriteString(`<form method=post action="/a/` + id + `/deny"><button class="` + denyClass + `" type=submit>` + denyLabel + `</button></form>`)
		if !page.DenyOnly {
			b.WriteString(`<form method=post action="/a/` + id + `/approve"><button class="` + approveClass + `" type=submit>` + approveLabel + `</button></form>`)
		}
		b.WriteString(`</div>`)
		b.WriteString(`<p class=note>This link works once and expires with the approval window. After that the call returns an error to your agent and nothing reaches the upstream provider.</p>`)
	}
	if page.ConsoleURL != "" {
		b.WriteString(`<a class=link-btn href="` + html.EscapeString(page.ConsoleURL) + `" rel="noreferrer noopener">Open in Synaxis</a>`)
	}
	b.WriteString(`<details><summary>How one-time approval links work</summary><p>Opening this page never approves or denies a call, so email security scanners cannot trigger an action. Decisions are recorded once with compare-and-swap protection, and tools placed on hold after a change must be reviewed in Synaxis before approving.</p></details>`)
	b.WriteString("</main></body></html>")
	w.Write([]byte(b.String()))
}

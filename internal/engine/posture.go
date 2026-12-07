package engine

import (
	"log"
	"net/http"
)

// Security posture: GET /api/posture reports what this Engine actually knows
// about its own protective configuration. It is a fact sheet, not a score,
// and it never carries secret material: no key, password, hash, digest,
// exact length or webhook URL — only booleans, counts and coarse classes.

// processLocalState lists what stops this Engine's store from serving more
// than one instance (MultiInstanceBlockers): nil on PgStore, ["file_store"]
// on FileStore. A generated ENGINE_SECRET is the other blocker; the console
// cannot see it, so the startup "multi-instance ready" log line reports it.
func processLocalState(store AccountStore) []string {
	return MultiInstanceBlockers(store, false)
}

// consolePasswordFacts is what NewConsoleAPI keeps about the password: never
// the value or a digest of it, only safe classes.
type consolePasswordFacts struct {
	configured  bool
	lengthClass string
	reusedAsKey bool
}

// Length classes. The Engine stores no rotation date: the password is an
// environment value, so its age is unknown and reported as such.
const (
	passwordLengthShort  = "short"  // fewer than 12 characters
	passwordLengthMedium = "medium" // 12 to 19
	passwordLengthLong   = "long"   // 20 or more
)

func consolePasswordFactsFor(password, secret string) consolePasswordFacts {
	if password == "" {
		return consolePasswordFacts{}
	}
	facts := consolePasswordFacts{configured: true, reusedAsKey: password == secret}
	switch n := len([]rune(password)); {
	case n < 12:
		facts.lengthClass = passwordLengthShort
	case n < 20:
		facts.lengthClass = passwordLengthMedium
	default:
		facts.lengthClass = passwordLengthLong
	}
	return facts
}

// atRestEncryptionReporter is the store facet that knows whether its secrets
// are sealed with ENGINE_ENCRYPTION_KEY.
type atRestEncryptionReporter interface {
	AtRestEncryption() bool
}

// AtRestEncryption reports whether a cipher seals PgStore's secret columns.
func (s *PgStore) AtRestEncryption() bool { return s.cipher != nil }

type securityPosture struct {
	Encryption       postureEncryption       `json:"encryption"`
	ConsolePassword  posturePassword         `json:"consolePassword"`
	PayloadRecording posturePayloadRecording `json:"payloadRecording"`
	AlertWebhook     postureAlertWebhook     `json:"alertWebhook"`
	Instance         postureInstance         `json:"instance"`
}

type postureEncryption struct {
	Store  string `json:"store"`  // postgres | file | other
	AtRest bool   `json:"atRest"` // secrets sealed with AES-256-GCM in the store
}

type posturePassword struct {
	// Applicable is false on a Platform-managed Engine, where sign-in and
	// consent go through Synaxis Platform rather than a console password.
	Applicable  bool   `json:"applicable"`
	Configured  bool   `json:"configured"`
	LengthClass string `json:"lengthClass,omitempty"` // short | medium | long
	// ReusedAsSigningKey is true when the password equals ENGINE_SECRET.
	ReusedAsSigningKey bool `json:"reusedAsSigningKey"`
	// AgeKnown is false: the password comes from the environment and the
	// Engine records no rotation date.
	AgeKnown bool `json:"ageKnown"`
}

type posturePayloadRecording struct {
	DefaultEndpoint     bool `json:"defaultEndpoint"`     // ENGINE_RECORD_PAYLOADS on /mcp
	ConnectorsRecording int  `json:"connectorsRecording"` // curated connectors with recording on
	ConnectorsTotal     int  `json:"connectorsTotal"`
	// HighRiskTools counts tools whose high_risk governance preset records
	// payloads wherever they are called (caller-delegated accounts excluded:
	// their payloads are never recorded).
	HighRiskTools     int  `json:"highRiskTools"`
	RetentionDays     int  `json:"retentionDays"`     // 0 keeps recorded calls forever
	RetentionEnforced bool `json:"retentionEnforced"` // the store purges by age
}

type postureAlertWebhook struct {
	Configured            bool `json:"configured"`            // ALERT_WEBHOOK_URL is set
	PlatformNotifications bool `json:"platformNotifications"` // events also go to Synaxis Platform
}

type postureInstance struct {
	ProcessLocalState  []string `json:"processLocalState"`
	SingleInstanceOnly bool     `json:"singleInstanceOnly"`
}

func (c *ConsoleAPI) securityPosture(r *http.Request) (securityPosture, error) {
	var p securityPosture
	switch s := c.store.(type) {
	case atRestEncryptionReporter:
		p.Encryption = postureEncryption{Store: "postgres", AtRest: s.AtRestEncryption()}
	case *FileStore:
		p.Encryption = postureEncryption{Store: "file"} // FileStore keeps a local plaintext posture
	default:
		p.Encryption = postureEncryption{Store: "other"}
	}

	p.ConsolePassword = posturePassword{
		Applicable:         c.actorVerifier == nil,
		Configured:         c.passwordFacts.configured,
		LengthClass:        c.passwordFacts.lengthClass,
		ReusedAsSigningKey: c.passwordFacts.reusedAsKey,
	}
	if !p.ConsolePassword.Applicable {
		p.ConsolePassword = posturePassword{}
	}

	if c.gw != nil {
		p.PayloadRecording.DefaultEndpoint = c.gw.recordDefault
		p.PayloadRecording.RetentionDays = int(c.gw.retention.Hours() / 24)
		_, purges := c.gw.audit.(AuditPurger)
		p.PayloadRecording.RetentionEnforced = c.gw.retention > 0 && purges
		p.AlertWebhook = postureAlertWebhook{Configured: c.gw.webhook != "", PlatformNotifications: c.gw.platformEventsURL != ""}
	}
	if c.connStore != nil {
		connectors, err := c.connStore.Connectors(r.Context())
		if err != nil {
			return securityPosture{}, err
		}
		p.PayloadRecording.ConnectorsTotal = len(connectors)
		for _, vc := range connectors {
			if vc.Record {
				p.PayloadRecording.ConnectorsRecording++
			}
		}
	}

	for _, a := range c.store.Accounts() {
		if a.CallerDelegated {
			continue
		}
		for _, override := range a.ToolOverrides {
			if preset, err := normalizedGovernancePreset(override.GovernancePreset); err == nil && preset.recordsPayloads() {
				p.PayloadRecording.HighRiskTools++
			}
		}
	}

	local := processLocalState(c.store)
	p.Instance = postureInstance{ProcessLocalState: append([]string{}, local...), SingleInstanceOnly: len(local) > 0}
	return p, nil
}

// handlePosture serves GET /api/posture to workspace administrators only:
// the facts are not secret, but they map where a deployment is weakest.
func (c *ConsoleAPI) handlePosture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	actor, ok := c.connectionNamespaceActor(r)
	if !ok || !connectionNamespaceAdministrator(actor) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	p, err := c.securityPosture(r)
	if err != nil {
		log.Printf("engine: security posture: %v", err)
		http.Error(w, "security posture unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

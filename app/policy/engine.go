// Package policy evaluates immutable, versioned enterprise mail policies.
// It deliberately depends only on the database and provider-neutral facts so
// scanners and connectors remain independently testable.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"

	"github.com/izm1chael/mailhook/db"
	"gorm.io/datatypes"
)

type DetectionSignal struct {
	Type     string  `json:"type"`
	Source   string  `json:"source"`
	Severity string  `json:"severity"`
	Score    float64 `json:"score"`
	Detail   string  `json:"detail"`
}

type PolicyMatch struct {
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Action   string `json:"action"`
	Verdict  string `json:"verdict,omitempty"`
	Mode     string `json:"mode"`
}

type Finding struct {
	Scanner string
	Verdict string
	Score   float64
	Detail  string
	// SignalTypes carries machine-readable scanner tokens (for example
	// "executive_impersonation" or "encrypted_archive"). Callers should fill it
	// from the scanner's structured Matches payload, normally via
	// ParseSignalTypes. When it is empty the legacy prose in Detail is
	// classified for backwards compatibility.
	SignalTypes []string
}

// ParseSignalTypes extracts the "type" fields from a scanner's structured
// Matches payload (a JSON array of objects). It returns nil when the payload is
// absent or not in that shape, so callers fall back to prose classification.
func ParseSignalTypes(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	var entries []struct {
		Type  string `json:"type"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil
	}
	var types []string
	for _, entry := range entries {
		kind := entry.Type
		if kind == "" {
			kind = entry.Token
		}
		kind = canonicalSignalType(kind)
		if kind == "" || slices.Contains(types, kind) {
			continue
		}
		types = append(types, kind)
	}
	return types
}

type Input struct {
	OrganizationID uint
	ConnectorID    uint
	MailboxID      uint
	Provider       string
	MailboxAddress string
	Sender         string
	SPF            string
	DKIM           string
	DMARC          string
	HasExecutable  bool
	HasQRCode      bool
	Extensions     []string
	BaseAction     string
	BaseVerdict    string
	BaseReason     string
	Findings       []Finding
}

type Evaluation struct {
	Action        string
	Verdict       string
	Reason        string
	RiskScore     float64
	Signals       []DetectionSignal
	Matches       []PolicyMatch
	PolicySetID   uint
	PolicyVersion int
	PolicyMode    string
}

type Document struct {
	SchemaVersion int    `json:"schema_version"`
	DefaultAction string `json:"default_action,omitempty"`
	Rules         []Rule `json:"rules"`
}

type Rule struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Enabled    bool       `json:"enabled"`
	Conditions Conditions `json:"conditions"`
	Action     string     `json:"action"`
	Verdict    string     `json:"verdict,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	Stop       bool       `json:"stop,omitempty"`
	// AllowOverride permits an enforce-mode rule to lower the base action
	// (e.g. release confirmed malware). Without it a rule can only escalate.
	AllowOverride bool `json:"allow_override,omitempty"`
}

type Conditions struct {
	Providers            []string `json:"providers,omitempty"`
	Mailboxes            []string `json:"mailboxes,omitempty"`
	BaseVerdicts         []string `json:"base_verdicts,omitempty"`
	Scanners             []string `json:"scanners,omitempty"`
	SignalTypes          []string `json:"signal_types,omitempty"`
	SenderDomains        []string `json:"sender_domains,omitempty"`
	AttachmentExtensions []string `json:"attachment_extensions,omitempty"`
	MinimumRisk          float64  `json:"minimum_risk,omitempty"`
	AuthenticationFails  int      `json:"authentication_fails,omitempty"`
	HasExecutable        *bool    `json:"has_executable,omitempty"`
	HasQRCode            *bool    `json:"has_qr_code,omitempty"`
}

func DefaultDocument() Document {
	mustTrue := true
	return Document{SchemaVersion: 1, Rules: []Rule{
		{ID: "malicious-engine", Name: "Delete confirmed malware", Enabled: true, Conditions: Conditions{Scanners: []string{"clamav", "yara", "malwarebazaar"}}, Action: "delete", Verdict: "MALWARE", Reason: "confirmed malware scanner match", Stop: true},
		{ID: "executive-impersonation", Name: "Quarantine identity impersonation", Enabled: true, Conditions: Conditions{SignalTypes: []string{"executive_impersonation", "lookalike_domain"}, MinimumRisk: 55}, Action: "quarantine", Verdict: "PHISH", Reason: "identity impersonation policy", Stop: true},
		{ID: "homoglyph-impersonation", Name: "Quarantine Unicode impersonation", Enabled: true, Conditions: Conditions{SignalTypes: []string{"homoglyph_domain", "mixed_script_domain", "punycode_lookalike", "homoglyph_display_name"}, MinimumRisk: 55}, Action: "quarantine", Verdict: "PHISH", Reason: "Unicode identity impersonation policy", Stop: true},
		{ID: "bec-payment-change", Name: "Quarantine BEC payment change", Enabled: true, Conditions: Conditions{SignalTypes: []string{"bec_payment_change"}, MinimumRisk: 30}, Action: "quarantine", Verdict: "SUSPICIOUS", Reason: "business email compromise payment-change indicators", Stop: true},
		{ID: "bec-thread-anomaly", Name: "Review BEC thread anomalies", Enabled: true, Conditions: Conditions{SignalTypes: []string{"bec_thread_reply_to_mismatch", "bec_thread_fabricated_reference", "bec_thread_subject_mismatch"}, MinimumRisk: 20}, Action: "flag", Verdict: "SUSPICIOUS", Reason: "BEC thread relationship anomaly"},
		{ID: "vendor-fraud-high-risk", Name: "Quarantine high-risk supplier fraud", Enabled: true, Conditions: Conditions{SignalTypes: []string{"vendor_bank_change", "vendor_domain_mismatch", "vendor_display_name_spoof"}, MinimumRisk: 70}, Action: "quarantine", Verdict: "PHISH", Reason: "supplier impersonation with payment change", Stop: true},
		{ID: "vendor-bank-change", Name: "Quarantine vendor bank-detail change", Enabled: true, Conditions: Conditions{SignalTypes: []string{"vendor_bank_change"}, MinimumRisk: 30}, Action: "quarantine", Verdict: "SUSPICIOUS", Reason: "supplier bank-detail change", Stop: true},
		{ID: "vendor-first-contact-payment", Name: "Flag first-contact vendor payment", Enabled: true, Conditions: Conditions{SignalTypes: []string{"vendor_first_contact_payment", "vendor_freemail_invoice"}, MinimumRisk: 20}, Action: "flag", Verdict: "SUSPICIOUS", Reason: "first-contact or freemail supplier payment request"},
		{ID: "encrypted-archive", Name: "Review encrypted archives", Enabled: true, Conditions: Conditions{SignalTypes: []string{"encrypted_archive"}}, Action: "quarantine", Verdict: "SUSPICIOUS", Reason: "encrypted archive requires analyst review", Stop: true},
		{ID: "qr-phishing", Name: "Review risky QR messages", Enabled: true, Conditions: Conditions{HasQRCode: &mustTrue, AuthenticationFails: 2}, Action: "quarantine", Verdict: "PHISH", Reason: "QR URL combined with failed authentication", Stop: true},
		{ID: "high-risk", Name: "Quarantine high aggregate risk", Enabled: true, Conditions: Conditions{MinimumRisk: 70}, Action: "quarantine", Verdict: "SUSPICIOUS", Reason: "aggregate risk threshold reached", Stop: true},
	}}
}

func MarshalDocument(doc Document) (datatypes.JSON, error) {
	if err := ValidateDocument(doc); err != nil {
		return nil, err
	}
	b, err := json.Marshal(doc)
	return datatypes.JSON(b), err
}

func ValidateDocument(doc Document) error {
	if doc.SchemaVersion != 1 {
		return fmt.Errorf("unsupported policy schema_version %d", doc.SchemaVersion)
	}
	seen := map[string]bool{}
	for i, rule := range doc.Rules {
		rule.ID = strings.TrimSpace(rule.ID)
		if rule.ID == "" || strings.TrimSpace(rule.Name) == "" {
			return fmt.Errorf("rules[%d] requires id and name", i)
		}
		if seen[rule.ID] {
			return fmt.Errorf("duplicate policy rule id %q", rule.ID)
		}
		seen[rule.ID] = true
		if !validAction(rule.Action) {
			return fmt.Errorf("rules[%d] has invalid action %q", i, rule.Action)
		}
		if rule.Verdict != "" && !validVerdict(rule.Verdict) {
			return fmt.Errorf("rules[%d] has invalid verdict %q", i, rule.Verdict)
		}
		if rule.Conditions.MinimumRisk < 0 || rule.Conditions.MinimumRisk > 100 {
			return fmt.Errorf("rules[%d] minimum_risk must be between 0 and 100", i)
		}
	}
	if doc.DefaultAction != "" && !validAction(doc.DefaultAction) {
		return fmt.Errorf("invalid default_action %q", doc.DefaultAction)
	}
	return nil
}

func EnsureDefault(gdb *db.DB, organizationID uint, actor string) error {
	if organizationID == 0 {
		return errors.New("organization id is required")
	}
	var count int64
	if err := gdb.Model(&db.PolicySet{}).Where("organization_id = ?", organizationID).Count(&count).Error; err != nil {
		return err
	}
	if count != 0 {
		return nil
	}
	rules, err := MarshalDocument(DefaultDocument())
	if err != nil {
		return err
	}
	return gdb.CreatePolicyVersion(&db.PolicySet{OrganizationID: organizationID, Name: "Default Enterprise Policy", Description: "Safe monitor-only baseline installed during upgrade", Priority: 100, Mode: db.PolicyModeMonitor, Enabled: true, Rules: rules, CreatedBy: actor}, &db.PolicyAssignment{OrganizationID: organizationID, Enabled: true})
}

func Evaluate(gdb *db.DB, in Input) (Evaluation, error) {
	e := assess(in)
	e.Action, e.Verdict, e.Reason = in.BaseAction, in.BaseVerdict, in.BaseReason
	if gdb == nil || in.OrganizationID == 0 {
		return e, nil
	}
	set, err := gdb.ResolvePolicy(in.OrganizationID, in.ConnectorID, in.MailboxID)
	if err != nil || set == nil {
		return e, err
	}
	var doc Document
	if err := json.Unmarshal(set.Rules, &doc); err != nil {
		return e, fmt.Errorf("decode policy %d: %w", set.ID, err)
	}
	if err := ValidateDocument(doc); err != nil {
		return e, fmt.Errorf("validate policy %d: %w", set.ID, err)
	}
	e = evaluateDocument(doc, set.Mode, in, e)
	e.PolicySetID, e.PolicyVersion, e.PolicyMode = set.ID, set.Version, set.Mode
	return e, nil
}

// EvaluateDocument is used by the policy simulator before an immutable version
// is saved. It applies the supplied document without reading or mutating policy rows.
func EvaluateDocument(doc Document, mode string, in Input) (Evaluation, error) {
	if err := ValidateDocument(doc); err != nil {
		return Evaluation{}, err
	}
	if mode != db.PolicyModeMonitor && mode != db.PolicyModeEnforce {
		return Evaluation{}, errors.New("mode must be monitor or enforce")
	}
	e := assess(in)
	e.Action, e.Verdict, e.Reason, e.PolicyMode = in.BaseAction, in.BaseVerdict, in.BaseReason, mode
	return evaluateDocument(doc, mode, in, e), nil
}

func evaluateDocument(doc Document, mode string, in Input, e Evaluation) Evaluation {
	for _, rule := range doc.Rules {
		if !rule.Enabled || !matches(rule.Conditions, in, e) {
			continue
		}
		verdict := strings.ToUpper(strings.TrimSpace(rule.Verdict))
		if verdict == "" {
			verdict = e.Verdict
		}
		e.Matches = append(e.Matches, PolicyMatch{RuleID: rule.ID, RuleName: rule.Name, Action: rule.Action, Verdict: verdict, Mode: mode})
		if mode == db.PolicyModeEnforce {
			// Never let policy silently release confirmed malware or undo a
			// fail-closed decision: a rule may only lower the action when it
			// explicitly opts in with allow_override.
			if rule.AllowOverride || actionRank(rule.Action) >= actionRank(e.Action) {
				e.Action = rule.Action
				e.Verdict = verdict
				if strings.TrimSpace(rule.Reason) != "" {
					e.Reason = rule.Reason
				} else {
					e.Reason = "enterprise policy: " + rule.Name
				}
			}
		}
		if rule.Stop {
			break
		}
	}
	if len(e.Matches) == 0 && mode == db.PolicyModeEnforce && doc.DefaultAction != "" {
		if actionRank(doc.DefaultAction) >= actionRank(e.Action) {
			e.Action = doc.DefaultAction
		}
	}
	return e
}

// actionRank orders mailbox actions from least to most severe so policy can be
// held to a floor.
func actionRank(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "pass":
		return 0
	case "flag":
		return 1
	case "quarantine":
		return 2
	case "delete":
		return 3
	default:
		return 0
	}
}

func assess(in Input) Evaluation {
	e := Evaluation{}
	add := func(t, source, severity, detail string, score float64) {
		e.Signals = append(e.Signals, DetectionSignal{Type: t, Source: source, Severity: severity, Score: score, Detail: detail})
		e.RiskScore += score
	}
	fails := 0
	for name, result := range map[string]string{"spf": in.SPF, "dkim": in.DKIM, "dmarc": in.DMARC} {
		result = strings.ToLower(strings.TrimSpace(result))
		if explicitAuthFailure(result) {
			fails++
			add("authentication_failure", name, "medium", name+"="+result, 7)
		}
	}
	if fails == 3 {
		add("authentication_alignment_failure", "authentication", "high", "SPF, DKIM and DMARC did not pass", 14)
	}
	if in.HasExecutable {
		add("dangerous_attachment", "mime", "high", "dangerous executable attachment", 25)
	}
	if in.HasQRCode {
		add("qr_code_url", "mime", "medium", "URL decoded from an image attachment", 10)
	}
	for _, finding := range in.Findings {
		severity, score := "info", 0.0
		switch finding.Verdict {
		case "malicious":
			severity, score = "critical", 60
		case "suspicious":
			severity, score = "high", 22
		case "error":
			severity, score = "medium", 8
		}
		if finding.Score > score && finding.Score <= 100 {
			score = finding.Score
		}
		if score > 0 {
			var kinds []string
			for _, kind := range finding.SignalTypes {
				if kind = canonicalSignalType(kind); kind != "" && !slices.Contains(kinds, kind) {
					kinds = append(kinds, kind)
				}
			}
			if len(kinds) == 0 {
				for _, kind := range legacySignalTypes(finding) {
					if kind = canonicalSignalType(kind); kind != "" && !slices.Contains(kinds, kind) {
						kinds = append(kinds, kind)
					}
				}
			}
			if len(kinds) == 0 {
				kinds = []string{finding.Scanner}
			}
			// One finding contributes its score once even when it carries
			// several tokens; extra tokens are additional zero-score signals.
			for i, kind := range kinds {
				signalScore := score
				if i > 0 {
					signalScore = 0
				}
				add(kind, finding.Scanner, severity, finding.Detail, signalScore)
			}
		}
	}
	if e.RiskScore > 100 {
		e.RiskScore = 100
	}
	return e
}

func matches(c Conditions, in Input, e Evaluation) bool {
	if len(c.Providers) > 0 && !containsFold(c.Providers, in.Provider) {
		return false
	}
	if len(c.Mailboxes) > 0 && !containsFold(c.Mailboxes, in.MailboxAddress) {
		return false
	}
	if len(c.BaseVerdicts) > 0 && !containsFold(c.BaseVerdicts, in.BaseVerdict) {
		return false
	}
	if c.MinimumRisk > 0 && e.RiskScore < c.MinimumRisk {
		return false
	}
	if c.HasExecutable != nil && *c.HasExecutable != in.HasExecutable {
		return false
	}
	if c.HasQRCode != nil && *c.HasQRCode != in.HasQRCode {
		return false
	}
	if c.AuthenticationFails > 0 {
		fails := 0
		for _, v := range []string{in.SPF, in.DKIM, in.DMARC} {
			if explicitAuthFailure(strings.ToLower(strings.TrimSpace(v))) {
				fails++
			}
		}
		if fails < c.AuthenticationFails {
			return false
		}
	}
	if len(c.Scanners) > 0 {
		matched := false
		for _, f := range in.Findings {
			if containsFold(c.Scanners, f.Scanner) && (f.Verdict == "malicious" || f.Verdict == "suspicious") {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(c.SignalTypes) > 0 {
		matched := false
		for _, s := range e.Signals {
			if signalTypeMatches(c.SignalTypes, s.Type) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(c.AttachmentExtensions) > 0 {
		matched := false
		for _, ext := range in.Extensions {
			if containsFold(c.AttachmentExtensions, ext) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(c.SenderDomains) > 0 {
		domain := senderDomain(in.Sender)
		if !containsFold(c.SenderDomains, domain) {
			return false
		}
	}
	return true
}

func senderDomain(raw string) string {
	addr, err := mail.ParseAddress(raw)
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.ToLower(addr.Address), "@")
	if len(parts) != 2 {
		return ""
	}
	return parts[1]
}
func containsFold(values []string, candidate string) bool {
	candidate = strings.TrimSpace(candidate)
	return slices.ContainsFunc(values, func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), candidate) })
}
func validAction(v string) bool {
	return containsFold([]string{"pass", "flag", "quarantine", "delete"}, v)
}
func validVerdict(v string) bool {
	return containsFold([]string{"CLEAN", "SPAM", "PHISH", "MALWARE", "SUSPICIOUS"}, v)
}
func explicitAuthFailure(result string) bool {
	switch result {
	case "fail", "softfail", "temperror", "permerror":
		return true
	default:
		return false
	}
}

func emptyAs(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
func identitySignalType(detail string) string {
	if strings.Contains(strings.ToLower(detail), "lookalike") {
		return "lookalike_domain"
	}
	if strings.Contains(strings.ToLower(detail), "executive") || strings.Contains(strings.ToLower(detail), "vip") {
		return "executive_impersonation"
	}
	return "identity_risk"
}
func archiveSignalType(detail string) string {
	if strings.Contains(strings.ToLower(detail), "encrypted") {
		return "encrypted_archive"
	}
	return "archive_risk"
}

// legacySignalTypes classifies a finding that carries no structured tokens by
// inspecting its free-text detail. It preserves behaviour for scanners that
// have not been updated to populate Finding.SignalTypes.
func legacySignalTypes(f Finding) []string {
	switch f.Scanner {
	case "identityrisk":
		return []string{identitySignalType(f.Detail)}
	case "archiveinspect":
		return []string{archiveSignalType(f.Detail)}
	case "bec":
		return []string{becSignalType(f.Detail)}
	default:
		return nil
	}
}

// becSignalType classifies a BEC finding that carries no structured tokens.
func becSignalType(detail string) string {
	detail = strings.ToLower(detail)
	switch {
	case strings.Contains(detail, "payment") || strings.Contains(detail, "bank"):
		return "bec_payment_change"
	case strings.Contains(detail, "credential") || strings.Contains(detail, "password"):
		return "bec_credential_request"
	case strings.Contains(detail, "thread"):
		return "bec_thread_anomaly"
	default:
		return "bec_social_engineering"
	}
}

// canonicalSignalType normalises scanner tokens to the policy vocabulary.
// Aliases keep alternative scanner spellings matching the built-in rules.
func canonicalSignalType(kind string) string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	kind = strings.ReplaceAll(kind, "-", "_")
	switch kind {
	case "vip_impersonation":
		return "executive_impersonation"
	case "replyto_mismatch":
		return "reply_to_mismatch"
	case "payment_change":
		return "bec_payment_change"
	case "thread_first_contact", "thread_reply_to_mismatch", "thread_subject_mismatch", "thread_fabricated_reference":
		return "bec_" + kind
	default:
		return kind
	}
}

// CanonicalSignalType normalises a scanner token to the policy vocabulary. It
// is the exported form of the canonicalisation the rule matcher applies, so a
// learning feature extractor can emit exactly the token a policy rule matches.
func CanonicalSignalType(kind string) string { return canonicalSignalType(kind) }

func signalTypeMatches(wanted []string, got string) bool {
	got = canonicalSignalType(got)
	for _, want := range wanted {
		if canonicalSignalType(want) == got {
			return true
		}
	}
	return false
}

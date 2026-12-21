package ato

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/connectors/googleworkspace"
	"github.com/izm1chael/mailhook/connectors/microsoft365"
	"github.com/izm1chael/mailhook/db"
)

// Snapshot is one mailbox's provider configuration collected in one poll.
// Adapters fill only the fields of their provider; Warnings records optional
// endpoints that failed (for example a missing security-alert permission).
type Snapshot struct {
	Provider       string
	MailboxAddress string

	MicrosoftRules   []microsoft365.InboxRule
	MicrosoftFolders []microsoft365.MailFolder
	MicrosoftAlerts  []microsoft365.SecurityAlert

	GoogleForwarding     []googleworkspace.ForwardingAddress
	GoogleAutoForwarding *googleworkspace.AutoForwarding
	GoogleFilters        []googleworkspace.Filter
	GoogleSendAs         []googleworkspace.SendAs
	GooglePOP            *googleworkspace.POPIMAPSettings
	GoogleIMAP           *googleworkspace.POPIMAPSettings

	Warnings []string
}

// Signal is one detected ATO indicator ready for deduplicated persistence.
// Fingerprint identifies the provider object content, so re-polling the same
// configuration updates LastSeen while an edited rule creates a new event.
type Signal struct {
	Kind        string
	Fingerprint string
	Score       float64
	Severity    string
	Details     map[string]any
}

const maxRiskScore = 10.0

// Detect turns one provider snapshot into ATO signals. mailboxAddress is the
// managed mailbox address and decides whether a forwarding target is external.
func Detect(snap Snapshot, mailboxAddress string, now time.Time) []Signal {
	domain := addressDomain(mailboxAddress)
	switch snap.Provider {
	case connectors.ProviderMicrosoft365:
		return detectMicrosoft(snap, domain, now)
	case connectors.ProviderGoogle:
		return detectGoogle(snap, domain, now)
	default:
		return nil
	}
}

// SeverityForScore maps the 0-10 explainable risk score to a severity bucket.
func SeverityForScore(score float64) string {
	switch {
	case score >= 8:
		return db.ATOSeverityCritical
	case score >= 5.5:
		return db.ATOSeverityHigh
	case score >= 3:
		return db.ATOSeverityMedium
	default:
		return db.ATOSeverityLow
	}
}

func baseScore(kind string) float64 {
	switch kind {
	case KindInboxRuleForward:
		return 6
	case KindInboxRuleDelete:
		return 4.5
	case KindInboxRuleMove:
		return 3.5
	case KindInboxRuleMarkRead:
		return 2
	case KindRuleHideSecurity:
		return 6
	case KindForwardingAddress:
		return 3
	case KindAutoForward:
		return 5
	case KindFilterForward:
		return 5.5
	case KindFilterTrash:
		return 4.5
	case KindFilterHide:
		return 3
	case KindSendAsAdded:
		return 4
	case KindPOPIMAPEnabled:
		return 2.5
	case KindSigninAnomaly:
		return 6
	default:
		return 2
	}
}

func newSignal(kind string, score float64, reasons []string, details map[string]any, fpParts ...string) Signal {
	if score > maxRiskScore {
		score = maxRiskScore
	}
	if details == nil {
		details = map[string]any{}
	}
	details["score"] = score
	details["reasons"] = reasons
	return Signal{
		Kind:        kind,
		Fingerprint: fingerprint(append([]string{kind}, fpParts...)...),
		Score:       score,
		Severity:    SeverityForScore(score),
		Details:     details,
	}
}

func fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func addRecency(score float64, reasons []string, created, now time.Time) (float64, []string) {
	if created.IsZero() {
		return score, reasons
	}
	age := now.Sub(created)
	switch {
	case age < 0:
		return score, reasons // provider clock is ahead; do not award recency
	case age <= 24*time.Hour:
		return score + 2, append(reasons, "configuration was created within 24h")
	case age <= 7*24*time.Hour:
		return score + 1, append(reasons, "configuration was created within 7 days")
	}
	return score, reasons
}

func detectMicrosoft(snap Snapshot, mailboxDomain string, now time.Time) []Signal {
	var out []Signal
	folderNames := map[string]string{}
	for _, folder := range snap.MicrosoftFolders {
		name := strings.TrimSpace(folder.WellKnownName)
		if name == "" {
			name = strings.ToLower(strings.TrimSpace(folder.DisplayName))
		}
		folderNames[folder.ID] = name
	}
	for _, rule := range snap.MicrosoftRules {
		if !rule.Enabled {
			continue
		}
		ruleDetails := func(extra map[string]any) map[string]any {
			details := map[string]any{
				"provider":   connectors.ProviderMicrosoft365,
				"rule_id":    rule.ID,
				"rule_name":  rule.DisplayName,
				"sequence":   rule.Sequence,
				"created_at": timeValue(rule.CreatedDateTime),
			}
			for key, value := range extra {
				details[key] = value
			}
			return details
		}

		targets := append(recipientAddresses(rule.Actions.ForwardTo), recipientAddresses(rule.Actions.RedirectTo)...)
		if len(targets) > 0 {
			score := baseScore(KindInboxRuleForward)
			reasons := []string{"inbox rule forwards incoming mail"}
			external := externalTargets(targets, mailboxDomain)
			if len(external) > 0 {
				score += 2
				reasons = append(reasons, "forward target is outside the mailbox domain: "+strings.Join(external, ", "))
			}
			if rule.Actions.Delete || rule.Actions.MarkAsRead || rule.Actions.MoveToFolder != "" {
				score += 0.5
				reasons = append(reasons, "rule also hides the original from the recipient")
			}
			score, reasons = addRecency(score, reasons, rule.CreatedDateTime, now)
			out = append(out, newSignal(KindInboxRuleForward, score, reasons, ruleDetails(map[string]any{
				"targets": targets, "external_targets": external,
			}), rule.ID, strings.Join(sortedStrings(targets), ",")))
		}

		if rule.Actions.MoveToFolder != "" {
			destination := folderNames[rule.Actions.MoveToFolder]
			if destination == "" {
				destination = rule.Actions.MoveToFolder
			}
			score := baseScore(KindInboxRuleMove)
			reasons := []string{"inbox rule moves incoming mail to " + destination}
			if hiddenDestination(destination) {
				score += 2.5
				reasons = append(reasons, "destination hides mail from the inbox")
			}
			score, reasons = addRecency(score, reasons, rule.CreatedDateTime, now)
			out = append(out, newSignal(KindInboxRuleMove, score, reasons, ruleDetails(map[string]any{
				"move_to": destination, "folder_id": rule.Actions.MoveToFolder,
			}), rule.ID, rule.Actions.MoveToFolder))
		}

		if rule.Actions.Delete {
			score := baseScore(KindInboxRuleDelete)
			reasons := []string{"inbox rule deletes incoming mail"}
			score, reasons = addRecency(score, reasons, rule.CreatedDateTime, now)
			out = append(out, newSignal(KindInboxRuleDelete, score, reasons, ruleDetails(nil), rule.ID))
		}

		if rule.Actions.MarkAsRead {
			score := baseScore(KindInboxRuleMarkRead)
			reasons := []string{"inbox rule marks incoming mail as read"}
			score, reasons = addRecency(score, reasons, rule.CreatedDateTime, now)
			out = append(out, newSignal(KindInboxRuleMarkRead, score, reasons, ruleDetails(nil), rule.ID))
		}

		if hides, why := ruleHidesSecurity(rule); hides && (rule.Actions.Delete || rule.Actions.MoveToFolder != "" || rule.Actions.MarkAsRead) {
			score := baseScore(KindRuleHideSecurity) + 2
			reasons := []string{why, "rule suppresses security notifications"}
			score, reasons = addRecency(score, reasons, rule.CreatedDateTime, now)
			out = append(out, newSignal(KindRuleHideSecurity, score, reasons, ruleDetails(nil), rule.ID, why))
		}
	}

	for _, alert := range snap.MicrosoftAlerts {
		if !alertAffectsMailbox(alert, snap.MailboxAddress) {
			continue
		}
		score := baseScore(KindSigninAnomaly)
		reasons := []string{"provider security alert: " + firstNonEmpty(alert.Title, alert.Category)}
		switch strings.ToLower(strings.TrimSpace(alert.Severity)) {
		case "high":
			score += 2
			reasons = append(reasons, "alert severity is high")
		case "medium":
			score += 1
			reasons = append(reasons, "alert severity is medium")
		}
		score, reasons = addRecency(score, reasons, alert.CreatedDateTime, now)
		out = append(out, newSignal(KindSigninAnomaly, score, reasons, map[string]any{
			"provider": connectors.ProviderMicrosoft365, "alert_id": alert.ID, "title": alert.Title,
			"category": alert.Category, "severity": alert.Severity, "service_source": alert.ServiceSource,
			"created_at": timeValue(alert.CreatedDateTime),
		}, alert.ID, alert.Category))
	}
	return out
}

func detectGoogle(snap Snapshot, mailboxDomain string, now time.Time) []Signal {
	var out []Signal
	if auto := snap.GoogleAutoForwarding; auto != nil && auto.Enabled {
		score := baseScore(KindAutoForward)
		reasons := []string{"Gmail auto-forwarding is enabled"}
		if externalTarget(auto.EmailAddress, mailboxDomain) {
			score += 2
			reasons = append(reasons, "forwards to external address "+auto.EmailAddress)
		}
		if disposition := strings.TrimSpace(auto.Disposition); disposition != "" && disposition != "leaveInInbox" {
			score += 0.5
			reasons = append(reasons, "original is hidden with disposition "+disposition)
		}
		out = append(out, newSignal(KindAutoForward, score, reasons, map[string]any{
			"provider": connectors.ProviderGoogle, "target": auto.EmailAddress, "disposition": auto.Disposition,
		}, auto.EmailAddress, auto.Disposition))
	}
	for _, forwarding := range snap.GoogleForwarding {
		score := baseScore(KindForwardingAddress)
		reasons := []string{"forwarding address is registered"}
		switch {
		case strings.EqualFold(forwarding.VerificationStatus, "accepted"):
			score += 1
			reasons = append(reasons, "address is verified")
		case forwarding.VerificationStatus != "":
			reasons = append(reasons, "verification status is "+forwarding.VerificationStatus)
		}
		if externalTarget(forwarding.ForwardingEmail, mailboxDomain) {
			score += 1
			reasons = append(reasons, "address is outside the mailbox domain")
		}
		out = append(out, newSignal(KindForwardingAddress, score, reasons, map[string]any{
			"provider": connectors.ProviderGoogle, "address": forwarding.ForwardingEmail,
			"verification_status": forwarding.VerificationStatus,
		}, forwarding.ForwardingEmail, forwarding.VerificationStatus))
	}
	for _, filter := range snap.GoogleFilters {
		criteria := describeFilterCriteria(filter.Criteria)
		details := func(extra map[string]any) map[string]any {
			merged := map[string]any{
				"provider": connectors.ProviderGoogle, "filter_id": filter.ID, "criteria": criteria,
			}
			for key, value := range extra {
				merged[key] = value
			}
			return merged
		}
		if filter.Action.Forward != "" {
			score := baseScore(KindFilterForward)
			reasons := []string{"Gmail filter forwards matching mail"}
			if externalTarget(filter.Action.Forward, mailboxDomain) {
				score += 2
				reasons = append(reasons, "forward target is outside the mailbox domain: "+filter.Action.Forward)
			}
			out = append(out, newSignal(KindFilterForward, score, reasons, details(map[string]any{
				"target": filter.Action.Forward,
			}), filter.ID, filter.Action.Forward))
		}
		if filter.Action.Trash {
			out = append(out, newSignal(KindFilterTrash, baseScore(KindFilterTrash),
				[]string{"Gmail filter sends matching mail to Trash"},
				details(nil), filter.ID, "trash"))
		}
		if hidesFilterMail(filter.Action) {
			score := baseScore(KindFilterHide)
			reasons := []string{"Gmail filter hides matching mail from the inbox"}
			if containsFold(filter.Action.RemoveLabelIDs, "INBOX") {
				score += 1
				reasons = append(reasons, "filter removes the INBOX label")
			}
			if containsFold(filter.Action.RemoveLabelIDs, "UNREAD") {
				score += 0.5
				reasons = append(reasons, "filter marks mail as read")
			}
			out = append(out, newSignal(KindFilterHide, score, reasons, details(map[string]any{
				"add_labels": filter.Action.AddLabelIDs, "remove_labels": filter.Action.RemoveLabelIDs,
			}), filter.ID, strings.Join(sortedStrings(filter.Action.RemoveLabelIDs), ",")))
		}
		if hides, why := filterHidesSecurity(filter); hides {
			out = append(out, newSignal(KindRuleHideSecurity, baseScore(KindRuleHideSecurity)+2,
				[]string{why, "filter suppresses security notifications"}, details(nil), filter.ID, why))
		}
	}
	for _, sendAs := range snap.GoogleSendAs {
		if sendAs.IsPrimary {
			continue
		}
		score := baseScore(KindSendAsAdded)
		reasons := []string{"additional send-as identity " + sendAs.SendAsEmail}
		if sendAs.VerificationStatus != "" {
			reasons = append(reasons, "verification status is "+sendAs.VerificationStatus)
		}
		out = append(out, newSignal(KindSendAsAdded, score, reasons, map[string]any{
			"provider": connectors.ProviderGoogle, "send_as": sendAs.SendAsEmail,
			"display_name": sendAs.DisplayName, "verification_status": sendAs.VerificationStatus,
			"treat_as_alias": sendAs.TreatAsAlias,
		}, sendAs.SendAsEmail, sendAs.VerificationStatus))
	}
	for _, setting := range []struct {
		name  string
		value *googleworkspace.POPIMAPSettings
	}{{"pop", snap.GooglePOP}, {"imap", snap.GoogleIMAP}} {
		if setting.value == nil || !setting.value.Enabled {
			continue
		}
		score := baseScore(KindPOPIMAPEnabled)
		reasons := []string{"Gmail " + setting.name + " access is enabled"}
		if strings.EqualFold(setting.value.AccessWindow, "allMail") || strings.EqualFold(setting.value.AccessWindow, "accessWindowAllMail") {
			score += 1
			reasons = append(reasons, "all mail is exposed through "+setting.name)
		}
		out = append(out, newSignal(KindPOPIMAPEnabled, score, reasons, map[string]any{
			"provider": connectors.ProviderGoogle, "protocol": setting.name,
			"access_window": setting.value.AccessWindow, "disposition": setting.value.Disposition,
		}, setting.name, setting.value.AccessWindow))
	}
	return out
}

// ruleHidesSecurity reports whether a Microsoft inbox rule targets mail that
// looks like a security notification.
func ruleHidesSecurity(rule microsoft365.InboxRule) (bool, string) {
	froms := recipientAddresses(rule.Conditions.FromAddresses)
	subjects := append(append([]string{}, rule.Conditions.SubjectContains...), rule.Conditions.SubjectOrBodyContains...)
	subjects = append(subjects, rule.Conditions.BodyContains...)
	return securityNotificationMatch(froms, subjects, "")
}

// filterHidesSecurity reports whether a Gmail filter targets security
// notifications and hides, trashes or forwards them.
func filterHidesSecurity(filter googleworkspace.Filter) (bool, string) {
	criteria := filter.Criteria
	hides := filter.Action.Trash || filter.Action.Forward != "" ||
		containsFold(filter.Action.RemoveLabelIDs, "INBOX") ||
		containsFold(filter.Action.RemoveLabelIDs, "UNREAD") ||
		containsFold(filter.Action.AddLabelIDs, "SPAM")
	if !hides {
		return false, ""
	}
	return securityNotificationMatch(
		[]string{criteria.From},
		[]string{criteria.Subject, criteria.Query, criteria.NegatedQuery},
		criteria.Query,
	)
}

// securitySenderDomains are brands that send sign-in, malware or admin alerts.
var securitySenderDomains = []string{
	"microsoft.com", "microsoftonline.com", "office.com", "google.com", "googlemail.com",
	"okta.com", "duosecurity.com", "auth0.com", "proofpoint.com", "mimecast.com",
	"knowbe4.com", "ironscales.com", "abnormalsecurity.com", "azure.com",
}

// securitySubjectWords are lower-case fragments found in security notifications.
var securitySubjectWords = []string{
	"security alert", "sign-in", "sign in", "login", "password", "phishing",
	"suspicious", "unusual activity", "new device", "verify", "mfa", "2fa",
	"multi-factor", "account alert", "mailbox", "forwarding",
}

func securityNotificationMatch(froms, subjects []string, query string) (bool, string) {
	for _, from := range froms {
		domain := addressDomain(from)
		for _, known := range securitySenderDomains {
			if domain == known || strings.HasSuffix(domain, "."+known) {
				return true, "targets mail from security sender " + from
			}
		}
	}
	haystack := strings.ToLower(strings.Join(subjects, " ") + " " + query)
	for _, word := range securitySubjectWords {
		if strings.Contains(haystack, word) {
			return true, "targets security-notification subject text " + strconv.Quote(word)
		}
	}
	return false, ""
}

func alertAffectsMailbox(alert microsoft365.SecurityAlert, address string) bool {
	address = strings.ToLower(strings.TrimSpace(address))
	if address == "" {
		return false
	}
	for _, state := range alert.UserStates {
		if strings.EqualFold(strings.TrimSpace(state.EmailAddress), address) {
			return true
		}
	}
	return false
}

func hiddenDestination(name string) bool {
	normalized := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), " ", "")
	switch normalized {
	case "deleteditems", "archive", "rsssubscriptions", "junkemail", "trash":
		return true
	}
	return false
}

func hidesFilterMail(action googleworkspace.FilterAction) bool {
	return containsFold(action.RemoveLabelIDs, "INBOX") ||
		containsFold(action.RemoveLabelIDs, "UNREAD") ||
		containsFold(action.AddLabelIDs, "SPAM") ||
		containsFold(action.AddLabelIDs, "TRASH")
}

func describeFilterCriteria(criteria googleworkspace.FilterCriteria) string {
	parts := make([]string, 0, 4)
	for _, pair := range []struct{ key, value string }{
		{"from", criteria.From}, {"to", criteria.To}, {"subject", criteria.Subject},
		{"query", criteria.Query}, {"not", criteria.NegatedQuery},
	} {
		if strings.TrimSpace(pair.value) != "" {
			parts = append(parts, pair.key+"="+pair.value)
		}
	}
	if criteria.HasAttachment {
		parts = append(parts, "has_attachment")
	}
	return strings.Join(parts, " ")
}

func recipientAddresses(recipients []microsoft365.GraphRecipient) []string {
	out := make([]string, 0, len(recipients))
	for _, recipient := range recipients {
		if address := recipient.Address(); address != "" {
			out = append(out, address)
		}
	}
	return out
}

func addressDomain(address string) string {
	address = strings.ToLower(strings.TrimSpace(address))
	at := strings.LastIndex(address, "@")
	if at < 0 || at == len(address)-1 {
		return ""
	}
	return strings.TrimSuffix(address[at+1:], ".")
}

func externalTarget(address, mailboxDomain string) bool {
	domain := addressDomain(address)
	if domain == "" {
		return false
	}
	return mailboxDomain == "" || !strings.EqualFold(domain, mailboxDomain)
}

func externalTargets(addresses []string, mailboxDomain string) []string {
	out := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if externalTarget(address, mailboxDomain) {
			out = append(out, address)
		}
	}
	return out
}

func sortedStrings(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func containsFold(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), want) {
			return true
		}
	}
	return false
}

func timeValue(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

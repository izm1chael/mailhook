package ato

import (
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/connectors/googleworkspace"
	"github.com/izm1chael/mailhook/connectors/microsoft365"
	"github.com/izm1chael/mailhook/db"
)

func graphRecipient(address string) microsoft365.GraphRecipient {
	var recipient microsoft365.GraphRecipient
	recipient.EmailAddress.Address = address
	return recipient
}

func signalOfKind(signals []Signal, kind string) *Signal {
	for i := range signals {
		if signals[i].Kind == kind {
			return &signals[i]
		}
	}
	return nil
}

func reasonsContain(signal *Signal, fragment string) bool {
	if signal == nil {
		return false
	}
	reasons, _ := signal.Details["reasons"].([]string)
	for _, reason := range reasons {
		if strings.Contains(reason, fragment) {
			return true
		}
	}
	return false
}

func TestSeverityForScore(t *testing.T) {
	for score, want := range map[float64]string{
		0: db.ATOSeverityLow, 2.9: db.ATOSeverityLow,
		3: db.ATOSeverityMedium, 5.4: db.ATOSeverityMedium,
		5.5: db.ATOSeverityHigh, 7.9: db.ATOSeverityHigh,
		8: db.ATOSeverityCritical, 10: db.ATOSeverityCritical,
	} {
		if got := SeverityForScore(score); got != want {
			t.Errorf("SeverityForScore(%v) = %q, want %q", score, got, want)
		}
	}
}

func TestDetectMicrosoftInboxRuleKinds(t *testing.T) {
	now := time.Now().UTC()
	folders := []microsoft365.MailFolder{
		{ID: "deleted", DisplayName: "Deleted Items", WellKnownName: "deleteditems"},
		{ID: "archive", DisplayName: "Archive", WellKnownName: "archive"},
	}
	var forward, hide, deleteRule, disabled microsoft365.InboxRule
	forward.ID, forward.DisplayName, forward.Enabled = "r1", "forward all", true
	forward.CreatedDateTime = now.Add(-2 * time.Hour)
	forward.Actions.ForwardTo = []microsoft365.GraphRecipient{graphRecipient("attacker@evil.test")}

	hide.ID, hide.DisplayName, hide.Enabled = "r2", "cleanup", true
	hide.Conditions.FromAddresses = []microsoft365.GraphRecipient{graphRecipient("security@microsoft.com")}
	hide.Actions.MoveToFolder = "deleted"
	hide.Actions.MarkAsRead = true

	deleteRule.ID, deleteRule.Enabled = "r3", true
	deleteRule.Actions.Delete = true

	disabled.ID, disabled.Enabled = "r4", false
	disabled.Actions.ForwardTo = []microsoft365.GraphRecipient{graphRecipient("attacker@evil.test")}

	signals := Detect(Snapshot{
		Provider:         connectors.ProviderMicrosoft365,
		MailboxAddress:   "alice@example.com",
		MicrosoftRules:   []microsoft365.InboxRule{forward, hide, deleteRule, disabled},
		MicrosoftFolders: folders,
	}, "alice@example.com", now)

	expectKind(t, signals, KindInboxRuleForward)
	expectKind(t, signals, KindInboxRuleMove)
	expectKind(t, signals, KindInboxRuleMarkRead)
	expectKind(t, signals, KindInboxRuleDelete)
	expectKind(t, signals, KindRuleHideSecurity)
	if got := len(signals); got != 5 {
		t.Fatalf("got %d signals, want 5: %+v", got, signals)
	}
	fwd := signalOfKind(signals, KindInboxRuleForward)
	if !reasonsContain(fwd, "outside the mailbox domain") {
		t.Fatalf("external forward reason missing: %+v", fwd.Details)
	}
	if !reasonsContain(fwd, "within 24h") {
		t.Fatalf("recency reason missing: %+v", fwd.Details)
	}
	move := signalOfKind(signals, KindInboxRuleMove)
	if !reasonsContain(move, "hides mail") {
		t.Fatalf("hidden destination reason missing: %+v", move.Details)
	}
}

func TestDetectMicrosoftInternalForwardIsLowerRisk(t *testing.T) {
	now := time.Now().UTC()
	var rule microsoft365.InboxRule
	rule.ID, rule.Enabled = "r1", true
	rule.Actions.ForwardTo = []microsoft365.GraphRecipient{graphRecipient("colleague@example.com")}
	signals := Detect(Snapshot{
		Provider: connectors.ProviderMicrosoft365, MailboxAddress: "alice@example.com",
		MicrosoftRules: []microsoft365.InboxRule{rule},
	}, "alice@example.com", now)
	fwd := signalOfKind(signals, KindInboxRuleForward)
	if fwd == nil {
		t.Fatal("forward signal missing")
	}
	if reasonsContain(fwd, "outside the mailbox domain") {
		t.Fatalf("internal target wrongly flagged external: %+v", fwd.Details)
	}
	if fwd.Severity == db.ATOSeverityCritical {
		t.Fatalf("internal forward severity = %q, want below critical", fwd.Severity)
	}
}

func TestDetectMicrosoftSecurityAlert(t *testing.T) {
	now := time.Now().UTC()
	var alert microsoft365.SecurityAlert
	alert.ID, alert.Title, alert.Severity, alert.Category = "a1", "Suspicious sign-in", "high", "credentialAccess"
	alert.CreatedDateTime = now.Add(-time.Hour)
	alert.UserStates = append(alert.UserStates, struct {
		EmailAddress string `json:"emailAddress"`
	}{EmailAddress: "alice@example.com"})
	signals := Detect(Snapshot{
		Provider: connectors.ProviderMicrosoft365, MailboxAddress: "alice@example.com",
		MicrosoftAlerts: []microsoft365.SecurityAlert{alert},
	}, "alice@example.com", now)
	found := signalOfKind(signals, KindSigninAnomaly)
	if found == nil || found.Severity != db.ATOSeverityCritical {
		t.Fatalf("alert signal = %+v, want critical signin anomaly", found)
	}
}

func TestDetectGoogleSettings(t *testing.T) {
	now := time.Now().UTC()
	pop := googleworkspace.POPIMAPSettings{Enabled: true, AccessWindow: "allMail"}
	imap := googleworkspace.POPIMAPSettings{Enabled: false}
	autofwd := googleworkspace.AutoForwarding{Enabled: true, EmailAddress: "attacker@evil.test", Disposition: "archive"}
	signals := Detect(Snapshot{
		Provider:             connectors.ProviderGoogle,
		MailboxAddress:       "alice@example.com",
		GoogleForwarding:     []googleworkspace.ForwardingAddress{{ForwardingEmail: "attacker@evil.test", VerificationStatus: "accepted"}},
		GoogleAutoForwarding: &autofwd,
		GoogleFilters: []googleworkspace.Filter{
			{ID: "f1", Criteria: googleworkspace.FilterCriteria{From: "security@microsoft.com"},
				Action: googleworkspace.FilterAction{Trash: true, RemoveLabelIDs: []string{"INBOX"}}},
			{ID: "f2", Action: googleworkspace.FilterAction{Forward: "exfil@evil.test"}},
		},
		GoogleSendAs: []googleworkspace.SendAs{
			{SendAsEmail: "alice@example.com", IsPrimary: true},
			{SendAsEmail: "extra@evil.test", VerificationStatus: "pending"},
		},
		GooglePOP: &pop, GoogleIMAP: &imap,
	}, "alice@example.com", now)

	for _, kind := range []string{
		KindForwardingAddress, KindAutoForward, KindFilterTrash, KindFilterHide,
		KindFilterForward, KindRuleHideSecurity, KindSendAsAdded, KindPOPIMAPEnabled,
	} {
		expectKind(t, signals, kind)
	}
	auto := signalOfKind(signals, KindAutoForward)
	if !reasonsContain(auto, "external address") {
		t.Fatalf("external auto-forward reason missing: %+v", auto.Details)
	}
	if got := countKind(signals, KindPOPIMAPEnabled); got != 1 {
		t.Fatalf("pop/imap signals = %d, want 1 (disabled IMAP must not signal)", got)
	}
	if got := countKind(signals, KindSendAsAdded); got != 1 {
		t.Fatalf("send-as signals = %d, want 1 (primary must be skipped)", got)
	}
}

func TestDetectFingerprintIsContentStable(t *testing.T) {
	now := time.Now().UTC()
	var rule microsoft365.InboxRule
	rule.ID, rule.Enabled = "r1", true
	rule.Actions.ForwardTo = []microsoft365.GraphRecipient{graphRecipient("attacker@evil.test")}
	first := Detect(Snapshot{Provider: connectors.ProviderMicrosoft365, MicrosoftRules: []microsoft365.InboxRule{rule}}, "alice@example.com", now)
	second := Detect(Snapshot{Provider: connectors.ProviderMicrosoft365, MicrosoftRules: []microsoft365.InboxRule{rule}}, "alice@example.com", now.Add(time.Hour))
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("first=%d second=%d signals", len(first), len(second))
	}
	if first[0].Fingerprint != second[0].Fingerprint {
		t.Fatal("same rule content produced different fingerprints")
	}
	rule.Actions.ForwardTo = append(rule.Actions.ForwardTo, graphRecipient("second@evil.test"))
	changed := Detect(Snapshot{Provider: connectors.ProviderMicrosoft365, MicrosoftRules: []microsoft365.InboxRule{rule}}, "alice@example.com", now)
	if changed[0].Fingerprint == first[0].Fingerprint {
		t.Fatal("edited rule content kept the old fingerprint")
	}
}

func expectKind(t *testing.T, signals []Signal, kind string) {
	t.Helper()
	if signalOfKind(signals, kind) == nil {
		t.Fatalf("missing %q signal in %+v", kind, signals)
	}
}

func countKind(signals []Signal, kind string) int {
	count := 0
	for _, signal := range signals {
		if signal.Kind == kind {
			count++
		}
	}
	return count
}

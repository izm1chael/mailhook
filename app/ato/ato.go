// Package ato detects account-takeover (ATO) indicators in mailbox
// configuration and correlates them with phishing/BEC scan verdicts.
//
// The package is deliberately independent of the scanning pipeline: connectors
// expose small configuration primitives, this package turns them into
// deduplicated ATOEvent rows, and CorrelateScan can be called by the pipeline
// after a verdict is persisted without creating an import cycle.
package ato

import "time"

// ATO signal kinds. They are stored in db.ATOEvent.Kind and are stable API.
const (
	// Microsoft 365 inbox-rule signals.
	KindInboxRuleForward  = "inbox_rule_forward"
	KindInboxRuleMove     = "inbox_rule_move"
	KindInboxRuleDelete   = "inbox_rule_delete"
	KindInboxRuleMarkRead = "inbox_rule_mark_read"

	// Shared high-signal kinds.
	KindRuleHideSecurity = "rule_hide_security"

	// Gmail settings signals.
	KindForwardingAddress = "forwarding_address"
	KindAutoForward       = "auto_forward"
	KindFilterForward     = "filter_forward"
	KindFilterTrash       = "filter_trash"
	KindFilterHide        = "filter_hide"
	KindSendAsAdded       = "sendas_added"
	KindPOPIMAPEnabled    = "pop_imap_enabled"

	// Provider security-alert signal (Microsoft alerts_v2 today).
	KindSigninAnomaly = "signin_anomaly"
)

// Kinds is the ordered list shown in UI filters.
var Kinds = []string{
	KindInboxRuleForward, KindInboxRuleMove, KindInboxRuleDelete, KindInboxRuleMarkRead,
	KindRuleHideSecurity, KindForwardingAddress, KindAutoForward, KindFilterForward,
	KindFilterTrash, KindFilterHide, KindSendAsAdded, KindPOPIMAPEnabled, KindSigninAnomaly,
}

// Severities is the ordered list shown in UI filters.
var Severities = []string{
	"critical", "high", "medium", "low",
}

// Defaults for the polling loop. The values come from config.Config
// (MAILHOOK_ATO_*); these constants are the shared baseline.
const (
	DefaultInterval          = 15 * time.Minute
	MinInterval              = time.Minute
	DefaultCorrelationWindow = 24 * time.Hour
	MaxCorrelationWindow     = 30 * 24 * time.Hour
)

// NormalizeWindow clamps a correlation window to [1m, 30d].
func NormalizeWindow(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultCorrelationWindow
	}
	if d < time.Minute {
		return time.Minute
	}
	if d > MaxCorrelationWindow {
		return MaxCorrelationWindow
	}
	return d
}

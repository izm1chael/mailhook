package siem

import (
	"encoding/json"
	"time"

	"github.com/izm1chael/mailhook/db"
)

// EventsFromScan converts a persisted scan into the verdict event and, when
// the lifecycle status records a provider action, the matching action event.
// It copies metadata only: the raw message and attachments stay in storage.
func EventsFromScan(scan *db.Scan) []Event {
	if scan == nil {
		return nil
	}
	details := map[string]any{
		"status": scan.Status,
		"source": scan.Source,
	}
	if scan.Confidence != 0 {
		details["confidence"] = scan.Confidence
	}
	if scan.RiskScore != 0 {
		details["risk_score"] = scan.RiskScore
	}
	if scan.PolicyDecision != "" {
		details["policy_decision"] = scan.PolicyDecision
	}
	if scan.SPFResult != "" {
		details["spf"] = scan.SPFResult
	}
	if scan.DKIMResult != "" {
		details["dkim"] = scan.DKIMResult
	}
	if scan.DMARCResult != "" {
		details["dmarc"] = scan.DMARCResult
	}
	if scan.ClamAVStatus != "" {
		details["clamav"] = scan.ClamAVStatus
	}

	events := []Event{{
		Kind:           KindVerdict,
		Time:           scan.CreatedAt,
		Verdict:        scan.Verdict,
		OrganizationID: scan.OrganizationID,
		ScanID:         scan.ID,
		Account:        scan.AccountName,
		From:           scan.From,
		To:             scan.To,
		Subject:        scan.Subject,
		MessageID:      scan.MessageID,
		Reason:         scan.VerdictReason,
		Details:        details,
	}}
	if action := ActionForStatus(scan.Status); action != "" {
		events = append(events, ActionEvent(scan, action, scan.ActionedBy))
	}
	return events
}

// ActionForStatus maps a scan lifecycle status to the action vocabulary. It
// returns "" for statuses that do not describe an action (INBOX).
func ActionForStatus(status string) string {
	switch status {
	case db.StatusQuarantined:
		return db.ActionQuarantine
	case db.StatusReleased:
		return db.ActionRelease
	case db.StatusDeleted:
		return db.ActionDelete
	case db.StatusLearnedHam:
		return db.ActionLearnHam
	case db.StatusLearnedSpam:
		return db.ActionLearnSpam
	default:
		return ""
	}
}

// ActionEvent builds a quarantine/release/delete/learn event for a scan.
func ActionEvent(scan *db.Scan, action, actor string) Event {
	ev := Event{
		Kind:   KindAction,
		Action: action,
		Actor:  actor,
	}
	if scan != nil {
		ev.Time = time.Now()
		if scan.ActionedAt != nil {
			ev.Time = *scan.ActionedAt
		}
		ev.OrganizationID = scan.OrganizationID
		ev.ScanID = scan.ID
		ev.Verdict = scan.Verdict
		ev.Account = scan.AccountName
		ev.Subject = scan.Subject
		ev.From = scan.From
		ev.MessageID = scan.MessageID
	}
	return ev
}

// AuditEvent converts an audit-log row. The note is kept as the reason; it is
// expected to be already redacted by the writer.
func AuditEvent(row *db.AuditLog) Event {
	if row == nil {
		return Event{Kind: KindAudit}
	}
	return Event{
		Kind:           KindAudit,
		Time:           row.CreatedAt,
		Action:         row.Action,
		Actor:          row.Actor,
		OrganizationID: row.OrganizationID,
		ScanID:         row.ScanID,
		Reason:         row.Note,
	}
}

// ATOEventFrom converts an account-takeover indicator. Details carries the
// kind, status, provider and risk score; the mailbox address is metadata.
func ATOEventFrom(row *db.ATOEvent, reason string) Event {
	if row == nil {
		return Event{Kind: KindATO}
	}
	details := map[string]any{
		"kind":       row.Kind,
		"status":     row.Status,
		"provider":   row.Provider,
		"risk_score": row.RiskScore,
	}
	if row.CorrelatedScanID != 0 {
		details["correlated_scan_id"] = row.CorrelatedScanID
	}
	if len(row.Details) > 0 {
		var extra map[string]any
		if err := json.Unmarshal(row.Details, &extra); err == nil {
			for key, value := range extra {
				if _, exists := details[key]; !exists {
					details[key] = value
				}
			}
		}
	}
	return Event{
		Kind:           KindATO,
		Time:           row.LastSeen,
		Severity:       row.Severity,
		OrganizationID: row.OrganizationID,
		ScanID:         row.CorrelatedScanID,
		Account:        row.MailboxAddress,
		SourceIP:       "",
		Reason:         reason,
		Details:        details,
	}
}

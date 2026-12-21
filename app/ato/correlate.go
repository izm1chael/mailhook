package ato

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
)

// AlertFunc delivers an escalated ATO event through the deployment's
// notification and dashboard channels. The ATO_SUSPECTED audit row is written
// by correlation itself before AlertFunc runs, so a failing notifier can never
// lose the audit trail.
type AlertFunc func(ctx context.Context, event *db.ATOEvent, scan *db.Scan, reason string)

const (
	correlationEventLimit = 100
	correlatedRiskScore   = 9.5
)

// CorrelateMailbox escalates every active ATO event of one mailbox that falls
// within window of a PHISH/SUSPICIOUS scan for the same mailbox. It is called
// by the ATO poller after new signals are persisted.
func CorrelateMailbox(ctx context.Context, gdb *db.DB, mailboxID uint, window time.Duration, alert AlertFunc) (int, error) {
	if mailboxID == 0 {
		return 0, nil
	}
	window = NormalizeWindow(window)
	var events []db.ATOEvent
	if err := gdb.Where("mailbox_id = ? AND status IN ? AND last_seen >= ?",
		mailboxID, []string{db.ATOStatusOpen, db.ATOStatusAcknowledged},
		time.Now().UTC().Add(-window)).
		Order("last_seen DESC").Limit(correlationEventLimit).Find(&events).Error; err != nil {
		return 0, err
	}
	escalated := 0
	for i := range events {
		if events[i].CorrelatedScanID != 0 {
			continue
		}
		var scan db.Scan
		err := gdb.Where("mailbox_id = ? AND verdict IN ? AND created_at BETWEEN ? AND ?",
			mailboxID, []string{db.VerdictPhish, db.VerdictSuspicious},
			events[i].FirstSeen.Add(-window), events[i].LastSeen.Add(window)).
			Order("created_at DESC").First(&scan).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return escalated, err
		}
		applied, err := escalate(ctx, gdb, &events[i], &scan, window, alert)
		if err != nil {
			return escalated, err
		}
		if applied {
			escalated++
		}
	}
	return escalated, nil
}

// CorrelateScan is the pipeline hook: after a PHISH or SUSPICIOUS scan is
// persisted, it escalates active ATO events for the same mailbox that fall
// within window of the scan. The pipeline is intentionally not modified by this
// package; wiring is one call after the verdict commit:
//
//	ato.CorrelateScan(ctx, gdb, &scan, cfg.ATOCorrelationWindow, atoAlert)
func CorrelateScan(ctx context.Context, gdb *db.DB, scan *db.Scan, window time.Duration, alert AlertFunc) (int, error) {
	if scan == nil || scan.MailboxID == 0 {
		return 0, nil
	}
	if scan.Verdict != db.VerdictPhish && scan.Verdict != db.VerdictSuspicious {
		return 0, nil
	}
	window = NormalizeWindow(window)
	scanTime := scan.CreatedAt
	if scanTime.IsZero() {
		scanTime = time.Now().UTC()
	}
	var events []db.ATOEvent
	if err := gdb.Where("mailbox_id = ? AND status IN ? AND first_seen <= ? AND last_seen >= ?",
		scan.MailboxID, []string{db.ATOStatusOpen, db.ATOStatusAcknowledged},
		scanTime.Add(window), scanTime.Add(-window)).
		Order("last_seen DESC").Limit(correlationEventLimit).Find(&events).Error; err != nil {
		return 0, err
	}
	escalated := 0
	for i := range events {
		if events[i].CorrelatedScanID != 0 {
			continue
		}
		applied, err := escalate(ctx, gdb, &events[i], scan, window, alert)
		if err != nil {
			return escalated, err
		}
		if applied {
			escalated++
		}
	}
	return escalated, nil
}

// escalate raises one event to critical exactly once. The compare-and-set on
// correlated_scan_id makes concurrent poller/pipeline escalations idempotent.
func escalate(ctx context.Context, gdb *db.DB, event *db.ATOEvent, scan *db.Scan, window time.Duration, alert AlertFunc) (bool, error) {
	applied := false
	now := time.Now().UTC()
	reason := fmt.Sprintf("ATO indicator %s for %s observed within %s of %s scan #%d",
		event.Kind, event.MailboxAddress, window, scan.Verdict, scan.ID)
	err := gdb.Write(func(tx *gorm.DB) error {
		result := tx.Model(&db.ATOEvent{}).
			Where("id = ? AND correlated_scan_id = 0", event.ID).
			Updates(map[string]any{
				"severity":           db.ATOSeverityCritical,
				"risk_score":         gorm.Expr("CASE WHEN risk_score > ? THEN risk_score ELSE ? END", correlatedRiskScore, correlatedRiskScore),
				"correlated_scan_id": scan.ID,
				"updated_at":         now,
			})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return nil
		}
		applied = true
		var row db.ATOEvent
		if err := tx.First(&row, event.ID).Error; err != nil {
			return err
		}
		details := map[string]any{}
		if len(row.Details) > 0 {
			_ = json.Unmarshal(row.Details, &details)
		}
		details["correlation"] = map[string]any{
			"scan_id": scan.ID, "verdict": scan.Verdict, "subject": scan.Subject,
			"from": scan.From, "scan_created_at": scan.CreatedAt,
			"window_hours": window.Hours(), "reason": reason,
		}
		if reasons, ok := details["reasons"].([]any); ok {
			details["reasons"] = append(reasons, reason)
		} else {
			details["reasons"] = []string{reason}
		}
		if err := tx.Model(&row).Update("details", db.JSONDetails(details)).Error; err != nil {
			return err
		}
		return tx.Create(&db.EnterpriseAuditLog{
			OrganizationID: row.OrganizationID,
			Actor:          "system:ato",
			Action:         db.ActionATOSuspected,
			ResourceType:   "ato_event",
			ResourceID:     strconv.FormatUint(uint64(row.ID), 10),
			Details: db.AuditDetails(map[string]any{
				"kind": row.Kind, "mailbox": row.MailboxAddress, "scan_id": scan.ID, "verdict": scan.Verdict,
			}),
			CreatedAt: now,
		}).Error
	})
	if err != nil {
		return false, err
	}
	if applied {
		event.Severity = db.ATOSeverityCritical
		if event.RiskScore < correlatedRiskScore {
			event.RiskScore = correlatedRiskScore
		}
		event.CorrelatedScanID = scan.ID
		if alert != nil {
			alert(ctx, event, scan, reason)
		}
		// Group the escalated indicator into a case after the CAS transaction
		// committed. Best-effort: the escalation and its audit row are already
		// durable, so a case failure only logs.
		if _, err := db.EnsureCaseForLink(gdb, db.CaseSeed{
			OrganizationID: event.OrganizationID,
			Title:          fmt.Sprintf("ATO: %s on %s", event.Kind, event.MailboxAddress),
			Severity:       db.CaseSeverityCritical,
			LinkType:       db.CaseLinkATOEvent,
			LinkID:         event.ID,
			Actor:          "system:ato",
			Details: map[string]any{
				"ato_event_id": event.ID,
				"kind":         event.Kind,
				"mailbox":      event.MailboxAddress,
				"scan_id":      scan.ID,
			},
		}); err != nil {
			slog.Default().Warn("ato case auto-open failed", "ato_event_id", event.ID, "err", err)
		}
	}
	return applied, nil
}

package siem

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"gorm.io/datatypes"

	"github.com/izm1chael/mailhook/db"
)

func TestEventsFromScanCarriesMetadataNotBodies(t *testing.T) {
	now := time.Now()
	scan := &db.Scan{
		ID: 3, OrganizationID: 1, AccountName: "alice@example.com",
		Subject: "invoice", From: "billing@evil.test", To: "alice@example.com",
		MessageID: "<m1@evil.test>", Verdict: db.VerdictPhish, VerdictReason: "feed hit",
		Status: db.StatusQuarantined, ActionedBy: "auto", ActionedAt: &now,
		Confidence: 0.9, RiskScore: 42, SPFResult: "fail", ClamAVStatus: "CLEAN",
		EMLPath: "emls/secret.eml",
	}
	events := EventsFromScan(scan)
	if len(events) != 2 {
		t.Fatalf("events = %d, want verdict + action", len(events))
	}
	verdict := events[0]
	if verdict.Kind != KindVerdict || verdict.Verdict != db.VerdictPhish || verdict.ScanID != 3 {
		t.Errorf("verdict event = %+v", verdict)
	}
	if verdict.Details["status"] != db.StatusQuarantined || verdict.Details["spf"] != "fail" {
		t.Errorf("details = %v", verdict.Details)
	}
	action := events[1]
	if action.Kind != KindAction || action.Action != db.ActionQuarantine || action.Actor != "auto" {
		t.Errorf("action event = %+v", action)
	}

	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"secret.eml", "EMLPath", "raw", "body"} {
		if strings.Contains(string(raw), forbidden) {
			t.Errorf("SIEM event leaked %q: %s", forbidden, raw)
		}
	}
}

func TestEventsFromScanInboxHasNoAction(t *testing.T) {
	events := EventsFromScan(&db.Scan{ID: 1, Verdict: db.VerdictClean, Status: db.StatusInbox})
	if len(events) != 1 || events[0].Kind != KindVerdict {
		t.Errorf("events = %+v, want only the verdict", events)
	}
	if got := EventsFromScan(nil); got != nil {
		t.Errorf("nil scan = %+v", got)
	}
}

func TestAuditEvent(t *testing.T) {
	row := &db.AuditLog{
		OrganizationID: 2, ScanID: 9, Action: "RELEASE", Actor: "user:alice",
		Note: "scan 9", CreatedAt: time.Now(),
	}
	ev := AuditEvent(row)
	if ev.Kind != KindAudit || ev.Action != "RELEASE" || ev.Actor != "user:alice" || ev.ScanID != 9 || ev.OrganizationID != 2 {
		t.Errorf("audit event = %+v", ev)
	}
}

func TestATOEventFrom(t *testing.T) {
	row := &db.ATOEvent{
		ID: 1, OrganizationID: 2, MailboxAddress: "alice@example.com", Provider: "m365",
		Kind: "inbox_rule_forward", Severity: db.ATOSeverityCritical, RiskScore: 80,
		Status: db.ATOStatusOpen, LastSeen: time.Now(), CorrelatedScanID: 7,
		Details: datatypes.JSON(`{"rule":"forward","secret":"hidden"}`),
	}
	ev := ATOEventFrom(row, "auto-forward rule")
	if ev.Kind != KindATO || ev.Severity != SeverityCritical || ev.Account != "alice@example.com" {
		t.Errorf("ato event = %+v", ev)
	}
	if ev.Details["kind"] != "inbox_rule_forward" || ev.Details["rule"] != "forward" || ev.Details["correlated_scan_id"] != uint(7) {
		t.Errorf("details = %v", ev.Details)
	}
	if ev.Reason != "auto-forward rule" {
		t.Errorf("reason = %q", ev.Reason)
	}
}

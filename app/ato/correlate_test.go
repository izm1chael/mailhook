package ato

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
)

func seedATOEvent(t *testing.T, gdb *db.DB, orgID, mailboxID uint, address string, firstSeen, lastSeen time.Time) db.ATOEvent {
	t.Helper()
	event := db.ATOEvent{
		OrganizationID: orgID, ConnectorID: 1, MailboxID: mailboxID,
		MailboxAddress: address, Provider: connectors.ProviderMicrosoft365,
		Kind: KindInboxRuleForward, Severity: db.ATOSeverityHigh, RiskScore: 7,
		Fingerprint: "fp-" + address, Details: db.JSONDetails(map[string]any{"reasons": []string{"inbox rule forwards mail"}}),
		FirstSeen: firstSeen, LastSeen: lastSeen, Status: db.ATOStatusOpen,
	}
	if err := gdb.Create(&event).Error; err != nil {
		t.Fatalf("create ATO event: %v", err)
	}
	return event
}

func seedScan(t *testing.T, gdb *db.DB, orgID, mailboxID uint, verdict string, createdAt time.Time) db.Scan {
	t.Helper()
	scan := db.Scan{
		OrganizationID: orgID, MailboxID: mailboxID, AccountName: "m365:1",
		AccountUID: "m365:1:1:msg-" + verdict, Verdict: verdict,
		Subject: "payroll update", From: "attacker@evil.test", CreatedAt: createdAt,
		Status: db.StatusInbox,
	}
	if err := gdb.Create(&scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func TestCorrelateMailboxEscalatesOnce(t *testing.T) {
	gdb := newATOTestDB(t)
	org := atoTestOrg(t, gdb)
	_, mailbox := seedConnectorMailbox(t, gdb, org.ID, connectors.ProviderMicrosoft365, "alice@example.com")
	now := time.Now().UTC()
	event := seedATOEvent(t, gdb, org.ID, mailbox.ID, mailbox.Address, now.Add(-2*time.Hour), now)
	scan := seedScan(t, gdb, org.ID, mailbox.ID, db.VerdictPhish, now.Add(-time.Hour))

	alerts := 0
	alert := func(context.Context, *db.ATOEvent, *db.Scan, string) { alerts++ }
	escalated, err := CorrelateMailbox(context.Background(), gdb, mailbox.ID, 24*time.Hour, alert)
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}
	if escalated != 1 || alerts != 1 {
		t.Fatalf("escalated = %d alerts = %d, want 1/1", escalated, alerts)
	}
	var reloaded db.ATOEvent
	if err := gdb.First(&reloaded, event.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Severity != db.ATOSeverityCritical {
		t.Fatalf("severity = %q, want critical", reloaded.Severity)
	}
	if reloaded.CorrelatedScanID != scan.ID {
		t.Fatalf("correlated scan = %d, want %d", reloaded.CorrelatedScanID, scan.ID)
	}
	var details map[string]any
	if err := json.Unmarshal(reloaded.Details, &details); err != nil {
		t.Fatal(err)
	}
	if details["correlation"] == nil {
		t.Fatalf("details do not explain the correlation: %s", reloaded.Details)
	}
	var audits []db.EnterpriseAuditLog
	if err := gdb.Where("action = ?", db.ActionATOSuspected).Find(&audits).Error; err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 {
		t.Fatalf("ATO_SUSPECTED audit rows = %d, want 1", len(audits))
	}

	// A second poll must not re-alert or rewrite the event.
	escalated, err = CorrelateMailbox(context.Background(), gdb, mailbox.ID, 24*time.Hour, alert)
	if err != nil {
		t.Fatalf("second correlate: %v", err)
	}
	if escalated != 0 || alerts != 1 {
		t.Fatalf("second run escalated = %d alerts = %d, want 0/1", escalated, alerts)
	}
}

func TestCorrelateScanPipelineHook(t *testing.T) {
	gdb := newATOTestDB(t)
	org := atoTestOrg(t, gdb)
	_, mailbox := seedConnectorMailbox(t, gdb, org.ID, connectors.ProviderMicrosoft365, "alice@example.com")
	now := time.Now().UTC()
	event := seedATOEvent(t, gdb, org.ID, mailbox.ID, mailbox.Address, now.Add(-3*time.Hour), now.Add(-time.Hour))
	scan := seedScan(t, gdb, org.ID, mailbox.ID, db.VerdictSuspicious, now)

	alerts := 0
	alert := func(context.Context, *db.ATOEvent, *db.Scan, string) { alerts++ }
	escalated, err := CorrelateScan(context.Background(), gdb, &scan, 24*time.Hour, alert)
	if err != nil {
		t.Fatalf("correlate scan: %v", err)
	}
	if escalated != 1 || alerts != 1 {
		t.Fatalf("escalated = %d alerts = %d, want 1/1", escalated, alerts)
	}
	var reloaded db.ATOEvent
	if err := gdb.First(&reloaded, event.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.CorrelatedScanID != scan.ID || reloaded.Severity != db.ATOSeverityCritical {
		t.Fatalf("event = %+v, want critical correlated to scan %d", reloaded, scan.ID)
	}

	// A clean verdict is not a correlation trigger.
	clean := seedScan(t, gdb, org.ID, mailbox.ID, db.VerdictClean, now)
	if escalated, err := CorrelateScan(context.Background(), gdb, &clean, 24*time.Hour, alert); err != nil || escalated != 0 {
		t.Fatalf("clean scan escalated = %d err = %v, want 0", escalated, err)
	}
}

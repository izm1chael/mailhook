package pipeline

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/feeds"
	"gorm.io/datatypes"
)

var pipelineIntegrationTestUID atomic.Uint32

func seedATOEvent(t *testing.T, gdb *db.DB, mailboxID uint, firstSeen, lastSeen time.Time) db.ATOEvent {
	t.Helper()
	event := db.ATOEvent{
		OrganizationID: 1,
		MailboxID:      mailboxID,
		MailboxAddress: "alice@example.com",
		Provider:       "microsoft365",
		Kind:           "inbox_rule_forward",
		Severity:       db.ATOSeverityHigh,
		RiskScore:      7,
		Fingerprint:    "fp-ato-test",
		FirstSeen:      firstSeen,
		LastSeen:       lastSeen,
		Status:         db.ATOStatusOpen,
	}
	if err := gdb.Create(&event).Error; err != nil {
		t.Fatalf("create ATO event: %v", err)
	}
	return event
}

func seedPipelineScan(t *testing.T, gdb *db.DB, mailboxID uint, verdict string, createdAt time.Time) *db.Scan {
	t.Helper()
	uid := pipelineIntegrationTestUID.Add(1)
	scan := &db.Scan{
		OrganizationID: 1,
		MailboxID:      mailboxID,
		AccountName:    "acct",
		AccountUID:     fmt.Sprintf("acct:INBOX:%d", uid),
		IMAPUID:        uid,
		Provider:       "imap",
		Verdict:        verdict,
		Status:         db.StatusInbox,
		CreatedAt:      createdAt,
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func TestPipelineCorrelateATOEscalatesPhishScan(t *testing.T) {
	gdb := newCampaignTestDB(t)
	now := time.Now().UTC()
	event := seedATOEvent(t, gdb, 7, now.Add(-3*time.Hour), now.Add(-time.Hour))
	scan := seedPipelineScan(t, gdb, 7, db.VerdictPhish, now)

	alerts := 0
	p := &Pipeline{
		gdb: gdb,
		cfg: &config.Config{ATOEnabled: true, ATOCorrelationWindow: 24 * time.Hour},
		log: campaignTestLog(),
	}
	p.SetATOAlert(func(context.Context, *db.ATOEvent, *db.Scan, string) { alerts++ })

	p.correlateATO(context.Background(), scan, p.log)

	if alerts != 1 {
		t.Fatalf("alerts = %d, want 1", alerts)
	}
	var reloaded db.ATOEvent
	if err := gdb.First(&reloaded, event.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.CorrelatedScanID != scan.ID || reloaded.Severity != db.ATOSeverityCritical {
		t.Fatalf("event = %+v, want critical correlated to scan %d", reloaded, scan.ID)
	}
}

func TestPipelineCorrelateATOIgnoresCleanScanAndDisabledConfig(t *testing.T) {
	gdb := newCampaignTestDB(t)
	now := time.Now().UTC()
	seedATOEvent(t, gdb, 9, now.Add(-3*time.Hour), now.Add(-time.Hour))

	alerts := 0
	alert := func(context.Context, *db.ATOEvent, *db.Scan, string) { alerts++ }
	log := campaignTestLog()

	clean := seedPipelineScan(t, gdb, 9, db.VerdictClean, now)
	p := &Pipeline{gdb: gdb, cfg: &config.Config{ATOEnabled: true, ATOCorrelationWindow: time.Hour}, log: log}
	p.SetATOAlert(alert)
	p.correlateATO(context.Background(), clean, log)

	phish := seedPipelineScan(t, gdb, 9, db.VerdictPhish, now)
	disabled := &Pipeline{gdb: gdb, cfg: &config.Config{ATOEnabled: false, ATOCorrelationWindow: time.Hour}, log: log}
	disabled.SetATOAlert(alert)
	disabled.correlateATO(context.Background(), phish, log)

	if alerts != 0 {
		t.Fatalf("alerts = %d, want 0 (clean verdict and disabled ATO must not escalate)", alerts)
	}
}

type fakeMISPEnqueuer struct {
	reports []feeds.MISPReport
	accept  bool
}

func (f *fakeMISPEnqueuer) Enqueue(report feeds.MISPReport) bool {
	f.reports = append(f.reports, report)
	return f.accept
}

func TestPipelineEnqueuesMISPReportFromScan(t *testing.T) {
	gdb := newCampaignTestDB(t)
	created := time.Now().UTC().Add(-time.Minute)
	scan := seedPipelineScan(t, gdb, 3, db.VerdictPhish, created)
	scan.MessageID = "<msg-1@example.com>"
	scan.Subject = "Payroll update"
	scan.From = "Alice <alice@sender.example>"
	scan.VerdictReason = "credential phishing"
	scan.ScannedURLs = datatypes.JSON([]byte(`["https://evil.example/login"]`))
	scan.URLHits = datatypes.JSON([]byte(`[{"url":"https://second.example/drop","domain":"second.example"}]`))
	scan.Attachments = datatypes.JSON([]byte(`[{"filename":"invoice.exe","sha256":"abc123"}]`))

	fake := &fakeMISPEnqueuer{}
	p := &Pipeline{gdb: gdb, log: campaignTestLog()}
	p.SetMISPEnqueuer(fake)

	p.enqueueMISP(scan, p.log)

	if len(fake.reports) != 1 {
		t.Fatalf("enqueued reports = %d, want 1", len(fake.reports))
	}
	report := fake.reports[0]
	if report.Verdict != db.VerdictPhish || report.ScanID != scan.ID {
		t.Errorf("verdict/scan = %q/%d, want %q/%d", report.Verdict, report.ScanID, db.VerdictPhish, scan.ID)
	}
	if !report.Date.Equal(created) {
		t.Errorf("date = %v, want created fallback %v", report.Date, created)
	}
	if report.Sender != scan.From || report.MessageID != scan.MessageID || report.Subject != scan.Subject {
		t.Errorf("sender/message-id/subject = %q/%q/%q", report.Sender, report.MessageID, report.Subject)
	}
	wantURLs := []string{"https://evil.example/login", "https://second.example/drop"}
	if len(report.URLs) != len(wantURLs) || report.URLs[0] != wantURLs[0] || report.URLs[1] != wantURLs[1] {
		t.Errorf("URLs = %v, want %v", report.URLs, wantURLs)
	}
	wantDomains := map[string]bool{"sender.example": true, "evil.example": true, "second.example": true}
	if len(report.Domains) != len(wantDomains) {
		t.Fatalf("domains = %v, want %v", report.Domains, wantDomains)
	}
	for _, domain := range report.Domains {
		if !wantDomains[domain] {
			t.Errorf("unexpected domain %q in %v", domain, report.Domains)
		}
	}
	if len(report.SHA256) != 1 || report.SHA256[0] != "abc123" {
		t.Errorf("attachment hashes = %v, want [abc123]", report.SHA256)
	}
}

func TestPipelineMISPEnqueueWithoutPublisherIsNoop(t *testing.T) {
	p := &Pipeline{log: campaignTestLog()}
	p.enqueueMISP(&db.Scan{Verdict: db.VerdictPhish}, p.log)
}

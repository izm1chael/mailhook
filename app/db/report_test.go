package db

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func reportTestScan(t *testing.T, gdb *DB, orgID uint, uid uint32, messageID, providerID string) *Scan {
	t.Helper()
	scan := &Scan{
		OrganizationID:    orgID,
		Provider:          "imap",
		AccountName:       "acct",
		AccountUID:        fmt.Sprintf("acct:INBOX:%d", uid),
		IMAPUID:           uid,
		MessageID:         messageID,
		ProviderMessageID: providerID,
		Verdict:           VerdictPhish,
		Status:            StatusInbox,
		CreatedAt:         time.Now(),
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func TestUserReportSchemaAndIndexes(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	var version SchemaVersion
	if err := gdb.Where("version = ?", 20).First(&version).Error; err != nil {
		t.Fatalf("report migration version 20 not recorded: %v", err)
	}
	for _, index := range []string{"idx_user_report_org_status", "idx_user_report_org_reported", "idx_user_reports_scan_id"} {
		if !gdb.Migrator().HasIndex(&UserReport{}, index) {
			t.Errorf("missing index %s", index)
		}
	}
}

func TestReportIntakeResolutionOrder(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	a := reportTestScan(t, gdb, 1, 1, "msg-a", "prov-a")
	b := reportTestScan(t, gdb, 1, 2, "msg-b", "prov-b")
	c := reportTestScan(t, gdb, 2, 3, "only-org2", "prov-org2")
	intake := NewReportIntake(gdb, "")

	// scan_id wins over every other identifier.
	got, _, err := intake.Intake(ReportSubmission{
		OrganizationID: 1, ScanID: a.ID, ProviderMessageID: "prov-b", MessageID: "msg-b",
		ReporterEmail: "r1@example.com",
	}, "user:test")
	if err != nil {
		t.Fatalf("intake: %v", err)
	}
	if got.ScanID == nil || *got.ScanID != a.ID {
		t.Fatalf("scan_id resolution = %v, want scan %d", got.ScanID, a.ID)
	}

	// provider_message_id wins over message_id.
	got, _, err = intake.Intake(ReportSubmission{
		OrganizationID: 1, ProviderMessageID: "prov-b", MessageID: "msg-a",
		ReporterEmail: "r2@example.com",
	}, "user:test")
	if err != nil {
		t.Fatalf("intake: %v", err)
	}
	if got.ScanID == nil || *got.ScanID != b.ID {
		t.Fatalf("provider resolution = %v, want scan %d", got.ScanID, b.ID)
	}

	// message_id is the last resort.
	got, _, err = intake.Intake(ReportSubmission{
		OrganizationID: 1, MessageID: "msg-a", ReporterEmail: "r3@example.com",
	}, "user:test")
	if err != nil {
		t.Fatalf("intake: %v", err)
	}
	if got.ScanID == nil || *got.ScanID != a.ID {
		t.Fatalf("message resolution = %v, want scan %d", got.ScanID, a.ID)
	}

	// Organization scoping: the same identifier from another organization
	// never links across the boundary.
	got, _, err = intake.Intake(ReportSubmission{
		OrganizationID: 1, MessageID: "only-org2", ReporterEmail: "r4@example.com",
	}, "user:test")
	if err != nil {
		t.Fatalf("intake: %v", err)
	}
	if got.ScanID != nil {
		t.Fatalf("cross-org report linked scan %v", *got.ScanID)
	}
	got, _, err = intake.Intake(ReportSubmission{
		OrganizationID: 2, MessageID: "only-org2", ReporterEmail: "r5@example.com",
	}, "user:test")
	if err != nil {
		t.Fatalf("intake: %v", err)
	}
	if got.ScanID == nil || *got.ScanID != c.ID {
		t.Fatalf("org2 resolution = %v, want scan %d", got.ScanID, c.ID)
	}
}

func TestReportIntakeDeduplicatesWithinWindow(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	intake := NewReportIntake(gdb, "")
	intake.now = func() time.Time { return now }

	sub := ReportSubmission{OrganizationID: 1, MessageID: "dup@example.com", ReporterEmail: "R@Example.com"}
	first, created, err := intake.Intake(sub, "user:test")
	if err != nil || !created {
		t.Fatalf("first intake = %v created=%v err=%v", first, created, err)
	}
	second, created, err := intake.Intake(sub, "user:test")
	if err != nil {
		t.Fatalf("second intake: %v", err)
	}
	if created || second.ID != first.ID {
		t.Fatalf("dedup = id %d created %v, want id %d created false", second.ID, created, first.ID)
	}
	// Case-normalized reporter and a different reporter are distinct.
	other, created, err := intake.Intake(ReportSubmission{OrganizationID: 1, MessageID: "dup@example.com", ReporterEmail: "other@example.com"}, "user:test")
	if err != nil || !created || other.ID == first.ID {
		t.Fatalf("different reporter = %+v created=%v err=%v, want a new report", other, created, err)
	}
	// Another organization is a separate queue.
	otherOrg, created, err := intake.Intake(ReportSubmission{OrganizationID: 2, MessageID: "dup@example.com", ReporterEmail: "r@example.com"}, "user:test")
	if err != nil || !created || otherOrg.ID == first.ID {
		t.Fatalf("other org = %+v created=%v err=%v, want a new report", otherOrg, created, err)
	}
	// Outside the 24h window the same report is accepted again.
	now = now.Add(25 * time.Hour)
	third, created, err := intake.Intake(sub, "user:test")
	if err != nil || !created || third.ID == first.ID {
		t.Fatalf("after window = %+v created=%v err=%v, want a new report", third, created, err)
	}
}

func TestReportIntakeStoresRawEMLForUnknownMessage(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	dataDir := t.TempDir()
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	intake := NewReportIntake(gdb, dataDir)
	intake.now = func() time.Time { return now }

	raw := []byte("From: victim@example.com\r\nMessage-ID: <unknown@example.com>\r\n\r\npayload\r\n")
	sub := ReportSubmission{
		OrganizationID: 1, MessageID: "unknown@example.com",
		ReporterEmail: "victim@example.com", Source: ReportSourceAPI, RawEML: raw,
	}
	report, created, err := intake.Intake(sub, "user:test")
	if err != nil || !created {
		t.Fatalf("intake = %+v created=%v err=%v", report, created, err)
	}
	if !strings.HasPrefix(report.RawEMLPath, "reports/") {
		t.Fatalf("raw path = %q, want a reports/ path", report.RawEMLPath)
	}
	full := filepath.Join(dataDir, report.RawEMLPath)
	info, err := os.Stat(full)
	if err != nil {
		t.Fatalf("stat raw EML: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("raw EML mode = %o, want 600", got)
	}
	stored, err := intake.ReadRawEML(report.RawEMLPath)
	if err != nil || string(stored) != string(raw) {
		t.Fatalf("ReadRawEML = %q err=%v, want the submitted bytes", stored, err)
	}
	if _, err := intake.ReadRawEML("../secrets"); err == nil {
		t.Fatal("ReadRawEML accepted a traversal path")
	}

	// A duplicate submission reuses the content-addressed file instead of
	// writing a second copy.
	if _, created, err := intake.Intake(sub, "user:test"); err != nil || created {
		t.Fatalf("duplicate intake created=%v err=%v", created, err)
	}
	var files int
	_ = filepath.WalkDir(filepath.Join(dataDir, "reports"), func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files++
		}
		return nil
	})
	if files != 1 {
		t.Fatalf("stored files = %d, want 1", files)
	}
}

func TestReportIntakeAuditsReceipt(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	scan := reportTestScan(t, gdb, 7, 1, "audited@example.com", "")
	intake := NewReportIntake(gdb, "")
	report, _, err := intake.Intake(ReportSubmission{
		OrganizationID: 7, ScanID: scan.ID, ReporterEmail: "r@example.com",
	}, "user:analyst")
	if err != nil {
		t.Fatalf("intake: %v", err)
	}
	var audit AuditLog
	if err := gdb.Where("action = ? AND organization_id = ?", ActionReportReceived, 7).First(&audit).Error; err != nil {
		t.Fatalf("REPORT_RECEIVED audit missing: %v", err)
	}
	if audit.ScanID != scan.ID || audit.Actor != "user:analyst" {
		t.Fatalf("audit = %+v, want scan %d actor user:analyst", audit, scan.ID)
	}
	if !strings.Contains(audit.Note, fmt.Sprintf("report %d", report.ID)) {
		t.Fatalf("audit note = %q, want report id", audit.Note)
	}
}

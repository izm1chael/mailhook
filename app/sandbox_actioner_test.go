package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/izm1chael/mailhook/connectors"
	connectormock "github.com/izm1chael/mailhook/connectors/mock"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/sandbox"
	"github.com/izm1chael/mailhook/testdb"
	"github.com/izm1chael/mailhook/web/handlers"
)

// testMigratedDB opens a throwaway SQLite database with the full schema.
func testMigratedDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "sandbox-actioner.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	return gdb
}

// failingActions wraps a working provider and fails the move, like an
// unreachable mailbox server.
type failingActions struct {
	connectors.Actions
	err error
}

func (f failingActions) MoveToQuarantine(context.Context, connectors.MessageRef) (connectors.MessageRef, error) {
	return connectors.MessageRef{}, f.err
}

func newSandboxActionerFixture(t *testing.T) (*sandboxActioner, *handlers.AccountRegistry, *db.DB, *connectormock.Connector) {
	t.Helper()
	gdb := testMigratedDB(t)
	registry := handlers.NewAccountRegistry()
	conn := connectormock.New()
	return &sandboxActioner{gdb: gdb, registry: registry, log: maintenanceTestLogger()}, registry, gdb, conn
}

func TestSandboxActionerQuarantinesIMAPAndAudits(t *testing.T) {
	actioner, registry, gdb, conn := newSandboxActionerFixture(t)
	registry.Add("account", conn, nil)
	scan := &db.Scan{
		OrganizationID: 1,
		Provider:       connectors.ProviderIMAP,
		AccountName:    "account",
		IMAPMailbox:    "INBOX",
		IMAPUID:        7,
		Status:         db.StatusQuarantined,
		Verdict:        db.VerdictMalware,
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}

	if err := actioner.Quarantine(context.Background(), *scan, "auto"); err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if len(conn.Moves) != 1 {
		t.Fatalf("provider moves = %d, want 1", len(conn.Moves))
	}
	if ref := conn.Moves[0]; ref.ExternalID != "7" || ref.AccountName != "account" || ref.LegacyUID != 7 {
		t.Fatalf("moved ref = %+v", ref)
	}

	var stored db.Scan
	if err := gdb.First(&stored, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if stored.ProviderFolderID != "quarantine" || stored.IMAPMailbox != "quarantine" {
		t.Fatalf("stored location = %q/%q, want quarantine", stored.ProviderFolderID, stored.IMAPMailbox)
	}
	if stored.Status != db.StatusQuarantined {
		t.Fatalf("status = %q, want QUARANTINED", stored.Status)
	}

	var audits []db.AuditLog
	if err := gdb.Where("action = ?", sandbox.AuditActionQuarantine).Find(&audits).Error; err != nil {
		t.Fatalf("load audits: %v", err)
	}
	if len(audits) != 1 || audits[0].ScanID != scan.ID || audits[0].OrganizationID != 1 {
		t.Fatalf("audits = %+v, want one SANDBOX_QUARANTINE", audits)
	}
}

func TestSandboxActionerResolvesEnterpriseConnector(t *testing.T) {
	actioner, registry, gdb, conn := newSandboxActionerFixture(t)
	mailbox := &db.ManagedMailbox{
		OrganizationID:     1,
		ConnectorID:        5,
		ExternalID:         "user@example.test",
		Address:            "user@example.test",
		InboxFolderID:      "inbox",
		QuarantineFolderID: "quarantine",
		Enabled:            true,
	}
	if err := gdb.Create(mailbox).Error; err != nil {
		t.Fatalf("create mailbox: %v", err)
	}
	registry.Add("microsoft365:5", conn, nil)
	scan := &db.Scan{
		OrganizationID:    1,
		ConnectorID:       5,
		MailboxID:         mailbox.ID,
		Provider:          connectors.ProviderMicrosoft365,
		ProviderMessageID: "m1",
		ProviderFolderID:  "inbox",
		Status:            db.StatusQuarantined,
		Verdict:           db.VerdictMalware,
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}

	if err := actioner.Quarantine(context.Background(), *scan, "auto"); err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if len(conn.Moves) != 1 {
		t.Fatalf("provider moves = %d, want 1", len(conn.Moves))
	}
	if ref := conn.Moves[0]; ref.QuarantineFolderID != "quarantine" || ref.ExternalID != "m1" {
		t.Fatalf("moved ref = %+v, want the mailbox quarantine identity", ref)
	}
}

func TestSandboxActionerProviderFailureLeavesScanUntouched(t *testing.T) {
	actioner, registry, gdb, conn := newSandboxActionerFixture(t)
	registry.Add("account", failingActions{Actions: conn, err: errors.New("mailbox down")}, nil)
	scan := &db.Scan{
		OrganizationID: 1,
		Provider:       connectors.ProviderIMAP,
		AccountName:    "account",
		IMAPMailbox:    "INBOX",
		IMAPUID:        9,
		Status:         db.StatusQuarantined,
		Verdict:        db.VerdictMalware,
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}

	err := actioner.Quarantine(context.Background(), *scan, "auto")
	if err == nil || err.Error() != "mailbox down" {
		t.Fatalf("err = %v, want the provider error", err)
	}
	var stored db.Scan
	if err := gdb.First(&stored, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if stored.Status != db.StatusQuarantined || stored.IMAPMailbox != "INBOX" {
		t.Fatalf("scan = %+v, want untouched by the failed move", stored)
	}
	var audits int64
	if err := gdb.Model(&db.AuditLog{}).Where("action = ?", sandbox.AuditActionQuarantine).Count(&audits).Error; err != nil {
		t.Fatalf("count audits: %v", err)
	}
	if audits != 0 {
		t.Fatalf("SANDBOX_QUARANTINE audits = %d, want 0 after a failed move", audits)
	}
}

func TestSandboxActionerMissingHandler(t *testing.T) {
	actioner, _, gdb, _ := newSandboxActionerFixture(t)
	scan := &db.Scan{
		OrganizationID: 1,
		Provider:       connectors.ProviderIMAP,
		AccountName:    "unregistered",
		IMAPMailbox:    "INBOX",
		IMAPUID:        3,
		Status:         db.StatusQuarantined,
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	if err := actioner.Quarantine(context.Background(), *scan, "auto"); err == nil {
		t.Fatal("Quarantine succeeded with no registered action handler")
	}
}

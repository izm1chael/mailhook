package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web/handlers"
)

// TestRunDailyMaintenanceSkipsAnchorWhileRestoreStale verifies nightly
// maintenance cannot silently re-anchor a restored chain: the stale marker
// written at startup must survive until an administrator acknowledges it.
func TestRunDailyMaintenanceSkipsAnchorWhileRestoreStale(t *testing.T) {
	cfg, gdb, store, dir := newMaintenanceFixture(t)
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	if err := gdb.AuditEnterprise(&db.EnterpriseAuditLog{
		OrganizationID: org.ID, Actor: "user:admin", Action: "TEST_ACTION", ResourceType: "test",
	}); err != nil {
		t.Fatalf("seed audit row: %v", err)
	}
	anchorPath := db.AuditAnchorPathForChain(dir, db.AuditChainEnterprise, org.ID)
	const sentinel = "not an anchor"
	if err := os.WriteFile(anchorPath, []byte(sentinel), 0o600); err != nil {
		t.Fatalf("seed anchor: %v", err)
	}
	if err := handlers.MarkAuditAnchorsStale(dir, &handlers.RestoreCompletion{
		Actor: "user:admin", OrganizationID: org.ID, SchemaVersion: 1,
		Replaced: "replaced-1.db", CompletedAt: time.Now(),
	}); err != nil {
		t.Fatalf("mark stale: %v", err)
	}

	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())
	if data, _ := os.ReadFile(anchorPath); string(data) != sentinel {
		t.Error("maintenance re-anchored the chain while the restore was unacknowledged")
	}

	if err := handlers.ClearAuditAnchorStale(dir); err != nil {
		t.Fatalf("clear stale: %v", err)
	}
	// The second run is a separate day's worth of work for this test: clear the
	// once-per-day marker so maintenance executes again.
	if err := gdb.Exec("DELETE FROM maintenance_runs").Error; err != nil {
		t.Fatalf("reset maintenance marker: %v", err)
	}
	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())
	if data, _ := os.ReadFile(anchorPath); string(data) == sentinel {
		t.Error("maintenance did not re-anchor after acknowledgement")
	}
}

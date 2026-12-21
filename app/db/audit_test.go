package db

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func newAuditTestDB(t *testing.T) *DB {
	t.Helper()
	t.Setenv("MAILHOOK_AUDIT_KEY", "audit-test-key")
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	return gdb
}

func appendTestAudit(t *testing.T, gdb *DB, orgID uint, action string) *AuditLog {
	t.Helper()
	entry := &AuditLog{OrganizationID: orgID, Action: action, Actor: "user:test", Note: "note " + action}
	if err := gdb.AppendAudit(entry); err != nil {
		t.Fatalf("append audit %s: %v", action, err)
	}
	return entry
}

func dropAuditGuardsForTest(t *testing.T, gdb *DB) {
	t.Helper()
	if err := DialectOf(gdb.DB).AuditGuards().Drop(gdb.DB); err != nil {
		t.Fatalf("drop audit guards: %v", err)
	}
}

func TestAuditChainAppendAndVerify(t *testing.T) {
	gdb := newAuditTestDB(t)
	first := appendTestAudit(t, gdb, 1, "RELEASE")
	second := appendTestAudit(t, gdb, 1, "DELETE")
	appendTestAudit(t, gdb, 1, "RESCAN")

	if first.PrevHash != "" || first.EntryHash == "" {
		t.Fatalf("first entry prev=%q hash=%q, want empty prev and a hash", first.PrevHash, first.EntryHash)
	}
	if second.PrevHash != first.EntryHash {
		t.Fatalf("second prev = %q, want first hash %q", second.PrevHash, first.EntryHash)
	}
	status, err := gdb.VerifyAuditChain(1)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !status.OK || status.Entries != 3 {
		t.Fatalf("verify = %+v, want OK with 3 entries", status)
	}
	if status.HeadHash == "" || status.HeadHash != thirdHash(t, gdb, 1) {
		t.Fatalf("head hash = %q, want newest entry hash", status.HeadHash)
	}
}

func thirdHash(t *testing.T, gdb *DB, orgID uint) string {
	t.Helper()
	var last AuditLog
	if err := gdb.Where("organization_id = ?", orgID).Order("id DESC").First(&last).Error; err != nil {
		t.Fatalf("load head: %v", err)
	}
	return last.EntryHash
}

func TestAuditChainIsPerOrganization(t *testing.T) {
	gdb := newAuditTestDB(t)
	appendTestAudit(t, gdb, 1, "RELEASE")
	appendTestAudit(t, gdb, 2, "DELETE")
	head := appendTestAudit(t, gdb, 1, "RESCAN")

	if head.PrevHash == "" {
		t.Fatal("second org-1 entry did not chain to the first org-1 entry")
	}
	for _, orgID := range []uint{1, 2} {
		status, err := gdb.VerifyAuditChain(orgID)
		if err != nil || !status.OK {
			t.Fatalf("org %d verify = %+v, %v; want OK", orgID, status, err)
		}
	}
}

func TestAuditChainDetectsTamperAndDelete(t *testing.T) {
	t.Run("update", func(t *testing.T) {
		gdb := newAuditTestDB(t)
		appendTestAudit(t, gdb, 1, "RELEASE")
		second := appendTestAudit(t, gdb, 1, "DELETE")
		appendTestAudit(t, gdb, 1, "RESCAN")

		dropAuditGuardsForTest(t, gdb)
		if err := gdb.Model(&AuditLog{}).Where("id = ?", second.ID).Update("note", "rewritten").Error; err != nil {
			t.Fatalf("tamper: %v", err)
		}
		status, err := gdb.VerifyAuditChain(1)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if status.OK || status.BrokenAt != second.ID {
			t.Fatalf("verify = %+v, want failure at %d", status, second.ID)
		}
	})

	t.Run("delete middle", func(t *testing.T) {
		gdb := newAuditTestDB(t)
		appendTestAudit(t, gdb, 1, "RELEASE")
		middle := appendTestAudit(t, gdb, 1, "DELETE")
		appendTestAudit(t, gdb, 1, "RESCAN")

		dropAuditGuardsForTest(t, gdb)
		if err := gdb.Delete(&AuditLog{}, middle.ID).Error; err != nil {
			t.Fatalf("delete: %v", err)
		}
		status, err := gdb.VerifyAuditChain(1)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if status.OK {
			t.Fatal("verify passed after deleting a middle row")
		}
	})
}

func TestAuditAppendOnlyTriggers(t *testing.T) {
	gdb := newAuditTestDB(t)
	entry := appendTestAudit(t, gdb, 1, "RELEASE")
	if err := gdb.Model(&AuditLog{}).Where("id = ?", entry.ID).Update("note", "x").Error; err == nil {
		t.Fatal("audit update was not blocked by the append-only trigger")
	}
	if err := gdb.Delete(&AuditLog{}, entry.ID).Error; err == nil {
		t.Fatal("audit delete was not blocked by the append-only trigger")
	}
}

func TestAuditAnchorDetectsHeadTruncation(t *testing.T) {
	gdb := newAuditTestDB(t)
	dir := t.TempDir()
	appendTestAudit(t, gdb, 1, "RELEASE")
	appendTestAudit(t, gdb, 1, "DELETE")

	if _, err := gdb.WriteAuditAnchors(dir); err != nil {
		t.Fatalf("write anchors: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "audit-anchor-1.json"))
	if err != nil {
		t.Fatalf("anchor file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("anchor mode = %o, want 600", info.Mode().Perm())
	}

	status, err := gdb.CompareAuditAnchor(dir, 1)
	if err != nil || status.Status != "match" {
		t.Fatalf("compare = %+v, %v; want match", status, err)
	}

	appendTestAudit(t, gdb, 1, "RESCAN")
	if status, err = gdb.CompareAuditAnchor(dir, 1); err != nil || status.Status != "extended" {
		t.Fatalf("compare after append = %+v, %v; want extended", status, err)
	}

	// Truncating back to the anchored head is indistinguishable from no change
	// (the anchor only vouches for a prefix), but dropping below it is not:
	// the live chain is still internally valid, so only the anchor notices.
	dropAuditGuardsForTest(t, gdb)
	for i := 0; i < 2; i++ {
		var last AuditLog
		if err := gdb.Where("organization_id = ?", 1).Order("id DESC").First(&last).Error; err != nil {
			t.Fatalf("load head: %v", err)
		}
		if err := gdb.Delete(&AuditLog{}, last.ID).Error; err != nil {
			t.Fatalf("truncate head: %v", err)
		}
	}
	if status, err = gdb.CompareAuditAnchor(dir, 1); err != nil || status.Status != "mismatch" {
		t.Fatalf("compare after truncation = %+v, %v; want mismatch", status, err)
	}
}

func TestAuditBackfillSealsLegacyRows(t *testing.T) {
	gdb := newAuditTestDB(t)
	dropAuditGuardsForTest(t, gdb)
	// Raw inserts model rows written before the hash columns existed.
	for _, note := range []string{"legacy one", "legacy two"} {
		if err := gdb.Exec("INSERT INTO audit_logs (organization_id, scan_id, action, actor, note, prev_hash, entry_hash, created_at) VALUES (1, 0, 'RELEASE', 'user:legacy', ?, '', '', ?)",
			note, "2024-01-01 10:00:00+00:00").Error; err != nil {
			t.Fatalf("insert legacy row: %v", err)
		}
	}
	if err := gdb.Write(migrateV13AuditChain); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	status, err := gdb.VerifyAuditChain(1)
	if err != nil || !status.OK || status.Entries != 2 {
		t.Fatalf("verify after backfill = %+v, %v; want OK with 2 entries", status, err)
	}
	// Re-running must be idempotent.
	if err := gdb.Write(migrateV13AuditChain); err != nil {
		t.Fatalf("backfill rerun: %v", err)
	}
	if status, err = gdb.VerifyAuditChain(1); err != nil || !status.OK {
		t.Fatalf("verify after rerun = %+v, %v; want OK", status, err)
	}
}

// TestAuditChainConcurrentAppends proves the chain does not fork under
// concurrent writers. On SQLite the write mutex serializes appends; on
// Postgres the per-organization advisory lock does, and the table sequence
// keeps ids unique instead of MAX(id)+1 racing.
func TestAuditChainConcurrentAppends(t *testing.T) {
	gdb := newAuditTestDB(t)
	const workers, perWorker = 6, 4

	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				entry := &AuditLog{
					OrganizationID: 1,
					Action:         "RELEASE",
					Actor:          "user:test",
					Note:           fmt.Sprintf("worker %d append %d", worker, i),
				}
				if err := gdb.AppendAudit(entry); err != nil {
					errs <- err
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent append: %v", err)
	}

	var count, distinct int64
	if err := gdb.Model(&AuditLog{}).Where("organization_id = ?", 1).Count(&count).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if want := int64(workers * perWorker); count != want {
		t.Fatalf("entries = %d, want %d", count, want)
	}
	if err := gdb.Model(&AuditLog{}).Distinct("id").Count(&distinct).Error; err != nil {
		t.Fatalf("distinct ids: %v", err)
	}
	if distinct != count {
		t.Errorf("distinct ids = %d, entries = %d: id assignment forked", distinct, count)
	}
	status, err := gdb.VerifyAuditChain(1)
	if err != nil || !status.OK {
		t.Fatalf("verify = %+v, %v; want an intact chain", status, err)
	}
}

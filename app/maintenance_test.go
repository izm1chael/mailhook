package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/testdb"
)

func maintenanceTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newMaintenanceFixture returns a migrated DB, an EML store and a config with
// retention enabled, all rooted in one temporary directory.
func newMaintenanceFixture(t *testing.T) (*config.Config, *db.DB, *storage.Store, string) {
	t.Helper()
	dir := t.TempDir()
	gdb, err := testdb.OpenPath(t, filepath.Join(dir, "maintenance.db"))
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
	store, err := storage.New(dir, maintenanceTestLogger())
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	cfg := hotConfig(config.Hot{EMLCleanRetain: true, RetentionDays: 30, EMLQuarantineRetentionDays: 90}, func(c *config.Config) { c.DataDir = dir })
	return cfg, gdb, store, dir
}

// writeOldEML stores one EML and back-dates it so both retention and the orphan
// sweep consider it eligible for deletion.
func writeOldEML(t *testing.T, store *storage.Store, dir, key string) string {
	t.Helper()
	rel, err := store.WriteKey(context.Background(), "acct", "<"+key+"@example.com>", "acct:INBOX:"+key, []byte("raw "+key))
	if err != nil {
		t.Fatalf("write eml %s: %v", key, err)
	}
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, rel), past, past); err != nil {
		t.Fatalf("backdate eml %s: %v", key, err)
	}
	return rel
}

func emlExists(t *testing.T, dir, rel string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(dir, rel))
	if err == nil {
		return true
	}
	if os.IsNotExist(err) {
		return false
	}
	t.Fatalf("stat %s: %v", rel, err)
	return false
}

// TestDirSizeCacheReusesWalkWithinTTL verifies the 30s metrics loop does not
// re-walk the whole EML store on every tick, but does refresh after the TTL.
func TestDirSizeCacheReusesWalkWithinTTL(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.New(dir, maintenanceTestLogger())
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	if _, err := store.WriteKey(context.Background(), "acct", "<1@example.com>", "k1", []byte("1234")); err != nil {
		t.Fatalf("write first eml: %v", err)
	}

	cache := &dirSizeCache{ttl: time.Minute}
	now := time.Now()
	first, err := cache.get(store, now)
	if err != nil || first != 4 {
		t.Fatalf("first = (%d, %v), want (4, nil)", first, err)
	}

	if _, err := store.WriteKey(context.Background(), "acct", "<2@example.com>", "k2", []byte("567890")); err != nil {
		t.Fatalf("write second eml: %v", err)
	}
	cached, err := cache.get(store, now.Add(time.Second))
	if err != nil || cached != first {
		t.Fatalf("within TTL = (%d, %v), want cached %d", cached, err, first)
	}

	refreshed, err := cache.get(store, now.Add(2*time.Minute))
	if err != nil || refreshed != 10 {
		t.Fatalf("after TTL = (%d, %v), want 10", refreshed, err)
	}
}

// TestRunDailyMaintenanceSkipsPurgeOnLookupError ensures a failing Pluck() does
// not turn an empty protection set into a mass deletion of stored EMLs.
func TestRunDailyMaintenanceSkipsPurgeOnLookupError(t *testing.T) {
	cfg, gdb, store, dir := newMaintenanceFixture(t)
	rel := writeOldEML(t, store, dir, "evidence")

	// Force every scans lookup to fail while leaving the rest of the DB usable.
	if err := gdb.Exec("DROP TABLE scans").Error; err != nil {
		t.Fatalf("drop scans table: %v", err)
	}

	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())

	if !emlExists(t, dir, rel) {
		t.Fatal("EML was deleted even though the protection-set lookup failed")
	}
}

// TestRunDailyMaintenanceSkipsOrphanSweepWhenPathsMissing ensures the orphan
// sweep is skipped when scans exist but no EML path could be loaded.
func TestRunDailyMaintenanceSkipsOrphanSweepWhenPathsMissing(t *testing.T) {
	cfg, gdb, store, dir := newMaintenanceFixture(t)
	rel := writeOldEML(t, store, dir, "unreferenced")

	if err := gdb.Create(&db.Scan{
		AccountName: "acct",
		AccountUID:  "acct:INBOX:1",
		IMAPUID:     1,
		Status:      db.StatusInbox,
		// EMLPath intentionally empty: the file on disk is not referenced.
	}).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}

	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())

	if !emlExists(t, dir, rel) {
		t.Fatal("EML was deleted by the orphan sweep although scans exist with no loaded paths")
	}
}

// TestRunDailyMaintenanceKeepsKnownEMLs verifies the sweep still removes genuine
// orphans while keeping files referenced by a scan.
func TestRunDailyMaintenanceKeepsKnownEMLs(t *testing.T) {
	cfg, gdb, store, dir := newMaintenanceFixture(t)
	known := writeOldEML(t, store, dir, "known")
	orphan := writeOldEML(t, store, dir, "orphan")

	if err := gdb.Create(&db.Scan{
		AccountName: "acct",
		AccountUID:  "acct:INBOX:1",
		IMAPUID:     1,
		EMLPath:     known,
		Status:      db.StatusInbox,
	}).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}

	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())

	if !emlExists(t, dir, known) {
		t.Error("EML referenced by a scan was deleted")
	}
	if emlExists(t, dir, orphan) {
		t.Error("orphaned EML was not removed")
	}
}

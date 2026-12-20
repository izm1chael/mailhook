package main

import (
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

// TestPurgeBodyIndexFollowsEMLRetention verifies the short clean cutoff and the
// longer quarantine cutoff, and that fresh rows of both classes survive.
func TestPurgeBodyIndexFollowsEMLRetention(t *testing.T) {
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "retention.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Now()
	var uid uint32
	mk := func(status string, age time.Duration) uint {
		uid++
		scan := &db.Scan{
			OrganizationID: 1,
			AccountName:    "acct",
			AccountUID:     fmt.Sprintf("acct:INBOX:%d", uid),
			IMAPUID:        uid,
			Status:         status,
			Verdict:        db.VerdictClean,
			CreatedAt:      now.Add(-age),
		}
		if err := gdb.Create(scan).Error; err != nil {
			t.Fatalf("create scan: %v", err)
		}
		body := &db.ScanBody{
			ScanID: scan.ID, OrganizationID: 1, Content: "retained body",
			Extractor: db.BodyExtractorV1, IndexedAt: now,
		}
		if err := gdb.Create(body).Error; err != nil {
			t.Fatalf("create body: %v", err)
		}
		return scan.ID
	}

	oldClean := mk(db.StatusInbox, 60*24*time.Hour)
	freshClean := mk(db.StatusInbox, time.Hour)
	oldQuarantined := mk(db.StatusQuarantined, 120*24*time.Hour)
	freshQuarantined := mk(db.StatusQuarantined, 60*24*time.Hour)

	cfg := &config.Config{RetentionDays: 30, EMLQuarantineRetentionDays: 90}
	purgeBodyIndex(cfg, gdb, slog.New(slog.NewTextHandler(io.Discard, nil)))

	exists := func(scanID uint) bool {
		var n int64
		gdb.Model(&db.ScanBody{}).Where("scan_id = ?", scanID).Count(&n)
		return n > 0
	}
	for _, tc := range []struct {
		name   string
		id     uint
		exists bool
	}{
		{"old clean", oldClean, false},
		{"fresh clean", freshClean, true},
		{"old quarantined", oldQuarantined, false},
		{"fresh quarantined", freshQuarantined, true},
	} {
		if got := exists(tc.id); got != tc.exists {
			t.Errorf("%s body exists = %v, want %v", tc.name, got, tc.exists)
		}
	}
}

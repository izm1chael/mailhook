package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/testdb"
)

func bodyTestLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// newBodyTestEnv opens a migrated database and an EML store in one temp dir.
func newBodyTestEnv(t *testing.T) (*db.DB, *storage.Store, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	gdb, err := testdb.OpenPath(t, filepath.Join(dir, "body.db"))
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
	store, err := storage.New(dir, bodyTestLogger())
	if err != nil {
		t.Fatalf("storage: %v", err)
	}
	cfg := hotConfig(config.Hot{BodyIndexEnabled: true, BodyIndexMaxBytes: config.DefaultBodyIndexMaxBytes})
	return gdb, store, cfg
}

var bodyTestUID uint32

// simpleEML builds a one-part RFC822 message.
func simpleEML(contentType, body string) []byte {
	return []byte("From: sender@evil.test\r\nTo: victim@example.test\r\nSubject: body test\r\n" +
		"Message-ID: <body-test@evil.test>\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: " + contentType + "; charset=utf-8\r\n\r\n" + body)
}

// seedStoredScan writes raw to the EML store and creates the matching scan row.
func seedStoredScan(t *testing.T, gdb *db.DB, store *storage.Store, raw []byte) (*db.Scan, string) {
	t.Helper()
	bodyTestUID++
	uid := bodyTestUID
	dedup := fmt.Sprintf("acct:INBOX:%d", uid)
	path, err := store.WriteKey(context.Background(), "acct", fmt.Sprintf("<stored%d@test>", uid), dedup, raw)
	if err != nil {
		t.Fatalf("write eml: %v", err)
	}
	scan := &db.Scan{
		OrganizationID: 1,
		AccountName:    "acct",
		AccountUID:     dedup,
		IMAPUID:        uid,
		EMLPath:        path,
		SizeBytes:      int64(len(raw)),
		Status:         db.StatusInbox,
		Verdict:        db.VerdictClean,
		MessageID:      fmt.Sprintf("<stored%d@test>", uid),
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan, path
}

// seedScanRow creates a bare scan with the given EML path and size.
func seedScanRow(t *testing.T, gdb *db.DB, emlPath string, size int64) *db.Scan {
	t.Helper()
	bodyTestUID++
	uid := bodyTestUID
	scan := &db.Scan{
		OrganizationID: 1,
		AccountName:    "acct",
		AccountUID:     fmt.Sprintf("acct:INBOX:%d", uid),
		IMAPUID:        uid,
		EMLPath:        emlPath,
		SizeBytes:      size,
		Status:         db.StatusInbox,
		Verdict:        db.VerdictClean,
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func waitBodyIndex(t *testing.T, indexer *BodyIndexer) BodyIndexStatus {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		status := indexer.Status()
		if !status.Running {
			return status
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("body index backfill did not finish")
	return BodyIndexStatus{}
}

func TestIndexScanBodyHookEnabledAndDisabled(t *testing.T) {
	gdb, _, cfg := newBodyTestEnv(t)
	log := bodyTestLogger()
	p := &Pipeline{gdb: gdb, cfg: cfg, log: log}

	scan := seedScanRow(t, gdb, "emls/x.eml", 10)
	email := &Email{TextBody: "hook needle", HTMLBody: "<p>html</p>"}
	p.indexScanBody(scan, email, log)

	var body db.ScanBody
	if err := gdb.First(&body, "scan_id = ?", scan.ID).Error; err != nil {
		t.Fatalf("body row missing: %v", err)
	}
	if body.Extractor != db.BodyExtractorV1 || !strings.Contains(body.Content, "hook needle") || !body.HasHTML {
		t.Errorf("body = %+v, want v1 content with html flag", body)
	}

	// Upsert on rescan: one row, refreshed content.
	email.TextBody = "hook needle updated"
	p.indexScanBody(scan, email, log)
	var rows []db.ScanBody
	gdb.Where("scan_id = ?", scan.ID).Find(&rows)
	if len(rows) != 1 || !strings.Contains(rows[0].Content, "updated") {
		t.Errorf("rescan rows = %+v, want one updated row", rows)
	}

	// Disabled config: no row for a new scan.
	setHot(cfg, func(h *config.Hot) { h.BodyIndexEnabled = false })
	other := seedScanRow(t, gdb, "emls/y.eml", 10)
	p.indexScanBody(other, email, log)
	var n int64
	gdb.Model(&db.ScanBody{}).Where("scan_id = ?", other.ID).Count(&n)
	if n != 0 {
		t.Error("disabled body index still wrote a row")
	}

	// No retained EML: no row (the body index follows the EML lifetime).
	setHot(cfg, func(h *config.Hot) { h.BodyIndexEnabled = true })
	noEML := seedScanRow(t, gdb, "", 10)
	p.indexScanBody(noEML, email, log)
	gdb.Model(&db.ScanBody{}).Where("scan_id = ?", noEML.ID).Count(&n)
	if n != 0 {
		t.Error("body index wrote a row for a scan without an EML")
	}
}

// unavailableBodyStore fails every read like an S3 outage.
type unavailableBodyStore struct{ storage.EMLStore }

func (unavailableBodyStore) Open(context.Context, string) (io.ReadCloser, error) {
	return nil, storage.ErrUnavailable
}

// TestBodyIndexerStopsOnUnavailableStore proves an outage is not recorded as a
// permanent "missing EML" marker: the run stops with an error and the scan is
// retried once the backend is back.
func TestBodyIndexerStopsOnUnavailableStore(t *testing.T) {
	gdb, store, cfg := newBodyTestEnv(t)
	scan := seedScanRow(t, gdb, "emls/2026/01/02/a.eml", 10)

	indexer := NewBodyIndexer(gdb, unavailableBodyStore{EMLStore: store}, cfg, bodyTestLogger())
	indexer.pause = 0
	if _, err := indexer.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	status := waitBodyIndex(t, indexer)
	if status.LastError == "" || !strings.Contains(status.LastError, "unavailable") {
		t.Fatalf("status.LastError = %q, want an unavailable error", status.LastError)
	}
	var n int64
	gdb.Model(&db.ScanBody{}).Where("scan_id = ?", scan.ID).Count(&n)
	if n != 0 {
		t.Error("an outage wrote a permanent missing marker")
	}
}

func TestBodyIndexerSkipsNonCandidates(t *testing.T) {
	gdb, store, cfg := newBodyTestEnv(t)
	indexable, _ := seedStoredScan(t, gdb, store, simpleEML("text/plain", "index me"))
	oversized := seedScanRow(t, gdb, "emls/big.eml", 1<<40)
	seedScanRow(t, gdb, "", 10)

	indexer := NewBodyIndexer(gdb, store, cfg, bodyTestLogger())
	indexer.pause = 0
	if _, err := indexer.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitBodyIndex(t, indexer)

	var rows []db.ScanBody
	if err := gdb.Find(&rows).Error; err != nil {
		t.Fatalf("load bodies: %v", err)
	}
	if len(rows) != 1 || rows[0].ScanID != indexable.ID {
		t.Fatalf("indexed rows = %+v, want only scan %d", rows, indexable.ID)
	}
	var n int64
	gdb.Model(&db.ScanBody{}).Where("scan_id = ?", oversized.ID).Count(&n)
	if n != 0 {
		t.Error("oversized EML was indexed")
	}
}

func TestBodyIndexerExtractsMarksAndResumes(t *testing.T) {
	gdb, store, cfg := newBodyTestEnv(t)
	first, _ := seedStoredScan(t, gdb, store, simpleEML("text/html", "<p>first invoice needle</p>"))
	missing := seedScanRow(t, gdb, "emls/2020/01/01/does-not-exist.eml", 100)
	empty, _ := seedStoredScan(t, gdb, store, simpleEML("text/plain", "   \n\t "))

	indexer := NewBodyIndexer(gdb, store, cfg, bodyTestLogger())
	indexer.pause = 0
	if _, err := indexer.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	status := waitBodyIndex(t, indexer)
	if status.Indexed != 2 || status.Missing != 1 {
		t.Fatalf("status = %+v, want indexed 2 missing 1", status)
	}

	var firstBody, missingBody, emptyBody db.ScanBody
	if err := gdb.First(&firstBody, "scan_id = ?", first.ID).Error; err != nil {
		t.Fatalf("first body: %v", err)
	}
	if firstBody.Extractor != db.BodyExtractorV1 || !strings.Contains(firstBody.Content, "invoice") || !firstBody.HasHTML {
		t.Errorf("first body = %+v, want converted HTML", firstBody)
	}
	if err := gdb.First(&missingBody, "scan_id = ?", missing.ID).Error; err != nil {
		t.Fatalf("missing marker: %v", err)
	}
	if missingBody.Extractor != db.BodyExtractorMissing {
		t.Errorf("missing extractor = %q, want %q", missingBody.Extractor, db.BodyExtractorMissing)
	}
	if err := gdb.First(&emptyBody, "scan_id = ?", empty.ID).Error; err != nil {
		t.Fatalf("empty marker: %v", err)
	}
	if emptyBody.Extractor != db.BodyExtractorEmpty {
		t.Errorf("empty extractor = %q, want %q", emptyBody.Extractor, db.BodyExtractorEmpty)
	}

	// Resume: deleting one row makes exactly that scan pending again.
	if err := gdb.Delete(&firstBody).Error; err != nil {
		t.Fatalf("delete body: %v", err)
	}
	if _, err := indexer.Start(context.Background()); err != nil {
		t.Fatalf("restart: %v", err)
	}
	status = waitBodyIndex(t, indexer)
	if status.Processed != 1 || status.Indexed != 1 {
		t.Errorf("resume status = %+v, want one processed", status)
	}
}

func TestBodyIndexerRunningGuard(t *testing.T) {
	gdb, store, cfg := newBodyTestEnv(t)
	seedStoredScan(t, gdb, store, simpleEML("text/plain", "slow down"))

	indexer := NewBodyIndexer(gdb, store, cfg, bodyTestLogger())
	indexer.pause = time.Second
	if _, err := indexer.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	if _, err := indexer.Start(context.Background()); !errors.Is(err, ErrBodyIndexRunning) {
		t.Errorf("second start error = %v, want %v", err, ErrBodyIndexRunning)
	}
	indexer.Stop()
	waitBodyIndex(t, indexer)
}

// TestBodyIndexerAdvisoryLock proves the cross-instance lock on Postgres:
// while another session holds it, Start refuses to run. SQLite is a single
// embedded file with an in-process guard, covered by the running test above.
func TestBodyIndexerAdvisoryLock(t *testing.T) {
	if !testdb.Postgres(t) {
		t.Skip("session advisory locks are Postgres-only")
	}
	gdb, store, cfg := newBodyTestEnv(t)
	release, locked, err := gdb.TryLockSession(bodyIndexLockKey)
	if err != nil || !locked {
		t.Fatalf("acquire external lock: locked=%v err=%v", locked, err)
	}
	defer release() //nolint:errcheck

	indexer := NewBodyIndexer(gdb, store, cfg, bodyTestLogger())
	if _, err := indexer.Start(context.Background()); !errors.Is(err, ErrBodyIndexLocked) {
		t.Errorf("start error = %v, want %v", err, ErrBodyIndexLocked)
	}
}

// hotConfig returns a Config carrying the given hot snapshot.
func hotConfig(h config.Hot, mutate ...func(*config.Config)) *config.Config {
	cfg := &config.Config{}
	cfg.Publish(&h)
	for _, m := range mutate {
		m(cfg)
	}
	return cfg
}

// setHot replaces the snapshot with a mutated clone.
func setHot(cfg *config.Config, mutate func(*config.Hot)) {
	h := cfg.Hot().Clone()
	mutate(h)
	cfg.Publish(h)
}

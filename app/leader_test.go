package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

// useKeyring installs a test keyring and restores the no-keyring default when
// the test ends (the encryption keyring is process-global).
func useKeyring(t *testing.T, id string, key []byte, previous map[string][]byte) {
	t.Helper()
	if err := db.SetEncryptionKeyring(id, key, previous); err != nil {
		t.Fatalf("SetEncryptionKeyring(%q): %v", id, err)
	}
	t.Cleanup(func() { _ = db.SetEncryptionKey(nil) })
}

// withStepHook installs a maintenance step hook for one test.
func withStepHook(t *testing.T, hook func(step string)) {
	t.Helper()
	maintenanceStepHook = hook
	t.Cleanup(func() { maintenanceStepHook = nil })
}

// seedMaintenanceRun inserts today's marker with started_at relative to the
// database clock (age 0 means "just started").
func seedMaintenanceRun(t *testing.T, gdb *db.DB, age time.Duration) {
	t.Helper()
	var started string
	switch {
	case db.IsPostgres(gdb.DB) && age == 0:
		started = "CURRENT_TIMESTAMP"
	case db.IsPostgres(gdb.DB):
		started = fmt.Sprintf("CURRENT_TIMESTAMP - INTERVAL '%d seconds'", int(age.Seconds()))
	case age == 0:
		started = "datetime('now')"
	default:
		started = fmt.Sprintf("datetime('now', '-%d seconds')", int(age.Seconds()))
	}
	if err := gdb.Exec(`INSERT INTO maintenance_runs (day, started_at, epoch)
		VALUES (CAST(CURRENT_DATE AS TEXT), ` + started + `, 7)`).Error; err != nil {
		t.Fatalf("seed maintenance run: %v", err)
	}
}

func maintenanceRun(t *testing.T, gdb *db.DB) db.MaintenanceRun {
	t.Helper()
	var run db.MaintenanceRun
	if err := gdb.Order("day").First(&run).Error; err != nil {
		t.Fatalf("read maintenance run: %v", err)
	}
	return run
}

// TestMaintenanceOncePerDay: the first run claims and finishes the day; a
// second run the same day executes no steps.
func TestMaintenanceOncePerDay(t *testing.T) {
	cfg, gdb, store, _ := newMaintenanceFixture(t)
	steps := 0
	withStepHook(t, func(string) { steps++ })

	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())
	if steps == 0 {
		t.Fatal("first run executed no maintenance steps")
	}
	first := maintenanceRun(t, gdb)
	if first.FinishedAt == nil {
		t.Fatal("first run was not marked finished")
	}

	steps = 0
	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())
	if steps != 0 {
		t.Errorf("second run the same day executed %d steps, want 0", steps)
	}
	second := maintenanceRun(t, gdb)
	if !second.StartedAt.Equal(first.StartedAt) || !second.FinishedAt.Equal(*first.FinishedAt) {
		t.Error("second run rewrote the day marker instead of skipping")
	}
}

// TestMaintenanceSkipsInProgressRun: a marker started moments ago is another
// live run, not a stale one, so it is left alone.
func TestMaintenanceSkipsInProgressRun(t *testing.T) {
	cfg, gdb, store, _ := newMaintenanceFixture(t)
	seedMaintenanceRun(t, gdb, 0)

	steps := 0
	withStepHook(t, func(string) { steps++ })
	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())

	if steps != 0 {
		t.Errorf("in-progress run was executed (%d steps)", steps)
	}
	if run := maintenanceRun(t, gdb); run.FinishedAt != nil {
		t.Error("in-progress run was marked finished")
	}
}

// TestMaintenanceTakesOverStaleRun: a marker older than two hours is a crashed
// run and is retried.
func TestMaintenanceTakesOverStaleRun(t *testing.T) {
	cfg, gdb, store, _ := newMaintenanceFixture(t)
	seedMaintenanceRun(t, gdb, 3*time.Hour)

	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())

	if run := maintenanceRun(t, gdb); run.FinishedAt == nil {
		t.Error("stale run was not taken over and finished")
	}
}

// TestMaintenanceAbortsWhenCancelledMidRun: losing leadership (simulated by
// cancelling the run context right after the integrity step) must stop before
// the next destructive step and leave the day marker unfinished so it retries.
func TestMaintenanceAbortsWhenCancelledMidRun(t *testing.T) {
	cfg, gdb, store, dir := newMaintenanceFixture(t)
	rel := writeOldEML(t, store, dir, "quarantine-evidence")
	if err := gdb.Create(&db.Scan{
		AccountName: "acct", AccountUID: "acct:INBOX:2", IMAPUID: 2,
		Status: db.StatusQuarantined, EMLPath: rel,
		CreatedAt: time.Now().AddDate(0, 0, -120),
	}).Error; err != nil {
		t.Fatalf("seed quarantined scan: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	withStepHook(t, func(step string) {
		if step == "integrity" {
			cancel() // what contextWithLeader does when the lease is lost
		}
	})
	runDailyMaintenance(ctx, cfg, gdb, store, maintenanceTestLogger())

	if !emlExists(t, dir, rel) {
		t.Error("a destructive step ran after the leader context was cancelled")
	}
	if run := maintenanceRun(t, gdb); run.FinishedAt != nil {
		t.Error("aborted run was marked finished")
	}
}

// TestMaintenanceSkipsWhileAnotherSessionLeads: a second Postgres session that
// cannot become leader never claims the day.
func TestMaintenanceSkipsWhileAnotherSessionLeads(t *testing.T) {
	if !testdb.Postgres(t) {
		t.Skip("only one SQLite process can hold the file; the no-op lock always leads")
	}
	cfg, gdb, store, _ := newMaintenanceFixture(t)
	lock, ok, err := gdb.AcquireLeader(context.Background(), "mailhook:maintenance", 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("test could not take the leader lock: ok=%v err=%v", ok, err)
	}
	defer lock.Release() //nolint:errcheck

	steps := 0
	withStepHook(t, func(string) { steps++ })
	runDailyMaintenance(context.Background(), cfg, gdb, store, maintenanceTestLogger())

	if steps != 0 {
		t.Errorf("non-leader executed %d maintenance steps", steps)
	}
	var count int64
	if err := gdb.Model(&db.MaintenanceRun{}).Count(&count).Error; err != nil {
		t.Fatalf("count runs: %v", err)
	}
	if count != 0 {
		t.Errorf("non-leader claimed %d maintenance run(s)", count)
	}
}

// TestKeyRotationBatchesAndResumes: 501 accounts rotate in two bounded batches;
// an interruption after the first batch writes no state, and the next run
// finishes and records the active key.
func TestKeyRotationBatchesAndResumes(t *testing.T) {
	keyA := bytes.Repeat([]byte{0x11}, 32)
	keyB := bytes.Repeat([]byte{0x22}, 32)
	useKeyring(t, "key-a", keyA, nil)
	_, gdb, _, _ := newMaintenanceFixture(t)

	accounts := make([]db.Account, 501)
	for i := range accounts {
		accounts[i] = db.Account{
			Name: fmt.Sprintf("acct-%03d", i), Host: "imap.example.com",
			Port: 993, User: "u", Pass: "secret",
		}
	}
	if err := gdb.CreateInBatches(&accounts, 100).Error; err != nil {
		t.Fatalf("seed accounts: %v", err)
	}
	useKeyring(t, "key-b", keyB, map[string][]byte{"key-a": keyA})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	batches := map[string]int{}
	rotationBatchHook = func(table string) {
		batches[table]++
		if table == "accounts" && batches[table] == 1 {
			cancel()
		}
	}
	if err := rotateEncryptedData(ctx, gdb, maintenanceTestLogger()); err == nil {
		t.Fatal("interrupted rotation returned nil")
	}
	rotationBatchHook = nil
	var state db.KeyRotationState
	if err := gdb.First(&state).Error; err == nil {
		t.Fatal("rotation state was written before all batches completed")
	}

	batches = map[string]int{}
	rotationBatchHook = func(table string) { batches[table]++ }
	defer func() { rotationBatchHook = nil }()
	if err := rotateEncryptedData(context.Background(), gdb, maintenanceTestLogger()); err != nil {
		t.Fatalf("resumed rotation: %v", err)
	}
	if batches["accounts"] != 2 {
		t.Errorf("accounts batches on resume = %d, want 2 (500 + 1)", batches["accounts"])
	}
	if err := gdb.First(&state).Error; err != nil {
		t.Fatalf("rotation state missing after completion: %v", err)
	}
	if state.ActiveKeyID != "key-b" {
		t.Errorf("recorded key = %q, want key-b", state.ActiveKeyID)
	}
	var raw string
	if err := gdb.Raw("SELECT pass FROM accounts WHERE name = ?", "acct-500").Scan(&raw).Error; err != nil {
		t.Fatalf("read ciphertext: %v", err)
	}
	if !strings.Contains(raw, "enc:v1:key-b:") {
		t.Error("account was not re-encrypted with the active key")
	}
}

// TestKeyRotationSkipsWhenStateMatches: a completed marker for the active key
// short-circuits the pass even if old envelopes remain (they were written by an
// interrupted upgrade and are handled the next time the key changes).
func TestKeyRotationSkipsWhenStateMatches(t *testing.T) {
	keyA := bytes.Repeat([]byte{0x33}, 32)
	keyB := bytes.Repeat([]byte{0x44}, 32)
	useKeyring(t, "key-a", keyA, nil)
	_, gdb, _, _ := newMaintenanceFixture(t)
	if err := gdb.Create(&db.Account{Name: "old", Host: "h", Port: 1, User: "u", Pass: "secret"}).Error; err != nil {
		t.Fatalf("seed account: %v", err)
	}
	useKeyring(t, "key-b", keyB, map[string][]byte{"key-a": keyA})
	if err := gdb.Create(&db.KeyRotationState{ID: 1, ActiveKeyID: "key-b"}).Error; err != nil {
		t.Fatalf("seed rotation state: %v", err)
	}

	if err := rotateEncryptedData(context.Background(), gdb, maintenanceTestLogger()); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	var raw string
	if err := gdb.Raw("SELECT pass FROM accounts WHERE name = ?", "old").Scan(&raw).Error; err != nil {
		t.Fatalf("read ciphertext: %v", err)
	}
	if !strings.Contains(raw, "enc:v1:key-a:") {
		t.Error("rotation ran although the state marker named the active key")
	}
}

// TestKeyRotationSkipsWhenAnotherSessionLeads: rotation is leader-only.
func TestKeyRotationSkipsWhenAnotherSessionLeads(t *testing.T) {
	if !testdb.Postgres(t) {
		t.Skip("needs a second Postgres session")
	}
	useKeyring(t, "key-a", bytes.Repeat([]byte{0x55}, 32), nil)
	_, gdb, _, _ := newMaintenanceFixture(t)
	lock, ok, err := gdb.AcquireLeader(context.Background(), "mailhook:key-rotation", 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("test could not take the leader lock: ok=%v err=%v", ok, err)
	}
	defer lock.Release() //nolint:errcheck

	if err := rotateEncryptedData(context.Background(), gdb, maintenanceTestLogger()); err != nil {
		t.Fatalf("non-leader rotation returned an error: %v", err)
	}
	var count int64
	if err := gdb.Model(&db.KeyRotationState{}).Count(&count).Error; err != nil {
		t.Fatalf("count state: %v", err)
	}
	if count != 0 {
		t.Errorf("non-leader wrote %d rotation state row(s)", count)
	}
}

package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
	"github.com/izm1chael/mailhook/web"
)

// ── helpers ────────────────────────────────────────────────────────────────

// backupFileTestsOnly skips tests that exercise the on-disk SQLite backup
// store: Postgres has no file backups by design.
func backupFileTestsOnly(t *testing.T) {
	t.Helper()
	if testdb.Postgres(t) {
		t.Skip("file backup store is SQLite-only; Postgres is covered by the unsupported-path test")
	}
}

func testBackupStore(t *testing.T) *BackupStore {
	t.Helper()
	store := NewBackupStore(t.TempDir())
	if err := store.Ensure(); err != nil {
		t.Fatalf("ensure backup store: %v", err)
	}
	return store
}

func createTestBackup(t *testing.T, gdb *db.DB, store *BackupStore) (BackupInfo, string) {
	t.Helper()
	info, err := store.Create(gdb, "")
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}
	return info, filepath.Join(store.Dir(), info.Name)
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}

// mutateSQLite opens a backup copy, applies fn and closes it again. The copy is
// a real SQLite file, so GORM migrations are not needed.
func mutateSQLite(t *testing.T, path string, fn func(gormDB *db.DB)) {
	t.Helper()
	gdb, err := db.Open(path)
	if err != nil {
		t.Fatalf("open backup copy: %v", err)
	}
	fn(gdb)
	if err := gdb.Close(); err != nil {
		t.Fatalf("close backup copy: %v", err)
	}
}

func validationOptions(t *testing.T, gdb *db.DB) RestoreValidationOptions {
	t.Helper()
	version, err := gdb.SchemaVersion()
	if err != nil {
		t.Fatalf("running schema version: %v", err)
	}
	return RestoreValidationOptions{MaxSchemaVersion: version}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ── backup store ───────────────────────────────────────────────────────────

func TestBackupStoreRoundTrip(t *testing.T) {
	backupFileTestsOnly(t)
	gdb := newTestDB(t)
	store := testBackupStore(t)

	info, path := createTestBackup(t, gdb, store)
	if !info.Verified {
		t.Fatalf("new backup is not verified: %+v", info)
	}
	if info.SchemaVersion == 0 {
		t.Error("new backup has no schema version")
	}
	if info.Size == 0 {
		t.Error("new backup has no size")
	}

	list, err := store.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 || list[0].Name != info.Name {
		t.Fatalf("list = %+v, want the created backup", list)
	}

	f, fi, err := store.Open(info.Name)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	header := make([]byte, 16)
	if _, err := io.ReadFull(f, header); err != nil {
		t.Fatalf("read header: %v", err)
	}
	f.Close()
	if string(header) != "SQLite format 3\x00" {
		t.Errorf("downloaded header = %q, want SQLite magic", header)
	}
	if fi.Size() != info.Size {
		t.Errorf("open size = %d, want %d", fi.Size(), info.Size)
	}

	if err := store.Delete(info.Name); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("backup file still exists after delete")
	}
	list, _ = store.List()
	if len(list) != 0 {
		t.Errorf("list after delete = %+v, want empty", list)
	}
}

func TestBackupStoreRejectsTraversalAndSymlinks(t *testing.T) {
	backupFileTestsOnly(t)
	store := testBackupStore(t)

	for _, name := range []string{
		"../evil.db",
		"/etc/passwd",
		"mailhook-backup-../evil.db",
		"mailhook-backup-x/../../evil.db",
		"mailhook-backup-x/evil.db",
		"evil.db",
		"",
	} {
		if _, _, err := store.resolve(name); err == nil {
			t.Errorf("resolve(%q) succeeded, want rejection", name)
		}
	}

	target := filepath.Join(t.TempDir(), "target.db")
	if err := os.WriteFile(target, []byte("SQLite format 3\x00"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	linkName := "mailhook-backup-link.db"
	if err := os.Symlink(target, filepath.Join(store.Dir(), linkName)); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := store.resolve(linkName); err == nil {
		t.Error("resolve followed a symlink")
	}
	if err := store.Delete(linkName); err == nil {
		t.Error("delete removed a symlink")
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("symlink target disappeared: %v", err)
	}
}

func TestBackupStoreMigratesLegacyFiles(t *testing.T) {
	backupFileTestsOnly(t)
	dir := t.TempDir()
	legacy := filepath.Join(dir, "mailhook-backup-2020-01-01.db")
	if err := os.WriteFile(legacy, []byte("old"), 0o600); err != nil {
		t.Fatalf("write legacy backup: %v", err)
	}
	stray := filepath.Join(dir, "mailhook-backup-not!allowed.db")
	if err := os.WriteFile(stray, []byte("stray"), 0o600); err != nil {
		t.Fatalf("write stray file: %v", err)
	}

	store := NewBackupStore(dir)
	if err := store.MigrateLegacy(testLogger()); err != nil {
		t.Fatalf("migrate legacy: %v", err)
	}
	if _, err := os.Stat(filepath.Join(store.Dir(), filepath.Base(legacy))); err != nil {
		t.Errorf("legacy backup not moved: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Error("legacy backup still in DataDir")
	}
	if _, err := os.Stat(stray); err != nil {
		t.Errorf("non-allowlisted file should stay: %v", err)
	}
	// Idempotent: a second run is a no-op.
	if err := store.MigrateLegacy(testLogger()); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
}

func TestBackupStoreSerializesMutations(t *testing.T) {
	backupFileTestsOnly(t)
	gdb := newTestDB(t)
	store := testBackupStore(t)

	store.mu.Lock()
	errCh := make(chan error, 1)
	go func() {
		_, err := store.Create(gdb, "")
		errCh <- err
	}()
	select {
	case err := <-errCh:
		store.mu.Unlock()
		t.Fatalf("Create ran while the store lock was held: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	store.mu.Unlock()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Create after unlock: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Create did not finish after unlock")
	}
}

func TestBackupStoreRotateKeepsPreRestoreSnapshots(t *testing.T) {
	backupFileTestsOnly(t)
	store := testBackupStore(t)
	old := time.Now().Add(-30 * 24 * time.Hour)
	for _, name := range []string{
		"mailhook-backup-2020-01-01.db",
		"mailhook-backup-pre-restore-2020-01-01T00-00-00.000000000Z.db",
	} {
		path := filepath.Join(store.Dir(), name)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	store.Rotate(7*24*time.Hour, time.Now(), testLogger())
	if _, err := os.Stat(filepath.Join(store.Dir(), "mailhook-backup-2020-01-01.db")); !os.IsNotExist(err) {
		t.Error("old daily backup was not rotated")
	}
	if _, err := os.Stat(filepath.Join(store.Dir(), "mailhook-backup-pre-restore-2020-01-01T00-00-00.000000000Z.db")); err != nil {
		t.Errorf("pre-restore safety snapshot was rotated away: %v", err)
	}
}

// ── validation ─────────────────────────────────────────────────────────────

func TestValidateBackupRejectsBadMagic(t *testing.T) {
	backupFileTestsOnly(t)
	path := filepath.Join(t.TempDir(), "not-a-db.db")
	if err := os.WriteFile(path, []byte("this is not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBackup(path, RestoreValidationOptions{}); err == nil || !strings.Contains(err.Error(), "magic") {
		t.Fatalf("err = %v, want bad magic", err)
	}
}

func TestValidateBackupRejectsCorruptDatabase(t *testing.T) {
	backupFileTestsOnly(t)
	path := filepath.Join(t.TempDir(), "corrupt.db")
	data := append([]byte("SQLite format 3\x00"), bytes.Repeat([]byte{0xAB}, 8192)...)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBackup(path, RestoreValidationOptions{}); err == nil {
		t.Fatal("corrupt database accepted")
	}
}

func TestValidateBackupSchemaVersion(t *testing.T) {
	backupFileTestsOnly(t)
	gdb := newTestDB(t)
	store := testBackupStore(t)
	_, good := createTestBackup(t, gdb, store)
	opts := validationOptions(t, gdb)

	t.Run("newer is rejected", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "newer.db")
		copyFile(t, good, path)
		mutateSQLite(t, path, func(g *db.DB) {
			if err := g.Create(&db.SchemaVersion{Version: opts.MaxSchemaVersion + 1, AppliedAt: time.Now()}).Error; err != nil {
				t.Fatalf("insert future version: %v", err)
			}
		})
		if _, err := ValidateBackup(path, opts); err == nil || !strings.Contains(err.Error(), "newer") {
			t.Fatalf("err = %v, want newer-schema rejection", err)
		}
	})

	t.Run("older is accepted", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "older.db")
		copyFile(t, good, path)
		mutateSQLite(t, path, func(g *db.DB) {
			if err := g.Exec("DELETE FROM schema_versions WHERE version = (SELECT MAX(version) FROM schema_versions)").Error; err != nil {
				t.Fatalf("drop newest version row: %v", err)
			}
		})
		validation, err := ValidateBackup(path, opts)
		if err != nil {
			t.Fatalf("older backup rejected: %v", err)
		}
		if validation.SchemaVersion != opts.MaxSchemaVersion-1 {
			t.Errorf("schema version = %d, want %d", validation.SchemaVersion, opts.MaxSchemaVersion-1)
		}
	})
}

func TestValidateBackupRequiredTables(t *testing.T) {
	backupFileTestsOnly(t)
	gdb := newTestDB(t)
	store := testBackupStore(t)
	_, good := createTestBackup(t, gdb, store)
	path := filepath.Join(t.TempDir(), "missing-table.db")
	copyFile(t, good, path)
	mutateSQLite(t, path, func(g *db.DB) {
		if err := g.Exec("DROP TABLE app_settings").Error; err != nil {
			t.Fatalf("drop app_settings: %v", err)
		}
	})
	if _, err := ValidateBackup(path, validationOptions(t, gdb)); err == nil || !strings.Contains(err.Error(), "missing required tables") {
		t.Fatalf("err = %v, want required-table rejection", err)
	}
}

func TestValidateBackupEncryptionMismatchRequiresForce(t *testing.T) {
	backupFileTestsOnly(t)
	keyA := bytes.Repeat([]byte{0x11}, 32)
	keyB := bytes.Repeat([]byte{0x22}, 32)
	if err := db.SetEncryptionKeyring("a", keyA, nil); err != nil {
		t.Fatalf("key A: %v", err)
	}
	t.Cleanup(func() { _ = db.SetEncryptionKey(nil) })

	gdb := newTestDB(t)
	encrypted := db.EncryptedString("top secret")
	value, err := encrypted.Value()
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := gdb.Save(&db.AppSetting{Key: "ntfy_url", Value: value.(string)}).Error; err != nil {
		t.Fatalf("save encrypted setting: %v", err)
	}
	store := testBackupStore(t)
	_, path := createTestBackup(t, gdb, store)
	opts := validationOptions(t, gdb)

	if err := db.SetEncryptionKeyring("b", keyB, nil); err != nil {
		t.Fatalf("key B: %v", err)
	}
	_, err = ValidateBackup(path, opts)
	var forceable *ForceableValidationError
	if !errors.As(err, &forceable) {
		t.Fatalf("err = %v, want ForceableValidationError", err)
	}

	opts.Force = true
	validation, err := ValidateBackup(path, opts)
	if err != nil {
		t.Fatalf("forced validation failed: %v", err)
	}
	if len(validation.Warnings) == 0 {
		t.Error("forced validation should report a warning")
	}
}

func TestValidateBackupAuditChainRequiresForce(t *testing.T) {
	backupFileTestsOnly(t)
	gdb := newTestDB(t)
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	if err := gdb.AuditEnterprise(&db.EnterpriseAuditLog{
		OrganizationID: org.ID, Actor: "user:admin", Action: "TEST_ACTION", ResourceType: "test",
	}); err != nil {
		t.Fatalf("seed audit row: %v", err)
	}
	store := testBackupStore(t)
	_, path := createTestBackup(t, gdb, store)

	mutateSQLite(t, path, func(g *db.DB) {
		for _, trigger := range []string{
			"enterprise_audit_logs_append_only_update",
			"enterprise_audit_logs_append_only_delete",
		} {
			if err := g.Exec("DROP TRIGGER IF EXISTS " + trigger).Error; err != nil {
				t.Fatalf("drop trigger %s: %v", trigger, err)
			}
		}
		if err := g.Model(&db.EnterpriseAuditLog{}).Where("organization_id = ?", org.ID).
			Update("actor", "user:tampered").Error; err != nil {
			t.Fatalf("tamper audit row: %v", err)
		}
	})

	opts := validationOptions(t, gdb)
	opts.OrganizationID = org.ID
	opts.CheckAuditChain = true
	_, err = ValidateBackup(path, opts)
	var forceable *ForceableValidationError
	if !errors.As(err, &forceable) {
		t.Fatalf("err = %v, want ForceableValidationError", err)
	}
	opts.Force = true
	validation, err := ValidateBackup(path, opts)
	if err != nil {
		t.Fatalf("forced validation failed: %v", err)
	}
	if len(validation.Warnings) == 0 {
		t.Error("forced audit-chain validation should report a warning")
	}
}

// ── staging ───────────────────────────────────────────────────────────────

func TestRestoreManagerStageAndCancel(t *testing.T) {
	backupFileTestsOnly(t)
	gdb := newTestDB(t)
	store := testBackupStore(t)
	gate := NewRestoreGate()
	manager := NewRestoreManager(store, gdb, gate, testLogger())
	_, source := createTestBackup(t, gdb, store)

	pending, err := manager.Stage(source, 7, "user:admin", 1)
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	if !gate.Active() {
		t.Error("gate is not active after staging")
	}
	if pending.SchemaVersion != 7 || pending.Actor != "user:admin" {
		t.Errorf("pending = %+v", pending)
	}
	if _, err := os.Stat(store.StagedPath()); err != nil {
		t.Errorf("staged file missing: %v", err)
	}
	if _, err := store.ReadPending(); err != nil {
		t.Errorf("marker unreadable: %v", err)
	}

	if err := manager.Cancel(); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if gate.Active() {
		t.Error("gate still active after cancel")
	}
	if _, err := os.Stat(store.StagedPath()); !os.IsNotExist(err) {
		t.Error("staged file still exists after cancel")
	}
	if _, err := store.ReadPending(); !os.IsNotExist(err) {
		t.Errorf("marker still exists after cancel: %v", err)
	}
}

func TestRestoreManagerRefusesWhenSafetySnapshotFails(t *testing.T) {
	backupFileTestsOnly(t)
	gdb := newTestDB(t)
	store := testBackupStore(t)
	gate := NewRestoreGate()
	manager := NewRestoreManager(store, gdb, gate, testLogger())
	_, source := createTestBackup(t, gdb, store)

	manager.SetSnapshot(func(string) (BackupInfo, error) { return BackupInfo{}, errors.New("disk full") })
	if _, err := manager.Stage(source, 1, "user:admin", 1); err == nil || !strings.Contains(err.Error(), "safety snapshot") {
		t.Fatalf("err = %v, want safety snapshot failure", err)
	}
	if gate.Active() {
		t.Error("gate entered despite snapshot failure")
	}
	if HasPendingRestore(store.dataDir) {
		t.Error("marker written despite snapshot failure")
	}
	if _, err := os.Stat(store.StagedPath()); !os.IsNotExist(err) {
		t.Error("staged file left behind after failure")
	}
}

func TestRestoreManagerRefusesWhenDiskSpaceLow(t *testing.T) {
	backupFileTestsOnly(t)
	gdb := newTestDB(t)
	store := testBackupStore(t)
	gate := NewRestoreGate()
	manager := NewRestoreManager(store, gdb, gate, testLogger())
	_, source := createTestBackup(t, gdb, store)

	manager.SetDiskFree(func(string) (uint64, error) { return 1, nil })
	if _, err := manager.Stage(source, 1, "user:admin", 1); err == nil || !strings.Contains(err.Error(), "disk space") {
		t.Fatalf("err = %v, want disk-space refusal", err)
	}
	if gate.Active() {
		t.Error("gate entered despite disk-space refusal")
	}
}

func TestRestoreManagerStageSerializesWithCreate(t *testing.T) {
	backupFileTestsOnly(t)
	gdb := newTestDB(t)
	store := testBackupStore(t)
	gate := NewRestoreGate()
	manager := NewRestoreManager(store, gdb, gate, testLogger())
	_, source := createTestBackup(t, gdb, store)

	store.mu.Lock()
	errCh := make(chan error, 1)
	go func() {
		_, err := manager.Stage(source, 1, "user:admin", 1)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		store.mu.Unlock()
		t.Fatalf("Stage ran while the store lock was held: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	store.mu.Unlock()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Stage after unlock: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Stage did not finish after unlock")
	}
	if err := manager.Cancel(); err != nil {
		t.Fatalf("cancel: %v", err)
	}
}

// ── startup consumption ───────────────────────────────────────────────────

func writePendingRestore(t *testing.T, dir string, stagedData []byte, mutate func(*PendingRestore)) (*BackupStore, string) {
	t.Helper()
	store := NewBackupStore(dir)
	if err := store.Ensure(); err != nil {
		t.Fatalf("ensure store: %v", err)
	}
	if err := os.WriteFile(store.StagedPath(), stagedData, 0o600); err != nil {
		t.Fatalf("write staged: %v", err)
	}
	pending := &PendingRestore{
		Staged: restoreStagedName, SHA256: sha256Hex(stagedData), SchemaVersion: 3,
		Actor: "user:admin", OrganizationID: 1, CreatedAt: time.Now(),
	}
	if mutate != nil {
		mutate(pending)
	}
	if err := store.WritePending(pending); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	return store, store.StagedPath()
}

func TestConsumePendingRestoreSwapsDatabase(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "mailhook.db")
	if err := os.WriteFile(live, []byte("old database"), 0o600); err != nil {
		t.Fatal(err)
	}
	stagedData := []byte("new database")
	store, _ := writePendingRestore(t, dir, stagedData, nil)

	cfg := &config.Config{DataDir: dir, DBPath: live, DBDriver: db.SQLiteDriver}
	completion, err := ConsumePendingRestore(cfg, testLogger())
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if completion == nil || completion.Actor != "user:admin" || completion.OrganizationID != 1 {
		t.Fatalf("completion = %+v", completion)
	}
	got, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("read live: %v", err)
	}
	if !bytes.Equal(got, stagedData) {
		t.Errorf("live database = %q, want staged content", got)
	}
	if _, err := os.Stat(store.StagedPath()); !os.IsNotExist(err) {
		t.Error("staged file still exists")
	}
	if _, err := os.Stat(store.MarkerPath()); !os.IsNotExist(err) {
		t.Error("marker still exists")
	}
	replaced, err := filepath.Glob(filepath.Join(dir, "replaced-*.db"))
	if err != nil || len(replaced) != 1 {
		t.Fatalf("replaced files = %v (%v), want exactly one", replaced, err)
	}
	if data, _ := os.ReadFile(replaced[0]); string(data) != "old database" {
		t.Errorf("replaced database = %q, want the old content", data)
	}

	// A second startup is a no-op.
	again, err := ConsumePendingRestore(cfg, testLogger())
	if err != nil || again != nil {
		t.Fatalf("second consume = (%v, %v), want (nil, nil)", again, err)
	}
}

func TestConsumePendingRestoreRejectsCorruptMarker(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "mailhook.db")
	if err := os.WriteFile(live, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(NewBackupStore(dir).MarkerPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DataDir: dir, DBPath: live, DBDriver: db.SQLiteDriver}
	if _, err := ConsumePendingRestore(cfg, testLogger()); err == nil {
		t.Fatal("corrupt marker accepted")
	}
	if data, _ := os.ReadFile(live); string(data) != "untouched" {
		t.Error("live database was modified despite a corrupt marker")
	}
}

func TestConsumePendingRestoreRejectsHashMismatch(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "mailhook.db")
	if err := os.WriteFile(live, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	writePendingRestore(t, dir, []byte("staged"), func(p *PendingRestore) { p.SHA256 = sha256Hex([]byte("different")) })
	cfg := &config.Config{DataDir: dir, DBPath: live, DBDriver: db.SQLiteDriver}
	if _, err := ConsumePendingRestore(cfg, testLogger()); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("err = %v, want hash mismatch", err)
	}
	if data, _ := os.ReadFile(live); string(data) != "untouched" {
		t.Error("live database was modified despite a hash mismatch")
	}
}

func TestConsumePendingRestoreRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "mailhook.db")
	if err := os.WriteFile(live, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewBackupStore(dir)
	if err := store.Ensure(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target.db")
	targetData := []byte("target")
	if err := os.WriteFile(target, targetData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, store.StagedPath()); err != nil {
		t.Fatal(err)
	}
	if err := store.WritePending(&PendingRestore{
		Staged: restoreStagedName, SHA256: sha256Hex(targetData), SchemaVersion: 1,
		Actor: "user:admin", OrganizationID: 1, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DataDir: dir, DBPath: live, DBDriver: db.SQLiteDriver}
	if _, err := ConsumePendingRestore(cfg, testLogger()); err == nil {
		t.Fatal("symlinked staged file accepted")
	}
}

func TestFinalizeRestoredDatabase(t *testing.T) {
	gdb := newTestDB(t)
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	if err := gdb.Create(&db.Session{
		TokenHash: "digest", OrganizationID: org.ID, Username: "admin", Role: db.RoleAdmin,
		CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}).Error; err != nil {
		t.Fatalf("seed session: %v", err)
	}
	dir := t.TempDir()
	completion := &RestoreCompletion{
		Actor: "user:admin", OrganizationID: org.ID, SchemaVersion: 3,
		SHA256: sha256Hex([]byte("staged")), Staged: restoreStagedName,
		Size: 6, Replaced: "replaced-1.db", CompletedAt: time.Now().UTC(),
	}
	if err := FinalizeRestoredDatabase(gdb, &config.Config{DataDir: dir}, completion, testLogger()); err != nil {
		t.Fatalf("finalize: %v", err)
	}
	var sessions int64
	if err := gdb.Model(&db.Session{}).Count(&sessions).Error; err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if sessions != 0 {
		t.Errorf("sessions after finalize = %d, want 0", sessions)
	}
	var entry db.EnterpriseAuditLog
	if err := gdb.Where("action = ?", AuditBackupRestoreCompleted).First(&entry).Error; err != nil {
		t.Fatalf("completed audit row: %v", err)
	}
	if entry.Actor != "user:admin" || entry.OrganizationID != org.ID {
		t.Errorf("audit row = %+v", entry)
	}
	if !strings.Contains(string(entry.Details), "sha256_prefix") {
		t.Errorf("audit details = %s", entry.Details)
	}
	marker, err := ReadAuditAnchorStale(dir)
	if err != nil || marker == nil || !marker.Stale {
		t.Fatalf("stale marker = (%+v, %v), want stale", marker, err)
	}
}

// ── handler ───────────────────────────────────────────────────────────────

type backupFixture struct {
	gdb        *db.DB
	cfg        *config.Config
	gate       *RestoreGate
	mw         *auth.Middleware
	sessions   *auth.Store
	h          *BackupsHandler
	org        *db.Organization
	admin      *db.User
	adminToken string
}

func newBackupFixture(t *testing.T) *backupFixture {
	t.Helper()
	dir := t.TempDir()
	gdb := newTestDB(t)
	cfg := &config.Config{DataDir: dir, DBPath: filepath.Join(dir, "mailhook.db"), DBDriver: db.SQLiteDriver}
	gate := NewRestoreGate()
	sessions := auth.NewStore(time.Hour)
	mw := auth.NewMiddleware(sessions, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	h := NewBackupsHandler(gdb, cfg, gate, mw, testLogger())

	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	hash, err := auth.HashPassword("correct horse battery")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	admin := &db.User{OrganizationID: org.ID, Username: "admin", PasswordHash: hash, Role: db.RoleAdmin}
	if err := gdb.SaveUser(admin); err != nil {
		t.Fatalf("save admin: %v", err)
	}
	token := sessions.CreateUser(admin.ID, org.ID, admin.Username, admin.Role, "192.0.2.1")
	return &backupFixture{gdb: gdb, cfg: cfg, gate: gate, mw: mw, sessions: sessions, h: h, org: org, admin: admin, adminToken: token}
}

// request runs h behind the same middleware stack as the real routes
// (Require + RequireRole(admin) + CSRF) and returns the recorder.
func (f *backupFixture) request(t *testing.T, h http.HandlerFunc, method, target string, body io.Reader, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	// The real routes are ServeMux patterns with a {name} wildcard; mirror that
	// here so handlers can use r.PathValue in unit tests too.
	trimmed := strings.Trim(target, "/")
	if i := strings.LastIndex(trimmed, "/"); i >= 0 && i+1 < len(trimmed) {
		req.SetPathValue("name", trimmed[i+1:])
	}
	req.RemoteAddr = "192.0.2.1:1234"
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: f.adminToken})
	rec := httptest.NewRecorder()
	nonce := f.mw.SetCSRFCookie(rec)
	for _, cookie := range rec.Result().Cookies() {
		req.AddCookie(cookie)
	}
	req.Header.Set("X-CSRF-Token", nonce)
	f.mw.Require(f.mw.RequireRole(db.RoleAdmin)(f.mw.CSRF(h)))(rec, req)
	return rec
}

func multipartRestoreBody(t *testing.T, file []byte, filename string, fields map[string]string) (io.Reader, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			t.Fatalf("write field: %v", err)
		}
	}
	if file != nil {
		fw, err := w.CreateFormFile("backup", filename)
		if err != nil {
			t.Fatalf("create form file: %v", err)
		}
		if _, err := fw.Write(file); err != nil {
			t.Fatalf("write form file: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	return &buf, w.FormDataContentType()
}

func (f *backupFixture) adminBackupFile(t *testing.T) (BackupInfo, []byte) {
	t.Helper()
	info, path := createTestBackup(t, f.gdb, f.h.store)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	return info, data
}

func TestBackupsHandlerCreateDownloadDeleteAudited(t *testing.T) {
	backupFileTestsOnly(t)
	f := newBackupFixture(t)

	rec := f.request(t, f.h.Create, http.MethodPost, "/api/backups", nil, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	var info BackupInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode create: %v", err)
	}

	rec = f.request(t, f.h.Download, http.MethodGet, "/api/backups/"+info.Name, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("download status = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/vnd.sqlite3" {
		t.Errorf("download content type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		t.Errorf("download disposition = %q", cd)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("download cache control = %q", cc)
	}

	rec = f.request(t, f.h.Delete, http.MethodDelete, "/api/backups/"+info.Name, nil, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d: %s", rec.Code, rec.Body.String())
	}

	for _, action := range []string{AuditBackupCreated, AuditBackupDownloaded, AuditBackupDeleted} {
		var count int64
		if err := f.gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ?", action).Count(&count).Error; err != nil {
			t.Fatalf("count audit %s: %v", action, err)
		}
		if count != 1 {
			t.Errorf("%s audit rows = %d, want 1", action, count)
		}
	}
}

func TestBackupsHandlerRestoreStagesAndAudits(t *testing.T) {
	backupFileTestsOnly(t)
	f := newBackupFixture(t)
	info, data := f.adminBackupFile(t)
	body, ct := multipartRestoreBody(t, data, info.Name, map[string]string{
		"confirm": "RESTORE", "password": "correct horse battery",
	})
	rec := f.request(t, f.h.Restore, http.MethodPost, "/api/backups/restore", body, ct)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("restore status = %d: %s", rec.Code, rec.Body.String())
	}
	if !f.gate.Active() {
		t.Error("maintenance gate not entered")
	}
	if _, err := f.h.store.ReadPending(); err != nil {
		t.Errorf("marker: %v", err)
	}
	var entry db.EnterpriseAuditLog
	if err := f.gdb.Where("action = ?", AuditBackupRestoreStaged).First(&entry).Error; err != nil {
		t.Fatalf("staged audit row: %v", err)
	}
	if !strings.Contains(string(entry.Details), "sha256_prefix") {
		t.Errorf("audit details = %s, want a sha256 prefix", entry.Details)
	}
	if strings.Contains(string(entry.Details), "correct horse battery") {
		t.Error("audit details leaked the password")
	}
	if err := f.h.restores.Cancel(); err != nil {
		t.Fatalf("cleanup cancel: %v", err)
	}
}

func TestBackupsHandlerRestoreWrongPassword(t *testing.T) {
	backupFileTestsOnly(t)
	f := newBackupFixture(t)
	info, data := f.adminBackupFile(t)
	body, ct := multipartRestoreBody(t, data, info.Name, map[string]string{
		"confirm": "RESTORE", "password": "wrong password",
	})
	rec := f.request(t, f.h.Restore, http.MethodPost, "/api/backups/restore", body, ct)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if f.gate.Active() || HasPendingRestore(f.cfg.DataDir) {
		t.Error("failed re-auth still staged a restore")
	}
}

func TestBackupsHandlerRestoreRequiresCSRF(t *testing.T) {
	backupFileTestsOnly(t)
	f := newBackupFixture(t)
	req := httptest.NewRequest(http.MethodPost, "/api/backups/restore", nil)
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: f.adminToken})
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	f.mw.Require(f.mw.RequireRole(db.RoleAdmin)(f.mw.CSRF(f.h.Restore)))(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestBackupsHandlerRestoreAdminOnly(t *testing.T) {
	backupFileTestsOnly(t)
	f := newBackupFixture(t)
	hash, err := auth.HashPassword("viewer password")
	if err != nil {
		t.Fatal(err)
	}
	viewer := &db.User{OrganizationID: f.org.ID, Username: "viewer", PasswordHash: hash, Role: db.RoleViewer}
	if err := f.gdb.SaveUser(viewer); err != nil {
		t.Fatal(err)
	}
	token := f.sessions.CreateUser(viewer.ID, f.org.ID, viewer.Username, viewer.Role, "192.0.2.1")
	req := httptest.NewRequest(http.MethodPost, "/api/backups/restore", nil)
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
	rec := httptest.NewRecorder()
	nonce := f.mw.SetCSRFCookie(rec)
	for _, cookie := range rec.Result().Cookies() {
		req.AddCookie(cookie)
	}
	req.Header.Set("X-CSRF-Token", nonce)
	f.mw.Require(f.mw.RequireRole(db.RoleAdmin)(f.mw.CSRF(f.h.Restore)))(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for a viewer", rec.Code)
	}
}

func TestBackupsHandlerRestoreUploadSizeCap(t *testing.T) {
	backupFileTestsOnly(t)
	t.Setenv(BackupMaxUploadEnv, "1024")
	f := newBackupFixture(t)
	info, data := f.adminBackupFile(t)
	if len(data) <= 1024 {
		t.Fatalf("fixture backup is only %d bytes; need more than the cap", len(data))
	}
	body, ct := multipartRestoreBody(t, data, info.Name, map[string]string{
		"confirm": "RESTORE", "password": "correct horse battery",
	})
	rec := f.request(t, f.h.Restore, http.MethodPost, "/api/backups/restore", body, ct)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413: %s", rec.Code, rec.Body.String())
	}
	if f.gate.Active() || HasPendingRestore(f.cfg.DataDir) {
		t.Error("oversized upload staged a restore")
	}
}

func TestBackupsHandlerRestoreNamedLocalBackup(t *testing.T) {
	backupFileTestsOnly(t)
	f := newBackupFixture(t)
	info, _ := f.adminBackupFile(t)
	body := strings.NewReader("name=" + info.Name + "&confirm=RESTORE&password=correct+horse+battery")
	rec := f.request(t, f.h.Restore, http.MethodPost, "/api/backups/restore", body, "application/x-www-form-urlencoded")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if err := f.h.restores.Cancel(); err != nil {
		t.Fatalf("cancel: %v", err)
	}
}

func TestBackupsHandlerBackendSupport(t *testing.T) {
	f := newBackupFixture(t)
	wantSupported := !testdb.Postgres(t)

	rec := f.request(t, f.h.List, http.MethodGet, "/api/backups", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d", rec.Code)
	}
	var list struct {
		Supported bool         `json:"supported"`
		Backups   []BackupInfo `json:"backups"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if list.Supported != wantSupported {
		t.Errorf("supported = %v, want %v", list.Supported, wantSupported)
	}

	rec = f.request(t, f.h.Create, http.MethodPost, "/api/backups", nil, "")
	if wantSupported {
		if rec.Code != http.StatusCreated {
			t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
		}
	} else {
		if rec.Code != http.StatusConflict {
			t.Fatalf("create status = %d, want 409 on Postgres: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "pg_dump") {
			t.Errorf("Postgres refusal should point at pg_dump: %s", rec.Body.String())
		}
	}
}

func TestBackupsPageRendersForBackend(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	f := newBackupFixture(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/backups", nil)
	f.h.GetPage(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("page status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if testdb.Postgres(t) {
		if !strings.Contains(body, "pg_dump") {
			t.Error("Postgres page does not show the pg_dump explanation")
		}
	} else if !strings.Contains(body, "/api/backups") {
		t.Error("SQLite page does not show the backup API wiring")
	}
}

// ── maintenance middleware ────────────────────────────────────────────────

func TestRestoreGateMiddleware(t *testing.T) {
	gate := NewRestoreGate()
	gate.Enter()
	mux := http.NewServeMux()
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	mux.HandleFunc("GET /healthz", ok)
	mux.HandleFunc("POST /healthz", ok)
	mux.HandleFunc("GET /api/backups/restore", ok)
	mux.HandleFunc("DELETE /api/backups/restore", ok)
	mux.HandleFunc("POST /api/backups", ok)
	mux.HandleFunc("GET /dashboard", ok)
	wrapped := gate.Middleware(mux)

	cases := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodPost, "/healthz", http.StatusOK},
		{http.MethodGet, "/api/backups/restore", http.StatusOK},
		{http.MethodDelete, "/api/backups/restore", http.StatusOK},
		{http.MethodPost, "/api/backups", http.StatusServiceUnavailable},
		{http.MethodGet, "/dashboard", http.StatusOK},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}

	gate.Exit()
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/backups", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("after exit: %d, want 200", rec.Code)
	}
}

// ── audit anchor stale marker ─────────────────────────────────────────────

func TestBackupAuditAnchorStaleLifecycle(t *testing.T) {
	dir := t.TempDir()
	if marker, err := ReadAuditAnchorStale(dir); err != nil || marker != nil {
		t.Fatalf("initial marker = (%v, %v), want nil", marker, err)
	}
	completion := &RestoreCompletion{
		Actor: "user:admin", OrganizationID: 2, SchemaVersion: 27,
		Replaced: "replaced-1.db", CompletedAt: time.Now().UTC(),
	}
	if err := MarkAuditAnchorsStale(dir, completion); err != nil {
		t.Fatalf("mark: %v", err)
	}
	marker, err := ReadAuditAnchorStale(dir)
	if err != nil || marker == nil || !marker.Stale {
		t.Fatalf("marker after mark = (%+v, %v)", marker, err)
	}
	if marker.Actor != "user:admin" || marker.SchemaVersion != 27 {
		t.Errorf("marker = %+v", marker)
	}
	if err := ClearAuditAnchorStale(dir); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if marker, err := ReadAuditAnchorStale(dir); err != nil || marker != nil {
		t.Fatalf("marker after clear = (%+v, %v), want nil", marker, err)
	}
}

// ── upload cap parsing ────────────────────────────────────────────────────

func TestMaxBackupUploadBytes(t *testing.T) {
	t.Setenv(BackupMaxUploadEnv, "")
	if got := MaxBackupUploadBytes(); got != DefaultBackupMaxUploadBytes {
		t.Errorf("default = %d, want %d", got, DefaultBackupMaxUploadBytes)
	}
	t.Setenv(BackupMaxUploadEnv, "12345")
	if got := MaxBackupUploadBytes(); got != 12345 {
		t.Errorf("override = %d, want 12345", got)
	}
	t.Setenv(BackupMaxUploadEnv, "not-a-number")
	if got := MaxBackupUploadBytes(); got != DefaultBackupMaxUploadBytes {
		t.Errorf("invalid = %d, want default", got)
	}
}

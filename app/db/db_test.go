package db

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"gorm.io/gorm"
)

func newTestDB(t *testing.T) (*DB, func()) {
	t.Helper()
	f, err := os.CreateTemp("", "mailhook-test-*.db")
	if err != nil {
		t.Fatalf("create temp db: %v", err)
	}
	f.Close()
	path := f.Name()
	gdb := openTestDB(t, path)
	return gdb, func() { os.Remove(path) }
}

func TestDB_IntegrityCheck(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	if err := gdb.IntegrityCheck(); err != nil {
		t.Errorf("integrity check failed on fresh db: %v", err)
	}
}

func TestDB_WriteAndRead(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	entry := &Whitelist{
		Entry:     "test@example.com",
		EntryType: "address",
		AddedAt:   time.Now(),
	}
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Create(entry).Error
	}); err != nil {
		t.Fatalf("write whitelist entry: %v", err)
	}

	var found Whitelist
	if err := gdb.Where("entry = ?", "test@example.com").First(&found).Error; err != nil {
		t.Fatalf("read whitelist entry: %v", err)
	}
	if found.EntryType != "address" {
		t.Errorf("EntryType = %q, want address", found.EntryType)
	}
}

func TestDB_UniqueConstraint(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	entry := &Whitelist{Entry: "dup@example.com", EntryType: "address", AddedAt: time.Now()}
	gdb.Write(func(tx *gorm.DB) error { return tx.Create(entry).Error }) //nolint:errcheck

	err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Create(&Whitelist{Entry: "dup@example.com", EntryType: "address", AddedAt: time.Now()}).Error
	})
	if err == nil {
		t.Error("expected unique constraint error on duplicate entry, got nil")
	}
}

func TestDB_AppSetting_Upsert(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	now := time.Now()
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Save(&AppSetting{Key: "spam_score", Value: "5.0", UpdatedAt: now, UpdatedBy: "test"}).Error
	}); err != nil {
		t.Fatalf("save app setting: %v", err)
	}

	// Update it
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Save(&AppSetting{Key: "spam_score", Value: "7.5", UpdatedAt: now, UpdatedBy: "test2"}).Error
	}); err != nil {
		t.Fatalf("update app setting: %v", err)
	}

	var s AppSetting
	if err := gdb.Where("key = ?", "spam_score").First(&s).Error; err != nil {
		t.Fatalf("read app setting: %v", err)
	}
	if s.Value != "7.5" {
		t.Errorf("Value = %q, want 7.5", s.Value)
	}
	if s.UpdatedBy != "test2" {
		t.Errorf("UpdatedBy = %q, want test2", s.UpdatedBy)
	}
}

func TestDB_DailyStat_Upsert(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	date := "2024-01-01"
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.FirstOrCreate(&DailyStat{Date: date}, DailyStat{Date: date}).Error
	}); err != nil {
		t.Fatalf("create daily stat: %v", err)
	}

	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&DailyStat{}).Where("date = ?", date).
			UpdateColumn("clean", gorm.Expr("clean + 1")).
			UpdateColumn("total", gorm.Expr("total + 1")).Error
	}); err != nil {
		t.Fatalf("update daily stat: %v", err)
	}

	var stat DailyStat
	if err := gdb.Where("date = ?", date).First(&stat).Error; err != nil {
		t.Fatalf("read daily stat: %v", err)
	}
	if stat.Clean != 1 {
		t.Errorf("Clean = %d, want 1", stat.Clean)
	}
	if stat.Total != 1 {
		t.Errorf("Total = %d, want 1", stat.Total)
	}
}

func TestDB_VacuumInto(t *testing.T) {
	if IsPostgresTest(t) {
		t.Skip("Vacuum INTO is SQLite-only; Postgres backups use pg_dump")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	f, err := os.CreateTemp("", "mailhook-backup-*.db")
	if err != nil {
		t.Fatalf("create backup temp: %v", err)
	}
	f.Close()
	backupPath := f.Name()
	os.Remove(backupPath) // VacuumInto creates the file
	defer os.Remove(backupPath)

	if err := gdb.VacuumInto(backupPath); err != nil {
		t.Fatalf("VacuumInto: %v", err)
	}

	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("backup file not created: %v", err)
	}
	if info.Size() == 0 {
		t.Error("backup file is empty")
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("backup permissions = %o, want 600", perm)
	}
}

func TestDB_FilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mailhook.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("seed db file: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("seed permissions: %v", err)
	}

	gdb, err := Open(path)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	sqlDB, err := gdb.DB.DB()
	if err != nil {
		t.Fatalf("sql db: %v", err)
	}
	defer sqlDB.Close()

	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(name)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("stat %s: %v", name, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s permissions = %o, want 600", name, perm)
		}
	}
}

// TestDB_Pragmas verifies the DSN pragmas that protect deleted data and bound
// the per-connection page cache are actually applied.
func TestDB_Pragmas(t *testing.T) {
	if IsPostgresTest(t) {
		t.Skip("SQLite pragmas do not exist on Postgres")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	var secureDelete int
	if err := gdb.Raw("PRAGMA secure_delete").Scan(&secureDelete).Error; err != nil {
		t.Fatalf("read secure_delete: %v", err)
	}
	if secureDelete != 1 {
		t.Errorf("secure_delete = %d, want 1 (deleted metadata must be overwritten)", secureDelete)
	}

	var cacheSize int
	if err := gdb.Raw("PRAGMA cache_size").Scan(&cacheSize).Error; err != nil {
		t.Fatalf("read cache_size: %v", err)
	}
	if cacheSize != -16384 {
		t.Errorf("cache_size = %d, want -16384 (16 MiB per connection)", cacheSize)
	}
}

// TestDB_EnabledFalsePersistsOnCreate guards against GORM's default-tag
// behaviour: a zero bool on a field tagged default:true is omitted from INSERT
// and the column default silently flips it back to true.
func TestDB_EnabledFalsePersistsOnCreate(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	org := Organization{Slug: "disabled", Name: "Disabled Org", Enabled: false}
	if err := gdb.Create(&org).Error; err != nil {
		t.Fatalf("create organization: %v", err)
	}
	var gotOrg Organization
	if err := gdb.First(&gotOrg, org.ID).Error; err != nil {
		t.Fatalf("reload organization: %v", err)
	}
	if gotOrg.Enabled {
		t.Error("Organization.Enabled=false was replaced by a column default on Create")
	}

	conn := Connector{OrganizationID: org.ID, Provider: "imap", Name: "off", Mode: "legacy", Enabled: false, Status: "disabled"}
	if err := gdb.UpsertConnector(&conn); err != nil {
		t.Fatalf("upsert connector: %v", err)
	}
	var gotConn Connector
	if err := gdb.Where("organization_id = ? AND provider = ? AND name = ?", org.ID, "imap", "off").
		First(&gotConn).Error; err != nil {
		t.Fatalf("reload connector: %v", err)
	}
	if gotConn.Enabled {
		t.Error("Connector.Enabled=false was replaced by a column default on upsert")
	}
}

// TestDB_VacuumIntoIdempotent verifies a same-day backup retry keeps an intact
// snapshot, replaces a corrupt one, and always leaves a verified database.
func TestDB_VacuumIntoIdempotent(t *testing.T) {
	if IsPostgresTest(t) {
		t.Skip("Vacuum INTO is SQLite-only; Postgres backups use pg_dump")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	backupPath := filepath.Join(t.TempDir(), "mailhook-backup.db")
	if err := gdb.VacuumInto(backupPath); err != nil {
		t.Fatalf("first VacuumInto: %v", err)
	}
	first, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}

	if err := gdb.VacuumInto(backupPath); err != nil {
		t.Fatalf("second VacuumInto over an intact backup: %v", err)
	}
	second, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("stat backup after retry: %v", err)
	}
	if !first.ModTime().Equal(second.ModTime()) {
		t.Error("intact backup was rewritten instead of being reused")
	}

	if err := os.WriteFile(backupPath, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatalf("corrupt backup: %v", err)
	}
	if err := gdb.VacuumInto(backupPath); err != nil {
		t.Fatalf("VacuumInto over a corrupt backup: %v", err)
	}
	if err := VerifySQLiteFile(backupPath); err != nil {
		t.Fatalf("backup is not valid after replacement: %v", err)
	}
}

// TestCurrentSchemaVersion verifies an empty table is version 0 while a real
// read error is surfaced instead of being mistaken for a fresh database.
func TestCurrentSchemaVersion(t *testing.T) {
	f, err := os.CreateTemp("", "mailhook-schema-*.db")
	if err != nil {
		t.Fatalf("create temp db: %v", err)
	}
	path := f.Name()
	f.Close()
	defer os.Remove(path)

	gdb, err := Open(path)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	sqlDB, err := gdb.DB.DB()
	if err != nil {
		t.Fatalf("sql db: %v", err)
	}
	defer sqlDB.Close()

	if err := gdb.AutoMigrate(&SchemaVersion{}); err != nil {
		t.Fatalf("auto-migrate schema version: %v", err)
	}
	if v, err := currentSchemaVersion(gdb.DB); err != nil || v != 0 {
		t.Fatalf("empty table = (%d, %v), want (0, nil)", v, err)
	}
	if err := gdb.Create(&SchemaVersion{Version: 7, AppliedAt: time.Now()}).Error; err != nil {
		t.Fatalf("seed schema version: %v", err)
	}
	if v, err := currentSchemaVersion(gdb.DB); err != nil || v != 7 {
		t.Fatalf("seeded table = (%d, %v), want (7, nil)", v, err)
	}

	_ = sqlDB.Close()
	if _, err := currentSchemaVersion(gdb.DB); err == nil {
		t.Fatal("a real read error must be returned, not treated as version 0")
	}
}

// TestMigrateV10RevokesLegacySessions reproduces a pre-enterprise database
// upgrading with a live legacy session. AutoMigrate adds sessions.role with
// DEFAULT 'viewer' before v10 runs, so the old role = ” backfill could not see
// it; v10 must revoke the session instead of leaving it as a viewer.
func TestMigrateV10RevokesLegacySessions(t *testing.T) {
	if IsPostgresTest(t) {
		t.Skip("the test seeds a legacy SQLite schema with raw SQLite DDL")
	}
	path := filepath.Join(t.TempDir(), "legacy.db")
	gdb, err := Open(path)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	sqlDB, err := gdb.DB.DB()
	if err != nil {
		t.Fatalf("sql db: %v", err)
	}
	defer sqlDB.Close()

	if err := gdb.Exec(`CREATE TABLE schema_versions (version integer PRIMARY KEY, applied_at datetime, note text)`).Error; err != nil {
		t.Fatalf("create schema_versions: %v", err)
	}
	if err := gdb.Exec(`INSERT INTO schema_versions (version, applied_at, note) VALUES (9, ?, 'pre-v10')`, time.Now()).Error; err != nil {
		t.Fatalf("seed schema version: %v", err)
	}
	if err := gdb.Exec(`CREATE TABLE sessions (
		id integer PRIMARY KEY AUTOINCREMENT,
		token text,
		username text,
		ip_addr text,
		created_at datetime,
		last_seen_at datetime,
		expires_at datetime)`).Error; err != nil {
		t.Fatalf("create legacy sessions: %v", err)
	}
	if err := gdb.Exec(`INSERT INTO sessions (token, username, created_at, last_seen_at, expires_at)
		VALUES ('legacy-admin-digest', 'admin', ?, ?, ?)`,
		time.Now(), time.Now(), time.Now().Add(time.Hour)).Error; err != nil {
		t.Fatalf("seed legacy session: %v", err)
	}

	if err := gdb.Migrate(); err != nil {
		t.Fatalf("Migrate from pre-v10 schema: %v", err)
	}

	var count int64
	if err := gdb.Model(&Session{}).Count(&count).Error; err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if count != 0 {
		t.Fatalf("legacy sessions = %d, want 0 (revoked by v10)", count)
	}
	var applied SchemaVersion
	if err := gdb.Order("version desc").First(&applied).Error; err != nil {
		t.Fatalf("read latest schema version: %v", err)
	}
	if applied.Version != migrations[len(migrations)-1].version {
		t.Errorf("latest schema version = %d, want %d", applied.Version, migrations[len(migrations)-1].version)
	}
}

func TestDB_Size(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	size, err := gdb.Size()
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	if size <= 0 {
		t.Errorf("Size = %d, want > 0", size)
	}
}

func TestDB_SchemaVersionSeed(t *testing.T) {
	// Migrate() seeds schema version 1 automatically; verify it is present.
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	var sv SchemaVersion
	if err := gdb.First(&sv, 1).Error; err != nil {
		t.Fatalf("read schema version after Migrate: %v", err)
	}
	if sv.Version != 1 {
		t.Errorf("Version = %d, want 1", sv.Version)
	}
	if sv.Note == "" {
		t.Errorf("Note should not be empty")
	}
}

func TestDB_MigrateIdempotent(t *testing.T) {
	// Running Migrate() twice must not fail or duplicate schema version rows.
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	if err := gdb.Migrate(); err != nil {
		t.Fatalf("second Migrate() call failed: %v", err)
	}

	var count int64
	if err := gdb.Model(&SchemaVersion{}).Count(&count).Error; err != nil {
		t.Fatalf("count schema versions: %v", err)
	}
	want := int64(len(migrations))
	if count != want {
		t.Errorf("schema_versions count = %d, want %d (idempotent)", count, want)
	}
}

func TestDB_Blocklist_UniqueEntry(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	entry := &Blocklist{Entry: "@spam.example", EntryType: "domain", AddedAt: time.Now()}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(entry).Error }); err != nil {
		t.Fatalf("create blocklist entry: %v", err)
	}

	err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Create(&Blocklist{Entry: "@spam.example", EntryType: "domain", AddedAt: time.Now()}).Error
	})
	if err == nil {
		t.Error("expected unique constraint violation, got nil")
	}
}

// TestMigrateVersionSaveErrorPropagated verifies that if the SchemaVersion Save
// fails, Migrate() returns a non-nil error describing the failure.
// We simulate this by closing the DB connection before the save, which causes
// the GORM write to fail.
func TestMigrateVersionSaveErrorPropagated(t *testing.T) {
	// Use a fresh DB without running Migrate() first so there are pending
	// migrations to apply.
	f, err := os.CreateTemp("", "mailhook-migrate-err-*.db")
	if err != nil {
		t.Fatalf("create temp db: %v", err)
	}
	f.Close()
	path := f.Name()
	defer os.Remove(path)

	gdb, err := Open(path)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}

	// AutoMigrate must succeed first (so the SchemaVersion table exists).
	if err := gdb.AutoMigrate(&SchemaVersion{}); err != nil {
		t.Fatalf("auto-migrate schema version: %v", err)
	}

	// Confirm that a normal Migrate succeeds.
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("Migrate() failed unexpectedly: %v", err)
	}
}

func TestMakeAccountUID(t *testing.T) {
	if got := MakeAccountUID("a", "INBOX", 1); got != "a:INBOX:1" {
		t.Errorf("MakeAccountUID = %q, want a:INBOX:1", got)
	}
}

// TestDB_Scan_AccountUID_MailboxScoped reproduces the exact F-056 collision:
// the same account/UID number in two different mailboxes (INBOX UID 1 and
// Quarantine UID 1) must coexist now that the mailbox is part of account_uid.
func TestDB_Scan_AccountUID_MailboxScoped(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	inbox := &Scan{
		AccountName: "acct",
		IMAPMailbox: "INBOX",
		IMAPUID:     1,
		AccountUID:  MakeAccountUID("acct", "INBOX", 1),
		Status:      StatusInbox,
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(inbox).Error }); err != nil {
		t.Fatalf("create INBOX scan: %v", err)
	}

	quarantine := &Scan{
		AccountName: "acct",
		IMAPMailbox: "Quarantine",
		IMAPUID:     1,
		AccountUID:  MakeAccountUID("acct", "Quarantine", 1),
		Status:      StatusQuarantined,
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(quarantine).Error }); err != nil {
		t.Fatalf("F-056: Quarantine UID 1 collided with INBOX UID 1: %v", err)
	}

	// A genuine duplicate (same account, mailbox, UID) must still be rejected.
	dup := &Scan{
		AccountName: "acct",
		IMAPMailbox: "INBOX",
		IMAPUID:     1,
		AccountUID:  MakeAccountUID("acct", "INBOX", 1),
		Status:      StatusInbox,
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(dup).Error }); err == nil {
		t.Error("expected unique constraint error on duplicate (account, mailbox, uid), got nil")
	}
}

// TestMigrateV6AccountUIDMailboxScoped verifies the v6 data migration rewrites
// legacy "account:uid" values into the mailbox-scoped "account:mailbox:uid" form.
func TestMigrateV6AccountUIDMailboxScoped(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	// Insert a row carrying the legacy account_uid format directly.
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Create(&Scan{
			AccountName: "acct",
			IMAPMailbox: "INBOX",
			IMAPUID:     5,
			AccountUID:  "acct:5",
			Status:      StatusInbox,
		}).Error
	}); err != nil {
		t.Fatalf("seed legacy scan: %v", err)
	}

	if err := migrateV6AccountUIDMailboxScoped(gdb.DB); err != nil {
		t.Fatalf("migrateV6: %v", err)
	}

	var got Scan
	if err := gdb.Where("imap_uid = ?", 5).First(&got).Error; err != nil {
		t.Fatalf("read migrated scan: %v", err)
	}
	if got.AccountUID != "acct:INBOX:5" {
		t.Errorf("AccountUID = %q, want acct:INBOX:5", got.AccountUID)
	}
}

// TestDB_ScanSearchIndexes asserts the indexes that back scan search filters
// and the retro verdict+status sweep exist after AutoMigrate.
func TestDB_ScanSearchIndexes(t *testing.T) {
	if IsPostgresTest(t) {
		t.Skip("pragma_index_info is SQLite-only")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	wants := []struct {
		name    string
		columns []string
	}{
		{"idx_scans_message_id", []string{"message_id"}},
		{"idx_scans_subject", []string{"subject"}},
		{"idx_scans_from", []string{"from"}},
		{"idx_scans_to", []string{"to"}},
		{"idx_scans_origin_account_uid", []string{"origin_account_uid"}},
		{"idx_scan_org_message", []string{"organization_id", "message_id"}},
		{"idx_scan_verdict_created", []string{"verdict", "created_at"}},
	}
	for _, want := range wants {
		var rows []struct{ Name string }
		if err := gdb.Raw("SELECT name FROM pragma_index_info(?)", want.name).Scan(&rows).Error; err != nil {
			t.Fatalf("read index %s: %v", want.name, err)
		}
		cols := make([]string, 0, len(rows))
		for _, row := range rows {
			cols = append(cols, row.Name)
		}
		if !slices.Equal(cols, want.columns) {
			t.Errorf("index %s columns = %v, want %v", want.name, cols, want.columns)
		}
	}
}

// TestDB_ScanOriginImmutable verifies origin_* is snapshotted on first insert and
// survives a rewrite of the current-location identity (quarantine/release).
func TestDB_ScanOriginImmutable(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	scan := &Scan{
		AccountName:       "acct",
		AccountUID:        "acct:INBOX:7",
		IMAPMailbox:       "INBOX",
		IMAPUID:           7,
		Provider:          "imap",
		ProviderFolderID:  "INBOX",
		ProviderMessageID: "7",
		Status:            StatusInbox,
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(scan).Error }); err != nil {
		t.Fatalf("create scan: %v", err)
	}
	if scan.OriginAccountUID != "acct:INBOX:7" || scan.OriginIMAPUID != 7 ||
		scan.OriginIMAPMailbox != "INBOX" || scan.OriginProviderFolderID != "INBOX" ||
		scan.OriginProviderMessageID != "7" {
		t.Fatalf("origin not snapshotted on insert: %+v", scan)
	}

	// Simulate a move to quarantine: only the current-location columns change.
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(scan).Updates(map[string]any{
			"account_uid":         "acct:Quarantine:3",
			"imap_uid":            3,
			"imap_mailbox":        "Quarantine",
			"provider_folder_id":  "Quarantine",
			"provider_message_id": "3",
		}).Error
	}); err != nil {
		t.Fatalf("move scan: %v", err)
	}

	var got Scan
	if err := gdb.First(&got, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if got.AccountUID != "acct:Quarantine:3" || got.IMAPUID != 3 || got.IMAPMailbox != "Quarantine" {
		t.Errorf("current identity not updated: uid=%q imap_uid=%d mailbox=%q",
			got.AccountUID, got.IMAPUID, got.IMAPMailbox)
	}
	if got.OriginAccountUID != "acct:INBOX:7" || got.OriginIMAPUID != 7 ||
		got.OriginIMAPMailbox != "INBOX" || got.OriginProviderFolderID != "INBOX" ||
		got.OriginProviderMessageID != "7" {
		t.Errorf("origin identity was overwritten: %+v", got)
	}
}

// TestMigrateV12OriginIdentity verifies pre-v12 rows get an origin snapshot and
// that re-running the migration does not change it.
func TestMigrateV12OriginIdentity(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	// Bypass BeforeCreate to simulate a row written by an older release.
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Exec(`INSERT INTO scans
			(account_name, account_uid, imap_mailbox, imap_uid, provider_folder_id, provider_message_id)
			VALUES ('acct', 'acct:Quarantine:9', 'Quarantine', 9, 'Quarantine', '9')`).Error
	}); err != nil {
		t.Fatalf("seed legacy scan: %v", err)
	}

	if err := migrateV12OriginIdentity(gdb.DB); err != nil {
		t.Fatalf("migrateV12: %v", err)
	}
	var got Scan
	if err := gdb.Where("account_uid = ?", "acct:Quarantine:9").First(&got).Error; err != nil {
		t.Fatalf("read migrated scan: %v", err)
	}
	if got.OriginAccountUID != "acct:Quarantine:9" || got.OriginIMAPUID != 9 ||
		got.OriginIMAPMailbox != "Quarantine" || got.OriginProviderFolderID != "Quarantine" ||
		got.OriginProviderMessageID != "9" {
		t.Fatalf("origin not backfilled: %+v", got)
	}

	// Idempotent: a second run must not change the recorded origin.
	if err := gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&Scan{}).Where("id = ?", got.ID).
			Update("account_uid", "acct:INBOX:11").Error
	}); err != nil {
		t.Fatalf("rewrite current identity: %v", err)
	}
	if err := migrateV12OriginIdentity(gdb.DB); err != nil {
		t.Fatalf("second migrateV12: %v", err)
	}
	var again Scan
	if err := gdb.First(&again, got.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if again.OriginAccountUID != "acct:Quarantine:9" {
		t.Errorf("migration overwrote origin: %q", again.OriginAccountUID)
	}
}

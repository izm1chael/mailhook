package db

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// sqliteDialect keeps the historical single-file SQLite behaviour: WAL mode,
// a small read pool and serialized writes.
type sqliteDialect struct{}

func (sqliteDialect) Name() string { return SQLiteDriver }

// pragmasDSN holds all per-connection pragmas baked into the SQLite DSN so they
// are applied atomically at connection-open time, before any statement executes.
// _auto_vacuum=INCREMENTAL enables page-level reclaim via PRAGMA incremental_vacuum
// without a full blocking VACUUM; _journal_mode=WAL allows concurrent reads.
// _txlock=immediate makes write transactions take the write lock up front,
// avoiding SQLITE_BUSY_SNAPSHOT when a deferred transaction upgrades to a writer.
// _secure_delete=on overwrites deleted cells (mail metadata, session digests,
// credentials) so they cannot be recovered from free pages. _cache_size is a
// per-connection limit: 16 MiB × the 4-connection pool caps the page cache at
// 64 MiB, enough for hot indexes without the 256 MiB worst case of 64 MiB each.
const pragmasDSN = "?_journal_mode=WAL&_busy_timeout=5000&_synchronous=NORMAL" +
	"&_foreign_keys=on&_cache_size=-16384&_temp_store=MEMORY&_auto_vacuum=INCREMENTAL" +
	"&_secure_delete=on&_txlock=immediate"

func (sqliteDialect) Open(cfg DBConfig) gorm.Dialector {
	// Embed all pragmas in the DSN so they apply to every connection at open time.
	// This avoids pragma drift: if the pool ever briefly had >1 connection, pragmas
	// applied via db.Exec() might miss some connections.
	return sqlite.Open("file:" + cfg.DSN + pragmasDSN)
}

func (sqliteDialect) ConfigurePool(sqlDB *sql.DB, cfg DBConfig) {
	open, idle := cfg.MaxOpenConns, cfg.MaxIdleConns
	if open <= 0 {
		open = 4
	}
	if idle <= 0 {
		idle = open
	}
	if idle > open {
		idle = open
	}
	// Allow multiple concurrent readers; WAL mode supports them alongside one
	// writer. Writes are serialized via DB.writeMu.
	sqlDB.SetMaxOpenConns(open)
	sqlDB.SetMaxIdleConns(idle)
	if cfg.ConnMaxLifetime > 0 {
		sqlDB.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	}
	if cfg.ConnMaxIdleTime > 0 {
		sqlDB.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)
	}
}

func (sqliteDialect) Search() SearchSupport           { return sqliteSearch{} }
func (sqliteDialect) AuditGuards() AuditGuardSupport  { return sqliteAuditGuards{} }
func (sqliteDialect) Maintenance() MaintenanceSupport { return sqliteMaintenance{} }
func (sqliteDialect) LikeClause(column string) string { return column + " LIKE ?" }
func (sqliteDialect) LockXact(*gorm.DB, string) error { return nil }

// TryLockSession is a no-op: SQLite is a single embedded file and DB.writeMu
// already serializes writers inside this process.
func (sqliteDialect) TryLockSession(*gorm.DB, string) (func() error, bool, error) {
	return func() error { return nil }, true, nil
}

// AcquireLeader is a no-op as well: one process owns the embedded database, so
// it is always the leader and the lease can never be lost before Release.
func (sqliteDialect) AcquireLeader(context.Context, *gorm.DB, string, time.Duration) (*LeaderLock, bool, error) {
	return newNoopLeaderLock(), true, nil
}

// secureSQLiteFiles restricts a SQLite database and its WAL/shared-memory
// sidecars to the owner. Sidecars may not exist yet; missing files are skipped.
func secureSQLiteFiles(path string) error {
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(name, 0o600); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("chmod %s: %w", name, err)
		}
	}
	return nil
}

// ── search (FTS5) ───────────────────────────────────────────────────────────

// scansFTSTable is the external-content FTS5 index over scans (see migration
// v22). It is keyed by rowid = scans.id and kept in sync by triggers.
const scansFTSTable = "scans_fts"

type sqliteSearch struct{}

// Available reports whether the scans_fts virtual table exists. FTS5 is a
// compile-time option of the SQLite driver (mattn/go-sqlite3 needs the
// sqlite_fts5 build tag), so a binary without it keeps working and search
// falls back to LIKE.
func (sqliteSearch) Available(gdb *gorm.DB) bool {
	if gdb == nil {
		return false
	}
	var n int64
	err := gdb.Raw(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, scansFTSTable).Scan(&n).Error
	return err == nil && n > 0
}

func (sqliteSearch) Apply(q *gorm.DB, raw string) (*gorm.DB, bool) {
	if match := EscapeFTSQuery(raw); match != "" && (sqliteSearch{}).Available(q) {
		return q.
			Joins("JOIN "+scansFTSTable+" ON "+scansFTSTable+".rowid = scans.id").
			Where(scansFTSTable+" MATCH ?", match).
			Order("bm25(" + scansFTSTable + ")"), true
	}
	return applyLikeScanSearch(q, raw), false
}

func (sqliteSearch) WithSnippet(q *gorm.DB) *gorm.DB {
	return q.Select("scans.*, snippet(" + scansFTSTable + ", -1, '<mark>', '</mark>', '…', 20) AS search_snippet")
}

// scanFTSCreate builds the external-content FTS5 index over scans. The indexed
// columns are the message metadata searched from the UI and API: subject,
// sender (from_address in the search vocabulary is the physical scans."from"
// column), recipient, message id and account name. External content means the
// index stores no second copy of the text; snippet() and 'rebuild' read values
// back from scans by rowid = scans.id.
const scanFTSCreate = `CREATE VIRTUAL TABLE IF NOT EXISTS scans_fts USING fts5(
	subject, "from", "to", message_id, account_name,
	content='scans', content_rowid='id', tokenize='unicode61')`

// scanFTSTriggers keep the index in sync with every insert, update (including
// the pipeline's ON CONFLICT DO UPDATE upsert) and delete on scans. The special
// 'delete' command must receive the exact old column values, which is why the
// update trigger removes before re-inserting.
var scanFTSTriggers = []string{
	`CREATE TRIGGER IF NOT EXISTS scans_fts_ai AFTER INSERT ON scans BEGIN
		INSERT INTO scans_fts(rowid, subject, "from", "to", message_id, account_name)
		VALUES (new.id, new.subject, new."from", new."to", new.message_id, new.account_name);
	END`,
	`CREATE TRIGGER IF NOT EXISTS scans_fts_ad AFTER DELETE ON scans BEGIN
		INSERT INTO scans_fts(scans_fts, rowid, subject, "from", "to", message_id, account_name)
		VALUES ('delete', old.id, old.subject, old."from", old."to", old.message_id, old.account_name);
	END`,
	`CREATE TRIGGER IF NOT EXISTS scans_fts_au AFTER UPDATE ON scans BEGIN
		INSERT INTO scans_fts(scans_fts, rowid, subject, "from", "to", message_id, account_name)
		VALUES ('delete', old.id, old.subject, old."from", old."to", old.message_id, old.account_name);
		INSERT INTO scans_fts(rowid, subject, "from", "to", message_id, account_name)
		VALUES (new.id, new.subject, new."from", new."to", new.message_id, new.account_name);
	END`,
}

// Ensure idempotently creates the FTS table, (re)installs its triggers and
// backfills the index the first time the table appears. It is called from
// migration v22 and again after every migrate run because AutoMigrate can
// rebuild scans and silently drop triggers attached to the old table.
func (sqliteSearch) Ensure(gdb *gorm.DB) error {
	var exists int64
	if err := gdb.Raw(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'scans_fts'`).
		Scan(&exists).Error; err != nil {
		return fmt.Errorf("inspect scans_fts: %w", err)
	}
	if exists == 0 {
		if err := gdb.Exec(scanFTSCreate).Error; err != nil {
			// The SQLite build has no FTS5 module: degrade to LIKE search.
			if strings.Contains(err.Error(), "no such module") {
				return nil
			}
			return fmt.Errorf("create scans_fts: %w", err)
		}
	}
	for _, stmt := range scanFTSTriggers {
		if err := gdb.Exec(stmt).Error; err != nil {
			return fmt.Errorf("install scans_fts trigger: %w", err)
		}
	}
	if exists == 0 {
		if err := gdb.Exec(`INSERT INTO scans_fts(scans_fts) VALUES('rebuild')`).Error; err != nil {
			return fmt.Errorf("backfill scans_fts: %w", err)
		}
	}
	return nil
}

// ── body search (FTS5 over scan_bodies) ───────────────────────────────────

// scanBodiesFTSTable is the external-content FTS5 index over scan_bodies
// (see migration v25). It is keyed by rowid = scan_bodies.scan_id and kept in
// sync by triggers, so the content is never stored twice.
const scanBodiesFTSTable = "scan_bodies_fts"

func (sqliteSearch) BodyAvailable(gdb *gorm.DB) bool {
	if gdb == nil {
		return false
	}
	var n int64
	err := gdb.Raw(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, scanBodiesFTSTable).Scan(&n).Error
	return err == nil && n > 0
}

func (sqliteSearch) ApplyBody(q *gorm.DB, raw string) (*gorm.DB, bool) {
	if match := EscapeFTSQuery(raw); match != "" && (sqliteSearch{}).BodyAvailable(q) {
		return q.
			Joins("JOIN "+scanBodiesFTSTable+" ON "+scanBodiesFTSTable+".rowid = scans.id").
			Where(scanBodiesFTSTable+" MATCH ?", match).
			Order("bm25(" + scanBodiesFTSTable + ")"), true
	}
	return applyLikeBodySearch(q, raw), false
}

func (sqliteSearch) WithBodySnippet(q *gorm.DB) *gorm.DB {
	return q.Select("scans.*, snippet(" + scanBodiesFTSTable + ", -1, '<mark>', '</mark>', '…', 20) AS search_snippet")
}

// scanBodiesFTSCreate builds the external-content FTS5 index over scan_bodies.
// content_rowid is the primary key scan_id, so rowid joins are direct.
const scanBodiesFTSCreate = `CREATE VIRTUAL TABLE IF NOT EXISTS scan_bodies_fts USING fts5(
	content, content='scan_bodies', content_rowid='scan_id', tokenize='unicode61')`

// scanBodiesFTSTriggers keep the body index in sync with the pipeline's
// upsert, backfill marker rows and retention deletes. The update trigger must
// remove the old row with its exact old values before inserting the new one.
var scanBodiesFTSTriggers = []string{
	`CREATE TRIGGER IF NOT EXISTS scan_bodies_fts_ai AFTER INSERT ON scan_bodies BEGIN
		INSERT INTO scan_bodies_fts(rowid, content) VALUES (new.scan_id, new.content);
	END`,
	`CREATE TRIGGER IF NOT EXISTS scan_bodies_fts_ad AFTER DELETE ON scan_bodies BEGIN
		INSERT INTO scan_bodies_fts(scan_bodies_fts, rowid, content) VALUES ('delete', old.scan_id, old.content);
	END`,
	`CREATE TRIGGER IF NOT EXISTS scan_bodies_fts_au AFTER UPDATE ON scan_bodies BEGIN
		INSERT INTO scan_bodies_fts(scan_bodies_fts, rowid, content) VALUES ('delete', old.scan_id, old.content);
		INSERT INTO scan_bodies_fts(rowid, content) VALUES (new.scan_id, new.content);
	END`,
}

// EnsureBody idempotently creates the body FTS table, (re)installs its
// triggers and backfills the index the first time the table appears. It runs
// from migration v25 and again after every Migrate because AutoMigrate can
// rebuild scan_bodies and drop triggers attached to the old table.
func (sqliteSearch) EnsureBody(gdb *gorm.DB) error {
	var exists int64
	if err := gdb.Raw(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, scanBodiesFTSTable).
		Scan(&exists).Error; err != nil {
		return fmt.Errorf("inspect scan_bodies_fts: %w", err)
	}
	if exists == 0 {
		if err := gdb.Exec(scanBodiesFTSCreate).Error; err != nil {
			// The SQLite build has no FTS5 module: degrade to LIKE search.
			if strings.Contains(err.Error(), "no such module") {
				return nil
			}
			return fmt.Errorf("create scan_bodies_fts: %w", err)
		}
	}
	for _, stmt := range scanBodiesFTSTriggers {
		if err := gdb.Exec(stmt).Error; err != nil {
			return fmt.Errorf("install scan_bodies_fts trigger: %w", err)
		}
	}
	if exists == 0 {
		if err := gdb.Exec(`INSERT INTO scan_bodies_fts(scan_bodies_fts) VALUES('rebuild')`).Error; err != nil {
			return fmt.Errorf("backfill scan_bodies_fts: %w", err)
		}
	}
	return nil
}

// ── audit guards ────────────────────────────────────────────────────────────

// sqliteAuditGuards makes the audit tables append-only at the storage layer,
// so even a compromised application process (or a direct sqlite3 edit) cannot
// rewrite history without dropping a trigger first. Tests that intentionally
// tamper drop the trigger explicitly.
var sqliteAuditGuardStatements = []string{
	`CREATE TRIGGER IF NOT EXISTS audit_logs_append_only_update BEFORE UPDATE ON audit_logs
		BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END`,
	`CREATE TRIGGER IF NOT EXISTS audit_logs_append_only_delete BEFORE DELETE ON audit_logs
		BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END`,
	`CREATE TRIGGER IF NOT EXISTS enterprise_audit_logs_append_only_update BEFORE UPDATE ON enterprise_audit_logs
		BEGIN SELECT RAISE(ABORT, 'enterprise_audit_logs is append-only'); END`,
	`CREATE TRIGGER IF NOT EXISTS enterprise_audit_logs_append_only_delete BEFORE DELETE ON enterprise_audit_logs
		BEGIN SELECT RAISE(ABORT, 'enterprise_audit_logs is append-only'); END`,
}

type sqliteAuditGuards struct{}

func (sqliteAuditGuards) Install(gdb *gorm.DB) error {
	for _, stmt := range sqliteAuditGuardStatements {
		if err := gdb.Exec(stmt).Error; err != nil {
			return fmt.Errorf("install audit guard: %w", err)
		}
	}
	return nil
}

func (sqliteAuditGuards) Drop(tx *gorm.DB) error {
	return dropTriggerNames(tx, "DROP TRIGGER IF EXISTS ")
}

// dropTriggerNames removes every append-only trigger name shared by both
// dialects. SQLite has no TRUNCATE triggers, so their DROP is a no-op there;
// Postgres drops the extra truncate guards too.
func dropTriggerNames(tx *gorm.DB, prefix string) error {
	for _, name := range []string{
		"audit_logs_append_only_update", "audit_logs_append_only_delete", "audit_logs_append_only_truncate",
		"enterprise_audit_logs_append_only_update", "enterprise_audit_logs_append_only_delete", "enterprise_audit_logs_append_only_truncate",
	} {
		stmt := prefix + name
		if DialectOf(tx).Name() == PostgresDriver {
			table := "audit_logs"
			if strings.HasPrefix(name, "enterprise_") {
				table = "enterprise_audit_logs"
			}
			stmt += " ON " + table
		}
		if err := tx.Exec(stmt).Error; err != nil {
			return fmt.Errorf("drop audit guard %s: %w", name, err)
		}
	}
	return nil
}

// ── maintenance ────────────────────────────────────────────────────────────

type sqliteMaintenance struct{}

// IntegrityCheck runs SQLite integrity_check and returns nil if the database is healthy.
func (sqliteMaintenance) IntegrityCheck(gdb *gorm.DB) error {
	var result string
	if err := gdb.Raw("PRAGMA integrity_check").Scan(&result).Error; err != nil {
		return fmt.Errorf("integrity_check failed: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("integrity_check returned: %s", result)
	}
	return nil
}

// VerifySQLiteFile opens an existing SQLite database read-only and runs
// PRAGMA integrity_check. It is used to validate backups before they are
// trusted (or before older backups are rotated away).
func VerifySQLiteFile(path string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	gdb, err := gorm.Open(sqlite.Open("file:"+path+"?mode=ro"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return fmt.Errorf("open %s read-only: %w", path, err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return fmt.Errorf("get sql.DB for %s: %w", path, err)
	}
	defer sqlDB.Close()
	var result string
	if err := gdb.Raw("PRAGMA integrity_check").Scan(&result).Error; err != nil {
		return fmt.Errorf("integrity_check %s: %w", path, err)
	}
	if result != "ok" {
		return fmt.Errorf("integrity_check %s returned: %s", path, result)
	}
	return nil
}

// Backup creates a compacted copy of the database at destPath using SQLite's
// online backup API (VACUUM INTO). Safe to call while readers/writers are
// active; the destination is always a consistent snapshot. The backup is
// chmod'ed to 0600 because it contains the same secrets as the live database.
//
// The operation is idempotent per destination: if destPath already holds a
// database that passes integrity_check it is left untouched, so a retried or
// same-day maintenance run does not fail on an existing file. A corrupt
// existing file is replaced, and a newly written snapshot is verified before
// Backup reports success.
func (sqliteMaintenance) Backup(gdb *gorm.DB, destPath string) error {
	if _, err := os.Stat(destPath); err == nil {
		if verifyErr := VerifySQLiteFile(destPath); verifyErr == nil {
			return nil // an intact snapshot for this destination already exists
		}
		if err := os.Remove(destPath); err != nil {
			return fmt.Errorf("remove corrupt backup %s: %w", destPath, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat backup %s: %w", destPath, err)
	}
	if err := gdb.Exec("VACUUM INTO ?", destPath).Error; err != nil {
		return err
	}
	if err := VerifySQLiteFile(destPath); err != nil {
		return fmt.Errorf("verify backup: %w", err)
	}
	if err := os.Chmod(destPath, 0o600); err != nil {
		return fmt.Errorf("secure backup %s: %w", destPath, err)
	}
	return nil
}

// Vacuum runs VACUUM to reclaim unused SQLite pages and defragment the file.
func (sqliteMaintenance) Vacuum(gdb *gorm.DB) error {
	return gdb.Exec("VACUUM").Error
}

// Size returns the current database file size in bytes.
func (sqliteMaintenance) Size(gdb *gorm.DB) (int64, error) {
	var pageCount, pageSize int64
	if err := gdb.Raw("PRAGMA page_count").Scan(&pageCount).Error; err != nil {
		return 0, err
	}
	if err := gdb.Raw("PRAGMA page_size").Scan(&pageSize).Error; err != nil {
		return 0, err
	}
	return pageCount * pageSize, nil
}

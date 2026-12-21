package db

import (
	"fmt"
	"sync"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// DB wraps a gorm.DB. On SQLite reads run concurrently via a small connection
// pool (WAL allows multiple concurrent readers) and writes are serialized
// through a mutex so only one write transaction is in-flight at a time, which
// prevents SQLITE_BUSY under concurrent write load without needing
// MaxOpenConns(1) for the whole pool. On Postgres the mutex is not taken: MVCC,
// row locks and the audit advisory locks coordinate writers.
type DB struct {
	*gorm.DB
	dialect Dialect
	writeMu sync.Mutex
}

// Open opens (or creates) the SQLite database at the given path, applies WAL-mode
// pragmas, and returns a ready-to-use DB. It is the historical entry point; new
// code that supports both backends should call OpenConfig.
func Open(path string) (*DB, error) {
	return OpenConfig(DBConfig{Driver: SQLiteDriver, DSN: path})
}

// OpenConfig opens a database for the configured driver (SQLite by default,
// Postgres when cfg.Driver is postgres) and applies the pool settings.
func OpenConfig(cfg DBConfig) (*DB, error) {
	dialect, err := DialectFor(cfg.Driver)
	if err != nil {
		return nil, err
	}
	gormCfg := &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	}
	gdb, err := gorm.Open(dialect.Open(cfg), gormCfg)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dialect.Name(), err)
	}

	sqlDB, err := gdb.DB()
	if err != nil {
		return nil, fmt.Errorf("get sql.DB: %w", err)
	}
	if err := sqlDB.Ping(); err != nil {
		return nil, fmt.Errorf("ping %s: %w", dialect.Name(), err)
	}
	// SQLite creates the database file (and WAL/SHM sidecars) on first
	// connection; tighten their permissions because the database holds
	// credentials and mail metadata that must not be world-readable.
	if dialect.Name() == SQLiteDriver {
		if err := secureSQLiteFiles(cfg.DSN); err != nil {
			return nil, err
		}
	}
	dialect.ConfigurePool(sqlDB, cfg)
	return &DB{DB: gdb, dialect: dialect}, nil
}

// Dialect returns the database-specific seam backing this handle.
func (d *DB) Dialect() Dialect { return d.dialect }

// SchemaVersion returns the highest applied migration version. It is 0 for a
// database that has never been migrated.
func (d *DB) SchemaVersion() (int, error) { return currentSchemaVersion(d.DB) }

// OpenReadOnly opens an existing SQLite database file without write access. It
// is used to inspect backups (schema version, table inventory, audit chains)
// before a restore is allowed to touch the live database. Callers close it with
// Close.
func OpenReadOnly(path string) (*DB, error) {
	gormCfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	gdb, err := gorm.Open(sqlite.Open("file:"+path+"?mode=ro&_busy_timeout=5000"), gormCfg)
	if err != nil {
		return nil, fmt.Errorf("open %s read-only: %w", path, err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return nil, fmt.Errorf("get sql.DB for %s: %w", path, err)
	}
	if err := sqlDB.Ping(); err != nil {
		return nil, fmt.Errorf("ping %s: %w", path, err)
	}
	return &DB{DB: gdb, dialect: sqliteDialect{}}, nil
}

// Close releases the underlying connection pool.
func (d *DB) Close() error {
	if d == nil || d.DB == nil {
		return nil
	}
	sqlDB, err := d.DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// Write executes fn inside a database transaction. On SQLite the write mutex
// serializes concurrent callers so only one write transaction is in-flight at a
// time, preventing SQLITE_BUSY under write contention. On Postgres transactions
// run concurrently (the mutex is a no-op) and correctness comes from MVCC, row
// locks and advisory locks. fn runs atomically: if it returns an error the
// transaction is rolled back.
func (d *DB) Write(fn func(tx *gorm.DB) error) error {
	if d.dialect.Name() == SQLiteDriver {
		d.writeMu.Lock()
		defer d.writeMu.Unlock()
	}
	return d.DB.Transaction(fn)
}

// QuickCheck runs a cheap liveness probe (SELECT 1) suitable for /health polling.
// Full integrity_check is O(DB size) and reserved for scheduled maintenance.
func (d *DB) QuickCheck() error {
	return d.Raw("SELECT 1").Scan(new(int)).Error
}

// IntegrityCheck runs the dialect's integrity check and returns nil if the
// database is healthy. On SQLite this is PRAGMA integrity_check; on Postgres it
// is a liveness probe (server-side checks are the DBA's responsibility).
func (d *DB) IntegrityCheck() error {
	return d.dialect.Maintenance().IntegrityCheck(d.DB)
}

// VacuumInto creates a compacted copy of a SQLite database at destPath (see
// MaintenanceSupport.Backup). It is unsupported on Postgres.
func (d *DB) VacuumInto(destPath string) error {
	return d.dialect.Maintenance().Backup(d.DB, destPath)
}

// Vacuum reclaims unused space: SQLite VACUUM or Postgres VACUUM (ANALYZE).
func (d *DB) Vacuum() error {
	return d.dialect.Maintenance().Vacuum(d.DB)
}

// Size returns the current database size in bytes.
func (d *DB) Size() (int64, error) {
	return d.dialect.Maintenance().Size(d.DB)
}

// TryLockSession is the package-level form of Dialect.TryLockSession.
func (d *DB) TryLockSession(key string) (func() error, bool, error) {
	return d.dialect.TryLockSession(d.DB, key)
}

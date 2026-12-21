package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Driver names accepted by OpenConfig and MAILHOOK_DB_DRIVER. SQLite stays the
// default so existing deployments upgrade without configuration changes.
const (
	SQLiteDriver   = "sqlite"
	PostgresDriver = "postgres"
)

// DBConfig selects the database backend and its connection settings. Zero
// values fall back to the dialect defaults (see each dialect's ConfigurePool).
type DBConfig struct {
	Driver string // sqlite | postgres
	DSN    string // SQLite file path or Postgres connection string

	MaxOpenConns     int
	MaxIdleConns     int
	ConnMaxLifetime  time.Duration
	ConnMaxIdleTime  time.Duration
	StatementTimeout time.Duration
}

// Dialect is MailHook's small database-specific seam. It deliberately is not a
// gorm.Dialector: GORM keeps owning SQL generation, while MailHook owns the few
// places where the two backends genuinely differ (search index, append-only
// audit guards, maintenance commands and advisory locking).
type Dialect interface {
	Name() string
	// Open returns the GORM dialector for one connection string.
	Open(cfg DBConfig) gorm.Dialector
	// ConfigurePool applies connection-pool limits to the opened *sql.DB.
	ConfigurePool(sqlDB *sql.DB, cfg DBConfig)
	Search() SearchSupport
	AuditGuards() AuditGuardSupport
	Maintenance() MaintenanceSupport
	// LockXact takes a transaction-scoped lock, serializing writers that share
	// the same key for the duration of tx.
	LockXact(tx *gorm.DB, key string) error
	// TryLockSession attempts a session-scoped lock without blocking. The
	// returned release function must be called to unlock (it is a no-op when
	// locked is false). It lets a single instance run migrations or maintenance.
	TryLockSession(gdb *gorm.DB, key string) (release func() error, locked bool, err error)
	// AcquireLeader attempts a long-lived cluster-wide singleton lease for
	// key (see LeaderLock). It reports whether this process is the leader.
	AcquireLeader(ctx context.Context, gdb *gorm.DB, key string, ttl time.Duration) (*LeaderLock, bool, error)
	// LikeClause returns the case-insensitive contains-match fragment for
	// column, including its placeholder: `col ILIKE ?` on Postgres and
	// `col LIKE ?` on SQLite (whose LIKE is already case-insensitive for
	// ASCII). Callers escape LIKE wildcards in the pattern.
	LikeClause(column string) string
}

// SearchSupport is the full-text search strategy for one dialect.
type SearchSupport interface {
	// Available reports whether the search index exists in this database.
	Available(gdb *gorm.DB) bool
	// Apply adds the free-text filter to a scans query. It reports whether the
	// indexed (ranked) path was used instead of the LIKE fallback.
	Apply(q *gorm.DB, raw string) (*gorm.DB, bool)
	// WithSnippet adds the highlighted snippet projection used by
	// ScanSearchHit. Call it only when Apply reported the indexed path.
	WithSnippet(q *gorm.DB) *gorm.DB
	// Ensure idempotently creates/refreshes the index and its sync triggers.
	Ensure(gdb *gorm.DB) error

	// BodyAvailable reports whether the body-content index exists.
	BodyAvailable(gdb *gorm.DB) bool
	// ApplyBody adds the free-text filter over scan_bodies.content to a scans
	// query. It reports whether the indexed (ranked) path was used instead of
	// the LIKE fallback.
	ApplyBody(q *gorm.DB, raw string) (*gorm.DB, bool)
	// WithBodySnippet adds the highlighted body snippet projection. Call it
	// only when ApplyBody reported the indexed path.
	WithBodySnippet(q *gorm.DB) *gorm.DB
	// EnsureBody idempotently creates/refreshes the body index and its sync
	// triggers.
	EnsureBody(gdb *gorm.DB) error
}

// AuditGuardSupport installs the storage-level append-only guards on the audit
// tables. Both dialects use the same trigger names so operators and tests find
// the same objects regardless of backend.
type AuditGuardSupport interface {
	Install(gdb *gorm.DB) error
	Drop(tx *gorm.DB) error
}

// MaintenanceSupport is the dialect's set of operational database commands.
type MaintenanceSupport interface {
	IntegrityCheck(gdb *gorm.DB) error
	Backup(gdb *gorm.DB, destPath string) error
	Vacuum(gdb *gorm.DB) error
	Size(gdb *gorm.DB) (int64, error)
}

// DialectFor resolves a configured driver name to its dialect.
func DialectFor(name string) (Dialect, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", SQLiteDriver:
		return sqliteDialect{}, nil
	case PostgresDriver:
		return postgresDialect{}, nil
	default:
		return nil, fmt.Errorf("unsupported database driver %q (want %s or %s)", name, SQLiteDriver, PostgresDriver)
	}
}

// DialectOf returns the dialect backing an existing GORM handle. It is what
// package-level helpers and migrations use, where only *gorm.DB is available.
func DialectOf(gdb *gorm.DB) Dialect {
	if gdb != nil && gdb.Dialector != nil && gdb.Dialector.Name() == PostgresDriver {
		return postgresDialect{}
	}
	return sqliteDialect{}
}

// IsPostgres reports whether gdb talks to Postgres.
func IsPostgres(gdb *gorm.DB) bool {
	return DialectOf(gdb).Name() == PostgresDriver
}

// LikeClause is the package-level form of Dialect.LikeClause.
func LikeClause(gdb *gorm.DB, column string) string {
	return DialectOf(gdb).LikeClause(column)
}

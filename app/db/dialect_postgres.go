package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// postgresDialect adapts MailHook to PostgreSQL. Unlike SQLite there is no
// per-process write lock: MVCC plus row locks (or SKIP LOCKED) coordinate
// writers, and advisory locks serialize the audit hash chains.
type postgresDialect struct{}

func (postgresDialect) Name() string { return PostgresDriver }

func (postgresDialect) Open(cfg DBConfig) gorm.Dialector {
	dsn := cfg.DSN
	if cfg.StatementTimeout > 0 {
		// statement_timeout is a server GUC; pgx forwards unknown DSN keys as
		// startup parameters, so every pooled connection gets the limit.
		dsn = withRuntimeParam(dsn, "statement_timeout",
			strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10))
	}
	return postgres.Open(dsn)
}

// withRuntimeParam adds key=value to a Postgres URL or keyword/value DSN
// without overriding an explicit setting from the operator.
func withRuntimeParam(dsn, key, value string) string {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return dsn
		}
		query := u.Query()
		if query.Get(key) == "" {
			query.Set(key, value)
			u.RawQuery = query.Encode()
		}
		return u.String()
	}
	for _, field := range strings.Fields(dsn) {
		if strings.HasPrefix(field, key+"=") {
			return dsn
		}
	}
	return strings.TrimSpace(dsn + " " + key + "=" + value)
}

func (postgresDialect) ConfigurePool(sqlDB *sql.DB, cfg DBConfig) {
	open, idle := cfg.MaxOpenConns, cfg.MaxIdleConns
	if open <= 0 {
		open = 20
	}
	if idle <= 0 {
		idle = 10
	}
	if idle > open {
		idle = open
	}
	lifeTime := cfg.ConnMaxLifetime
	if lifeTime <= 0 {
		lifeTime = 30 * time.Minute
	}
	idleTime := cfg.ConnMaxIdleTime
	if idleTime <= 0 {
		idleTime = 5 * time.Minute
	}
	sqlDB.SetMaxOpenConns(open)
	sqlDB.SetMaxIdleConns(idle)
	sqlDB.SetConnMaxLifetime(lifeTime)
	sqlDB.SetConnMaxIdleTime(idleTime)
}

func (postgresDialect) Search() SearchSupport           { return postgresSearch{} }
func (postgresDialect) AuditGuards() AuditGuardSupport  { return postgresAuditGuards{} }
func (postgresDialect) Maintenance() MaintenanceSupport { return postgresMaintenance{} }
func (postgresDialect) LikeClause(column string) string { return column + " ILIKE ?" }

// ── locking ────────────────────────────────────────────────────────────────

// advisoryLockExpr renders the advisory-lock key for one placeholder: the
// logical lock name hashed together with the current schema. The schema is part
// of the key so independent databases (or per-test schemas in one cluster)
// never contend, and every lock site uses the same expression.
func advisoryLockExpr(placeholder string) string {
	return "hashtextextended(" + placeholder + " || ':' || current_schema(), 0)"
}

// LockXact takes a transaction-scoped advisory lock keyed by the logical lock
// name and the current schema.
func (postgresDialect) LockXact(tx *gorm.DB, key string) error {
	if tx == nil {
		return errors.New("advisory lock requires a transaction")
	}
	if err := tx.Exec(`SELECT pg_advisory_xact_lock(`+advisoryLockExpr("?")+`)`, key).Error; err != nil {
		return fmt.Errorf("acquire advisory lock %q: %w", key, err)
	}
	return nil
}

// TryLockSession takes a session-scoped advisory lock on a dedicated
// connection outside the main pool, so a migration cannot starve the pool it
// is about to use (even MAILHOOK_DB_MAX_OPEN_CONNS=1 stays safe). Closing the
// connection without unlocking would leak the lock back into the pool, so
// release always unlocks first.
func (postgresDialect) TryLockSession(gdb *gorm.DB, key string) (func() error, bool, error) {
	dialector, ok := gdb.Dialector.(*postgres.Dialector)
	if !ok || dialector.Config == nil {
		return nil, false, errors.New("session lock requires the Postgres driver")
	}
	lockDB, err := sql.Open("pgx", dialector.DSN)
	if err != nil {
		return nil, false, err
	}
	lockDB.SetMaxOpenConns(1)
	lockDB.SetMaxIdleConns(1)
	ctx := context.Background()
	conn, err := lockDB.Conn(ctx)
	if err != nil {
		lockDB.Close()
		return nil, false, err
	}
	var locked bool
	if err := conn.QueryRowContext(ctx,
		`SELECT pg_try_advisory_lock(`+advisoryLockExpr("$1")+`)`, key).Scan(&locked); err != nil {
		conn.Close()
		lockDB.Close()
		return nil, false, err
	}
	if !locked {
		conn.Close()
		lockDB.Close()
		return func() error { return nil }, false, nil
	}
	release := func() error {
		var unlocked bool
		unlockErr := conn.QueryRowContext(ctx,
			`SELECT pg_advisory_unlock(`+advisoryLockExpr("$1")+`)`, key).Scan(&unlocked)
		closeErr := conn.Close()
		dbCloseErr := lockDB.Close()
		if unlockErr != nil {
			return unlockErr
		}
		if closeErr != nil {
			return closeErr
		}
		if dbCloseErr != nil {
			return dbCloseErr
		}
		if !unlocked {
			return fmt.Errorf("advisory lock %q was not held", key)
		}
		return nil
	}
	return release, true, nil
}

// AcquireLeader takes a long-lived singleton lease on a dedicated connection.
// The session advisory lock (schema-scoped like every other lock) is the
// authority; the epoch in cluster_leases is bumped only while holding it, so it
// is a monotonic fencing token across leader changes.
func (postgresDialect) AcquireLeader(ctx context.Context, gdb *gorm.DB, key string, ttl time.Duration) (*LeaderLock, bool, error) {
	dialector, ok := gdb.Dialector.(*postgres.Dialector)
	if !ok || dialector.Config == nil {
		return nil, false, errors.New("leader lock requires the Postgres driver")
	}
	if ttl <= 0 {
		ttl = defaultLeaderTTL
	}
	lockDB, err := sql.Open("pgx", dialector.DSN)
	if err != nil {
		return nil, false, err
	}
	lockDB.SetMaxOpenConns(1)
	lockDB.SetMaxIdleConns(1)
	conn, err := lockDB.Conn(ctx)
	if err != nil {
		lockDB.Close()
		return nil, false, err
	}
	var locked bool
	if err := conn.QueryRowContext(ctx,
		`SELECT pg_try_advisory_lock(`+advisoryLockExpr("$1")+`)`, key).Scan(&locked); err != nil {
		conn.Close()
		lockDB.Close()
		return nil, false, fmt.Errorf("try leader lock %q: %w", key, err)
	}
	if !locked {
		conn.Close()
		lockDB.Close()
		return nil, false, nil
	}
	epoch, err := bumpLeaseEpoch(ctx, conn, key, ttl)
	if err != nil {
		// Best effort: give the lock back immediately instead of waiting for
		// this connection to be garbage collected.
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(`+advisoryLockExpr("$1")+`)`, key) // #nosec G202 -- advisoryLockExpr is a constant SQL fragment and key is a bound $1 argument
		conn.Close()
		lockDB.Close()
		return nil, false, err
	}
	l := &LeaderLock{
		key:    key,
		epoch:  epoch,
		conn:   conn,
		sqlDB:  lockDB,
		lost:   make(chan struct{}),
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
		leader: true,
	}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	go l.heartbeatLoop(ttl)
	return l, true, nil
}

// ── search (tsvector) ──────────────────────────────────────────────────────

const (
	// postgresSearchColumn is the generated tsvector column on scans. It is
	// created by Ensure rather than a GORM model field so AutoMigrate never
	// tries to manage the expression or the GIN index.
	postgresSearchColumn = "search_tsv"
	// searchRawKey carries the raw query on the GORM statement so
	// WithSnippet can highlight without changing its public signature.
	searchRawKey = "mailhook:search:raw"
)

type postgresSearch struct{}

// scanSearchVector renders the weighted tsvector expression for the searched
// message metadata. prefix is "NEW." inside the trigger and "" for backfills.
func scanSearchVector(prefix string) string {
	return fmt.Sprintf(`setweight(to_tsvector('simple', coalesce(%[1]ssubject, '')), 'A') ||
		setweight(to_tsvector('simple', coalesce(%[1]s"from", '')), 'B') ||
		setweight(to_tsvector('simple', coalesce(%[1]s"to", '')), 'B') ||
		setweight(to_tsvector('simple', coalesce(%[1]smessage_id, '')), 'C') ||
		setweight(to_tsvector('simple', coalesce(%[1]saccount_name, '')), 'C')`,
		prefix)
}

func (postgresSearch) Available(gdb *gorm.DB) bool {
	if gdb == nil {
		return false
	}
	var exists int64
	err := gdb.Raw(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'scans' AND column_name = ?`,
		postgresSearchColumn).Scan(&exists).Error
	return err == nil && exists > 0
}

// Ensure idempotently creates the tsvector column, its GIN index and the
// trigger that keeps it in sync, then backfills rows the trigger has not seen.
func (postgresSearch) Ensure(gdb *gorm.DB) error {
	var exists int64
	if err := gdb.Raw(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'scans' AND column_name = ?`,
		postgresSearchColumn).Scan(&exists).Error; err != nil {
		return fmt.Errorf("inspect scans.%s: %w", postgresSearchColumn, err)
	}
	if exists == 0 {
		if err := gdb.Exec(`ALTER TABLE scans ADD COLUMN ` + postgresSearchColumn + ` tsvector`).Error; err != nil {
			return fmt.Errorf("add scans.%s: %w", postgresSearchColumn, err)
		}
	}
	if err := gdb.Exec(`CREATE OR REPLACE FUNCTION scans_search_tsv_refresh() RETURNS trigger AS $$
BEGIN
	NEW.` + postgresSearchColumn + ` := ` + scanSearchVector("NEW.") + `;
	RETURN NEW;
END
$$ LANGUAGE plpgsql`).Error; err != nil {
		return fmt.Errorf("create scans tsvector function: %w", err)
	}
	if err := gdb.Exec(`DROP TRIGGER IF EXISTS scans_search_tsv_biu ON scans`).Error; err != nil {
		return fmt.Errorf("drop scans tsvector trigger: %w", err)
	}
	if err := gdb.Exec(`CREATE TRIGGER scans_search_tsv_biu BEFORE INSERT OR UPDATE ON scans
		FOR EACH ROW EXECUTE FUNCTION scans_search_tsv_refresh()`).Error; err != nil {
		return fmt.Errorf("install scans tsvector trigger: %w", err)
	}
	if err := gdb.Exec(`CREATE INDEX IF NOT EXISTS idx_scans_search_tsv ON scans USING GIN (` + postgresSearchColumn + `)`).Error; err != nil {
		return fmt.Errorf("create scans tsvector index: %w", err)
	}
	if err := gdb.Exec(`UPDATE scans SET ` + postgresSearchColumn + ` = ` + scanSearchVector("") +
		` WHERE ` + postgresSearchColumn + ` IS NULL`).Error; err != nil {
		return fmt.Errorf("backfill scans tsvector: %w", err)
	}
	return nil
}

func (postgresSearch) Apply(q *gorm.DB, raw string) (*gorm.DB, bool) {
	if !(postgresSearch{}).Available(q) {
		return applyLikeScanSearch(q, raw), false
	}
	q = q.Where("scans.search_tsv @@ plainto_tsquery('simple', ?)", raw).
		Order(clause.OrderBy{Expression: clause.Expr{
			SQL:  "ts_rank_cd(scans.search_tsv, plainto_tsquery('simple', ?)) DESC",
			Vars: []any{raw},
		}})
	return q.Set(searchRawKey, raw), true
}

func (postgresSearch) WithSnippet(q *gorm.DB) *gorm.DB {
	raw, _ := q.Get(searchRawKey)
	text, _ := raw.(string)
	return q.Select(`scans.*, ts_headline('simple',
		concat_ws(' ', scans.subject, scans."from", scans."to", scans.message_id, scans.account_name),
		plainto_tsquery('simple', ?),
		'StartSel=<mark>, StopSel=</mark>, MaxWords=20, MinWords=4') AS search_snippet`, text)
}

// ── body search (tsvector over scan_bodies) ───────────────────────────────

// postgresBodySearchColumn is the generated tsvector column on scan_bodies.
// Like scans.search_tsv it is created by EnsureBody, not by a GORM model field,
// so AutoMigrate never manages the expression or the GIN index.
const postgresBodySearchColumn = "content_tsv"

func (postgresSearch) BodyAvailable(gdb *gorm.DB) bool {
	if gdb == nil {
		return false
	}
	var exists int64
	err := gdb.Raw(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'scan_bodies' AND column_name = ?`,
		postgresBodySearchColumn).Scan(&exists).Error
	return err == nil && exists > 0
}

// EnsureBody idempotently creates the tsvector column, its GIN index and the
// trigger that keeps it in sync, then backfills rows the trigger has not seen.
func (postgresSearch) EnsureBody(gdb *gorm.DB) error {
	var exists int64
	if err := gdb.Raw(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'scan_bodies' AND column_name = ?`,
		postgresBodySearchColumn).Scan(&exists).Error; err != nil {
		return fmt.Errorf("inspect scan_bodies.%s: %w", postgresBodySearchColumn, err)
	}
	if exists == 0 {
		if err := gdb.Exec(`ALTER TABLE scan_bodies ADD COLUMN ` + postgresBodySearchColumn + ` tsvector`).Error; err != nil {
			return fmt.Errorf("add scan_bodies.%s: %w", postgresBodySearchColumn, err)
		}
	}
	if err := gdb.Exec(`CREATE OR REPLACE FUNCTION scan_bodies_search_tsv_refresh() RETURNS trigger AS $$
BEGIN
	NEW.` + postgresBodySearchColumn + ` := to_tsvector('simple', coalesce(NEW.content, ''));
	RETURN NEW;
END
$$ LANGUAGE plpgsql`).Error; err != nil {
		return fmt.Errorf("create scan_bodies tsvector function: %w", err)
	}
	if err := gdb.Exec(`DROP TRIGGER IF EXISTS scan_bodies_search_tsv_biu ON scan_bodies`).Error; err != nil {
		return fmt.Errorf("drop scan_bodies tsvector trigger: %w", err)
	}
	if err := gdb.Exec(`CREATE TRIGGER scan_bodies_search_tsv_biu BEFORE INSERT OR UPDATE ON scan_bodies
		FOR EACH ROW EXECUTE FUNCTION scan_bodies_search_tsv_refresh()`).Error; err != nil {
		return fmt.Errorf("install scan_bodies tsvector trigger: %w", err)
	}
	if err := gdb.Exec(`CREATE INDEX IF NOT EXISTS idx_scan_bodies_search_tsv ON scan_bodies USING GIN (` +
		postgresBodySearchColumn + `)`).Error; err != nil {
		return fmt.Errorf("create scan_bodies tsvector index: %w", err)
	}
	if err := gdb.Exec(`UPDATE scan_bodies SET ` + postgresBodySearchColumn +
		` = to_tsvector('simple', coalesce(content, '')) WHERE ` + postgresBodySearchColumn + ` IS NULL`).Error; err != nil {
		return fmt.Errorf("backfill scan_bodies tsvector: %w", err)
	}
	return nil
}

func (postgresSearch) ApplyBody(q *gorm.DB, raw string) (*gorm.DB, bool) {
	if !(postgresSearch{}).BodyAvailable(q) {
		return applyLikeBodySearch(q, raw), false
	}
	q = q.Joins("JOIN scan_bodies ON scan_bodies.scan_id = scans.id").
		Where("scan_bodies.content_tsv @@ plainto_tsquery('simple', ?)", raw).
		Order(clause.OrderBy{Expression: clause.Expr{
			SQL:  "ts_rank_cd(scan_bodies.content_tsv, plainto_tsquery('simple', ?)) DESC",
			Vars: []any{raw},
		}})
	return q.Set(searchRawKey, raw), true
}

func (postgresSearch) WithBodySnippet(q *gorm.DB) *gorm.DB {
	raw, _ := q.Get(searchRawKey)
	text, _ := raw.(string)
	return q.Select(`scans.*, ts_headline('simple', scan_bodies.content, plainto_tsquery('simple', ?),
		'StartSel=<mark>, StopSel=</mark>, MaxWords=20, MinWords=4') AS search_snippet`, text)
}

// ── audit guards ───────────────────────────────────────────────────────────

// postgresAuditGuards installs the same trigger names as SQLite plus TRUNCATE
// guards (SQLite has no TRUNCATE, Postgres would otherwise let a single
// TRUNCATE erase the chain).
var postgresAuditGuardStatements = []string{
	`CREATE OR REPLACE FUNCTION mailhook_audit_append_only() RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END
$$ LANGUAGE plpgsql`,
	`DROP TRIGGER IF EXISTS audit_logs_append_only_update ON audit_logs`,
	`CREATE TRIGGER audit_logs_append_only_update BEFORE UPDATE ON audit_logs
		FOR EACH ROW EXECUTE FUNCTION mailhook_audit_append_only()`,
	`DROP TRIGGER IF EXISTS audit_logs_append_only_delete ON audit_logs`,
	`CREATE TRIGGER audit_logs_append_only_delete BEFORE DELETE ON audit_logs
		FOR EACH ROW EXECUTE FUNCTION mailhook_audit_append_only()`,
	`DROP TRIGGER IF EXISTS audit_logs_append_only_truncate ON audit_logs`,
	`CREATE TRIGGER audit_logs_append_only_truncate BEFORE TRUNCATE ON audit_logs
		FOR EACH STATEMENT EXECUTE FUNCTION mailhook_audit_append_only()`,
	`DROP TRIGGER IF EXISTS enterprise_audit_logs_append_only_update ON enterprise_audit_logs`,
	`CREATE TRIGGER enterprise_audit_logs_append_only_update BEFORE UPDATE ON enterprise_audit_logs
		FOR EACH ROW EXECUTE FUNCTION mailhook_audit_append_only()`,
	`DROP TRIGGER IF EXISTS enterprise_audit_logs_append_only_delete ON enterprise_audit_logs`,
	`CREATE TRIGGER enterprise_audit_logs_append_only_delete BEFORE DELETE ON enterprise_audit_logs
		FOR EACH ROW EXECUTE FUNCTION mailhook_audit_append_only()`,
	`DROP TRIGGER IF EXISTS enterprise_audit_logs_append_only_truncate ON enterprise_audit_logs`,
	`CREATE TRIGGER enterprise_audit_logs_append_only_truncate BEFORE TRUNCATE ON enterprise_audit_logs
		FOR EACH STATEMENT EXECUTE FUNCTION mailhook_audit_append_only()`,
}

type postgresAuditGuards struct{}

func (postgresAuditGuards) Install(gdb *gorm.DB) error {
	for _, stmt := range postgresAuditGuardStatements {
		if err := gdb.Exec(stmt).Error; err != nil {
			return fmt.Errorf("install audit guard: %w", err)
		}
	}
	return nil
}

func (postgresAuditGuards) Drop(tx *gorm.DB) error {
	return dropTriggerNames(tx, "DROP TRIGGER IF EXISTS ")
}

// ── maintenance ────────────────────────────────────────────────────────────

type postgresMaintenance struct{}

// IntegrityCheck is a liveness probe on Postgres: logical corruption checks are
// the server's (and pg_amcheck's) job, not something a client can do cheaply.
func (postgresMaintenance) IntegrityCheck(gdb *gorm.DB) error {
	return gdb.Raw("SELECT 1").Scan(new(int)).Error
}

// Backup is not implemented for Postgres: consistent logical/physical backups
// are produced by pg_dump / pg_basebackup with the deployment's credentials.
func (postgresMaintenance) Backup(*gorm.DB, string) error {
	return errors.New("file backups are not supported for Postgres; use pg_dump or pg_basebackup")
}

// Vacuum reclaims dead tuples and refreshes planner statistics. It cannot run
// inside a transaction, so callers must invoke it on the bare connection.
func (postgresMaintenance) Vacuum(gdb *gorm.DB) error {
	return gdb.Exec("VACUUM (ANALYZE)").Error
}

// Size returns the on-disk size of the current database in bytes.
func (postgresMaintenance) Size(gdb *gorm.DB) (int64, error) {
	var size int64
	err := gdb.Raw("SELECT pg_database_size(current_database())").Scan(&size).Error
	return size, err
}

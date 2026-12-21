// Package testdb opens MailHook's test databases. The suite runs on SQLite by
// default and against a real Postgres when MAILHOOK_TEST_DB_DRIVER=postgres and
// MAILHOOK_TEST_POSTGRES_DSN are set. Each Postgres test gets its own schema
// (search_path) so tests stay isolated and can run in parallel.
package testdb

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/db"
)

// Environment variables selecting the test backend.
const (
	DriverEnv = "MAILHOOK_TEST_DB_DRIVER"
	DSNEnv    = "MAILHOOK_TEST_POSTGRES_DSN"
)

// Postgres reports whether the suite targets Postgres. It is the guard for
// SQLite-only tests (PRAGMA, VACUUM INTO, FTS5 internals, sqlite_master).
func Postgres(t *testing.T) bool {
	t.Helper()
	return strings.EqualFold(strings.TrimSpace(os.Getenv(DriverEnv)), db.PostgresDriver)
}

// OpenPath opens the suite database: the SQLite file at sqlitePath by default,
// or a fresh Postgres schema when configured. On Postgres sqlitePath is
// ignored; the schema is dropped when the test ends.
func OpenPath(t *testing.T, sqlitePath string) (*db.DB, error) {
	t.Helper()
	_, gdb, err := OpenPathWithTarget(t, sqlitePath)
	return gdb, err
}

// OpenPathWithTarget is OpenPath plus the CLI target for the same database:
// the SQLite path, or the Postgres DSN pinned to the freshly created test
// schema. Commands that open the database themselves (cmd/learnmodel) use it so
// their tests run on both backends.
func OpenPathWithTarget(t *testing.T, sqlitePath string) (string, *db.DB, error) {
	t.Helper()
	driver := strings.ToLower(strings.TrimSpace(os.Getenv(DriverEnv)))
	if driver == "" || driver == db.SQLiteDriver {
		gdb, err := db.Open(sqlitePath)
		return sqlitePath, gdb, err
	}
	if driver != db.PostgresDriver {
		t.Fatalf("%s=%q is not supported (want sqlite or postgres)", DriverEnv, driver)
	}
	dsn := strings.TrimSpace(os.Getenv(DSNEnv))
	if dsn == "" {
		t.Fatalf("%s=postgres requires %s", DriverEnv, DSNEnv)
	}

	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("random schema name: %w", err)
	}
	schema := "mailhook_test_" + hex.EncodeToString(raw)

	admin, err := db.OpenConfig(db.DBConfig{Driver: db.PostgresDriver, DSN: dsn, MaxOpenConns: 2, MaxIdleConns: 1})
	if err != nil {
		return "", nil, err
	}
	if err := admin.Exec(fmt.Sprintf("CREATE SCHEMA %q", schema)).Error; err != nil { // #nosec G201 -- schema is generated hex, never user input
		return "", nil, fmt.Errorf("create test schema %s: %w", schema, err)
	}
	t.Cleanup(func() {
		if err := admin.Exec(fmt.Sprintf("DROP SCHEMA IF EXISTS %q CASCADE", schema)).Error; err != nil { // #nosec G201 -- schema is generated hex, never user input
			t.Errorf("drop test schema %s: %v", schema, err)
		}
		if sqlDB, err := admin.DB.DB(); err == nil {
			sqlDB.Close()
		}
	})

	target := withSearchPath(dsn, schema)
	gdb, err := db.OpenConfig(db.DBConfig{
		Driver:       db.PostgresDriver,
		DSN:          target,
		MaxOpenConns: 4,
		MaxIdleConns: 2,
	})
	if err != nil {
		return "", nil, err
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			sqlDB.Close()
		}
	})
	return target, gdb, nil
}

// withSearchPath points a Postgres DSN at one test schema. pgx forwards the
// unknown key as a startup parameter, so every pooled connection uses it.
func withSearchPath(dsn, schema string) string {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return dsn
		}
		query := u.Query()
		query.Set("search_path", schema)
		u.RawQuery = query.Encode()
		return u.String()
	}
	return strings.TrimSpace(dsn) + " search_path=" + schema
}

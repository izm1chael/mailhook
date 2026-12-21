package db

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Test database selection. The suite runs on SQLite by default and against a
// real Postgres when MAILHOOK_TEST_DB_DRIVER=postgres and
// MAILHOOK_TEST_POSTGRES_DSN is set. Every Postgres test gets its own schema
// (search_path) so tests stay isolated and can run in parallel.
const (
	testDriverEnv = "MAILHOOK_TEST_DB_DRIVER"
	testDSNEnv    = "MAILHOOK_TEST_POSTGRES_DSN"
)

// testPostgresDSN returns the Postgres DSN for this test, or "" when the suite
// is running on SQLite.
func testPostgresDSN(t *testing.T) string {
	t.Helper()
	driver := strings.ToLower(strings.TrimSpace(os.Getenv(testDriverEnv)))
	if driver == "" || driver == SQLiteDriver {
		return ""
	}
	if driver != PostgresDriver {
		t.Fatalf("%s=%q is not supported (want sqlite or postgres)", testDriverEnv, driver)
	}
	dsn := strings.TrimSpace(os.Getenv(testDSNEnv))
	if dsn == "" {
		t.Fatalf("%s=postgres requires %s", testDriverEnv, testDSNEnv)
	}
	return dsn
}

// IsPostgresTest reports whether this test run targets Postgres, for skipping
// SQLite-only tests (PRAGMA, VACUUM INTO, FTS5 internals, sqlite_master).
func IsPostgresTest(t *testing.T) bool {
	t.Helper()
	return testPostgresDSN(t) != ""
}

// openTestDB opens the test database and runs migrations: a SQLite file at
// sqlitePath by default, or a fresh Postgres schema when configured. Cleanup
// is registered with t.
func openTestDB(t *testing.T, sqlitePath string) *DB {
	t.Helper()
	dsn := testPostgresDSN(t)
	if dsn == "" {
		gdb, err := Open(sqlitePath)
		if err != nil {
			t.Fatalf("open sqlite: %v", err)
		}
		if err := gdb.Migrate(); err != nil {
			t.Fatalf("migrate sqlite: %v", err)
		}
		t.Cleanup(func() {
			sqlDB, _ := gdb.DB.DB()
			sqlDB.Close()
		})
		return gdb
	}
	return openPostgresTestDB(t, dsn)
}

// openPostgresTestDB creates an isolated schema, opens the pool with
// search_path pointing at it, migrates and schedules DROP SCHEMA ... CASCADE.
func openPostgresTestDB(t *testing.T, dsn string) *DB {
	t.Helper()
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("random schema name: %v", err)
	}
	schema := "mailhook_test_" + hex.EncodeToString(raw)

	admin, err := gorm.Open(postgresDialect{}.Open(DBConfig{Driver: PostgresDriver, DSN: dsn}), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	if err := admin.Exec(fmt.Sprintf("CREATE SCHEMA %q", schema)).Error; err != nil { // #nosec G201 -- schema is generated hex, never user input
		t.Fatalf("create test schema %s: %v", schema, err)
	}
	t.Cleanup(func() {
		if err := admin.Exec(fmt.Sprintf("DROP SCHEMA IF EXISTS %q CASCADE", schema)).Error; err != nil { // #nosec G201 -- schema is generated hex, never user input
			t.Errorf("drop test schema %s: %v", schema, err)
		}
		if sqlDB, err := admin.DB(); err == nil {
			sqlDB.Close()
		}
	})

	gdb, err := OpenConfig(DBConfig{
		Driver:           PostgresDriver,
		DSN:              withRuntimeParam(dsn, "search_path", schema),
		MaxOpenConns:     4,
		MaxIdleConns:     2,
		StatementTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("open postgres test database: %v", err)
	}
	t.Cleanup(func() {
		sqlDB, _ := gdb.DB.DB()
		sqlDB.Close()
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate postgres: %v", err)
	}
	return gdb
}

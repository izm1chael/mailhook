package db

import (
	"strings"
	"testing"
)

// TestOpenConfigRejectsUnknownDriver keeps a typo in MAILHOOK_DB_DRIVER from
// silently falling back to SQLite.
func TestOpenConfigRejectsUnknownDriver(t *testing.T) {
	if _, err := OpenConfig(DBConfig{Driver: "mysql", DSN: "whatever"}); err == nil {
		t.Fatal("OpenConfig accepted an unsupported driver")
	}
}

// TestWithRuntimeParam covers Postgres DSN rewriting for statement_timeout:
// URL and keyword/value forms, and an operator-provided value is never
// overridden.
func TestWithRuntimeParam(t *testing.T) {
	cases := []struct {
		name, dsn, key, value, want string
	}{
		{"url", "postgres://u:p@host:5432/db?sslmode=disable", "statement_timeout", "30000",
			"postgres://u:p@host:5432/db?sslmode=disable&statement_timeout=30000"},
		{"url keeps explicit", "postgres://u@host/db?statement_timeout=5000", "statement_timeout", "30000",
			"postgres://u@host/db?statement_timeout=5000"},
		{"keyword", "host=db user=u dbname=mailhook", "statement_timeout", "30000",
			"host=db user=u dbname=mailhook statement_timeout=30000"},
		{"keyword keeps explicit", "host=db statement_timeout=5000", "statement_timeout", "30000",
			"host=db statement_timeout=5000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := withRuntimeParam(tc.dsn, tc.key, tc.value); got != tc.want {
				t.Errorf("withRuntimeParam(%q) = %q, want %q", tc.dsn, got, tc.want)
			}
		})
	}
}

// TestPostgresStatementTimeoutApplied proves the statement timeout reaches the
// server as a startup parameter on every pooled connection.
func TestPostgresStatementTimeoutApplied(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("statement_timeout is a Postgres setting")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	var timeout string
	if err := gdb.Raw("SHOW statement_timeout").Scan(&timeout).Error; err != nil {
		t.Fatalf("show statement_timeout: %v", err)
	}
	if timeout != "30s" {
		t.Errorf("statement_timeout = %q, want 30s", timeout)
	}
}

// TestPostgresAuditTruncateGuard verifies the Postgres-only TRUNCATE guard:
// without it a single statement could erase both audit tables.
func TestPostgresAuditTruncateGuard(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("SQLite has no TRUNCATE")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	for _, table := range []string{"audit_logs", "enterprise_audit_logs"} {
		err := gdb.Exec("TRUNCATE " + table).Error
		if err == nil {
			t.Errorf("TRUNCATE %s was not blocked by the append-only guard", table)
		} else if !strings.Contains(err.Error(), "append-only") {
			t.Errorf("TRUNCATE %s error = %v, want an append-only violation", table, err)
		}
	}
}

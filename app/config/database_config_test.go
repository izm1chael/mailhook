package config

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// databaseEnv sets the minimum environment Load needs and clears the database
// variables so each test starts from the documented defaults.
func databaseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT", "$2a$10$abcdefghijklmnopqrstuuVGmNlGTtWYYuHFCKGKP3gJLNPnELpmy")
	t.Setenv("MAILHOOK_DB_ENCRYPTION_KEY", strings.Repeat("0", 64))
	t.Setenv("MAILHOOK_CSRF_SECRET", "test-csrf-secret-not-for-production")
	for _, key := range []string{
		"MAILHOOK_DB_DRIVER", "MAILHOOK_POSTGRES_DSN", "MAILHOOK_POSTGRES_HOST",
		"MAILHOOK_POSTGRES_PORT", "MAILHOOK_POSTGRES_DATABASE", "MAILHOOK_POSTGRES_USER",
		"MAILHOOK_POSTGRES_PASSWORD", "MAILHOOK_POSTGRES_SSLMODE",
		"MAILHOOK_DB_MAX_OPEN_CONNS", "MAILHOOK_DB_MAX_IDLE_CONNS",
		"MAILHOOK_DB_CONN_MAX_LIFETIME", "MAILHOOK_DB_CONN_MAX_IDLE_TIME",
		"MAILHOOK_DB_STATEMENT_TIMEOUT", "MAILHOOK_DB_PATH",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("MAILHOOK_DB_PATH", "/data/mailhook.db")
}

func TestLoadDatabaseSQLiteDefault(t *testing.T) {
	databaseEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DBDriver != "sqlite" {
		t.Errorf("DBDriver = %q, want sqlite", cfg.DBDriver)
	}
	if cfg.DBMaxOpenConns != 4 || cfg.DBMaxIdleConns != 4 {
		t.Errorf("pool = %d/%d, want SQLite's historical 4/4", cfg.DBMaxOpenConns, cfg.DBMaxIdleConns)
	}
	if cfg.DBStatementTimeout != 0 {
		t.Errorf("statement timeout = %v, want 0 for SQLite", cfg.DBStatementTimeout)
	}
	if dsn := cfg.DatabaseDSN(); dsn != "/data/mailhook.db" {
		t.Errorf("DatabaseDSN = %q, want the SQLite path", dsn)
	}
}

func TestLoadDatabasePostgresFromParts(t *testing.T) {
	databaseEnv(t)
	t.Setenv("MAILHOOK_DB_DRIVER", "postgres")
	t.Setenv("MAILHOOK_POSTGRES_HOST", "db.internal")
	t.Setenv("MAILHOOK_POSTGRES_PORT", "6543")
	t.Setenv("MAILHOOK_POSTGRES_DATABASE", "mail")
	t.Setenv("MAILHOOK_POSTGRES_USER", "hook")
	t.Setenv("MAILHOOK_POSTGRES_PASSWORD", "p@ss word")
	t.Setenv("MAILHOOK_POSTGRES_SSLMODE", "verify-full")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Postgres pool defaults differ from SQLite's.
	if cfg.DBMaxOpenConns != 20 || cfg.DBMaxIdleConns != 10 {
		t.Errorf("pool = %d/%d, want 20/10", cfg.DBMaxOpenConns, cfg.DBMaxIdleConns)
	}
	if cfg.DBConnMaxLifetime != 30*time.Minute || cfg.DBConnMaxIdleTime != 5*time.Minute {
		t.Errorf("lifetimes = %v/%v, want 30m/5m", cfg.DBConnMaxLifetime, cfg.DBConnMaxIdleTime)
	}
	if cfg.DBStatementTimeout != 30*time.Second {
		t.Errorf("statement timeout = %v, want 30s", cfg.DBStatementTimeout)
	}
	dsn := cfg.DatabaseDSN()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse DSN %q: %v", dsn, err)
	}
	if u.Scheme != "postgres" || u.Host != "db.internal:6543" || u.Path != "/mail" {
		t.Errorf("DSN = %q, want postgres://db.internal:6543/mail", dsn)
	}
	if user := u.User.Username(); user != "hook" {
		t.Errorf("DSN user = %q, want hook", user)
	}
	if pass, _ := u.User.Password(); pass != "p@ss word" {
		t.Errorf("DSN password = %q, want the escaped original", pass)
	}
	if got := u.Query().Get("sslmode"); got != "verify-full" {
		t.Errorf("DSN sslmode = %q, want verify-full", got)
	}
}

func TestLoadDatabasePostgresDSNWins(t *testing.T) {
	databaseEnv(t)
	const dsn = "postgres://u:p@127.0.0.1:55432/mailhook?sslmode=disable"
	t.Setenv("MAILHOOK_DB_DRIVER", "postgres")
	t.Setenv("MAILHOOK_POSTGRES_DSN", dsn)
	t.Setenv("MAILHOOK_POSTGRES_HOST", "ignored.example")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.DatabaseDSN(); got != dsn {
		t.Errorf("DatabaseDSN = %q, want the explicit DSN %q", got, dsn)
	}
}

func TestLoadDatabaseValidation(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"unknown driver", map[string]string{"MAILHOOK_DB_DRIVER": "mysql"}, "MAILHOOK_DB_DRIVER"},
		{"bad sslmode", map[string]string{"MAILHOOK_DB_DRIVER": "postgres", "MAILHOOK_POSTGRES_SSLMODE": "sometimes"}, "MAILHOOK_POSTGRES_SSLMODE"},
		{"bad port", map[string]string{"MAILHOOK_DB_DRIVER": "postgres", "MAILHOOK_POSTGRES_PORT": "70000"}, "MAILHOOK_POSTGRES_PORT"},
		{"zero pool", map[string]string{"MAILHOOK_DB_MAX_OPEN_CONNS": "0"}, "MAILHOOK_DB_MAX_OPEN_CONNS"},
		{"idle above open", map[string]string{"MAILHOOK_DB_MAX_OPEN_CONNS": "2", "MAILHOOK_DB_MAX_IDLE_CONNS": "5"}, "MAILHOOK_DB_MAX_IDLE_CONNS"},
		{"negative timeout", map[string]string{"MAILHOOK_DB_STATEMENT_TIMEOUT": "-1s"}, "MAILHOOK_DB_STATEMENT_TIMEOUT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			databaseEnv(t)
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			_, err := Load()
			if err == nil {
				t.Fatal("Load succeeded, want a validation error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %s", err, tc.want)
			}
		})
	}
}

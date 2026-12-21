package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setDMARCConfigEnv(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("accounts: []\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("MAILHOOK_CONFIG", path)
	t.Setenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT", "$2a$10$abcdefghijklmnopqrstuuVGmNlGTtWYYuHFCKGKP3gJLNPnELpmy") //nolint // nosemgrep: generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash
	t.Setenv("MAILHOOK_DB_ENCRYPTION_KEY", strings.Repeat("0", 64))
	t.Setenv("MAILHOOK_CSRF_SECRET", "test-csrf-secret-not-for-production")
}

func TestLoad_DMARCDefaults(t *testing.T) {
	setDMARCConfigEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.DMARCIngestEnabled {
		t.Error("DMARCIngestEnabled = false, want default true")
	}
	if cfg.DMARCMaxReportBytes != 10<<20 {
		t.Errorf("DMARCMaxReportBytes = %d, want %d", cfg.DMARCMaxReportBytes, 10<<20)
	}
}

func TestLoad_DMARCEnvOverrides(t *testing.T) {
	setDMARCConfigEnv(t)
	t.Setenv("MAILHOOK_DMARC_INGEST_ENABLED", "false")
	t.Setenv("MAILHOOK_DMARC_MAX_REPORT_BYTES", "2048")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DMARCIngestEnabled {
		t.Error("DMARCIngestEnabled = true, want false")
	}
	if cfg.DMARCMaxReportBytes != 2048 {
		t.Errorf("DMARCMaxReportBytes = %d, want 2048", cfg.DMARCMaxReportBytes)
	}
}

func TestLoad_DMARCInvalid(t *testing.T) {
	for name, value := range map[string]string{
		"not a number": "lots",
		"zero":         "0",
		"negative":     "-1",
	} {
		t.Run(name, func(t *testing.T) {
			setDMARCConfigEnv(t)
			t.Setenv("MAILHOOK_DMARC_MAX_REPORT_BYTES", value)
			if _, err := Load(); err == nil {
				t.Fatalf("Load accepted MAILHOOK_DMARC_MAX_REPORT_BYTES=%q", value)
			}
		})
	}
	t.Run("invalid bool", func(t *testing.T) {
		setDMARCConfigEnv(t)
		t.Setenv("MAILHOOK_DMARC_INGEST_ENABLED", "sometimes")
		if _, err := Load(); err == nil {
			t.Fatal("Load accepted an invalid MAILHOOK_DMARC_INGEST_ENABLED")
		}
	})
}

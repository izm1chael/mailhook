package config

import (
	"os"
	"strings"
	"testing"
)

const sandboxTestYAML = `
accounts:
  - name: primary
    host: imap.example.com
    port: 993
    user: test@example.com
    pass: secret
    mailbox: INBOX
    quarantine: Quarantine
`

// sandboxTestEnv isolates a test from the developer's environment: it writes a
// minimal config file, supplies the mandatory secrets and unsets every sandbox
// variable so a default is really a default.
func sandboxTestEnv(t *testing.T) {
	t.Helper()
	path := t.TempDir() + "/config.yaml"
	if err := os.WriteFile(path, []byte(sandboxTestYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("MAILHOOK_CONFIG", path)
	t.Setenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT", "$2a$10$abcdefghijklmnopqrstuuVGmNlGTtWYYuHFCKGKP3gJLNPnELpmy") //nolint // nosemgrep: generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash
	t.Setenv("MAILHOOK_DB_ENCRYPTION_KEY", strings.Repeat("0", 64))
	t.Setenv("MAILHOOK_CSRF_SECRET", "test-csrf-secret-not-for-production")
	for _, key := range []string{
		"MAILHOOK_SANDBOX_URL", "MAILHOOK_SANDBOX_PROVIDER",
		"MAILHOOK_SANDBOX_SUBMIT_PATH", "MAILHOOK_SANDBOX_STATUS_PATH", "MAILHOOK_SANDBOX_REPORT_PATH",
		"MAILHOOK_SANDBOX_API_KEY", "MAILHOOK_SANDBOX_API_KEY_HEADER", "MAILHOOK_SANDBOX_API_KEY_PREFIX",
		"MAILHOOK_SANDBOX_POLL_INTERVAL", "MAILHOOK_SANDBOX_TIMEOUT",
		"MAILHOOK_SANDBOX_RATE_LIMIT", "MAILHOOK_SANDBOX_RATE_BURST",
		"MAILHOOK_SANDBOX_MAX_FILE_BYTES", "MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS",
	} {
		t.Setenv(key, "")
		os.Unsetenv(key)
	}
}

func TestLoad_SandboxProviderDefaults(t *testing.T) {
	sandboxTestEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SandboxProvider != "generic" {
		t.Errorf("SandboxProvider = %q, want generic", cfg.SandboxProvider)
	}
	if cfg.SandboxSubmitPath != "" || cfg.SandboxStatusPath != "" || cfg.SandboxReportPath != "" {
		t.Errorf("sandbox paths = %q/%q/%q, want empty (preset applies in the scanner)",
			cfg.SandboxSubmitPath, cfg.SandboxStatusPath, cfg.SandboxReportPath)
	}
}

func TestLoad_SandboxProviderPresets(t *testing.T) {
	cases := []struct {
		provider   string
		want       string
		wantPrefix string
	}{
		{"generic", "generic", "Bearer "},
		{"cape", "cape", "Bearer "},
		{"cuckoo", "cuckoo", "Token "},
		{"  CUCKOO  ", "cuckoo", "Token "},
	}
	for _, tc := range cases {
		t.Run(tc.provider, func(t *testing.T) {
			sandboxTestEnv(t)
			t.Setenv("MAILHOOK_SANDBOX_PROVIDER", tc.provider)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.SandboxProvider != tc.want {
				t.Errorf("SandboxProvider = %q, want %q", cfg.SandboxProvider, tc.want)
			}
			if cfg.SandboxAPIKeyPrefix != tc.wantPrefix {
				t.Errorf("SandboxAPIKeyPrefix = %q, want %q", cfg.SandboxAPIKeyPrefix, tc.wantPrefix)
			}
		})
	}
}

func TestLoad_SandboxExplicitPrefixWins(t *testing.T) {
	sandboxTestEnv(t)
	t.Setenv("MAILHOOK_SANDBOX_PROVIDER", "cuckoo")
	t.Setenv("MAILHOOK_SANDBOX_API_KEY_PREFIX", "Api-Key ")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SandboxAPIKeyPrefix != "Api-Key " {
		t.Errorf("SandboxAPIKeyPrefix = %q, want the explicit value", cfg.SandboxAPIKeyPrefix)
	}
}

func TestLoad_SandboxPathOverrides(t *testing.T) {
	sandboxTestEnv(t)
	t.Setenv("MAILHOOK_SANDBOX_PROVIDER", "cuckoo")
	t.Setenv("MAILHOOK_SANDBOX_SUBMIT_PATH", " /custom/submit ")
	t.Setenv("MAILHOOK_SANDBOX_STATUS_PATH", "/custom/status/%s")
	t.Setenv("MAILHOOK_SANDBOX_REPORT_PATH", "/custom/report/%s")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SandboxSubmitPath != "/custom/submit" {
		t.Errorf("SandboxSubmitPath = %q, want trimmed override", cfg.SandboxSubmitPath)
	}
	if cfg.SandboxStatusPath != "/custom/status/%s" || cfg.SandboxReportPath != "/custom/report/%s" {
		t.Errorf("sandbox paths = %q/%q", cfg.SandboxStatusPath, cfg.SandboxReportPath)
	}
}

func TestLoad_SandboxUnknownProviderRejected(t *testing.T) {
	sandboxTestEnv(t)
	t.Setenv("MAILHOOK_SANDBOX_PROVIDER", "malware")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "MAILHOOK_SANDBOX_PROVIDER") {
		t.Fatalf("err = %v, want MAILHOOK_SANDBOX_PROVIDER validation error", err)
	}
}

func TestLoad_SandboxUnknownProviderRejectedEvenWhenDisabled(t *testing.T) {
	sandboxTestEnv(t)
	// No MAILHOOK_SANDBOX_URL: the provider name must still be validated.
	t.Setenv("MAILHOOK_SANDBOX_PROVIDER", "cap")

	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MAILHOOK_SANDBOX_PROVIDER") {
		t.Fatalf("err = %v, want MAILHOOK_SANDBOX_PROVIDER validation error", err)
	}
}

package config

import (
	"os"
	"testing"
	"time"
)

const validYAML = `
accounts:
  - name: primary
    host: imap.example.com
    port: 993
    user: test@example.com
    pass: secret
    mailbox: INBOX
    quarantine: Quarantine
`

func writeConfigFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp("", "mailhook-config-*.yaml")
	if err != nil {
		t.Fatalf("create temp config: %v", err)
	}
	f.WriteString(content) //nolint:errcheck
	f.Close()
	return f.Name()
}

func setupEnv(t *testing.T, cfgPath string) {
	t.Helper()
	os.Setenv("MAILHOOK_CONFIG", cfgPath)
	os.Setenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT", "$2a$10$abcdefghijklmnopqrstuuVGmNlGTtWYYuHFCKGKP3gJLNPnELpmy") //nolint // nosemgrep: generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash
	os.Setenv("MAILHOOK_DB_ENCRYPTION_KEY", "0000000000000000000000000000000000000000000000000000000000000000")
	os.Setenv("MAILHOOK_CSRF_SECRET", "test-csrf-secret-not-for-production")
	t.Cleanup(func() {
		os.Unsetenv("MAILHOOK_CONFIG")
		os.Unsetenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT")
		os.Unsetenv("MAILHOOK_DB_ENCRYPTION_KEY")
		os.Unsetenv("MAILHOOK_DB_ENCRYPTION_KEY_ID")
		os.Unsetenv("MAILHOOK_DB_ENCRYPTION_PREVIOUS_KEYS")
		os.Unsetenv("MAILHOOK_CSRF_SECRET")
		os.Unsetenv("MAILHOOK_M365_ENABLED")
		os.Unsetenv("MAILHOOK_M365_ORGANIZATION_SLUG")
		os.Unsetenv("MAILHOOK_M365_ORGANIZATION_NAME")
		os.Unsetenv("MAILHOOK_M365_CONNECTOR_NAME")
		os.Unsetenv("MAILHOOK_M365_TENANT_ID")
		os.Unsetenv("MAILHOOK_M365_CLIENT_ID")
		os.Unsetenv("MAILHOOK_M365_CLIENT_SECRET")
		os.Unsetenv("MAILHOOK_M365_MAILBOXES")
		os.Unsetenv("MAILHOOK_M365_INITIAL_LOOKBACK")
		os.Unsetenv("MAILHOOK_ENTERPRISE_SYNC_INTERVAL")
		os.Unsetenv("MAILHOOK_PUBLIC_BASE_URL")
	})
}

func TestLoad_ValidConfig(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Hot().Accounts) != 1 {
		t.Errorf("expected 1 account, got %d", len(cfg.Hot().Accounts))
	}
	if cfg.Hot().Accounts[0].Name != "primary" {
		t.Errorf("account name = %q, want primary", cfg.Hot().Accounts[0].Name)
	}
	if cfg.Hot().Accounts[0].Host != "imap.example.com" {
		t.Errorf("host = %q, want imap.example.com", cfg.Hot().Accounts[0].Host)
	}
}

func TestLoad_DefaultValues(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	// Clear any existing env overrides
	os.Unsetenv("MAILHOOK_SPAM_SCORE")
	os.Unsetenv("MAILHOOK_REJECT_SCORE")
	os.Unsetenv("MAILHOOK_RETENTION_DAYS")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Hot().SpamScore != 5.0 {
		t.Errorf("SpamScore = %.1f, want 5.0", cfg.Hot().SpamScore)
	}
	if cfg.Hot().RejectScore != 15.0 {
		t.Errorf("RejectScore = %.1f, want 15.0", cfg.Hot().RejectScore)
	}
	if cfg.Hot().RetentionDays != 30 {
		t.Errorf("RetentionDays = %d, want 30", cfg.Hot().RetentionDays)
	}
	if cfg.Hot().EMLQuarantineRetentionDays != 90 {
		t.Errorf("EMLQuarantineRetentionDays = %d, want 90", cfg.Hot().EMLQuarantineRetentionDays)
	}
	if !cfg.Hot().EMLCleanRetain {
		t.Errorf("EMLCleanRetain should default to true so clean mail can be rescanned")
	}
}

func TestLoad_MaxConcurrentNotifications(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Hot().MaxConcurrentNotifications != 8 {
		t.Errorf("MaxConcurrentNotifications = %d, want default 8", cfg.Hot().MaxConcurrentNotifications)
	}

	os.Setenv("MAILHOOK_MAX_CONCURRENT_NOTIFICATIONS", "3")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_MAX_CONCURRENT_NOTIFICATIONS") })
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load with override: %v", err)
	}
	if cfg.Hot().MaxConcurrentNotifications != 3 {
		t.Errorf("MaxConcurrentNotifications = %d, want 3", cfg.Hot().MaxConcurrentNotifications)
	}
}

func TestLoad_MaxConcurrentNotificationsMustBePositive(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_MAX_CONCURRENT_NOTIFICATIONS", "0")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_MAX_CONCURRENT_NOTIFICATIONS") })

	if _, err := Load(); err == nil {
		t.Error("expected error for MAILHOOK_MAX_CONCURRENT_NOTIFICATIONS=0, got nil")
	}
}

func TestLoad_NegativeRetentionDaysRejected(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_RETENTION_DAYS", "-1")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_RETENTION_DAYS") })

	if _, err := Load(); err == nil {
		t.Error("expected error for negative MAILHOOK_RETENTION_DAYS, got nil")
	}
}

func TestLoad_NegativeQuarantineRetentionDaysRejected(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_EML_QUARANTINE_RETENTION_DAYS", "-1")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_EML_QUARANTINE_RETENTION_DAYS") })

	if _, err := Load(); err == nil {
		t.Error("expected error for negative MAILHOOK_EML_QUARANTINE_RETENTION_DAYS, got nil")
	}
}

func TestLoad_EnvOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_SPAM_SCORE", "8.0")
	os.Setenv("MAILHOOK_REJECT_SCORE", "20.0")
	os.Setenv("MAILHOOK_EML_CLEAN_RETAIN", "true")
	t.Cleanup(func() {
		os.Unsetenv("MAILHOOK_SPAM_SCORE")
		os.Unsetenv("MAILHOOK_REJECT_SCORE")
		os.Unsetenv("MAILHOOK_EML_CLEAN_RETAIN")
	})

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Hot().SpamScore != 8.0 {
		t.Errorf("SpamScore = %.1f, want 8.0", cfg.Hot().SpamScore)
	}
	if cfg.Hot().RejectScore != 20.0 {
		t.Errorf("RejectScore = %.1f, want 20.0", cfg.Hot().RejectScore)
	}
	if !cfg.Hot().EMLCleanRetain {
		t.Error("EMLCleanRetain should be true")
	}
}

func TestLoad_MissingPassword(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Unsetenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT")

	_, err := Load()
	if err == nil {
		t.Error("expected error for missing admin password, got nil")
	}
}

func TestLoad_InvalidBcryptHash(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT", "notabcrypt")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for invalid bcrypt hash, got nil")
	}
}

// TestLoad_BcryptPlaceholderRejected verifies the shipped default placeholder is
// rejected at startup rather than silently accepted until the first login attempt.
func TestLoad_BcryptPlaceholderRejected(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT", "$2b$12$changeme...") // nosemgrep: generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_ADMIN_PASSWORD_BCRYPT") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for placeholder bcrypt hash, got nil")
	}
}

func TestLoad_MissingDBEncryptionKey(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Unsetenv("MAILHOOK_DB_ENCRYPTION_KEY")

	_, err := Load()
	if err == nil {
		t.Error("expected error for missing MAILHOOK_DB_ENCRYPTION_KEY, got nil")
	}
}

func TestLoad_MissingCSRFSecret(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Unsetenv("MAILHOOK_CSRF_SECRET")

	_, err := Load()
	if err == nil {
		t.Error("expected error for missing MAILHOOK_CSRF_SECRET, got nil")
	}
}

func TestLoad_SpamScoreGtRejectScore(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_SPAM_SCORE", "20.0")
	os.Setenv("MAILHOOK_REJECT_SCORE", "5.0")
	t.Cleanup(func() {
		os.Unsetenv("MAILHOOK_SPAM_SCORE")
		os.Unsetenv("MAILHOOK_REJECT_SCORE")
	})

	_, err := Load()
	if err == nil {
		t.Error("expected validation error when spam_score >= reject_score")
	}
}

func TestLoad_NoAccounts(t *testing.T) {
	// An explicit config file with no accounts is valid — the daemon just won't
	// poll any IMAP mailboxes (useful for seed / UI-only deployments).
	cfgPath := writeConfigFile(t, "accounts: []\n")
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error for empty accounts list: %v", err)
	}
	if len(cfg.Hot().Accounts) != 0 {
		t.Errorf("expected 0 accounts, got %d", len(cfg.Hot().Accounts))
	}
}

func TestLoad_DefaultPort(t *testing.T) {
	yaml := `
accounts:
  - name: primary
    host: imap.example.com
    user: test@example.com
    pass: secret
`
	cfgPath := writeConfigFile(t, yaml)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Hot().Accounts[0].Port != 993 {
		t.Errorf("default port = %d, want 993", cfg.Hot().Accounts[0].Port)
	}
	if cfg.Hot().Accounts[0].Mailbox != "INBOX" {
		t.Errorf("default mailbox = %q, want INBOX", cfg.Hot().Accounts[0].Mailbox)
	}
	if cfg.Hot().Accounts[0].Quarantine != "Quarantine" {
		t.Errorf("default quarantine = %q, want Quarantine", cfg.Hot().Accounts[0].Quarantine)
	}
}

func TestLoad_InvalidSpamScore(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_SPAM_SCORE", "notanumber")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_SPAM_SCORE") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for invalid MAILHOOK_SPAM_SCORE, got nil")
	}
}

func TestLoad_InvalidRetentionDays(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_RETENTION_DAYS", "thirty")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_RETENTION_DAYS") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for invalid MAILHOOK_RETENTION_DAYS, got nil")
	}
}

func TestLoad_InvalidScanTimeout(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_SCAN_TIMEOUT", "notaduration")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_SCAN_TIMEOUT") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for invalid MAILHOOK_SCAN_TIMEOUT, got nil")
	}
}

func TestLoad_InvalidEMLCleanRetain(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_EML_CLEAN_RETAIN", "yes_please")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_EML_CLEAN_RETAIN") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for invalid MAILHOOK_EML_CLEAN_RETAIN, got nil")
	}
}

func TestLoad_URLUnshortenDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.URLUnshortenEnabled {
		t.Error("expected URLUnshortenEnabled=true by default")
	}
	if cfg.URLUnshortenMaxHops != 3 {
		t.Errorf("expected URLUnshortenMaxHops=3, got %d", cfg.URLUnshortenMaxHops)
	}
	if cfg.URLUnshortenPerURLTimeout.Seconds() != 5 {
		t.Errorf("expected URLUnshortenPerURLTimeout=5s, got %v", cfg.URLUnshortenPerURLTimeout)
	}
	if cfg.URLUnshortenRateLimit != 10 {
		t.Errorf("expected URLUnshortenRateLimit=10, got %d", cfg.URLUnshortenRateLimit)
	}
	if cfg.URLUnshortenRateBurst != 5 {
		t.Errorf("expected URLUnshortenRateBurst=5, got %d", cfg.URLUnshortenRateBurst)
	}
}

func TestLoad_NRDDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.NRDEnabled {
		t.Error("expected NRDEnabled=true by default")
	}
	if cfg.NRDMaxAgeDays != 14 {
		t.Errorf("expected NRDMaxAgeDays=14, got %d", cfg.NRDMaxAgeDays)
	}
	if cfg.NRDCacheTTLHours != 24 {
		t.Errorf("expected NRDCacheTTLHours=24, got %d", cfg.NRDCacheTTLHours)
	}
	if cfg.NRDRDAPBaseURL != "https://rdap.org/domain/" {
		t.Errorf("expected NRDRDAPBaseURL default, got %q", cfg.NRDRDAPBaseURL)
	}
}

func TestLoad_URLUnshortenMaxHops_Override(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_URLUNSHORTEN_MAX_HOPS", "5")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_URLUNSHORTEN_MAX_HOPS") })

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.URLUnshortenMaxHops != 5 {
		t.Errorf("expected URLUnshortenMaxHops=5, got %d", cfg.URLUnshortenMaxHops)
	}
}

func TestLoad_URLUnshortenMaxHops_Invalid(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_URLUNSHORTEN_MAX_HOPS", "not-a-number")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_URLUNSHORTEN_MAX_HOPS") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for invalid MAILHOOK_URLUNSHORTEN_MAX_HOPS, got nil")
	}
}

func TestLoad_NRDMaxAgeDays_Override(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_NRD_MAX_AGE_DAYS", "7")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_NRD_MAX_AGE_DAYS") })

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.NRDMaxAgeDays != 7 {
		t.Errorf("expected NRDMaxAgeDays=7, got %d", cfg.NRDMaxAgeDays)
	}
}

func TestLoad_URLUnshortenPerURLTimeout_Invalid(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_URLUNSHORTEN_PER_URL_TIMEOUT", "not-a-duration")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_URLUNSHORTEN_PER_URL_TIMEOUT") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for invalid MAILHOOK_URLUNSHORTEN_PER_URL_TIMEOUT, got nil")
	}
}

func TestLoad_NRDEnabled_Override(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_NRD_ENABLED", "false")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_NRD_ENABLED") })

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.NRDEnabled {
		t.Error("expected NRDEnabled=false after override")
	}
}

func TestLoad_HTMLSmugglingDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HTMLSmugglingEnabled {
		t.Error("expected HTMLSmugglingEnabled=true by default")
	}
	if cfg.HTMLSmugglingMinB64KB != 10 {
		t.Errorf("expected HTMLSmugglingMinB64KB=10, got %d", cfg.HTMLSmugglingMinB64KB)
	}
	if !cfg.HiddenTextEnabled {
		t.Error("expected HiddenTextEnabled=true by default")
	}
}

func TestLoad_HTMLSmugglingEnabled_Override(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_HTML_SMUGGLING_ENABLED", "false")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_HTML_SMUGGLING_ENABLED") })

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.HTMLSmugglingEnabled {
		t.Error("expected HTMLSmugglingEnabled=false after override")
	}
}

func TestLoad_HTMLSmugglingMinB64KB_Override(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_HTML_SMUGGLING_MIN_B64_KB", "25")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_HTML_SMUGGLING_MIN_B64_KB") })

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.HTMLSmugglingMinB64KB != 25 {
		t.Errorf("expected HTMLSmugglingMinB64KB=25, got %d", cfg.HTMLSmugglingMinB64KB)
	}
}

func TestLoad_HTMLSmugglingMinB64KB_Invalid(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_HTML_SMUGGLING_MIN_B64_KB", "notanumber")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_HTML_SMUGGLING_MIN_B64_KB") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for invalid MAILHOOK_HTML_SMUGGLING_MIN_B64_KB, got nil")
	}
}

func TestLoad_HiddenTextEnabled_Override(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_HIDDEN_TEXT_ENABLED", "false")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_HIDDEN_TEXT_ENABLED") })

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.HiddenTextEnabled {
		t.Error("expected HiddenTextEnabled=false after override")
	}
}

func TestLoad_CSRFChangemePrefixRejected(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_CSRF_SECRET", "changeme-generate-with-openssl-rand-hex-32")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_CSRF_SECRET") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for changeme CSRF secret, got nil")
	}
}

func TestLoad_CSRFTooShortRejected(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_CSRF_SECRET", "tooshort")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_CSRF_SECRET") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for short CSRF secret, got nil")
	}
}

func TestLoad_DBKeyChangemePrefixRejected(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_DB_ENCRYPTION_KEY", "changeme-generate-with-openssl-rand-hex-32")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_DB_ENCRYPTION_KEY") })

	_, err := Load()
	if err == nil {
		t.Error("expected error for changeme DB encryption key, got nil")
	}
}

func TestEncryptionKeyring_DerivesActiveID(t *testing.T) {
	cfg := &Config{DBEncryptionKey: "1111111111111111111111111111111111111111111111111111111111111111"}
	id, active, previous, err := cfg.EncryptionKeyring()
	if err != nil {
		t.Fatalf("EncryptionKeyring: %v", err)
	}
	if len(id) != 12 {
		t.Fatalf("derived key ID length = %d, want 12", len(id))
	}
	if len(active) != 32 || len(previous) != 0 {
		t.Fatalf("unexpected keyring sizes: active=%d previous=%d", len(active), len(previous))
	}
}

func TestEncryptionKeyring_ParsesPreviousKeys(t *testing.T) {
	cfg := &Config{
		DBEncryptionKey:          "2222222222222222222222222222222222222222222222222222222222222222",
		DBEncryptionKeyID:        "new-key",
		DBEncryptionPreviousKeys: "old-key:1111111111111111111111111111111111111111111111111111111111111111",
	}
	id, _, previous, err := cfg.EncryptionKeyring()
	if err != nil {
		t.Fatalf("EncryptionKeyring: %v", err)
	}
	if id != "new-key" || len(previous["old-key"]) != 32 {
		t.Fatalf("unexpected keyring: id=%q previous=%v", id, previous)
	}
}

func TestEncryptionKeyring_RejectsDuplicateActiveID(t *testing.T) {
	cfg := &Config{
		DBEncryptionKey:          "2222222222222222222222222222222222222222222222222222222222222222",
		DBEncryptionKeyID:        "same",
		DBEncryptionPreviousKeys: "same:1111111111111111111111111111111111111111111111111111111111111111",
	}
	if _, _, _, err := cfg.EncryptionKeyring(); err == nil {
		t.Fatal("expected duplicate active key ID to be rejected")
	}
}

func enableValidM365(t *testing.T) {
	t.Helper()
	os.Setenv("MAILHOOK_M365_ENABLED", "true")
	os.Setenv("MAILHOOK_M365_TENANT_ID", "11111111-1111-1111-1111-111111111111")
	os.Setenv("MAILHOOK_M365_CLIENT_ID", "22222222-2222-2222-2222-222222222222")
	os.Setenv("MAILHOOK_M365_CLIENT_SECRET", "bootstrap-secret")
	os.Setenv("MAILHOOK_M365_MAILBOXES", "security@example.com,executive@example.com")
}

func TestLoad_Microsoft365ValidPollingConfiguration(t *testing.T) {
	cfgPath := writeConfigFile(t, "accounts: []\n")
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	enableValidM365(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.M365Enabled {
		t.Fatal("M365Enabled = false, want true")
	}
	if got := len(cfg.M365Mailboxes); got != 2 {
		t.Fatalf("mailboxes = %d, want 2", got)
	}
	if cfg.PublicBaseURL != "" {
		t.Fatalf("PublicBaseURL = %q, want polling-only blank URL", cfg.PublicBaseURL)
	}
}

func TestLoad_Microsoft365RequiresCredentials(t *testing.T) {
	cfgPath := writeConfigFile(t, "accounts: []\n")
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_M365_ENABLED", "true")
	os.Setenv("MAILHOOK_M365_MAILBOXES", "security@example.com")

	if _, err := Load(); err == nil {
		t.Fatal("expected missing Microsoft 365 credential validation error")
	}
}

func TestLoad_Microsoft365RejectsInvalidMailbox(t *testing.T) {
	cfgPath := writeConfigFile(t, "accounts: []\n")
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	enableValidM365(t)
	os.Setenv("MAILHOOK_M365_MAILBOXES", "not-an-address")

	if _, err := Load(); err == nil {
		t.Fatal("expected invalid Microsoft 365 mailbox validation error")
	}
}

func TestLoad_Microsoft365RequiresHTTPSPublicBaseURL(t *testing.T) {
	cfgPath := writeConfigFile(t, "accounts: []\n")
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	enableValidM365(t)
	os.Setenv("MAILHOOK_PUBLIC_BASE_URL", "http://mailhook.example.com")

	if _, err := Load(); err == nil {
		t.Fatal("expected non-HTTPS public base URL validation error")
	}
}

func TestLoad_Microsoft365RejectsAggressiveSyncInterval(t *testing.T) {
	cfgPath := writeConfigFile(t, "accounts: []\n")
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	enableValidM365(t)
	os.Setenv("MAILHOOK_ENTERPRISE_SYNC_INTERVAL", "5s")

	if _, err := Load(); err == nil {
		t.Fatal("expected Microsoft 365 sync interval validation error")
	}
}

func TestLoad_DNSBLAndThreatIntelDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Unsetenv("MAILHOOK_DNSBL_ZONES")
	os.Unsetenv("MAILHOOK_DNSBL_TIMEOUT")
	os.Unsetenv("MAILHOOK_DNSBL_TTL")
	os.Unsetenv("MAILHOOK_SAFEBROWSING_KEY")
	os.Unsetenv("MAILHOOK_WEBRISK_KEY")
	os.Unsetenv("MAILHOOK_SAFEBROWSING_TIMEOUT")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// DNSBL is opt-in: the free Spamhaus/SURBL tiers are non-commercial.
	if len(cfg.DNSBLZones) != 0 {
		t.Errorf("DNSBLZones = %v, want empty default", cfg.DNSBLZones)
	}
	if cfg.DNSBLTimeout != 5*time.Second {
		t.Errorf("DNSBLTimeout = %v, want 5s", cfg.DNSBLTimeout)
	}
	if cfg.DNSBLTTL != time.Hour {
		t.Errorf("DNSBLTTL = %v, want 1h", cfg.DNSBLTTL)
	}
	if cfg.SafeBrowsingKey != "" || cfg.WebRiskKey != "" {
		t.Errorf("threat-intel keys should default to empty")
	}
	if cfg.SafeBrowsingTimeout != 5*time.Second {
		t.Errorf("SafeBrowsingTimeout = %v, want 5s", cfg.SafeBrowsingTimeout)
	}
}

func TestLoad_DNSBLAndThreatIntelOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_DNSBL_ZONES", "zen.spamhaus.org, dbl.spamhaus.org ,multi.surbl.org")
	os.Setenv("MAILHOOK_DNSBL_TIMEOUT", "2s")
	os.Setenv("MAILHOOK_DNSBL_TTL", "30m")
	os.Setenv("MAILHOOK_SAFEBROWSING_KEY", "sb-key")
	os.Setenv("MAILHOOK_WEBRISK_KEY", "wr-key")
	os.Setenv("MAILHOOK_SAFEBROWSING_TIMEOUT", "3s")
	t.Cleanup(func() {
		os.Unsetenv("MAILHOOK_DNSBL_ZONES")
		os.Unsetenv("MAILHOOK_DNSBL_TIMEOUT")
		os.Unsetenv("MAILHOOK_DNSBL_TTL")
		os.Unsetenv("MAILHOOK_SAFEBROWSING_KEY")
		os.Unsetenv("MAILHOOK_WEBRISK_KEY")
		os.Unsetenv("MAILHOOK_SAFEBROWSING_TIMEOUT")
	})

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"zen.spamhaus.org", "dbl.spamhaus.org", "multi.surbl.org"}
	if len(cfg.DNSBLZones) != len(want) {
		t.Fatalf("DNSBLZones = %v, want %v", cfg.DNSBLZones, want)
	}
	for i := range want {
		if cfg.DNSBLZones[i] != want[i] {
			t.Errorf("DNSBLZones[%d] = %q, want %q", i, cfg.DNSBLZones[i], want[i])
		}
	}
	if cfg.DNSBLTimeout != 2*time.Second || cfg.DNSBLTTL != 30*time.Minute {
		t.Errorf("timeouts = %v/%v, want 2s/30m", cfg.DNSBLTimeout, cfg.DNSBLTTL)
	}
	if cfg.SafeBrowsingKey != "sb-key" || cfg.WebRiskKey != "wr-key" || cfg.SafeBrowsingTimeout != 3*time.Second {
		t.Errorf("threat-intel config = %q/%q/%v", cfg.SafeBrowsingKey, cfg.WebRiskKey, cfg.SafeBrowsingTimeout)
	}
}

func TestLoad_InvalidDNSBLTimeout(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Setenv("MAILHOOK_DNSBL_TIMEOUT", "nope")
	t.Cleanup(func() { os.Unsetenv("MAILHOOK_DNSBL_TIMEOUT") })

	if _, err := Load(); err == nil {
		t.Fatal("expected invalid MAILHOOK_DNSBL_TIMEOUT error")
	}
}

func TestLoad_SandboxDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	for _, key := range []string{
		"MAILHOOK_SANDBOX_URL", "MAILHOOK_SANDBOX_API_KEY", "MAILHOOK_SANDBOX_API_KEY_HEADER",
		"MAILHOOK_SANDBOX_API_KEY_PREFIX", "MAILHOOK_SANDBOX_POLL_INTERVAL",
		"MAILHOOK_SANDBOX_TIMEOUT", "MAILHOOK_SANDBOX_RATE_LIMIT",
		"MAILHOOK_SANDBOX_RATE_BURST", "MAILHOOK_SANDBOX_MAX_FILE_BYTES",
		"MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS",
	} {
		t.Setenv(key, "")
		os.Unsetenv(key)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SandboxURL != "" {
		t.Errorf("SandboxURL = %q, want empty (disabled)", cfg.SandboxURL)
	}
	if cfg.SandboxAPIKeyHeader != "Authorization" || cfg.SandboxAPIKeyPrefix != "Bearer " {
		t.Errorf("sandbox auth = %q/%q, want Authorization/Bearer ", cfg.SandboxAPIKeyHeader, cfg.SandboxAPIKeyPrefix)
	}
	if cfg.SandboxPollInterval != 10*time.Second {
		t.Errorf("SandboxPollInterval = %v, want 10s", cfg.SandboxPollInterval)
	}
	if cfg.SandboxTimeout != 5*time.Minute {
		t.Errorf("SandboxTimeout = %v, want 5m", cfg.SandboxTimeout)
	}
	if cfg.SandboxRateLimit != 1 || cfg.SandboxRateBurst != 1 {
		t.Errorf("sandbox rate = %v/%d, want 1/1", cfg.SandboxRateLimit, cfg.SandboxRateBurst)
	}
	if cfg.SandboxMaxFileBytes != 25<<20 {
		t.Errorf("SandboxMaxFileBytes = %d, want %d", cfg.SandboxMaxFileBytes, 25<<20)
	}
}

func TestLoad_SandboxOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_SANDBOX_URL", "http://cape.internal:8000/")
	t.Setenv("MAILHOOK_SANDBOX_API_KEY", "secret")
	t.Setenv("MAILHOOK_SANDBOX_API_KEY_HEADER", "X-API-Key")
	t.Setenv("MAILHOOK_SANDBOX_API_KEY_PREFIX", "")
	t.Setenv("MAILHOOK_SANDBOX_POLL_INTERVAL", "3s")
	t.Setenv("MAILHOOK_SANDBOX_TIMEOUT", "45s")
	t.Setenv("MAILHOOK_SANDBOX_RATE_LIMIT", "0.5")
	t.Setenv("MAILHOOK_SANDBOX_RATE_BURST", "4")
	t.Setenv("MAILHOOK_SANDBOX_MAX_FILE_BYTES", "1048576")
	t.Setenv("MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS", "cape.internal, 10.0.0.5")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SandboxURL != "http://cape.internal:8000" {
		t.Errorf("SandboxURL = %q, want trailing slash trimmed", cfg.SandboxURL)
	}
	if cfg.SandboxAPIKey != "secret" || cfg.SandboxAPIKeyHeader != "X-API-Key" || cfg.SandboxAPIKeyPrefix != "" {
		t.Errorf("sandbox auth = %q/%q/%q", cfg.SandboxAPIKey, cfg.SandboxAPIKeyHeader, cfg.SandboxAPIKeyPrefix)
	}
	if cfg.SandboxPollInterval != 3*time.Second || cfg.SandboxTimeout != 45*time.Second {
		t.Errorf("sandbox intervals = %v/%v, want 3s/45s", cfg.SandboxPollInterval, cfg.SandboxTimeout)
	}
	if cfg.SandboxRateLimit != 0.5 || cfg.SandboxRateBurst != 4 || cfg.SandboxMaxFileBytes != 1<<20 {
		t.Errorf("sandbox limits = %v/%d/%d", cfg.SandboxRateLimit, cfg.SandboxRateBurst, cfg.SandboxMaxFileBytes)
	}
	if len(cfg.SandboxAllowPrivateHosts) != 2 || cfg.SandboxAllowPrivateHosts[0] != "cape.internal" || cfg.SandboxAllowPrivateHosts[1] != "10.0.0.5" {
		t.Errorf("SandboxAllowPrivateHosts = %v", cfg.SandboxAllowPrivateHosts)
	}
}

func TestLoad_SandboxInvalidURL(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_SANDBOX_URL", "://not-a-url")

	if _, err := Load(); err == nil {
		t.Fatal("expected invalid MAILHOOK_SANDBOX_URL error")
	}
}

func TestLoad_SandboxNonPositiveDurationsRejected(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"MAILHOOK_SANDBOX_POLL_INTERVAL", "0s"},
		{"MAILHOOK_SANDBOX_TIMEOUT", "-1m"},
		{"MAILHOOK_SANDBOX_RATE_LIMIT", "0"},
		{"MAILHOOK_SANDBOX_RATE_BURST", "0"},
		{"MAILHOOK_SANDBOX_MAX_FILE_BYTES", "0"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			t.Setenv("MAILHOOK_SANDBOX_URL", "http://cape.internal:8000")
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil {
				t.Fatalf("expected error for %s=%s", tc.key, tc.value)
			}
		})
	}
}

func TestLoad_PageAnalysisDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	for _, key := range []string{
		"MAILHOOK_PAGE_ANALYSIS_ENABLED",
		"MAILHOOK_PAGE_ANALYSIS_MAX_URLS",
		"MAILHOOK_PAGE_ANALYSIS_TIMEOUT",
		"MAILHOOK_PAGE_ANALYSIS_MAX_BYTES",
		"MAILHOOK_PAGE_ANALYSIS_ALLOW_PRIVATE_HOSTS",
	} {
		t.Setenv(key, "")
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PageAnalysisEnabled {
		t.Error("PageAnalysisEnabled should default to false")
	}
	if cfg.PageAnalysisMaxURLs != 3 {
		t.Errorf("PageAnalysisMaxURLs = %d, want 3", cfg.PageAnalysisMaxURLs)
	}
	if cfg.PageAnalysisTimeout != 5*time.Second {
		t.Errorf("PageAnalysisTimeout = %v, want 5s", cfg.PageAnalysisTimeout)
	}
	if cfg.PageAnalysisMaxBytes != 2<<20 {
		t.Errorf("PageAnalysisMaxBytes = %d, want 2MiB", cfg.PageAnalysisMaxBytes)
	}
	if len(cfg.PageAnalysisAllowPrivateHosts) != 0 {
		t.Errorf("PageAnalysisAllowPrivateHosts = %v, want empty", cfg.PageAnalysisAllowPrivateHosts)
	}
}

func TestLoad_PageAnalysisOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_PAGE_ANALYSIS_ENABLED", "true")
	t.Setenv("MAILHOOK_PAGE_ANALYSIS_MAX_URLS", "7")
	t.Setenv("MAILHOOK_PAGE_ANALYSIS_TIMEOUT", "2s")
	t.Setenv("MAILHOOK_PAGE_ANALYSIS_MAX_BYTES", "4096")
	t.Setenv("MAILHOOK_PAGE_ANALYSIS_ALLOW_PRIVATE_HOSTS", "127.0.0.1, intranet.local")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.PageAnalysisEnabled {
		t.Error("PageAnalysisEnabled = false, want true")
	}
	if cfg.PageAnalysisMaxURLs != 7 || cfg.PageAnalysisTimeout != 2*time.Second || cfg.PageAnalysisMaxBytes != 4096 {
		t.Errorf("page analysis limits = %d/%v/%d", cfg.PageAnalysisMaxURLs, cfg.PageAnalysisTimeout, cfg.PageAnalysisMaxBytes)
	}
	if len(cfg.PageAnalysisAllowPrivateHosts) != 2 || cfg.PageAnalysisAllowPrivateHosts[0] != "127.0.0.1" || cfg.PageAnalysisAllowPrivateHosts[1] != "intranet.local" {
		t.Errorf("PageAnalysisAllowPrivateHosts = %v", cfg.PageAnalysisAllowPrivateHosts)
	}
}

func TestLoad_PageAnalysisInvalidValues(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"MAILHOOK_PAGE_ANALYSIS_ENABLED", "maybe"},
		{"MAILHOOK_PAGE_ANALYSIS_MAX_URLS", "0"},
		{"MAILHOOK_PAGE_ANALYSIS_TIMEOUT", "0s"},
		{"MAILHOOK_PAGE_ANALYSIS_MAX_BYTES", "0"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil {
				t.Fatalf("expected error for %s=%s", tc.key, tc.value)
			}
		})
	}
}

func TestLoad_ATODefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	for _, key := range []string{
		"MAILHOOK_ATO_ENABLED",
		"MAILHOOK_ATO_INTERVAL",
		"MAILHOOK_ATO_CORRELATION_WINDOW",
		"MAILHOOK_ATO_SECURITY_ALERTS",
	} {
		t.Setenv(key, "")
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.ATOEnabled {
		t.Error("ATOEnabled should default to true")
	}
	if cfg.ATOInterval != 15*time.Minute {
		t.Errorf("ATOInterval = %v, want 15m", cfg.ATOInterval)
	}
	if cfg.ATOCorrelationWindow != 24*time.Hour {
		t.Errorf("ATOCorrelationWindow = %v, want 24h", cfg.ATOCorrelationWindow)
	}
	if cfg.ATOSecurityAlerts {
		t.Error("ATOSecurityAlerts should default to false")
	}
}

func TestLoad_ATOOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_ATO_ENABLED", "false")
	t.Setenv("MAILHOOK_ATO_INTERVAL", "5m")
	t.Setenv("MAILHOOK_ATO_CORRELATION_WINDOW", "48h")
	t.Setenv("MAILHOOK_ATO_SECURITY_ALERTS", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ATOEnabled {
		t.Error("ATOEnabled = true, want false")
	}
	if cfg.ATOInterval != 5*time.Minute {
		t.Errorf("ATOInterval = %v, want 5m", cfg.ATOInterval)
	}
	if cfg.ATOCorrelationWindow != 48*time.Hour {
		t.Errorf("ATOCorrelationWindow = %v, want 48h", cfg.ATOCorrelationWindow)
	}
	if !cfg.ATOSecurityAlerts {
		t.Error("ATOSecurityAlerts = false, want true")
	}
}

func TestLoad_ATOInvalidValues(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"MAILHOOK_ATO_ENABLED", "maybe"},
		{"MAILHOOK_ATO_INTERVAL", "0s"},
		{"MAILHOOK_ATO_CORRELATION_WINDOW", "-1h"},
		{"MAILHOOK_ATO_SECURITY_ALERTS", "maybe"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil {
				t.Fatalf("expected error for %s=%s", tc.key, tc.value)
			}
		})
	}
}

func TestLoad_MISPPublishDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	for _, key := range []string{
		"MAILHOOK_MISP_PUBLISH_URL",
		"MAILHOOK_MISP_PUBLISH_API_KEY",
		"MAILHOOK_MISP_API_KEY",
		"MAILHOOK_MISP_PUBLISH_EVENT_ID",
		"MAILHOOK_MISP_PUBLISH_DISTRIBUTION",
		"MAILHOOK_MISP_PUBLISH_THREAT_LEVEL",
		"MAILHOOK_MISP_PUBLISH_TLP",
		"MAILHOOK_MISP_PUBLISH_VERDICTS",
		"MAILHOOK_MISP_PUBLISH_REDACT_SUBJECT",
		"MAILHOOK_MISP_PUBLISH_SENDER",
		"MAILHOOK_MISP_PUBLISH_INSECURE_TLS",
		"MAILHOOK_MISP_PUBLISH_PUBLISHED",
	} {
		t.Setenv(key, "")
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MISPPublishURL != "" {
		t.Errorf("MISPPublishURL = %q, want empty (disabled)", cfg.MISPPublishURL)
	}
	if cfg.MISPPublishDistribution != 0 || cfg.MISPPublishThreatLevel != 2 {
		t.Errorf("distribution/threat = %d/%d, want 0/2", cfg.MISPPublishDistribution, cfg.MISPPublishThreatLevel)
	}
	if cfg.MISPPublishTLP != "tlp:amber" {
		t.Errorf("MISPPublishTLP = %q, want tlp:amber", cfg.MISPPublishTLP)
	}
	wantVerdicts := []string{"MALWARE", "PHISH", "SUSPICIOUS"}
	if len(cfg.MISPPublishVerdicts) != len(wantVerdicts) {
		t.Fatalf("MISPPublishVerdicts = %v, want %v", cfg.MISPPublishVerdicts, wantVerdicts)
	}
	for i := range wantVerdicts {
		if cfg.MISPPublishVerdicts[i] != wantVerdicts[i] {
			t.Fatalf("MISPPublishVerdicts = %v, want %v", cfg.MISPPublishVerdicts, wantVerdicts)
		}
	}
	if !cfg.MISPPublishRedactSubject {
		t.Error("MISPPublishRedactSubject should default to true")
	}
	if cfg.MISPPublishIncludeSender || cfg.MISPPublishInsecureTLS || cfg.MISPPublishPublished {
		t.Errorf("sender/insecure/published = %v/%v/%v, want false",
			cfg.MISPPublishIncludeSender, cfg.MISPPublishInsecureTLS, cfg.MISPPublishPublished)
	}
}

func TestLoad_MISPPublishOverridesAndAPIKeyFallback(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_MISP_API_KEY", "feed-key")
	t.Setenv("MAILHOOK_MISP_PUBLISH_API_KEY", "")
	t.Setenv("MAILHOOK_MISP_PUBLISH_URL", "https://misp.example/")
	t.Setenv("MAILHOOK_MISP_PUBLISH_EVENT_ID", "42")
	t.Setenv("MAILHOOK_MISP_PUBLISH_DISTRIBUTION", "3")
	t.Setenv("MAILHOOK_MISP_PUBLISH_THREAT_LEVEL", "1")
	t.Setenv("MAILHOOK_MISP_PUBLISH_TLP", "tlp:green")
	t.Setenv("MAILHOOK_MISP_PUBLISH_VERDICTS", "phish, malware")
	t.Setenv("MAILHOOK_MISP_PUBLISH_REDACT_SUBJECT", "false")
	t.Setenv("MAILHOOK_MISP_PUBLISH_SENDER", "true")
	t.Setenv("MAILHOOK_MISP_PUBLISH_INSECURE_TLS", "true")
	t.Setenv("MAILHOOK_MISP_PUBLISH_PUBLISHED", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MISPPublishURL != "https://misp.example" {
		t.Errorf("MISPPublishURL = %q, want trailing slash trimmed", cfg.MISPPublishURL)
	}
	if cfg.MISPPublishAPIKey != "feed-key" {
		t.Errorf("MISPPublishAPIKey = %q, want fallback to MAILHOOK_MISP_API_KEY", cfg.MISPPublishAPIKey)
	}
	if cfg.MISPPublishEventID != "42" || cfg.MISPPublishDistribution != 3 || cfg.MISPPublishThreatLevel != 1 {
		t.Errorf("event/distribution/threat = %q/%d/%d", cfg.MISPPublishEventID, cfg.MISPPublishDistribution, cfg.MISPPublishThreatLevel)
	}
	if cfg.MISPPublishTLP != "tlp:green" {
		t.Errorf("MISPPublishTLP = %q", cfg.MISPPublishTLP)
	}
	if len(cfg.MISPPublishVerdicts) != 2 || cfg.MISPPublishVerdicts[0] != "PHISH" || cfg.MISPPublishVerdicts[1] != "MALWARE" {
		t.Errorf("MISPPublishVerdicts = %v, want [PHISH MALWARE]", cfg.MISPPublishVerdicts)
	}
	if cfg.MISPPublishRedactSubject || !cfg.MISPPublishIncludeSender || !cfg.MISPPublishInsecureTLS || !cfg.MISPPublishPublished {
		t.Errorf("redact/sender/insecure/published = %v/%v/%v/%v",
			cfg.MISPPublishRedactSubject, cfg.MISPPublishIncludeSender, cfg.MISPPublishInsecureTLS, cfg.MISPPublishPublished)
	}

	t.Setenv("MAILHOOK_MISP_PUBLISH_API_KEY", "publish-key")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MISPPublishAPIKey != "publish-key" {
		t.Errorf("MISPPublishAPIKey = %q, want explicit publish key", cfg.MISPPublishAPIKey)
	}
}

func TestLoad_MISPPublishInvalidValues(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"MAILHOOK_MISP_PUBLISH_URL", "not-a-url"},
		{"MAILHOOK_MISP_PUBLISH_DISTRIBUTION", "6"},
		{"MAILHOOK_MISP_PUBLISH_THREAT_LEVEL", "5"},
		{"MAILHOOK_MISP_PUBLISH_REDACT_SUBJECT", "maybe"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil {
				t.Fatalf("expected error for %s=%s", tc.key, tc.value)
			}
		})
	}
}

func TestLoad_ReportFolder(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_REPORT_FOLDER", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ReportFolder != "" {
		t.Errorf("ReportFolder = %q, want empty", cfg.ReportFolder)
	}

	t.Setenv("MAILHOOK_REPORT_FOLDER", " Abuse Reports ")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ReportFolder != "Abuse Reports" {
		t.Errorf("ReportFolder = %q, want trimmed", cfg.ReportFolder)
	}
}

func TestLoad_ONNXPlattDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_ONNX_PLATT_A", "")
	t.Setenv("MAILHOOK_ONNX_PLATT_B", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ONNXPlattA != 1 || cfg.ONNXPlattB != 0 {
		t.Errorf("ONNX Platt = %v/%v, want identity 1/0", cfg.ONNXPlattA, cfg.ONNXPlattB)
	}
}

func TestLoad_ONNXPlattOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_ONNX_PLATT_A", "0.75")
	t.Setenv("MAILHOOK_ONNX_PLATT_B", "-1.25")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ONNXPlattA != 0.75 || cfg.ONNXPlattB != -1.25 {
		t.Errorf("ONNX Platt = %v/%v, want 0.75/-1.25", cfg.ONNXPlattA, cfg.ONNXPlattB)
	}
}

func TestLoad_ONNXPlattInvalid(t *testing.T) {
	for _, key := range []string{"MAILHOOK_ONNX_PLATT_A", "MAILHOOK_ONNX_PLATT_B"} {
		t.Run(key, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			t.Setenv(key, "not-a-float")
			if _, err := Load(); err == nil {
				t.Fatalf("expected error for %s", key)
			}
		})
	}
}

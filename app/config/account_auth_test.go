package config

import (
	"os"
	"strings"
	"testing"
)

func loadYAMLText(t *testing.T, content string) (*Config, error) {
	t.Helper()
	path := writeConfigFile(t, content)
	t.Cleanup(func() { os.Remove(path) })
	setupEnv(t, path)
	return Load()
}

const startTLSAccountYAML = `
accounts:
  - name: bridge
    host: 127.0.0.1
    user: user@example.com
    pass: secret
    tls_mode: starttls
    tls_ca_file: /etc/mailhook/bridge-ca.pem
`

func TestLoad_AccountModesDefaultToImplicitTLSAndPassword(t *testing.T) {
	cfg, err := loadYAMLText(t, validYAML)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	a := cfg.Hot().Accounts[0]
	if got := a.EffectiveTLSMode(); got != TLSModeImplicit {
		t.Errorf("EffectiveTLSMode = %q, want %q", got, TLSModeImplicit)
	}
	if got := a.EffectiveAuth(); got != AuthPassword {
		t.Errorf("EffectiveAuth = %q, want %q", got, AuthPassword)
	}
}

func TestLoad_StartTLSAccountDefaultsToPort143(t *testing.T) {
	cfg, err := loadYAMLText(t, startTLSAccountYAML)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	a := cfg.Hot().Accounts[0]
	if a.Port != 143 {
		t.Errorf("Port = %d, want 143 for STARTTLS", a.Port)
	}
	if a.EffectiveTLSMode() != TLSModeStartTLS {
		t.Errorf("EffectiveTLSMode = %q, want %q", a.EffectiveTLSMode(), TLSModeStartTLS)
	}
	if a.TLSCAFile != "/etc/mailhook/bridge-ca.pem" {
		t.Errorf("TLSCAFile = %q", a.TLSCAFile)
	}
}

func TestLoad_XOAuth2Account(t *testing.T) {
	cfg, err := loadYAMLText(t, `
accounts:
  - name: m365
    host: outlook.office365.com
    user: user@example.com
    auth: xoauth2
    oauth2_access_token: token-value
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	a := cfg.Hot().Accounts[0]
	if a.EffectiveAuth() != AuthXOAuth2 {
		t.Errorf("EffectiveAuth = %q, want %q", a.EffectiveAuth(), AuthXOAuth2)
	}
	if a.OAuth2AccessToken != "token-value" {
		t.Errorf("OAuth2AccessToken = %q", a.OAuth2AccessToken)
	}
	if a.Port != 993 {
		t.Errorf("Port = %d, want 993 for implicit TLS", a.Port)
	}
}

func TestLoad_InvalidTLSModeRejected(t *testing.T) {
	_, err := loadYAMLText(t, strings.Replace(startTLSAccountYAML, "starttls", "opportunistic", 1))
	if err == nil {
		t.Fatal("expected an error for an unknown tls_mode")
	}
}

func TestLoad_InvalidAuthModeRejected(t *testing.T) {
	_, err := loadYAMLText(t, `
accounts:
  - name: bad-auth
    host: imap.example.com
    user: user@example.com
    auth: magic
`)
	if err == nil {
		t.Fatal("expected an error for an unknown auth mode")
	}
}

func TestLoad_XOAuth2RequiresTokenOrCommand(t *testing.T) {
	_, err := loadYAMLText(t, `
accounts:
  - name: no-token
    host: outlook.office365.com
    user: user@example.com
    auth: xoauth2
`)
	if err == nil {
		t.Fatal("expected an error when xoauth2 has neither token nor token command")
	}
}

func TestLoad_PasswordAuthRequiresPass(t *testing.T) {
	_, err := loadYAMLText(t, `
accounts:
  - name: no-pass
    host: imap.example.com
    user: user@example.com
`)
	if err == nil {
		t.Fatal("expected an error when password auth has no pass")
	}
}

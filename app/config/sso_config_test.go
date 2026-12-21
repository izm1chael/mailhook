package config

import (
	"strings"
	"testing"
)

func TestLoad_OIDCAndWebAuthnDefaults(t *testing.T) {
	cfg, err := loadYAMLText(t, validYAML)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OIDCEnabled {
		t.Error("OIDCEnabled should default to false")
	}
	if cfg.OIDCDefaultRole != "viewer" {
		t.Errorf("OIDCDefaultRole = %q, want viewer", cfg.OIDCDefaultRole)
	}
	if !cfg.OIDCAutoCreateUsers {
		t.Error("OIDCAutoCreateUsers should default to true")
	}
	if got := strings.Join(cfg.OIDCScopes, " "); got != "openid email profile" {
		t.Errorf("OIDCScopes = %q", got)
	}
	if cfg.WebAuthnEnabled {
		t.Error("WebAuthnEnabled should default to false")
	}
	if cfg.WebAuthnRPDisplayName != "MailHook" {
		t.Errorf("WebAuthnRPDisplayName = %q", cfg.WebAuthnRPDisplayName)
	}
}

func TestLoad_OIDCDerivesRedirectFromPublicBaseURL(t *testing.T) {
	t.Setenv("MAILHOOK_PUBLIC_BASE_URL", "https://mail.example.com")
	t.Setenv("MAILHOOK_OIDC_ENABLED", "true")
	t.Setenv("MAILHOOK_OIDC_ISSUER_URL", "https://idp.example.com/tenant")
	t.Setenv("MAILHOOK_OIDC_CLIENT_ID", "client")
	t.Setenv("MAILHOOK_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("MAILHOOK_OIDC_DEFAULT_ROLE", "analyst")
	t.Setenv("MAILHOOK_OIDC_ROLE_MAP", "sso-admins=admin,sso-users=viewer")

	cfg, err := loadYAMLText(t, validYAML)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OIDCRedirectURL != "https://mail.example.com/auth/oidc/callback" {
		t.Errorf("OIDCRedirectURL = %q", cfg.OIDCRedirectURL)
	}
	if cfg.OIDCIssuerURL != "https://idp.example.com/tenant" {
		t.Errorf("OIDCIssuerURL = %q (trailing slash should be trimmed)", cfg.OIDCIssuerURL)
	}
	if cfg.OIDCDefaultRole != "analyst" {
		t.Errorf("OIDCDefaultRole = %q", cfg.OIDCDefaultRole)
	}
	if cfg.OIDCRoleMap["sso-admins"] != "admin" || cfg.OIDCRoleMap["sso-users"] != "viewer" {
		t.Errorf("OIDCRoleMap = %v", cfg.OIDCRoleMap)
	}
}

func TestLoad_OIDCEnabledRequiresHTTPSIssuer(t *testing.T) {
	t.Setenv("MAILHOOK_OIDC_ENABLED", "true")
	t.Setenv("MAILHOOK_OIDC_ISSUER_URL", "http://idp.example.com")
	t.Setenv("MAILHOOK_OIDC_CLIENT_ID", "client")
	t.Setenv("MAILHOOK_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("MAILHOOK_OIDC_REDIRECT_URL", "https://mail.example.com/auth/oidc/callback")
	if _, err := loadYAMLText(t, validYAML); err == nil || !strings.Contains(err.Error(), "ISSUER_URL") {
		t.Fatalf("err = %v, want issuer URL validation error", err)
	}
}

func TestLoad_OIDCEnabledRequiresClientCredentials(t *testing.T) {
	t.Setenv("MAILHOOK_OIDC_ENABLED", "true")
	t.Setenv("MAILHOOK_OIDC_ISSUER_URL", "https://idp.example.com")
	t.Setenv("MAILHOOK_OIDC_REDIRECT_URL", "https://mail.example.com/auth/oidc/callback")
	if _, err := loadYAMLText(t, validYAML); err == nil || !strings.Contains(err.Error(), "CLIENT_ID") {
		t.Fatalf("err = %v, want client credential validation error", err)
	}
}

func TestLoad_OIDCEnabledRequiresAbsoluteRedirect(t *testing.T) {
	t.Setenv("MAILHOOK_OIDC_ENABLED", "true")
	t.Setenv("MAILHOOK_OIDC_ISSUER_URL", "https://idp.example.com")
	t.Setenv("MAILHOOK_OIDC_CLIENT_ID", "client")
	t.Setenv("MAILHOOK_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("MAILHOOK_OIDC_REDIRECT_URL", "/auth/oidc/callback")
	if _, err := loadYAMLText(t, validYAML); err == nil || !strings.Contains(err.Error(), "REDIRECT_URL") {
		t.Fatalf("err = %v, want redirect URL validation error", err)
	}
}

func TestLoad_OIDCRejectsInvalidDefaultRole(t *testing.T) {
	t.Setenv("MAILHOOK_OIDC_ENABLED", "true")
	t.Setenv("MAILHOOK_OIDC_ISSUER_URL", "https://idp.example.com")
	t.Setenv("MAILHOOK_OIDC_CLIENT_ID", "client")
	t.Setenv("MAILHOOK_OIDC_CLIENT_SECRET", "secret")
	t.Setenv("MAILHOOK_OIDC_REDIRECT_URL", "https://mail.example.com/auth/oidc/callback")
	t.Setenv("MAILHOOK_OIDC_DEFAULT_ROLE", "superuser")
	if _, err := loadYAMLText(t, validYAML); err == nil || !strings.Contains(err.Error(), "DEFAULT_ROLE") {
		t.Fatalf("err = %v, want default role validation error", err)
	}
}

func TestLoad_OIDCMalformedRoleMapIgnoredWhenDisabled(t *testing.T) {
	t.Setenv("MAILHOOK_OIDC_ROLE_MAP", "not-a-pair")
	if _, err := loadYAMLText(t, validYAML); err != nil {
		t.Fatalf("malformed role map must not fail startup while OIDC is disabled: %v", err)
	}
}

func TestLoad_WebAuthnDerivesRPFromPublicBaseURL(t *testing.T) {
	t.Setenv("MAILHOOK_PUBLIC_BASE_URL", "https://mail.example.com:8443")
	t.Setenv("MAILHOOK_WEBAUTHN_ENABLED", "true")
	cfg, err := loadYAMLText(t, validYAML)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.WebAuthnRPID != "mail.example.com" {
		t.Errorf("WebAuthnRPID = %q, want hostname without port", cfg.WebAuthnRPID)
	}
	if len(cfg.WebAuthnRPOrigins) != 1 || cfg.WebAuthnRPOrigins[0] != "https://mail.example.com:8443" {
		t.Errorf("WebAuthnRPOrigins = %v", cfg.WebAuthnRPOrigins)
	}
}

func TestLoad_WebAuthnEnabledRequiresRPIDAndOrigins(t *testing.T) {
	t.Setenv("MAILHOOK_WEBAUTHN_ENABLED", "true")
	if _, err := loadYAMLText(t, validYAML); err == nil || !strings.Contains(err.Error(), "WEBAUTHN_RP_ID") {
		t.Fatalf("err = %v, want RP ID validation error", err)
	}

	t.Setenv("MAILHOOK_WEBAUTHN_RP_ID", "mail.example.com")
	t.Setenv("MAILHOOK_WEBAUTHN_RP_ORIGINS", "mail.example.com")
	if _, err := loadYAMLText(t, validYAML); err == nil || !strings.Contains(err.Error(), "WEBAUTHN_RP_ORIGINS") {
		t.Fatalf("err = %v, want origins validation error", err)
	}
}

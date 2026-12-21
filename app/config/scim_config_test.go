package config

import (
	"strings"
	"testing"
)

func TestLoad_SCIMDefaults(t *testing.T) {
	cfg, err := loadYAMLText(t, validYAML)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SCIMEnabled {
		t.Error("SCIMEnabled should default to false")
	}
	if cfg.SCIMBaseURL != "" || len(cfg.SCIMGroupRoleMap) != 0 || cfg.SCIMDefaultRole != "" {
		t.Errorf("SCIM defaults = base %q map %v role %q", cfg.SCIMBaseURL, cfg.SCIMGroupRoleMap, cfg.SCIMDefaultRole)
	}
}

func TestLoad_SCIMDerivesBaseURLFromPublicBaseURL(t *testing.T) {
	t.Setenv("MAILHOOK_PUBLIC_BASE_URL", "https://mail.example.com")
	t.Setenv("MAILHOOK_SCIM_ENABLED", "true")
	cfg, err := loadYAMLText(t, validYAML)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SCIMBaseURL != "https://mail.example.com/scim/v2" {
		t.Errorf("SCIMBaseURL = %q", cfg.SCIMBaseURL)
	}
}

func TestLoad_SCIMOverrides(t *testing.T) {
	t.Setenv("MAILHOOK_SCIM_ENABLED", "true")
	t.Setenv("MAILHOOK_SCIM_BASE_URL", "https://mail.example.com/provisioning/")
	t.Setenv("MAILHOOK_SCIM_GROUP_ROLE_MAP", "Engineering=admin, Viewers = viewer")
	t.Setenv("MAILHOOK_SCIM_DEFAULT_ROLE", "Auditor")
	cfg, err := loadYAMLText(t, validYAML)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.SCIMEnabled {
		t.Error("SCIMEnabled = false, want true")
	}
	if cfg.SCIMBaseURL != "https://mail.example.com/provisioning" {
		t.Errorf("SCIMBaseURL = %q (trailing slash should be trimmed)", cfg.SCIMBaseURL)
	}
	if cfg.SCIMGroupRoleMap["Engineering"] != "admin" || cfg.SCIMGroupRoleMap["Viewers"] != "viewer" {
		t.Errorf("SCIMGroupRoleMap = %v", cfg.SCIMGroupRoleMap)
	}
	if cfg.SCIMDefaultRole != "auditor" {
		t.Errorf("SCIMDefaultRole = %q", cfg.SCIMDefaultRole)
	}
}

func TestLoad_SCIMValidation(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "invalid base URL",
			env:  map[string]string{"MAILHOOK_SCIM_ENABLED": "true", "MAILHOOK_SCIM_BASE_URL": "mail.example.com/scim"},
			want: "SCIM_BASE_URL",
		},
		{
			name: "invalid default role",
			env:  map[string]string{"MAILHOOK_SCIM_ENABLED": "true", "MAILHOOK_SCIM_DEFAULT_ROLE": "superuser"},
			want: "SCIM_DEFAULT_ROLE",
		},
		{
			name: "invalid mapped role",
			env:  map[string]string{"MAILHOOK_SCIM_ENABLED": "true", "MAILHOOK_SCIM_GROUP_ROLE_MAP": "Engineering=root"},
			want: "SCIM_GROUP_ROLE_MAP",
		},
		{
			name: "malformed map",
			env:  map[string]string{"MAILHOOK_SCIM_ENABLED": "true", "MAILHOOK_SCIM_GROUP_ROLE_MAP": "Engineering"},
			want: "SCIM_GROUP_ROLE_MAP",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			_, err := loadYAMLText(t, validYAML)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %s", err, tc.want)
			}
		})
	}
}

func TestLoad_SCIMMalformedMapIgnoredWhenDisabled(t *testing.T) {
	t.Setenv("MAILHOOK_SCIM_GROUP_ROLE_MAP", "not-a-pair")
	cfg, err := loadYAMLText(t, validYAML)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.SCIMGroupRoleMap) != 0 {
		t.Errorf("SCIMGroupRoleMap = %v, want empty", cfg.SCIMGroupRoleMap)
	}
}

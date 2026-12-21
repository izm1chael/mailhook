package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

// loadWithSelfService runs Load with the shared valid environment plus the
// given self-service variables (t.Setenv restores them after the test).
func loadWithSelfService(t *testing.T, env map[string]string) (*Config, error) {
	t.Helper()
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath) //nolint:errcheck
	setupEnv(t, cfgPath)
	for key, value := range env {
		t.Setenv(key, value)
	}
	return Load()
}

func TestLoadSelfServiceDefaults(t *testing.T) {
	cfg, err := loadWithSelfService(t, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SelfServiceEnabled {
		t.Error("self-service should be disabled by default")
	}
	if cfg.UserActionTTL != 72*time.Hour {
		t.Errorf("UserActionTTL = %v, want 72h", cfg.UserActionTTL)
	}
	if cfg.SelfServiceAutoApprove {
		t.Error("auto-approve should be off by default")
	}
	if cfg.SelfServiceAutoApproveDailyCap != 10 {
		t.Errorf("daily cap = %d, want 10", cfg.SelfServiceAutoApproveDailyCap)
	}
}

func TestLoadSelfServiceEnabled(t *testing.T) {
	key := strings.Repeat("k", 32)
	cfg, err := loadWithSelfService(t, map[string]string{
		"MAILHOOK_SELF_SERVICE_ENABLED":                "true",
		"MAILHOOK_USER_ACTION_KEY":                     key,
		"MAILHOOK_USER_ACTION_PREVIOUS_KEYS":           strings.Repeat("p", 32) + "," + strings.Repeat("q", 32),
		"MAILHOOK_USER_ACTION_TTL":                     "24h",
		"MAILHOOK_SELF_SERVICE_AUTO_APPROVE":           "true",
		"MAILHOOK_SELF_SERVICE_AUTO_APPROVE_DAILY_CAP": "3",
		"MAILHOOK_PUBLIC_BASE_URL":                     "https://mail.example.com",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.SelfServiceEnabled || cfg.UserActionKey != key || len(cfg.UserActionPreviousKeys) != 2 {
		t.Fatalf("self-service config = %+v", cfg)
	}
	if cfg.UserActionTTL != 24*time.Hour || !cfg.SelfServiceAutoApprove || cfg.SelfServiceAutoApproveDailyCap != 3 {
		t.Fatalf("self-service tuning = ttl %v auto %v cap %d", cfg.UserActionTTL, cfg.SelfServiceAutoApprove, cfg.SelfServiceAutoApproveDailyCap)
	}
}

func TestLoadSelfServiceValidation(t *testing.T) {
	key := strings.Repeat("k", 32)
	cases := map[string]struct {
		env  map[string]string
		want string
	}{
		"enabled without key": {
			env:  map[string]string{"MAILHOOK_SELF_SERVICE_ENABLED": "true", "MAILHOOK_PUBLIC_BASE_URL": "https://mail.example.com"},
			want: "MAILHOOK_USER_ACTION_KEY",
		},
		"short key": {
			env:  map[string]string{"MAILHOOK_USER_ACTION_KEY": "short"},
			want: "at least 32",
		},
		"enabled without public url": {
			env:  map[string]string{"MAILHOOK_SELF_SERVICE_ENABLED": "true", "MAILHOOK_USER_ACTION_KEY": key},
			want: "MAILHOOK_PUBLIC_BASE_URL",
		},
		"ttl above max": {
			env:  map[string]string{"MAILHOOK_USER_ACTION_TTL": "721h"},
			want: "MAILHOOK_USER_ACTION_TTL",
		},
		"negative daily cap": {
			env:  map[string]string{"MAILHOOK_SELF_SERVICE_AUTO_APPROVE_DAILY_CAP": "-1"},
			want: "DAILY_CAP",
		},
		"plain http public url": {
			env: map[string]string{
				"MAILHOOK_SELF_SERVICE_ENABLED": "true", "MAILHOOK_USER_ACTION_KEY": key,
				"MAILHOOK_PUBLIC_BASE_URL": "http://mail.example.com",
			},
			want: "https",
		},
		"public url with query": {
			env: map[string]string{
				"MAILHOOK_SELF_SERVICE_ENABLED": "true", "MAILHOOK_USER_ACTION_KEY": key,
				"MAILHOOK_PUBLIC_BASE_URL": "https://mail.example.com?x=1",
			},
			want: "MAILHOOK_PUBLIC_BASE_URL",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadWithSelfService(t, tc.env)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want it to mention %q", err, tc.want)
			}
		})
	}

	// Plain http is accepted only in explicit local-development mode.
	if _, err := loadWithSelfService(t, map[string]string{
		"MAILHOOK_SELF_SERVICE_ENABLED": "true",
		"MAILHOOK_USER_ACTION_KEY":      key,
		"MAILHOOK_PUBLIC_BASE_URL":      "http://localhost:8080",
		"MAILHOOK_INSECURE_COOKIES":     "true",
	}); err != nil {
		t.Fatalf("http public url in dev mode: %v", err)
	}
}

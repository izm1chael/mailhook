package config

import (
	"os"
	"testing"
)

func TestLoad_BodyIndexDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	os.Unsetenv("MAILHOOK_BODY_INDEX_ENABLED")
	os.Unsetenv("MAILHOOK_BODY_INDEX_MAX_BYTES")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.BodyIndexEnabled {
		t.Error("BodyIndexEnabled should default to true")
	}
	if cfg.BodyIndexMaxBytes != DefaultBodyIndexMaxBytes {
		t.Errorf("BodyIndexMaxBytes = %d, want %d", cfg.BodyIndexMaxBytes, DefaultBodyIndexMaxBytes)
	}
}

func TestLoad_BodyIndexOverridesAndBounds(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)

	t.Setenv("MAILHOOK_BODY_INDEX_ENABLED", "false")
	t.Setenv("MAILHOOK_BODY_INDEX_MAX_BYTES", "65536")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.BodyIndexEnabled {
		t.Error("BodyIndexEnabled = true, want false")
	}
	if cfg.BodyIndexMaxBytes != 65536 {
		t.Errorf("BodyIndexMaxBytes = %d, want 65536", cfg.BodyIndexMaxBytes)
	}

	for _, bad := range []string{"1024", "2097152"} {
		t.Setenv("MAILHOOK_BODY_INDEX_MAX_BYTES", bad)
		if _, err := Load(); err == nil {
			t.Errorf("Load accepted out-of-range MAILHOOK_BODY_INDEX_MAX_BYTES=%s", bad)
		}
	}
}

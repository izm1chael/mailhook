package config

import (
	"os"
	"testing"
)

func clearBECEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"MAILHOOK_BEC_ENABLED", "MAILHOOK_BEC_THREAD_LOOKUP", "MAILHOOK_BEC_SCORE_THRESHOLD"} {
		os.Unsetenv(key)
		t.Cleanup(func() { os.Unsetenv(key) })
	}
}

func TestLoad_BECDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	clearBECEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Hot().BECEnabled || !cfg.Hot().BECThreadLookup {
		t.Errorf("BEC defaults = enabled:%v thread:%v, want true/true", cfg.Hot().BECEnabled, cfg.Hot().BECThreadLookup)
	}
	if cfg.Hot().BECScoreThreshold != 20 {
		t.Errorf("BECScoreThreshold = %v, want 20", cfg.Hot().BECScoreThreshold)
	}
}

func TestLoad_BECOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	clearBECEnv(t)
	os.Setenv("MAILHOOK_BEC_ENABLED", "false")
	os.Setenv("MAILHOOK_BEC_THREAD_LOOKUP", "false")
	os.Setenv("MAILHOOK_BEC_SCORE_THRESHOLD", "42.5")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Hot().BECEnabled || cfg.Hot().BECThreadLookup {
		t.Errorf("BEC overrides = enabled:%v thread:%v, want false/false", cfg.Hot().BECEnabled, cfg.Hot().BECThreadLookup)
	}
	if cfg.Hot().BECScoreThreshold != 42.5 {
		t.Errorf("BECScoreThreshold = %v, want 42.5", cfg.Hot().BECScoreThreshold)
	}
}

func TestLoad_BECScoreThresholdValidation(t *testing.T) {
	for _, value := range []string{"0", "-1", "101"} {
		t.Run(value, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			clearBECEnv(t)
			os.Setenv("MAILHOOK_BEC_SCORE_THRESHOLD", value)
			if _, err := Load(); err == nil {
				t.Fatalf("threshold %s should be rejected", value)
			}
		})
	}
}

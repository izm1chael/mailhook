package config

import (
	"os"
	"testing"
)

func clearLearningEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"MAILHOOK_LEARNING_ENABLED", "MAILHOOK_LEARNING_MODE", "MAILHOOK_LEARNING_MODEL",
		"MAILHOOK_LEARNING_MAX_ADJUST", "MAILHOOK_LEARNING_MIN_PROB",
	} {
		t.Setenv(key, "")
	}
}

func TestLearningDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	clearLearningEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LearningEnabled {
		t.Error("learning enabled by default, want false")
	}
	if cfg.LearningMode != "off" {
		t.Errorf("mode = %q, want off", cfg.LearningMode)
	}
	if cfg.LearningModel != "" {
		t.Errorf("model = %q, want empty (DataDir default)", cfg.LearningModel)
	}
	if cfg.LearningMaxAdjust != 10 {
		t.Errorf("max adjust = %v, want 10", cfg.LearningMaxAdjust)
	}
	if cfg.LearningMinProb != 0.5 {
		t.Errorf("min prob = %v, want 0.5", cfg.LearningMinProb)
	}
}

func TestLearningOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	clearLearningEnv(t)
	t.Setenv("MAILHOOK_LEARNING_ENABLED", "true")
	t.Setenv("MAILHOOK_LEARNING_MODE", "Shadow")
	t.Setenv("MAILHOOK_LEARNING_MODEL", "/tmp/model.json")
	t.Setenv("MAILHOOK_LEARNING_MAX_ADJUST", "5.5")
	t.Setenv("MAILHOOK_LEARNING_MIN_PROB", "0.7")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.LearningEnabled || cfg.LearningMode != "shadow" || cfg.LearningModel != "/tmp/model.json" {
		t.Errorf("learning = %v/%q/%q", cfg.LearningEnabled, cfg.LearningMode, cfg.LearningModel)
	}
	if cfg.LearningMaxAdjust != 5.5 || cfg.LearningMinProb != 0.7 {
		t.Errorf("adjust = %v/%v", cfg.LearningMaxAdjust, cfg.LearningMinProb)
	}
}

func TestLearningInvalid(t *testing.T) {
	cases := map[string]string{
		"MAILHOOK_LEARNING_MODE":       "sometimes",
		"MAILHOOK_LEARNING_MAX_ADJUST": "21",
		"MAILHOOK_LEARNING_MIN_PROB":   "1.5",
	}
	for key, value := range cases {
		t.Run(key, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			clearLearningEnv(t)
			t.Setenv(key, value)
			if _, err := Load(); err == nil {
				t.Fatalf("expected error for %s=%s", key, value)
			}
		})
	}
	t.Run("enabled not bool", func(t *testing.T) {
		cfgPath := writeConfigFile(t, validYAML)
		defer os.Remove(cfgPath)
		setupEnv(t, cfgPath)
		clearLearningEnv(t)
		t.Setenv("MAILHOOK_LEARNING_ENABLED", "maybe")
		if _, err := Load(); err == nil {
			t.Fatal("expected error for MAILHOOK_LEARNING_ENABLED=maybe")
		}
	})
}

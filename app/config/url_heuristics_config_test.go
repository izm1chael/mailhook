package config

import (
	"os"
	"testing"
)

func TestLoad_URLHeuristicsDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_URL_HEURISTICS_ENABLED", "")
	t.Setenv("MAILHOOK_HEADER_ANOMALY_ENABLED", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.URLHeuristicsEnabled || !cfg.HeaderAnomalyEnabled {
		t.Errorf("heuristic defaults = url:%v header:%v, want true/true",
			cfg.URLHeuristicsEnabled, cfg.HeaderAnomalyEnabled)
	}
}

func TestLoad_URLHeuristicOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	t.Setenv("MAILHOOK_URL_HEURISTICS_ENABLED", "false")
	t.Setenv("MAILHOOK_HEADER_ANOMALY_ENABLED", "false")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.URLHeuristicsEnabled || cfg.HeaderAnomalyEnabled {
		t.Errorf("heuristic overrides = url:%v header:%v, want false/false",
			cfg.URLHeuristicsEnabled, cfg.HeaderAnomalyEnabled)
	}
}

func TestLoad_URLHeuristicInvalidBool(t *testing.T) {
	for _, key := range []string{"MAILHOOK_URL_HEURISTICS_ENABLED", "MAILHOOK_HEADER_ANOMALY_ENABLED"} {
		t.Run(key, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			t.Setenv(key, "maybe")
			if _, err := Load(); err == nil {
				t.Fatalf("expected error for %s=maybe", key)
			}
		})
	}
}

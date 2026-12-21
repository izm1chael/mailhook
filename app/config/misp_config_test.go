package config

import (
	"os"
	"testing"
)

func TestLoad_MISPFeedConfig(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	const spec = "misp|https://misp.example/export.json|misp;csv|https://x.example/list.csv|csv|1|2"
	t.Setenv("MAILHOOK_MISP_FEEDS", spec)
	t.Setenv("MAILHOOK_MISP_API_KEY", "misp-secret")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Hot().MISPFeeds != spec {
		t.Errorf("MISPFeeds = %q, want %q", cfg.Hot().MISPFeeds, spec)
	}
	if cfg.Hot().MISPAPIKey != "misp-secret" {
		t.Errorf("MISPAPIKey = %q, want misp-secret", cfg.Hot().MISPAPIKey)
	}
}

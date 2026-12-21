package config

import (
	"os"
	"testing"
	"time"
)

func clearHeadlessEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"MAILHOOK_HEADLESS_ENABLED", "MAILHOOK_HEADLESS_TIMEOUT", "MAILHOOK_HEADLESS_MAX_URLS",
		"MAILHOOK_HEADLESS_BROWSER_PATH", "MAILHOOK_HEADLESS_ALLOW_PRIVATE_HOSTS",
		"MAILHOOK_HEADLESS_SCREENSHOT_DIR", "MAILHOOK_HEADLESS_MAX_SCREENSHOT_BYTES",
		"MAILHOOK_HEADLESS_MAX_TABS", "MAILHOOK_HEADLESS_MEMORY_MB", "MAILHOOK_HEADLESS_NO_SANDBOX",
		"MAILHOOK_HEADLESS_PROFILE_ROOT", "MAILHOOK_HEADLESS_BRAND_ICONS", "MAILHOOK_HEADLESS_OCR",
	} {
		os.Unsetenv(key)
	}
}

func TestLoad_HeadlessDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	clearHeadlessEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.HeadlessEnabled {
		t.Error("headless must be disabled by default")
	}
	if cfg.HeadlessTimeout != 10*time.Second {
		t.Errorf("HeadlessTimeout = %v, want 10s", cfg.HeadlessTimeout)
	}
	if cfg.HeadlessMaxURLs != 3 || cfg.HeadlessMaxTabs != 4 || cfg.HeadlessMemoryMB != 512 {
		t.Errorf("headless defaults = urls:%d tabs:%d memory:%d, want 3/4/512",
			cfg.HeadlessMaxURLs, cfg.HeadlessMaxTabs, cfg.HeadlessMemoryMB)
	}
	if cfg.HeadlessNoSandbox || cfg.HeadlessOCREnabled {
		t.Error("no-sandbox and OCR must default to false")
	}
	if cfg.HeadlessMaxScreenshotBytes != 2<<20 {
		t.Errorf("HeadlessMaxScreenshotBytes = %d, want 2 MiB", cfg.HeadlessMaxScreenshotBytes)
	}
}

func TestLoad_HeadlessOverrides(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	clearHeadlessEnv(t)
	t.Setenv("MAILHOOK_HEADLESS_ENABLED", "true")
	t.Setenv("MAILHOOK_HEADLESS_TIMEOUT", "7s")
	t.Setenv("MAILHOOK_HEADLESS_MAX_URLS", "2")
	t.Setenv("MAILHOOK_HEADLESS_BROWSER_PATH", "/usr/bin/chromium-browser")
	t.Setenv("MAILHOOK_HEADLESS_ALLOW_PRIVATE_HOSTS", "127.0.0.1, localhost")
	t.Setenv("MAILHOOK_HEADLESS_MAX_TABS", "6")
	t.Setenv("MAILHOOK_HEADLESS_NO_SANDBOX", "true")
	t.Setenv("MAILHOOK_HEADLESS_PROFILE_ROOT", "/home/test/.cache/mailhook/headless")
	t.Setenv("MAILHOOK_HEADLESS_BRAND_ICONS", "acme-badge,example")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HeadlessEnabled || cfg.HeadlessTimeout != 7*time.Second || cfg.HeadlessMaxURLs != 2 || cfg.HeadlessMaxTabs != 6 {
		t.Errorf("headless overrides not applied: %+v", cfg)
	}
	if len(cfg.HeadlessAllowPrivateHosts) != 2 {
		t.Errorf("HeadlessAllowPrivateHosts = %v, want two hosts", cfg.HeadlessAllowPrivateHosts)
	}
	if !cfg.HeadlessNoSandbox || cfg.HeadlessProfileRoot != "/home/test/.cache/mailhook/headless" {
		t.Errorf("headless profile settings not applied: %+v", cfg)
	}
}

func TestLoad_HeadlessValidation(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"MAILHOOK_HEADLESS_MAX_URLS", "0"},
		{"MAILHOOK_HEADLESS_MAX_URLS", "4"},
		{"MAILHOOK_HEADLESS_MAX_TABS", "0"},
		{"MAILHOOK_HEADLESS_MAX_TABS", "9"},
		{"MAILHOOK_HEADLESS_TIMEOUT", "0s"},
		{"MAILHOOK_HEADLESS_MAX_SCREENSHOT_BYTES", "0"},
		{"MAILHOOK_HEADLESS_MEMORY_MB", "16"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			clearHeadlessEnv(t)
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil {
				t.Fatalf("%s=%s should be rejected", tc.key, tc.value)
			}
		})
	}
}

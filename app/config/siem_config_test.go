package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func unsetSIEMEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"MAILHOOK_SIEM_ENABLED", "MAILHOOK_SIEM_SINKS", "MAILHOOK_SIEM_WEBHOOK_URL",
		"MAILHOOK_SIEM_WEBHOOK_SECRET", "MAILHOOK_SIEM_SYSLOG_ADDR",
		"MAILHOOK_SIEM_SYSLOG_NETWORK", "MAILHOOK_SIEM_SYSLOG_INSECURE_TLS",
		"MAILHOOK_SIEM_EVENTS", "MAILHOOK_SIEM_REDACT_PII", "MAILHOOK_SIEM_SEVERITY_MAP",
		"MAILHOOK_SIEM_QUEUE_SIZE", "MAILHOOK_SIEM_RETRIES", "MAILHOOK_SIEM_RETRY_BACKOFF",
		"MAILHOOK_SIEM_DEAD_LETTER_SIZE", "MAILHOOK_SIEM_TIMEOUT",
	} {
		os.Unsetenv(name)
	}
	t.Cleanup(func() {
		for _, name := range []string{
			"MAILHOOK_SIEM_ENABLED", "MAILHOOK_SIEM_SINKS", "MAILHOOK_SIEM_WEBHOOK_URL",
			"MAILHOOK_SIEM_WEBHOOK_SECRET", "MAILHOOK_SIEM_SYSLOG_ADDR",
			"MAILHOOK_SIEM_SYSLOG_NETWORK", "MAILHOOK_SIEM_SYSLOG_INSECURE_TLS",
			"MAILHOOK_SIEM_EVENTS", "MAILHOOK_SIEM_REDACT_PII", "MAILHOOK_SIEM_SEVERITY_MAP",
			"MAILHOOK_SIEM_QUEUE_SIZE", "MAILHOOK_SIEM_RETRIES", "MAILHOOK_SIEM_RETRY_BACKOFF",
			"MAILHOOK_SIEM_DEAD_LETTER_SIZE", "MAILHOOK_SIEM_TIMEOUT",
		} {
			os.Unsetenv(name)
		}
	})
}

func loadWithSIEMEnv(t *testing.T, env map[string]string) (*Config, error) {
	t.Helper()
	cfgPath := writeConfigFile(t, validYAML)
	t.Cleanup(func() { os.Remove(cfgPath) })
	setupEnv(t, cfgPath)
	unsetSIEMEnv(t)
	for key, value := range env {
		os.Setenv(key, value)
	}
	return Load()
}

func TestLoad_SIEMDefaults(t *testing.T) {
	cfg, err := loadWithSIEMEnv(t, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SIEMEnabled {
		t.Error("SIEM should default to disabled")
	}
	if len(cfg.SIEMSinks) != 0 {
		t.Errorf("sinks = %v, want none", cfg.SIEMSinks)
	}
	if cfg.SIEMSyslogNetwork != "tcp" {
		t.Errorf("syslog network = %q, want tcp", cfg.SIEMSyslogNetwork)
	}
	if !cfg.SIEMRedactPII {
		t.Error("redaction should default to true")
	}
	if cfg.SIEMQueueSize != 1024 || cfg.SIEMRetries != 3 || cfg.SIEMDeadLetterSize != 64 {
		t.Errorf("tuning defaults = %+v", cfg)
	}
	if got := strings.Join(cfg.SIEMEvents, ","); got != "verdict,action,audit,ato" {
		t.Errorf("events = %q", got)
	}
}

func TestLoad_SIEMWebhookConfig(t *testing.T) {
	cfg, err := loadWithSIEMEnv(t, map[string]string{
		"MAILHOOK_SIEM_ENABLED":          "true",
		"MAILHOOK_SIEM_SINKS":            "webhook, cef",
		"MAILHOOK_SIEM_WEBHOOK_URL":      "https://siem.example/ingest",
		"MAILHOOK_SIEM_WEBHOOK_SECRET":   "s3cret",
		"MAILHOOK_SIEM_SYSLOG_ADDR":      "siem.example:6514",
		"MAILHOOK_SIEM_EVENTS":           "verdict,ato",
		"MAILHOOK_SIEM_REDACT_PII":       "false",
		"MAILHOOK_SIEM_SEVERITY_MAP":     "MALWARE=critical,verdict:PHISH=high",
		"MAILHOOK_SIEM_QUEUE_SIZE":       "10",
		"MAILHOOK_SIEM_RETRIES":          "1",
		"MAILHOOK_SIEM_RETRY_BACKOFF":    "10ms",
		"MAILHOOK_SIEM_DEAD_LETTER_SIZE": "5",
		"MAILHOOK_SIEM_TIMEOUT":          "2s",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.SIEMEnabled || strings.Join(cfg.SIEMSinks, ",") != "webhook,cef" {
		t.Errorf("enabled/sinks = %v/%v", cfg.SIEMEnabled, cfg.SIEMSinks)
	}
	if cfg.SIEMWebhookURL != "https://siem.example/ingest" || cfg.SIEMWebhookSecret != "s3cret" {
		t.Errorf("webhook = %q secret set=%v", cfg.SIEMWebhookURL, cfg.SIEMWebhookSecret != "")
	}
	if cfg.SIEMRedactPII {
		t.Error("redaction should be disabled by env")
	}
	if cfg.SIEMSeverityMap["MALWARE"] != "critical" || cfg.SIEMSeverityMap["verdict:PHISH"] != "high" {
		t.Errorf("severity map = %v", cfg.SIEMSeverityMap)
	}
	if cfg.SIEMQueueSize != 10 || cfg.SIEMRetries != 1 || cfg.SIEMDeadLetterSize != 5 || cfg.SIEMTimeout != 2*time.Second {
		t.Errorf("tuning = %+v", cfg)
	}
	if strings.Join(cfg.SIEMEvents, ",") != "verdict,ato" {
		t.Errorf("events = %v", cfg.SIEMEvents)
	}
}

func TestLoad_SIEMValidation(t *testing.T) {
	cases := map[string]map[string]string{
		"enabled without sink": {"MAILHOOK_SIEM_ENABLED": "true"},
		"unknown sink":         {"MAILHOOK_SIEM_ENABLED": "true", "MAILHOOK_SIEM_SINKS": "email"},
		"webhook without url":  {"MAILHOOK_SIEM_ENABLED": "true", "MAILHOOK_SIEM_SINKS": "webhook"},
		"webhook bad url":      {"MAILHOOK_SIEM_ENABLED": "true", "MAILHOOK_SIEM_SINKS": "webhook", "MAILHOOK_SIEM_WEBHOOK_URL": "not-a-url"},
		"syslog without addr":  {"MAILHOOK_SIEM_ENABLED": "true", "MAILHOOK_SIEM_SINKS": "syslog"},
		"bad syslog network":   {"MAILHOOK_SIEM_SYSLOG_NETWORK": "carrier-pigeon"},
		"unknown event":        {"MAILHOOK_SIEM_EVENTS": "verdict,everything"},
		"bad severity":         {"MAILHOOK_SIEM_SEVERITY_MAP": "MALWARE=apocalyptic"},
		"zero queue":           {"MAILHOOK_SIEM_QUEUE_SIZE": "0"},
		"negative retries":     {"MAILHOOK_SIEM_RETRIES": "-1"},
		"zero backoff":         {"MAILHOOK_SIEM_RETRY_BACKOFF": "0s"},
		"zero dead letters":    {"MAILHOOK_SIEM_DEAD_LETTER_SIZE": "0"},
		"zero timeout":         {"MAILHOOK_SIEM_TIMEOUT": "0s"},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := loadWithSIEMEnv(t, env); err == nil {
				t.Errorf("expected validation error for %v", env)
			}
		})
	}
}

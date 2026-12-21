package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func clearOCREnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"MAILHOOK_OCR_ENABLED", "MAILHOOK_OCR_ENDPOINT", "MAILHOOK_OCR_TIMEOUT",
		"MAILHOOK_OCR_MAX_BYTES", "MAILHOOK_OCR_LANGUAGES",
	} {
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("unset %s: %v", key, err)
		}
	}
}

func TestLoad_OCRDefaults(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	clearOCREnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OCREnabled {
		t.Error("OCR must be disabled by default")
	}
	if cfg.OCREndpoint != "" {
		t.Errorf("OCREndpoint = %q, want empty", cfg.OCREndpoint)
	}
	if cfg.OCRTimeout != 10*time.Second {
		t.Errorf("OCRTimeout = %v, want 10s", cfg.OCRTimeout)
	}
	if cfg.OCRMaxBytes != 2<<20 {
		t.Errorf("OCRMaxBytes = %d, want 2 MiB", cfg.OCRMaxBytes)
	}
	if !reflect.DeepEqual(cfg.OCRLanguages, []string{"eng"}) {
		t.Errorf("OCRLanguages = %v, want [eng]", cfg.OCRLanguages)
	}
}

func TestLoad_OCRFromEnv(t *testing.T) {
	cfgPath := writeConfigFile(t, validYAML)
	defer os.Remove(cfgPath)
	setupEnv(t, cfgPath)
	clearOCREnv(t)
	t.Setenv("MAILHOOK_OCR_ENABLED", "true")
	t.Setenv("MAILHOOK_OCR_ENDPOINT", "http://ocr:8080/")
	t.Setenv("MAILHOOK_OCR_TIMEOUT", "3s")
	t.Setenv("MAILHOOK_OCR_MAX_BYTES", "1024")
	t.Setenv("MAILHOOK_OCR_LANGUAGES", "eng, deu ,")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.OCREnabled || cfg.OCREndpoint != "http://ocr:8080" {
		t.Errorf("OCR enable/endpoint not applied: %+v", cfg)
	}
	if cfg.OCRTimeout != 3*time.Second || cfg.OCRMaxBytes != 1024 {
		t.Errorf("OCR bounds not applied: timeout=%v bytes=%d", cfg.OCRTimeout, cfg.OCRMaxBytes)
	}
	if !reflect.DeepEqual(cfg.OCRLanguages, []string{"eng", "deu"}) {
		t.Errorf("OCRLanguages = %v, want [eng deu]", cfg.OCRLanguages)
	}
}

func TestLoad_OCRValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"enabled without endpoint", map[string]string{"MAILHOOK_OCR_ENABLED": "true"}, "MAILHOOK_OCR_ENDPOINT is required"},
		{"relative endpoint", map[string]string{"MAILHOOK_OCR_ENDPOINT": "ocr:8080"}, "absolute http(s) URL"},
		{"ftp endpoint", map[string]string{"MAILHOOK_OCR_ENDPOINT": "ftp://ocr/x"}, "absolute http(s) URL"},
		{"zero timeout", map[string]string{"MAILHOOK_OCR_TIMEOUT": "0s"}, "MAILHOOK_OCR_TIMEOUT"},
		{"zero max bytes", map[string]string{"MAILHOOK_OCR_MAX_BYTES": "0"}, "MAILHOOK_OCR_MAX_BYTES"},
		{"empty languages", map[string]string{"MAILHOOK_OCR_LANGUAGES": ","}, "at least one language"},
		{"shell in language", map[string]string{"MAILHOOK_OCR_LANGUAGES": "eng;id"}, "invalid language"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := writeConfigFile(t, validYAML)
			defer os.Remove(cfgPath)
			setupEnv(t, cfgPath)
			clearOCREnv(t)
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestValidOCRLanguage(t *testing.T) {
	for _, lang := range []string{"eng", "chi_sim", "srp+hrv", "deu-1901"} {
		if !validOCRLanguage(lang) {
			t.Errorf("validOCRLanguage(%q) = false, want true", lang)
		}
	}
	for _, lang := range []string{"", "eng deu", "eng;id", "../eng", "eng|deu"} {
		if validOCRLanguage(lang) {
			t.Errorf("validOCRLanguage(%q) = true, want false", lang)
		}
	}
}

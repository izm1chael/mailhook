package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// loadWithS3 loads a valid base config with the given S3 environment overrides
// applied on top. t.Setenv restores the previous environment afterwards.
func loadWithS3(t *testing.T, env map[string]string) (*Config, error) {
	t.Helper()
	cfgPath := writeConfigFile(t, validYAML)
	t.Cleanup(func() { os.Remove(cfgPath) })
	setupEnv(t, cfgPath)
	// Always start from a clean S3 environment so a developer shell cannot
	// change the outcome.
	for _, key := range []string{
		"MAILHOOK_EML_STORE", "MAILHOOK_S3_BUCKET", "MAILHOOK_S3_REGION", "MAILHOOK_S3_ENDPOINT",
		"MAILHOOK_S3_PREFIX", "MAILHOOK_S3_ACCESS_KEY_ID", "MAILHOOK_S3_SECRET_ACCESS_KEY",
		"MAILHOOK_S3_SESSION_TOKEN", "MAILHOOK_S3_FORCE_PATH_STYLE", "MAILHOOK_S3_SSE",
		"MAILHOOK_S3_KMS_KEY_ID", "MAILHOOK_S3_INSECURE", "MAILHOOK_S3_TIMEOUT",
		"MAILHOOK_S3_MAX_RETRIES", "MAILHOOK_S3_SPOOL_DIR", "MAILHOOK_S3_PRESIGN_DOWNLOADS",
	} {
		t.Setenv(key, "")
	}
	for key, value := range env {
		t.Setenv(key, value)
	}
	return Load()
}

func TestS3ConfigDefaults(t *testing.T) {
	cfg, err := loadWithS3(t, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.EMLStore != "local" {
		t.Errorf("EMLStore = %q, want local", cfg.EMLStore)
	}
	if cfg.S3Prefix != "mailhook" {
		t.Errorf("S3Prefix = %q, want mailhook", cfg.S3Prefix)
	}
	if cfg.S3SSE != "AES256" {
		t.Errorf("S3SSE = %q, want AES256", cfg.S3SSE)
	}
	if cfg.S3Timeout != 30*time.Second {
		t.Errorf("S3Timeout = %v, want 30s", cfg.S3Timeout)
	}
	if cfg.S3MaxRetries != 3 {
		t.Errorf("S3MaxRetries = %d, want 3", cfg.S3MaxRetries)
	}
	if cfg.S3PresignDownloads {
		t.Error("S3PresignDownloads should default to false")
	}
	if want := filepath.Join(cfg.DataDir, "s3-spool"); cfg.S3SpoolDir != want {
		t.Errorf("S3SpoolDir = %q, want %q", cfg.S3SpoolDir, want)
	}
}

func TestS3ConfigParsesValues(t *testing.T) {
	cfg, err := loadWithS3(t, map[string]string{
		"MAILHOOK_EML_STORE":            "S3",
		"MAILHOOK_S3_BUCKET":            "mailhook-eml",
		"MAILHOOK_S3_REGION":            "eu-central-1",
		"MAILHOOK_S3_ENDPOINT":          "https://minio.example:9000/",
		"MAILHOOK_S3_PREFIX":            "/tenant-a/",
		"MAILHOOK_S3_FORCE_PATH_STYLE":  "true",
		"MAILHOOK_S3_SSE":               "aws:kms",
		"MAILHOOK_S3_KMS_KEY_ID":        "arn:aws:kms:eu:123:key/abc",
		"MAILHOOK_S3_TIMEOUT":           "5s",
		"MAILHOOK_S3_MAX_RETRIES":       "0",
		"MAILHOOK_S3_PRESIGN_DOWNLOADS": "true",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.EMLStore != "s3" {
		t.Errorf("EMLStore = %q, want s3 (case-insensitive)", cfg.EMLStore)
	}
	if cfg.S3Bucket != "mailhook-eml" || cfg.S3Region != "eu-central-1" {
		t.Errorf("bucket/region = %q/%q", cfg.S3Bucket, cfg.S3Region)
	}
	if cfg.S3Endpoint != "https://minio.example:9000" {
		t.Errorf("S3Endpoint = %q, want trailing slash trimmed", cfg.S3Endpoint)
	}
	if cfg.S3Prefix != "tenant-a" {
		t.Errorf("S3Prefix = %q, want tenant-a", cfg.S3Prefix)
	}
	if !cfg.S3ForcePathStyle || !cfg.S3PresignDownloads {
		t.Error("boolean S3 options were not parsed")
	}
	if cfg.S3SSE != "aws:kms" || cfg.S3Timeout != 5*time.Second || cfg.S3MaxRetries != 0 {
		t.Errorf("sse/timeout/retries = %q/%v/%d", cfg.S3SSE, cfg.S3Timeout, cfg.S3MaxRetries)
	}
}

func TestS3ConfigValidation(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "unknown backend",
			env:  map[string]string{"MAILHOOK_EML_STORE": "gcs"},
			want: "MAILHOOK_EML_STORE",
		},
		{
			name: "s3 without bucket",
			env:  map[string]string{"MAILHOOK_EML_STORE": "s3", "MAILHOOK_S3_REGION": "us-east-1"},
			want: "MAILHOOK_S3_BUCKET",
		},
		{
			name: "s3 without region or endpoint",
			env:  map[string]string{"MAILHOOK_EML_STORE": "s3", "MAILHOOK_S3_BUCKET": "b"},
			want: "MAILHOOK_S3_REGION or MAILHOOK_S3_ENDPOINT",
		},
		{
			name: "s3 endpoint without region is enough",
			env: map[string]string{
				"MAILHOOK_EML_STORE": "s3", "MAILHOOK_S3_BUCKET": "b",
				"MAILHOOK_S3_ENDPOINT": "https://minio.example:9000",
			},
		},
		{
			name: "plain http endpoint requires insecure",
			env: map[string]string{
				"MAILHOOK_EML_STORE": "s3", "MAILHOOK_S3_BUCKET": "b",
				"MAILHOOK_S3_ENDPOINT": "http://minio:9000",
			},
			want: "MAILHOOK_S3_INSECURE",
		},
		{
			name: "plain http endpoint with insecure",
			env: map[string]string{
				"MAILHOOK_EML_STORE": "s3", "MAILHOOK_S3_BUCKET": "b",
				"MAILHOOK_S3_ENDPOINT": "http://minio:9000", "MAILHOOK_S3_INSECURE": "true",
			},
		},
		{
			name: "hostport endpoint",
			env: map[string]string{
				"MAILHOOK_EML_STORE": "s3", "MAILHOOK_S3_BUCKET": "b",
				"MAILHOOK_S3_ENDPOINT": "minio:9000",
			},
		},
		{
			name: "kms requires key id",
			env: map[string]string{
				"MAILHOOK_EML_STORE": "s3", "MAILHOOK_S3_BUCKET": "b",
				"MAILHOOK_S3_REGION": "us-east-1", "MAILHOOK_S3_SSE": "aws:kms",
			},
			want: "MAILHOOK_S3_KMS_KEY_ID",
		},
		{
			name: "unknown sse",
			env:  map[string]string{"MAILHOOK_S3_SSE": "aes128"},
			want: "MAILHOOK_S3_SSE",
		},
		{
			name: "partial static credentials",
			env:  map[string]string{"MAILHOOK_S3_ACCESS_KEY_ID": "key"},
			want: "MAILHOOK_S3_SECRET_ACCESS_KEY",
		},
		{
			name: "secret without key id",
			env:  map[string]string{"MAILHOOK_S3_SECRET_ACCESS_KEY": "secret"},
			want: "MAILHOOK_S3_ACCESS_KEY_ID",
		},
		{
			name: "empty credentials are allowed for IAM roles",
			env:  map[string]string{},
		},
		{
			name: "zero timeout",
			env:  map[string]string{"MAILHOOK_S3_TIMEOUT": "0s"},
			want: "MAILHOOK_S3_TIMEOUT",
		},
		{
			name: "negative retries",
			env:  map[string]string{"MAILHOOK_S3_MAX_RETRIES": "-1"},
			want: "MAILHOOK_S3_MAX_RETRIES",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadWithS3(t, tc.env)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want mention of %s", err, tc.want)
			}
		})
	}
}

package main

import (
	"path/filepath"
	"testing"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

type recordingWebhookSetter struct{ url, verdicts string }

func (r *recordingWebhookSetter) SetWebhook(url, verdicts string) { r.url, r.verdicts = url, verdicts }

// TestLoadWebhookSettingsReadsEncryptedAndLegacyPlaintext verifies the startup
// loader decrypts webhook_url while still accepting rows written in plaintext
// by older releases.
func TestLoadWebhookSettingsReadsEncryptedAndLegacyPlaintext(t *testing.T) {
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "webhook.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if err := db.SetEncryptionKey(key); err != nil {
		t.Fatalf("set encryption key: %v", err)
	}
	t.Cleanup(func() { _ = db.SetEncryptionKey(nil) })

	const encryptedURL = "https://hooks.example.com/encrypted"
	enc, err := db.ReencryptValue(encryptedURL)
	if err != nil {
		t.Fatalf("encrypt webhook url: %v", err)
	}
	if err := gdb.Create(&db.AppSetting{Key: "webhook_url", Value: enc}).Error; err != nil {
		t.Fatalf("insert webhook_url: %v", err)
	}
	if err := gdb.Create(&db.AppSetting{Key: "webhook_verdicts", Value: "SPAM"}).Error; err != nil {
		t.Fatalf("insert webhook_verdicts: %v", err)
	}

	var got recordingWebhookSetter
	loadWebhookSettings(gdb, &got, maintenanceTestLogger())
	if got.url != encryptedURL || got.verdicts != "SPAM" {
		t.Errorf("loaded webhook = %q/%q, want %q/SPAM", got.url, got.verdicts, encryptedURL)
	}

	// Legacy plaintext row: still readable through EncryptedString's legacy path.
	const legacyURL = "https://hooks.example.com/legacy"
	if err := gdb.Model(&db.AppSetting{}).Where("key = ?", "webhook_url").Update("value", legacyURL).Error; err != nil {
		t.Fatalf("overwrite webhook_url: %v", err)
	}
	got = recordingWebhookSetter{}
	loadWebhookSettings(gdb, &got, maintenanceTestLogger())
	if got.url != legacyURL {
		t.Errorf("legacy webhook = %q, want %q", got.url, legacyURL)
	}
}

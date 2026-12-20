package db

import "testing"

// TestUpsertNotificationChannelPreservesSecret verifies that re-submitting a
// channel form without a secret keeps the stored secret, while an explicit
// secret rotates it and an empty endpoint explicitly clears the endpoint.
func TestUpsertNotificationChannelPreservesSecret(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 0xaa
	}
	if err := SetEncryptionKey(key); err != nil {
		t.Fatalf("set encryption key: %v", err)
	}
	t.Cleanup(func() { _ = SetEncryptionKey(nil) })

	gdb, cleanup := newTestDB(t)
	defer cleanup()

	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}

	first := &NotificationChannel{
		OrganizationID: org.ID,
		Name:           "ops",
		Kind:           "slack",
		Endpoint:       EncryptedString("https://hooks.example/one"),
		Secret:         EncryptedString("super-secret"),
		Verdicts:       "MALWARE",
		Enabled:        true,
	}
	if err := gdb.UpsertNotificationChannel(first); err != nil {
		t.Fatalf("first upsert: %v", err)
	}

	// Edit form re-submitted without the secret: secret must survive and the
	// other fields must still update.
	if err := gdb.UpsertNotificationChannel(&NotificationChannel{
		OrganizationID: org.ID,
		Name:           "ops",
		Kind:           "slack",
		Endpoint:       EncryptedString("https://hooks.example/two"),
		Verdicts:       "PHISH",
		Enabled:        false,
	}); err != nil {
		t.Fatalf("upsert without secret: %v", err)
	}
	var got NotificationChannel
	if err := gdb.Where("organization_id = ? AND name = ?", org.ID, "ops").First(&got).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if string(got.Secret) != "super-secret" {
		t.Errorf("secret = %q, want preserved secret", string(got.Secret))
	}
	if string(got.Endpoint) != "https://hooks.example/two" {
		t.Errorf("endpoint = %q, want updated endpoint", string(got.Endpoint))
	}
	if got.Verdicts != "PHISH" || got.Enabled {
		t.Errorf("verdicts/enabled = %q/%v, want PHISH/false", got.Verdicts, got.Enabled)
	}

	// A supplied secret rotates the stored one.
	if err := gdb.UpsertNotificationChannel(&NotificationChannel{
		OrganizationID: org.ID,
		Name:           "ops",
		Kind:           "slack",
		Endpoint:       EncryptedString("https://hooks.example/two"),
		Secret:         EncryptedString("rotated"),
	}); err != nil {
		t.Fatalf("upsert with rotated secret: %v", err)
	}
	if err := gdb.Where("organization_id = ? AND name = ?", org.ID, "ops").First(&got).Error; err != nil {
		t.Fatalf("reload rotated: %v", err)
	}
	if string(got.Secret) != "rotated" {
		t.Errorf("secret = %q, want rotated", string(got.Secret))
	}

	// An empty endpoint is an explicit clear, and still does not wipe the secret.
	if err := gdb.UpsertNotificationChannel(&NotificationChannel{
		OrganizationID: org.ID,
		Name:           "ops",
		Kind:           "slack",
	}); err != nil {
		t.Fatalf("upsert clearing endpoint: %v", err)
	}
	if err := gdb.Where("organization_id = ? AND name = ?", org.ID, "ops").First(&got).Error; err != nil {
		t.Fatalf("reload cleared: %v", err)
	}
	if got.Endpoint != "" {
		t.Errorf("endpoint = %q, want cleared", string(got.Endpoint))
	}
	if string(got.Secret) != "rotated" {
		t.Errorf("secret = %q, want rotated secret preserved", string(got.Secret))
	}
}

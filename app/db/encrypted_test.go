package db

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestEncryptedStringVersionedEnvelopeAndRotation(t *testing.T) {
	oldKey := bytesOf(0x11)
	newKey := bytesOf(0x22)
	oldID := DeriveKeyID(oldKey)
	newID := DeriveKeyID(newKey)

	if err := SetEncryptionKeyring(oldID, oldKey, nil); err != nil {
		t.Fatal(err)
	}
	storedValue, err := EncryptedString("secret-value").Value()
	if err != nil {
		t.Fatal(err)
	}
	stored := storedValue.(string)
	if !strings.HasPrefix(stored, "enc:v1:"+oldID+":") {
		t.Fatalf("unexpected envelope: %q", stored)
	}

	if err := SetEncryptionKeyring(newID, newKey, map[string][]byte{oldID: oldKey}); err != nil {
		t.Fatal(err)
	}
	rotated, err := ReencryptValue(stored)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rotated, "enc:v1:"+newID+":") {
		t.Fatalf("rotated envelope does not use active key: %q", rotated)
	}
	var plaintext EncryptedString
	if err := plaintext.Scan(rotated); err != nil {
		t.Fatal(err)
	}
	if plaintext != "secret-value" {
		t.Fatalf("plaintext = %q", plaintext)
	}
}

func TestEncryptedStringLegacyMigration(t *testing.T) {
	key := bytesOf(0x33)
	SetEncryptionKey(key)
	legacyCiphertext, err := gcmEncrypt(key, []byte("legacy-secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy := legacyEncPrefix + base64.StdEncoding.EncodeToString(legacyCiphertext)
	rotated, err := ReencryptValue(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rotated, encV1Prefix) {
		t.Fatalf("legacy value was not migrated: %q", rotated)
	}
}

func TestEncryptedStringRejectsMissingKey(t *testing.T) {
	key := bytesOf(0x44)
	id := DeriveKeyID(key)
	if err := SetEncryptionKeyring(id, key, nil); err != nil {
		t.Fatal(err)
	}
	storedValue, err := EncryptedString("secret").Value()
	if err != nil {
		t.Fatal(err)
	}
	if err := SetEncryptionKeyring(DeriveKeyID(bytesOf(0x55)), bytesOf(0x55), nil); err != nil {
		t.Fatal(err)
	}
	var out EncryptedString
	if err := out.Scan(storedValue); err == nil {
		t.Fatal("expected missing-key error")
	}
}

// TestEncryptedStringPlaintextWriteRequiresExplicitOptIn verifies that writes
// fail closed when no keyring is configured and that legacy plaintext writes
// are only possible through the explicit SetEncryptionKey(nil) API.
func TestEncryptedStringPlaintextWriteRequiresExplicitOptIn(t *testing.T) {
	resetEncryptionState(t)

	if _, err := EncryptedString("secret").Value(); err == nil {
		t.Fatal("expected fail-closed error without a keyring")
	}

	if err := SetEncryptionKey(nil); err != nil {
		t.Fatal(err)
	}
	value, err := EncryptedString("legacy").Value()
	if err != nil {
		t.Fatal(err)
	}
	if value != "legacy" {
		t.Fatalf("plaintext fallback = %v", value)
	}

	// Configuring a keyring disables the fallback; clearing it again must not
	// silently re-enable plaintext writes.
	if err := SetEncryptionKeyring(DeriveKeyID(bytesOf(0x77)), bytesOf(0x77), nil); err != nil {
		t.Fatal(err)
	}
	if err := SetEncryptionKeyring("", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptedString("secret").Value(); err == nil {
		t.Fatal("expected fail-closed error after keyring was cleared")
	}

	// Legacy plaintext rows remain readable for migration.
	var out EncryptedString
	if err := out.Scan("legacy-plain"); err != nil {
		t.Fatal(err)
	}
	if out != "legacy-plain" {
		t.Fatalf("legacy plaintext read = %q", out)
	}
}

func TestSetEncryptionKeyRejectsInvalidKey(t *testing.T) {
	resetEncryptionState(t)
	if err := SetEncryptionKey(bytesOf(0x11)[:16]); err == nil {
		t.Fatal("expected invalid key length error")
	}
}

// TestEncryptedStringRejectsKeyIDMismatch relabels a ciphertext envelope with a
// different key ID while making the same key available under that ID. The key
// lookup succeeds, but the AAD binds the original key ID, so decryption fails.
func TestEncryptedStringRejectsKeyIDMismatch(t *testing.T) {
	resetEncryptionState(t)
	key := bytesOf(0x88)
	id := DeriveKeyID(key)
	if err := SetEncryptionKeyring(id, key, nil); err != nil {
		t.Fatal(err)
	}
	value, err := EncryptedString("secret").Value()
	if err != nil {
		t.Fatal(err)
	}
	stored := value.(string)

	otherID := DeriveKeyID(bytesOf(0x99))
	relabeled := strings.Replace(stored, encV1Prefix+id+":", encV1Prefix+otherID+":", 1)
	if relabeled == stored {
		t.Fatal("failed to relabel envelope")
	}
	if err := SetEncryptionKeyring(otherID, key, nil); err != nil {
		t.Fatal(err)
	}
	var out EncryptedString
	if err := out.Scan(relabeled); err == nil {
		t.Fatal("expected AAD/key-ID mismatch error")
	}
}

func TestEncryptedStringRejectsWrongKeyForID(t *testing.T) {
	resetEncryptionState(t)
	key := bytesOf(0xaa)
	id := DeriveKeyID(key)
	if err := SetEncryptionKeyring(id, key, nil); err != nil {
		t.Fatal(err)
	}
	value, err := EncryptedString("secret").Value()
	if err != nil {
		t.Fatal(err)
	}
	if err := SetEncryptionKeyring(id, bytesOf(0xbb), nil); err != nil {
		t.Fatal(err)
	}
	var out EncryptedString
	if err := out.Scan(value); err == nil {
		t.Fatal("expected wrong-key error")
	}
}

// resetEncryptionState restores the package-level keyring to its fail-closed
// default before and after a test.
func resetEncryptionState(t *testing.T) {
	t.Helper()
	reset := func() {
		encryptionState.Lock()
		encryptionState.activeID = ""
		encryptionState.active = nil
		encryptionState.keys = nil
		encryptionState.allowPlaintextWrites = false
		encryptionState.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func bytesOf(value byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = value
	}
	return out
}

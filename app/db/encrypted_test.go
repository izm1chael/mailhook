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

func bytesOf(value byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = value
	}
	return out
}

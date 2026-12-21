package db

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"sync"
)

var encryptionState struct {
	sync.RWMutex
	activeID string
	active   []byte
	keys     map[string][]byte
	// allowPlaintextWrites is only set by the explicit legacy API
	// SetEncryptionKey(nil). The default is fail-closed: without a keyring,
	// writes return an error instead of silently storing plaintext.
	allowPlaintextWrites bool
}

const (
	legacyEncPrefix = "enc:"
	encV1Prefix     = "enc:v1:"
)

// DeriveKeyID returns a stable, non-secret identifier for an encryption key.
// It is safe to store alongside ciphertext and useful for key rotation.
func DeriveKeyID(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:6])
}

// SetEncryptionKey preserves the original single-key API for tests and callers.
// New deployments should use SetEncryptionKeyring. Passing nil clears the
// keyring and explicitly enables legacy plaintext writes (migration/tests
// only); invalid keys are rejected by SetEncryptionKeyring.
func SetEncryptionKey(key []byte) error {
	if len(key) == 0 {
		encryptionState.Lock()
		encryptionState.activeID = ""
		encryptionState.active = nil
		encryptionState.keys = nil
		encryptionState.allowPlaintextWrites = true
		encryptionState.Unlock()
		return nil
	}
	return SetEncryptionKeyring(DeriveKeyID(key), key, nil)
}

// SetEncryptionKeyring configures the active AES-256-GCM key and any previous
// keys needed to decrypt old ciphertext during rotation. All keys are copied.
func SetEncryptionKeyring(activeID string, active []byte, previous map[string][]byte) error {
	if len(active) == 0 {
		encryptionState.Lock()
		encryptionState.activeID = ""
		encryptionState.active = nil
		encryptionState.keys = nil
		encryptionState.Unlock()
		return nil
	}
	if len(active) != 32 {
		return fmt.Errorf("active encryption key must be 32 bytes")
	}
	if activeID == "" || strings.Contains(activeID, ":") {
		return fmt.Errorf("active encryption key ID is invalid")
	}

	keys := make(map[string][]byte, len(previous)+1)
	keys[activeID] = append([]byte(nil), active...)
	for id, key := range previous {
		if id == "" || strings.Contains(id, ":") {
			return fmt.Errorf("previous encryption key ID %q is invalid", id)
		}
		if len(key) != 32 {
			return fmt.Errorf("previous encryption key %q must be 32 bytes", id)
		}
		if _, exists := keys[id]; exists {
			return fmt.Errorf("duplicate encryption key ID %q", id)
		}
		keys[id] = append([]byte(nil), key...)
	}

	encryptionState.Lock()
	encryptionState.activeID = activeID
	encryptionState.active = append([]byte(nil), active...)
	encryptionState.keys = keys
	encryptionState.allowPlaintextWrites = false
	encryptionState.Unlock()
	return nil
}

// ActiveEncryptionKeyID returns the identifier written into new ciphertext.
func ActiveEncryptionKeyID() string {
	encryptionState.RLock()
	defer encryptionState.RUnlock()
	return encryptionState.activeID
}

// EncryptedString transparently encrypts on write and decrypts on read using a
// versioned AES-256-GCM envelope. Plaintext and legacy "enc:<base64>" rows remain
// readable for migration, while all new writes use "enc:v1:<key-id>:<base64>".
type EncryptedString string

// Value implements driver.Valuer — encrypts before writing to the DB.
// Writes fail closed when no keyring is configured; legacy plaintext writes
// require an explicit SetEncryptionKey(nil).
func (e EncryptedString) Value() (driver.Value, error) {
	plaintext := string(e)
	if plaintext == "" {
		return "", nil
	}

	encryptionState.RLock()
	keyID := encryptionState.activeID
	key := append([]byte(nil), encryptionState.active...)
	allowPlaintext := encryptionState.allowPlaintextWrites
	encryptionState.RUnlock()

	if len(key) == 0 {
		if !allowPlaintext {
			return nil, fmt.Errorf("encrypted field: no encryption key configured, refusing to store plaintext")
		}
		return plaintext, nil
	}
	ciphertext, err := gcmEncrypt(key, []byte(plaintext), envelopeAAD(keyID))
	if err != nil {
		return nil, fmt.Errorf("encrypted field: encrypt: %w", err)
	}
	return encV1Prefix + keyID + ":" + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Scan implements sql.Scanner — decrypts the value read from the DB.
func (e *EncryptedString) Scan(src interface{}) error {
	raw, err := encryptedSourceString(src)
	if err != nil {
		return err
	}
	if raw == "" {
		*e = ""
		return nil
	}

	if strings.HasPrefix(raw, encV1Prefix) {
		rest := strings.TrimPrefix(raw, encV1Prefix)
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) != 2 || parts[0] == "" {
			return fmt.Errorf("encrypted field: malformed v1 envelope")
		}
		keyID, encoded := parts[0], parts[1]
		encryptionState.RLock()
		key := append([]byte(nil), encryptionState.keys[keyID]...)
		encryptionState.RUnlock()
		if len(key) == 0 {
			return fmt.Errorf("encrypted field: key %q is unavailable", keyID)
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return fmt.Errorf("encrypted field: decode v1: %w", err)
		}
		plaintext, err := gcmDecrypt(key, decoded, envelopeAAD(keyID))
		if err != nil {
			return fmt.Errorf("encrypted field: decrypt v1: %w", err)
		}
		*e = EncryptedString(plaintext)
		return nil
	}

	// Legacy rows used enc:<base64> and the then-active key without AAD.
	if strings.HasPrefix(raw, legacyEncPrefix) {
		encryptionState.RLock()
		key := append([]byte(nil), encryptionState.active...)
		allKeys := make([][]byte, 0, len(encryptionState.keys))
		for _, candidate := range encryptionState.keys {
			allKeys = append(allKeys, append([]byte(nil), candidate...))
		}
		encryptionState.RUnlock()
		if len(key) == 0 {
			return fmt.Errorf("encrypted field: no key configured for legacy ciphertext")
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(raw, legacyEncPrefix))
		if err != nil {
			return fmt.Errorf("encrypted field: decode legacy: %w", err)
		}
		// Try the active key first, then previous keys.
		candidates := append([][]byte{key}, allKeys...)
		for _, candidate := range candidates {
			plaintext, decErr := gcmDecrypt(candidate, decoded, nil)
			if decErr == nil {
				*e = EncryptedString(plaintext)
				return nil
			}
		}
		return fmt.Errorf("encrypted field: legacy ciphertext could not be decrypted")
	}

	// Plaintext is supported only to migrate pre-encryption rows.
	return e.scanLegacyPlaintext(raw)
}

// scanLegacyPlaintext accepts an unencrypted value read from the database.
// It exists solely for migration of rows written before at-rest encryption was
// mandatory; new writes never take this path unless plaintext writes were
// explicitly enabled with SetEncryptionKey(nil).
func (e *EncryptedString) scanLegacyPlaintext(raw string) error {
	*e = EncryptedString(raw)
	return nil
}

// ReencryptValue decrypts a stored plaintext/legacy/versioned value and emits a
// fresh envelope under the active key. It is used by startup key rotation.
func ReencryptValue(raw string) (string, error) {
	var value EncryptedString
	if err := value.Scan(raw); err != nil {
		return "", err
	}
	encoded, err := value.Value()
	if err != nil {
		return "", err
	}
	out, ok := encoded.(string)
	if !ok {
		return "", fmt.Errorf("encrypted field: unexpected driver value %T", encoded)
	}
	return out, nil
}

func encryptedSourceString(src interface{}) (string, error) {
	switch value := src.(type) {
	case string:
		return value, nil
	case []byte:
		return string(value), nil
	case nil:
		return "", nil
	default:
		return "", fmt.Errorf("encrypted field: unsupported source type %T", src)
	}
}

func envelopeAAD(keyID string) []byte {
	return []byte("mailhook:encrypted-string:v1:" + keyID)
}

func gcmEncrypt(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func gcmDecrypt(key, data, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(data) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ciphertext := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, aad)
}

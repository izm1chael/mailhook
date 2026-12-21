package auth

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

func TestHashPasswordArgon2idRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("hash = %q, want Argon2id PHC with the OWASP parameters", hash)
	}
	if !VerifyPassword("correct horse battery staple", hash) {
		t.Fatal("correct password did not verify")
	}
	if VerifyPassword("wrong password", hash) {
		t.Fatal("wrong password verified")
	}
	if NeedsRehash(hash) {
		t.Fatal("fresh hash should not need a rehash")
	}

	second, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword (second): %v", err)
	}
	if second == hash {
		t.Fatal("two hashes of the same password are identical; salt is not random")
	}
}

func TestVerifyPasswordLegacyBcrypt(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("legacy password"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if !VerifyPassword("legacy password", string(hash)) {
		t.Fatal("legacy bcrypt password did not verify")
	}
	if VerifyPassword("wrong", string(hash)) {
		t.Fatal("wrong password verified against bcrypt")
	}
	if !NeedsRehash(string(hash)) {
		t.Fatal("bcrypt hash should be flagged for an Argon2id rehash")
	}
}

func TestVerifyPasswordRejectsMalformedHashes(t *testing.T) {
	valid, err := HashPassword("pw")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	parts := strings.Split(valid, "$")
	overMemory := strings.Replace(valid, "m=65536", "m=999999999", 1)
	badParams := "$argon2id$v=19$m=65536,t=3$" + parts[4] + "$" + parts[5]
	unknownParam := strings.Replace(valid, "m=65536", "m=65536,x=1", 1)
	for _, hash := range []string{
		"",
		"plaintext",
		"$2b$not-a-real-bcrypt-hash",
		"$argon2id$v=19$m=65536,t=3,p=1$not-base64$not-base64",
		"$argon2id$v=16$m=65536,t=3,p=1$" + parts[4] + "$" + parts[5],
		overMemory,
		badParams,
		unknownParam,
	} {
		if VerifyPassword("pw", hash) {
			t.Errorf("malformed hash %q verified", hash)
		}
		if !NeedsRehash(hash) {
			t.Errorf("malformed hash %q not flagged for rehash", hash)
		}
	}
}

func TestVerifyPasswordEmptyAndLong(t *testing.T) {
	empty, err := HashPassword("")
	if err != nil {
		t.Fatalf("HashPassword(empty): %v", err)
	}
	if !VerifyPassword("", empty) || VerifyPassword("x", empty) {
		t.Fatal("empty-password hash did not verify correctly")
	}

	// bcrypt silently truncates at 72 bytes; Argon2id must not.
	long := strings.Repeat("long password ", 10)
	hash, err := HashPassword(long)
	if err != nil {
		t.Fatalf("HashPassword(long): %v", err)
	}
	if !VerifyPassword(long, hash) {
		t.Fatal("long password did not verify")
	}
	if VerifyPassword(long[:72], hash) {
		t.Fatal("truncated long password verified against Argon2id")
	}
}

func TestOldArgon2ParamsVerifyAndRehash(t *testing.T) {
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte("pw"), salt, 1, 8192, 1, 32)
	old := fmt.Sprintf("$argon2id$v=%d$m=8192,t=1,p=1$%s$%s", argon2.Version,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))

	if !VerifyPassword("pw", old) {
		t.Fatal("hash with older parameters did not verify")
	}
	if !NeedsRehash(old) {
		t.Fatal("hash with weaker parameters should need a rehash")
	}
}

func TestVerifyPasswordRejectsOversizedArgon2Key(t *testing.T) {
	salt := make([]byte, argon2SaltLength)
	key := make([]byte, argon2MaxKeyLength+1)
	encoded := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		argon2Memory, argon2Iterations, argon2Parallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))

	if VerifyPassword("pw", encoded) {
		t.Fatal("hash with an oversized key verified")
	}
	if !NeedsRehash(encoded) {
		t.Fatal("hash with an oversized key should need a rehash")
	}
}

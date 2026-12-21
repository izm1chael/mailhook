package auth

// Password hashing.
//
// New hashes are Argon2id PHC strings; legacy bcrypt hashes are still
// verified and can be transparently upgraded after a successful login:
//
//	if VerifyPassword(password, user.PasswordHash) {
//		if NeedsRehash(user.PasswordHash) {
//			newHash, err := HashPassword(password)
//			// persist newHash on the user row
//		}
//	}

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Argon2id parameters (OWASP Password Storage Cheat Sheet recommendation:
// m=64 MiB, t=1-3, p=1-4). They are stored in each hash so they can be raised
// later without invalidating existing hashes.
const (
	argon2idName      = "argon2id"
	argon2Memory      = 64 * 1024 // KiB, 64 MiB
	argon2Iterations  = 3
	argon2Parallelism = 1
	argon2SaltLength  = 16
	argon2KeyLength   = 32
)

// Limits accepted when verifying a stored hash. They bound the work an
// attacker-controlled hash string can cause while leaving room to raise the
// parameters above.
const (
	argon2MaxMemory      = 256 * 1024 // KiB, 256 MiB
	argon2MaxIterations  = 10
	argon2MaxParallelism = 16
	// argon2MaxKeyLength caps the decoded key so its length always fits in
	// the uint32 argon2.IDKey expects.
	argon2MaxKeyLength = 1024
)

// ErrInvalidPasswordHash reports a hash that is neither Argon2id nor bcrypt.
var ErrInvalidPasswordHash = errors.New("auth: invalid password hash")

// argon2Params are the cost parameters decoded from a PHC hash string.
type argon2Params struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
}

// HashPassword returns an Argon2id PHC hash: $argon2id$v=19$m=...,t=...,p=...$salt$hash.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argon2SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: generate password salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argon2Iterations, argon2Memory, argon2Parallelism, argon2KeyLength)
	return fmt.Sprintf("$%s$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2idName, argon2.Version, argon2Memory, argon2Iterations, argon2Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword reports whether password matches hash. Both Argon2id hashes
// produced by HashPassword and legacy bcrypt hashes are accepted; any other or
// malformed hash is a mismatch.
func VerifyPassword(password, encoded string) bool {
	if strings.HasPrefix(encoded, "$"+argon2idName+"$") {
		params, salt, want, err := parseArgon2id(encoded)
		if err != nil {
			return false
		}
		got := argon2.IDKey([]byte(password), salt, params.iterations, params.memory, params.parallelism, uint32(len(want))) // #nosec G115 -- parseArgon2id caps the key at argon2MaxKeyLength
		return subtle.ConstantTimeCompare(got, want) == 1
	}
	if strings.HasPrefix(encoded, "$2") {
		return bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password)) == nil
	}
	return false
}

// NeedsRehash reports whether hash should be replaced after a successful
// login: it is a legacy bcrypt hash, malformed, or uses weaker parameters or a
// shorter salt/key than the current Argon2id settings.
func NeedsRehash(encoded string) bool {
	if !strings.HasPrefix(encoded, "$"+argon2idName+"$") {
		return true
	}
	params, salt, key, err := parseArgon2id(encoded)
	if err != nil {
		return true
	}
	return params.memory < argon2Memory ||
		params.iterations < argon2Iterations ||
		params.parallelism < argon2Parallelism ||
		len(salt) < argon2SaltLength ||
		len(key) < argon2KeyLength
}

// parseArgon2id decodes $argon2id$v=19$m=65536,t=3,p=1$salt$hash.
func parseArgon2id(encoded string) (argon2Params, []byte, []byte, error) {
	var params argon2Params
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != argon2idName {
		return params, nil, nil, ErrInvalidPasswordHash
	}
	if parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return params, nil, nil, ErrInvalidPasswordHash
	}
	for _, field := range strings.Split(parts[3], ",") {
		name, value, ok := strings.Cut(field, "=")
		if !ok {
			return params, nil, nil, ErrInvalidPasswordHash
		}
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return params, nil, nil, ErrInvalidPasswordHash
		}
		switch name {
		case "m":
			params.memory = uint32(n)
		case "t":
			params.iterations = uint32(n)
		case "p":
			if n > 255 {
				return params, nil, nil, ErrInvalidPasswordHash
			}
			params.parallelism = uint8(n)
		default:
			return params, nil, nil, ErrInvalidPasswordHash
		}
	}
	if params.memory < 8 || params.memory > argon2MaxMemory ||
		params.iterations < 1 || params.iterations > argon2MaxIterations ||
		params.parallelism < 1 || params.parallelism > argon2MaxParallelism ||
		params.memory < 8*uint32(params.parallelism) {
		return params, nil, nil, ErrInvalidPasswordHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return params, nil, nil, ErrInvalidPasswordHash
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > argon2MaxKeyLength {
		return params, nil, nil, ErrInvalidPasswordHash
	}
	return params, salt, key, nil
}

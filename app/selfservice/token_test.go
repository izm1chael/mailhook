package selfservice

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

const testKey = "0123456789abcdef0123456789abcdef" // 32 bytes

func newTestSigner(t *testing.T, key string, previous []string, ttl time.Duration) *Signer {
	t.Helper()
	s, err := NewSigner(key, previous, ttl)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return s
}

func TestTokenRoundTrip(t *testing.T) {
	s := newTestSigner(t, testKey, nil, 0)
	now := time.Unix(1_700_000_000, 0)
	token, pl, err := s.Sign(PurposeRelease, 7, 42, now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !strings.HasPrefix(token, "v1.") || strings.Count(token, ".") != 2 {
		t.Fatalf("token = %q, want v1.<payload>.<mac>", token)
	}
	if pl.OrgID != 7 || pl.ScanID != 42 || pl.Purpose != PurposeRelease {
		t.Fatalf("payload = %+v, want org 7 scan 42 release", pl)
	}
	if jti, err := hex.DecodeString(pl.JTI); err != nil || len(jti) != 16 {
		t.Fatalf("jti = %q, want 16 random bytes hex", pl.JTI)
	}
	if pl.ExpiresAt != now.Add(DefaultTTL).Unix() {
		t.Fatalf("exp = %d, want default ttl", pl.ExpiresAt)
	}
	got, err := s.Verify(token, PurposeRelease, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.JTI != pl.JTI || got.KeyID != pl.KeyID {
		t.Fatalf("verified payload = %+v, want %+v", got, pl)
	}
}

func TestTokenTampering(t *testing.T) {
	s := newTestSigner(t, testKey, nil, 0)
	now := time.Unix(1_700_000_000, 0)
	token, _, err := s.Sign(PurposeRelease, 1, 2, now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token = %q", token)
	}

	t.Run("payload", func(t *testing.T) {
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		// Swap one character so the payload still decodes but no longer matches.
		mutated := []byte(strings.Replace(string(raw), `"scan_id":2`, `"scan_id":3`, 1))
		if string(mutated) == string(raw) {
			mutated = append(raw, ' ')
		}
		forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString(mutated) + "." + parts[2]
		if _, err := s.Verify(forged, PurposeRelease, now); !errors.Is(err, ErrInvalidMAC) {
			t.Fatalf("Verify(forged payload) = %v, want ErrInvalidMAC", err)
		}
	})

	t.Run("mac", func(t *testing.T) {
		mac := []byte(parts[2])
		if mac[0] == 'A' {
			mac[0] = 'B'
		} else {
			mac[0] = 'A'
		}
		if _, err := s.Verify(parts[0]+"."+parts[1]+"."+string(mac), PurposeRelease, now); !errors.Is(err, ErrInvalidMAC) {
			t.Fatalf("Verify(forged mac) = %v, want ErrInvalidMAC", err)
		}
	})
}

func TestTokenWrongPurpose(t *testing.T) {
	s := newTestSigner(t, testKey, nil, 0)
	now := time.Unix(1_700_000_000, 0)
	token, _, err := s.Sign(PurposeRelease, 1, 2, now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// The purpose is MAC-bound: a release token is a valid token, but never a
	// report token.
	if _, err := s.Verify(token, PurposeReport, now); !errors.Is(err, ErrWrongPurpose) {
		t.Fatalf("Verify(report) = %v, want ErrWrongPurpose", err)
	}
}

func TestTokenExpiryAndFutureIssue(t *testing.T) {
	s := newTestSigner(t, testKey, nil, time.Hour)
	now := time.Unix(1_700_000_000, 0)
	token, _, err := s.Sign(PurposeReport, 1, 2, now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := s.Verify(token, PurposeReport, now.Add(time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("Verify(at expiry) = %v, want ErrExpired", err)
	}
	if _, err := s.Verify(token, PurposeReport, now.Add(-10*time.Minute)); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("Verify(before issue) = %v, want ErrNotYetValid", err)
	}
	// Skew within the tolerance is accepted.
	if _, err := s.Verify(token, PurposeReport, now.Add(-time.Minute)); err != nil {
		t.Fatalf("Verify(within skew) = %v, want nil", err)
	}
}

func TestTokenMalformed(t *testing.T) {
	s := newTestSigner(t, testKey, nil, 0)
	now := time.Unix(1_700_000_000, 0)
	valid, _, err := s.Sign(PurposeRelease, 1, 2, now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	parts := strings.Split(valid, ".")
	cases := map[string]string{
		"empty":         "",
		"no segments":   "v1",
		"two segments":  "v1.abc",
		"bad version":   "v2." + parts[1] + "." + parts[2],
		"empty payload": "v1.." + parts[2],
		"empty mac":     "v1." + parts[1] + ".",
		"bad base64":    "v1.!!!." + parts[2],
		"four segments": valid + ".x",
		"oversized":     "v1." + strings.Repeat("a", maxTokenBytes) + "." + parts[2],
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Verify(token, PurposeRelease, now); err == nil {
				t.Fatalf("Verify(%q) = nil, want an error", token)
			}
		})
	}
}

func TestTokenKeyRotation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	oldSigner := newTestSigner(t, testKey, nil, 0)
	token, _, err := oldSigner.Sign(PurposeRelease, 1, 2, now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	rotated := newTestSigner(t, strings.Repeat("k", 32), []string{testKey}, 0)
	if _, err := rotated.Verify(token, PurposeRelease, now); err != nil {
		t.Fatalf("Verify with previous key = %v, want nil", err)
	}
	// New tokens use the active key, not the previous one.
	fresh, freshPayload, err := rotated.Sign(PurposeRelease, 1, 2, now)
	if err != nil {
		t.Fatalf("Sign(rotated): %v", err)
	}
	if freshPayload.KeyID != rotated.ActiveKeyID() {
		t.Fatalf("fresh kid = %q, want active %q", freshPayload.KeyID, rotated.ActiveKeyID())
	}
	if _, err := oldSigner.Verify(fresh, PurposeRelease, now); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("old signer Verify(new token) = %v, want ErrUnknownKey", err)
	}

	// Dropping the previous key invalidates old links.
	withoutPrevious := newTestSigner(t, strings.Repeat("k", 32), nil, 0)
	if _, err := withoutPrevious.Verify(token, PurposeRelease, now); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Verify(dropped key) = %v, want ErrUnknownKey", err)
	}
}

func TestNewSignerValidation(t *testing.T) {
	if _, err := NewSigner("short", nil, 0); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := NewSigner(testKey, []string{"short"}, 0); err == nil {
		t.Fatal("short previous key accepted")
	}
	if _, err := NewSigner(testKey, nil, MaxTTL+time.Second); err == nil {
		t.Fatal("ttl above max accepted")
	}
	if _, err := NewSigner(testKey, nil, -time.Second); err == nil {
		t.Fatal("negative ttl accepted")
	}
	s, err := NewSigner(testKey, nil, 0)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if s.TTL() != DefaultTTL {
		t.Fatalf("ttl = %v, want default %v", s.TTL(), DefaultTTL)
	}
	// The same key listed as previous is a configuration error, not a silent
	// no-op that hides a botched rotation.
	if _, err := NewSigner(testKey, []string{testKey}, 0); err == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestConfirmNonce(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	s := newTestSigner(t, testKey, nil, 0)
	_, pl, err := s.Sign(PurposeRelease, 1, 2, now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	nonce := s.ConfirmNonce(pl.JTI)
	if nonce == "" || !s.VerifyConfirmNonce(pl.JTI, nonce) {
		t.Fatal("valid confirm nonce rejected")
	}
	if s.VerifyConfirmNonce(pl.JTI, nonce+"x") {
		t.Fatal("tampered confirm nonce accepted")
	}
	if s.VerifyConfirmNonce("other-jti", nonce) {
		t.Fatal("nonce accepted for a different jti")
	}
	// A rotation between rendering the form and submitting it must not break
	// the confirmation: previous keys verify.
	rotated := newTestSigner(t, strings.Repeat("k", 32), []string{testKey}, 0)
	if !rotated.VerifyConfirmNonce(pl.JTI, nonce) {
		t.Fatal("confirm nonce rejected after key rotation")
	}
}

// Package selfservice issues and verifies the signed, single-use links that
// MailHook sends to end users so they can release a quarantined message or
// report it as phishing without an operator account.
//
// A token is v1.<payload>.<mac>, where both segments are unpadded base64url.
// The MAC is HMAC-SHA256 over a domain-separated message that binds the
// purpose, so a release token can never be replayed as a report token (or the
// reverse) even though both share one signing key.
package selfservice

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// tokenVersion is the only accepted payload version.
	tokenVersion = 1
	// tokenPrefix is the literal version segment of every token.
	tokenPrefix = "v1"
	// macContext domain-separates user-action MACs from any other HMAC made
	// with the same operator key.
	macContext = "mailhook-user-action-v1"
	// confirmContext domain-separates the confirm-form nonce.
	confirmContext = "confirm:"

	// MinKeyBytes is the minimum accepted signing-key length. The key is a
	// secret, so 32 bytes (256 bits) matches the HMAC-SHA256 block strength.
	MinKeyBytes = 32
	// DefaultTTL is how long a link stays valid when the operator does not
	// configure MAILHOOK_USER_ACTION_TTL.
	DefaultTTL = 72 * time.Hour
	// MaxTTL caps the configured lifetime. Links authorize a provider action
	// on a real mailbox, so they must not stay valid indefinitely.
	MaxTTL = 30 * 24 * time.Hour

	// maxTokenBytes bounds parsing before any allocation: a token is a few
	// hundred bytes, and a multi-megabyte path segment must be rejected.
	maxTokenBytes = 4096
	// jtiBytes is the size of the random unique token id.
	jtiBytes = 16
	// clockSkew tolerates a signer a few minutes ahead of the verifier when
	// checking issuedAt. Expiry is checked strictly.
	clockSkew = 5 * time.Minute
)

// Purpose names what a link authorizes. It is part of the MAC input.
type Purpose string

const (
	PurposeRelease Purpose = "release"
	PurposeReport  Purpose = "report"
)

// Valid reports whether p is a known purpose.
func (p Purpose) Valid() bool { return p == PurposeRelease || p == PurposeReport }

// Errors returned by Verify. Every failure maps to the same public 404 page,
// so callers must not leak which one occurred.
var (
	ErrMalformed    = errors.New("selfservice: malformed token")
	ErrUnknownKey   = errors.New("selfservice: unknown signing key")
	ErrInvalidMAC   = errors.New("selfservice: invalid token signature")
	ErrExpired      = errors.New("selfservice: token expired")
	ErrNotYetValid  = errors.New("selfservice: token issued in the future")
	ErrWrongPurpose = errors.New("selfservice: token purpose mismatch")
)

// Payload is the authenticated body of a user-action token. It is small on
// purpose: ids and times only, never message content or an address.
type Payload struct {
	Ver       int     `json:"ver"`
	Purpose   Purpose `json:"purpose"`
	OrgID     uint    `json:"org_id"`
	ScanID    uint    `json:"scan_id"`
	IssuedAt  int64   `json:"iat"`
	ExpiresAt int64   `json:"exp"`
	KeyID     string  `json:"kid"`
	JTI       string  `json:"jti"` // hex of 16 random bytes
}

// Issued returns the payload's issue time.
func (p Payload) Issued() time.Time { return time.Unix(p.IssuedAt, 0) }

// Expires returns the payload's expiry time.
func (p Payload) Expires() time.Time { return time.Unix(p.ExpiresAt, 0) }

// Signer signs and verifies user-action tokens. The active key signs; previous
// keys only verify, so rotating MAILHOOK_USER_ACTION_KEY keeps already-sent
// links working until they expire.
type Signer struct {
	active string // key id of the signing key
	keys   map[string][]byte
	ttl    time.Duration
	rand   io.Reader
}

// keyID derives the stable public identifier of a key: the first 12 hex
// characters of its SHA-256. It is safe to embed in a token and log.
func keyID(secret []byte) string {
	sum := sha256.Sum256(secret)
	return hex.EncodeToString(sum[:6])
}

// NewSigner builds a Signer from the active secret and optional previous
// secrets. ttl 0 means DefaultTTL; a ttl above MaxTTL is rejected.
func NewSigner(active string, previous []string, ttl time.Duration) (*Signer, error) {
	active = strings.TrimSpace(active)
	if len(active) < MinKeyBytes {
		return nil, fmt.Errorf("MAILHOOK_USER_ACTION_KEY must be at least %d bytes; generate with: openssl rand -hex 32", MinKeyBytes)
	}
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl <= 0 {
		return nil, errors.New("MAILHOOK_USER_ACTION_TTL must be greater than zero")
	}
	if ttl > MaxTTL {
		return nil, fmt.Errorf("MAILHOOK_USER_ACTION_TTL must be at most %s", MaxTTL)
	}
	activeID := keyID([]byte(active))
	s := &Signer{
		active: activeID,
		keys:   map[string][]byte{activeID: []byte(active)},
		ttl:    ttl,
		rand:   rand.Reader,
	}
	for _, prev := range previous {
		prev = strings.TrimSpace(prev)
		if prev == "" {
			continue
		}
		if len(prev) < MinKeyBytes {
			return nil, fmt.Errorf("MAILHOOK_USER_ACTION_PREVIOUS_KEYS entry must be at least %d bytes", MinKeyBytes)
		}
		id := keyID([]byte(prev))
		if _, dup := s.keys[id]; dup {
			return nil, fmt.Errorf("duplicate user action key %q", id)
		}
		s.keys[id] = []byte(prev)
	}
	return s, nil
}

// TTL returns the configured token lifetime.
func (s *Signer) TTL() time.Duration {
	if s == nil {
		return 0
	}
	return s.ttl
}

// ActiveKeyID returns the public identifier of the signing key, for startup
// logs. It never reveals the key itself.
func (s *Signer) ActiveKeyID() string {
	if s == nil {
		return ""
	}
	return s.active
}

// mac computes HMAC-SHA256(key, context || "\n" || purpose || "\n" || payload).
// The newline separators make the fields unambiguous: a purpose ending in
// bytes that could be read as part of the payload cannot collide.
func (s *Signer) mac(purpose Purpose, payloadB64 string, secret []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(macContext))
	m.Write([]byte("\n"))
	m.Write([]byte(purpose))
	m.Write([]byte("\n"))
	m.Write([]byte(payloadB64))
	return m.Sum(nil)
}

// Sign mints one token for orgID/scanID at now. It returns the token string and
// its payload; the payload's jti is what the caller persists.
func (s *Signer) Sign(purpose Purpose, orgID, scanID uint, now time.Time) (string, Payload, error) {
	if s == nil {
		return "", Payload{}, errors.New("selfservice: signer is not configured")
	}
	if !purpose.Valid() {
		return "", Payload{}, fmt.Errorf("selfservice: unknown purpose %q", purpose)
	}
	jti := make([]byte, jtiBytes)
	if _, err := io.ReadFull(s.rand, jti); err != nil {
		return "", Payload{}, fmt.Errorf("selfservice: random jti: %w", err)
	}
	pl := Payload{
		Ver:       tokenVersion,
		Purpose:   purpose,
		OrgID:     orgID,
		ScanID:    scanID,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(s.ttl).Unix(),
		KeyID:     s.active,
		JTI:       hex.EncodeToString(jti),
	}
	raw, err := json.Marshal(pl)
	if err != nil {
		return "", Payload{}, err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(raw)
	mac := s.mac(purpose, payloadB64, s.keys[s.active])
	return tokenPrefix + "." + payloadB64 + "." + base64.RawURLEncoding.EncodeToString(mac), pl, nil
}

// Verify authenticates a token and checks it was issued for want at now.
// The MAC is checked against the purpose carried in the payload, so a token
// whose purpose was edited fails as an invalid signature rather than being
// accepted for the other page.
func (s *Signer) Verify(token string, want Purpose, now time.Time) (Payload, error) {
	var zero Payload
	if s == nil {
		return zero, ErrUnknownKey
	}
	if len(token) == 0 || len(token) > maxTokenBytes {
		return zero, ErrMalformed
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != tokenPrefix || parts[1] == "" || parts[2] == "" {
		return zero, ErrMalformed
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(raw) == 0 || len(raw) > maxTokenBytes {
		return zero, ErrMalformed
	}
	var pl Payload
	if err := json.Unmarshal(raw, &pl); err != nil {
		return zero, ErrMalformed
	}
	if pl.Ver != tokenVersion || !pl.Purpose.Valid() || pl.KeyID == "" {
		return zero, ErrMalformed
	}
	if jti, err := hex.DecodeString(pl.JTI); err != nil || len(jti) != jtiBytes {
		return zero, ErrMalformed
	}
	secret, ok := s.keys[pl.KeyID]
	if !ok {
		return zero, ErrUnknownKey
	}
	gotMAC, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(gotMAC) != sha256.Size {
		return zero, ErrMalformed
	}
	if !hmac.Equal(gotMAC, s.mac(pl.Purpose, parts[1], secret)) {
		return zero, ErrInvalidMAC
	}
	if pl.Purpose != want {
		return zero, ErrWrongPurpose
	}
	if pl.ExpiresAt <= pl.IssuedAt {
		return zero, ErrMalformed
	}
	if !now.Before(pl.Expires()) {
		return zero, ErrExpired
	}
	if pl.Issued().After(now.Add(clockSkew)) {
		return zero, ErrNotYetValid
	}
	return pl, nil
}

// ConfirmNonce returns the hidden-form value that proves the confirmation page
// was rendered for this token. The token's jti is unguessable and single-use,
// so binding the nonce to it is enough; the nonce is checked against every
// configured key so a rotation between GET and POST does not break the form.
func (s *Signer) ConfirmNonce(jti string) string {
	if s == nil {
		return ""
	}
	m := hmac.New(sha256.New, s.keys[s.active])
	m.Write([]byte(confirmContext))
	m.Write([]byte(jti))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// VerifyConfirmNonce checks a submitted nonce in constant time.
func (s *Signer) VerifyConfirmNonce(jti, nonce string) bool {
	if s == nil || jti == "" || nonce == "" {
		return false
	}
	for _, secret := range s.keys {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(confirmContext))
		m.Write([]byte(jti))
		if hmac.Equal([]byte(base64.RawURLEncoding.EncodeToString(m.Sum(nil))), []byte(nonce)) {
			return true
		}
	}
	return false
}

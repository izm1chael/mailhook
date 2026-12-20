package auth

// The tests below use a software authenticator: a real P-256 key pair, a
// hand-built authenticator data blob, a "none" attestation object (CBOR
// encoded by the tiny helper at the bottom of this file) and real ECDSA
// signatures over the assertion. Nothing in the ceremony validation is faked:
// the go-webauthn library parses and cryptographically verifies every
// response, exactly as it would for a hardware authenticator. What is faked is
// only the authenticator itself (there is no hardware in the test process).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/izm1chael/mailhook/db"
)

const (
	testRPID   = "example.com"
	testOrigin = "https://example.com"
)

// softAuthenticator is a minimal in-process WebAuthn authenticator.
type softAuthenticator struct {
	t            *testing.T
	key          *ecdsa.PrivateKey
	credentialID []byte
	aaguid       []byte
	signCount    uint32
}

func newSoftAuthenticator(t *testing.T) *softAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ES256 key: %v", err)
	}
	credID := make([]byte, 16)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("credential id: %v", err)
	}
	return &softAuthenticator{t: t, key: key, credentialID: credID, aaguid: make([]byte, 16), signCount: 1}
}

func (a *softAuthenticator) authenticatorData(attested bool) []byte {
	rpHash := sha256.Sum256([]byte(testRPID))
	flags := byte(0x01 | 0x04) // UP | UV
	if attested {
		flags |= 0x40 // AT
	}
	out := append([]byte{}, rpHash[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, a.signCount)
	if attested {
		out = append(out, a.aaguid...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.credentialID)))
		out = append(out, a.credentialID...)
		out = append(out, coseES256Key(a.t, &a.key.PublicKey)...)
	}
	return out
}

func clientDataJSON(t *testing.T, typ, challenge string) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"type": typ, "challenge": challenge, "origin": testOrigin, "crossOrigin": false,
	})
	if err != nil {
		t.Fatalf("client data: %v", err)
	}
	return data
}

// registrationResponse builds a PublicKeyCredential JSON with a "none"
// attestation statement around the attested credential data.
func (a *softAuthenticator) registrationResponse(challenge string) []byte {
	cd := clientDataJSON(a.t, "webauthn.create", challenge)
	attestation := cborMap(
		cborText("fmt"), cborText("none"),
		cborText("attStmt"), cborMap(),
		cborText("authData"), cborBytes(a.authenticatorData(true)),
	)
	response := map[string]any{
		"id": b64u(a.credentialID), "rawId": b64u(a.credentialID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64u(cd),
			"attestationObject": b64u(attestation),
		},
	}
	raw, err := json.Marshal(response)
	if err != nil {
		a.t.Fatalf("marshal registration response: %v", err)
	}
	return raw
}

// assertionResponse signs authData || SHA-256(clientDataJSON) with ES256 (DER).
func (a *softAuthenticator) assertionResponse(challenge string, userHandle []byte) []byte {
	authData := a.authenticatorData(false)
	cd := clientDataJSON(a.t, "webauthn.get", challenge)
	clientHash := sha256.Sum256(cd)
	signed := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatalf("sign assertion: %v", err)
	}
	signature, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		a.t.Fatalf("encode assertion signature: %v", err)
	}
	response := map[string]any{
		"id": b64u(a.credentialID), "rawId": b64u(a.credentialID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64u(cd),
			"authenticatorData": b64u(authData),
			"signature":         b64u(signature),
			"userHandle":        b64u(userHandle),
		},
	}
	raw, err := json.Marshal(response)
	if err != nil {
		a.t.Fatalf("marshal assertion response: %v", err)
	}
	return raw
}

func newWebAuthnTestFixture(t *testing.T) (*WebAuthnService, *db.DB, *db.User) {
	t.Helper()
	gdb := newAuthTestDB(t)
	user := &db.User{OrganizationID: 1, Username: "alice", DisplayName: "Alice", PasswordHash: "hash", Role: db.RoleAdmin}
	if err := gdb.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	service, err := NewWebAuthnService(WebAuthnConfig{
		RPID: testRPID, RPOrigins: []string{testOrigin}, RPDisplayName: "MailHook",
	}, gdb)
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	return service, gdb, user
}

func registerTestCredential(t *testing.T, service *WebAuthnService, user *db.User, authenticator *softAuthenticator) *db.WebAuthnCredential {
	t.Helper()
	creation, ceremonyID, err := service.BeginRegistration(user)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(authenticator.registrationResponse(creation.Response.Challenge.String()))
	if err != nil {
		t.Fatalf("parse registration response: %v", err)
	}
	row, err := service.FinishRegistration(user, ceremonyID, parsed, "Test passkey")
	if err != nil {
		var pe *protocol.Error
		if errors.As(err, &pe) {
			t.Fatalf("FinishRegistration: %s (info %q, inner %v)", pe.Details, pe.DevInfo, pe.Err)
		}
		t.Fatalf("FinishRegistration: %v", err)
	}
	return row
}

func TestWebAuthnRegistrationAndLogin(t *testing.T) {
	service, gdb, user := newWebAuthnTestFixture(t)
	authenticator := newSoftAuthenticator(t)
	authenticator.signCount = 5
	row := registerTestCredential(t, service, user, authenticator)

	if row.UserID != user.ID || row.OrganizationID != user.OrganizationID || row.Name != "Test passkey" {
		t.Fatalf("stored credential = %+v", row)
	}
	if string(row.CredentialID) != string(authenticator.credentialID) || len(row.PublicKey) == 0 {
		t.Fatalf("credential id/public key not persisted")
	}
	if row.SignCount != 5 {
		t.Errorf("SignCount = %d, want 5", row.SignCount)
	}

	assertion, ceremonyID, err := service.BeginLogin()
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	authenticator.signCount = 6
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionResponseFor(t, assertion, authenticator, user))
	if err != nil {
		t.Fatalf("parse assertion: %v", err)
	}
	gotUser, credential, err := service.FinishLogin(ceremonyID, parsed)
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if gotUser.ID != user.ID || credential.ID != row.ID {
		t.Fatalf("login resolved user %d credential %d, want %d/%d", gotUser.ID, credential.ID, user.ID, row.ID)
	}
	var reloaded db.WebAuthnCredential
	if err := gdb.First(&reloaded, row.ID).Error; err != nil {
		t.Fatalf("reload credential: %v", err)
	}
	if reloaded.SignCount != 6 || reloaded.LastUsedAt == nil {
		t.Errorf("post-login credential = %+v, want sign count 6 and last used set", reloaded)
	}
}

func TestWebAuthnRejectsSignCountRegression(t *testing.T) {
	service, gdb, user := newWebAuthnTestFixture(t)
	authenticator := newSoftAuthenticator(t)
	authenticator.signCount = 5
	row := registerTestCredential(t, service, user, authenticator)

	assertion, ceremonyID, err := service.BeginLogin()
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	authenticator.signCount = 3 // regression: possible cloned authenticator
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionResponseFor(t, assertion, authenticator, user))
	if err != nil {
		t.Fatalf("parse assertion: %v", err)
	}
	if _, _, err := service.FinishLogin(ceremonyID, parsed); !errors.Is(err, ErrWebAuthnSignCount) {
		t.Fatalf("err = %v, want ErrWebAuthnSignCount", err)
	}
	var reloaded db.WebAuthnCredential
	if err := gdb.First(&reloaded, row.ID).Error; err != nil {
		t.Fatalf("reload credential: %v", err)
	}
	if reloaded.SignCount != 5 {
		t.Errorf("rejected assertion updated SignCount to %d", reloaded.SignCount)
	}
}

func TestWebAuthnUnknownCredential(t *testing.T) {
	service, _, user := newWebAuthnTestFixture(t)
	authenticator := newSoftAuthenticator(t)
	registerTestCredential(t, service, user, authenticator)

	assertion, ceremonyID, err := service.BeginLogin()
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	stranger := newSoftAuthenticator(t) // different credential id, not registered
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionResponseFor(t, assertion, stranger, user))
	if err != nil {
		t.Fatalf("parse assertion: %v", err)
	}
	if _, _, err := service.FinishLogin(ceremonyID, parsed); !errors.Is(err, ErrWebAuthnUnknownCredential) {
		t.Fatalf("err = %v, want ErrWebAuthnUnknownCredential", err)
	}
}

func TestWebAuthnCeremonyIsSingleUse(t *testing.T) {
	service, _, user := newWebAuthnTestFixture(t)
	authenticator := newSoftAuthenticator(t)
	registerTestCredential(t, service, user, authenticator)
	assertion, ceremonyID, err := service.BeginLogin()
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	authenticator.signCount++
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionResponseFor(t, assertion, authenticator, user))
	if err != nil {
		t.Fatalf("parse assertion: %v", err)
	}
	if _, _, err := service.FinishLogin(ceremonyID, parsed); err != nil {
		t.Fatalf("first FinishLogin: %v", err)
	}
	if _, _, err := service.FinishLogin(ceremonyID, parsed); !errors.Is(err, ErrWebAuthnCeremony) {
		t.Fatalf("replayed ceremony error = %v, want ErrWebAuthnCeremony", err)
	}
}

func TestWebAuthnDisabledConfig(t *testing.T) {
	gdb := newAuthTestDB(t)
	if _, err := NewWebAuthnService(WebAuthnConfig{}, gdb); !errors.Is(err, ErrWebAuthnDisabled) {
		t.Fatalf("empty config error = %v, want ErrWebAuthnDisabled", err)
	}
	if _, err := NewWebAuthnService(WebAuthnConfig{RPID: testRPID}, gdb); !errors.Is(err, ErrWebAuthnDisabled) {
		t.Fatalf("missing origins error = %v, want ErrWebAuthnDisabled", err)
	}
	var nilService *WebAuthnService
	if nilService.Enabled() {
		t.Error("nil service reports enabled")
	}
	if _, _, err := nilService.BeginLogin(); !errors.Is(err, ErrWebAuthnDisabled) {
		t.Fatalf("nil BeginLogin error = %v, want ErrWebAuthnDisabled", err)
	}
}

func TestWebAuthnCredentialManagement(t *testing.T) {
	service, _, user := newWebAuthnTestFixture(t)
	authenticator := newSoftAuthenticator(t)
	row := registerTestCredential(t, service, user, authenticator)

	rows, err := service.ListCredentials(user.ID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListCredentials = %v, %v", rows, err)
	}
	if err := service.RenameCredential(user.ID, row.ID, "Laptop key"); err != nil {
		t.Fatalf("RenameCredential: %v", err)
	}
	var reloaded db.WebAuthnCredential
	if err := service.gdb.First(&reloaded, row.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Name != "Laptop key" {
		t.Errorf("Name = %q, want Laptop key", reloaded.Name)
	}
	if err := service.RenameCredential(user.ID+1, row.ID, "stolen"); !errors.Is(err, ErrWebAuthnUnknownCredential) {
		t.Errorf("rename by another user error = %v, want ErrWebAuthnUnknownCredential", err)
	}
	if err := service.DeleteCredential(user.ID, row.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if rows, _ := service.ListCredentials(user.ID); len(rows) != 0 {
		t.Errorf("credentials remain after delete: %v", rows)
	}
}

// assertionResponseFor builds an assertion for the challenge in assertion.
func assertionResponseFor(t *testing.T, assertion *protocol.CredentialAssertion, authenticator *softAuthenticator, user *db.User) []byte {
	t.Helper()
	return authenticator.assertionResponse(assertion.Response.Challenge.String(), webAuthnUserID(user.ID))
}

// --- minimal CBOR encoder for the "none" attestation object and COSE key ---

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n <= 0xff:
		return []byte{major<<5 | 24, byte(n)}
	case n <= 0xffff:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	case n <= 0xffffffff:
		return []byte{major<<5 | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		out := []byte{major<<5 | 27}
		return binary.BigEndian.AppendUint64(out, n)
	}
}

func cborUint(n uint64) []byte { return cborHead(0, n) }

// cborNeg encodes a negative integer n (n < 0) as major type 1.
func cborNeg(n int64) []byte { return cborHead(1, uint64(-1-n)) }

func cborBytes(b []byte) []byte {
	return append(cborHead(2, uint64(len(b))), b...)
}

func cborText(s string) []byte {
	return append(cborHead(3, uint64(len(s))), s...)
}

func cborMap(pairs ...[]byte) []byte {
	if len(pairs)%2 != 0 {
		panic("cborMap: odd number of items")
	}
	out := cborHead(5, uint64(len(pairs)/2))
	for _, item := range pairs {
		out = append(out, item...)
	}
	return out
}

// coseES256Key encodes a P-256 public key as a COSE_Key map.
func coseES256Key(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	x := pub.X.FillBytes(make([]byte, 32))
	y := pub.Y.FillBytes(make([]byte, 32))
	return cborMap(
		cborUint(1), cborUint(2), // kty: EC2
		cborUint(3), cborNeg(-7), // alg: ES256
		cborNeg(-1), cborUint(1), // crv: P-256
		cborNeg(-2), cborBytes(x),
		cborNeg(-3), cborBytes(y),
	)
}

func b64u(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

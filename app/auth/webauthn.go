package auth

// WebAuthn/passkey support built on github.com/go-webauthn/webauthn.
//
// Ceremonies are short-lived and single-use. Between begin and finish the
// library's SessionData is kept server-side, keyed by an unguessable ceremony
// id the client echoes back; the browser never sees or chooses the challenge.
// Registration is only started for an authenticated user who re-entered their
// password, login uses discoverable credentials (no username needed), and a
// non-increasing signature counter is rejected as a possible cloned
// authenticator.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/db"
)

// WebAuthn errors. Handlers map them to generic client messages.
var (
	ErrWebAuthnDisabled          = errors.New("auth: WebAuthn is disabled")
	ErrWebAuthnCeremony          = errors.New("auth: WebAuthn ceremony is missing or expired")
	ErrWebAuthnSignCount         = errors.New("auth: WebAuthn signature counter did not increase (possible cloned authenticator)")
	ErrWebAuthnUnknownCredential = errors.New("auth: unknown WebAuthn credential")
	ErrWebAuthnUserDisabled      = errors.New("auth: WebAuthn user is disabled")
)

const webAuthnCeremonyTTL = 5 * time.Minute

// WebAuthnConfig is the relying-party configuration.
type WebAuthnConfig struct {
	RPID          string
	RPOrigins     []string
	RPDisplayName string
	// Flows persists ceremony sessions across replicas. Nil keeps the
	// in-memory map (tests and embedders).
	Flows *db.AuthFlowStore
}

// WebAuthnService owns the relying party and the pending ceremony state.
type WebAuthnService struct {
	wa  *webauthn.WebAuthn
	gdb *db.DB
	now func() time.Time
	ttl time.Duration

	mu         sync.Mutex
	ceremonies map[string]*webAuthnCeremony
	flows      *db.AuthFlowStore
}

type webAuthnCeremony struct {
	kind    string // "register" | "login"
	userID  uint
	orgID   uint
	session webauthn.SessionData
	expires time.Time
}

// NewWebAuthnService validates cfg and builds the relying party. An empty RP ID
// or origin list means WebAuthn is disabled and yields ErrWebAuthnDisabled.
func NewWebAuthnService(cfg WebAuthnConfig, gdb *db.DB) (*WebAuthnService, error) {
	if strings.TrimSpace(cfg.RPID) == "" || len(cfg.RPOrigins) == 0 {
		return nil, ErrWebAuthnDisabled
	}
	if gdb == nil {
		return nil, errors.New("auth: WebAuthn requires a database")
	}
	display := strings.TrimSpace(cfg.RPDisplayName)
	if display == "" {
		display = "MailHook"
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          strings.TrimSpace(cfg.RPID),
		RPDisplayName: display,
		RPOrigins:     cfg.RPOrigins,
	})
	if err != nil {
		return nil, fmt.Errorf("auth: WebAuthn configuration: %w", err)
	}
	return &WebAuthnService{
		wa: wa, gdb: gdb, now: time.Now, ttl: webAuthnCeremonyTTL,
		ceremonies: make(map[string]*webAuthnCeremony),
		flows:      cfg.Flows,
	}, nil
}

// Enabled reports whether the service exists (a nil service is disabled).
func (s *WebAuthnService) Enabled() bool { return s != nil }

// BeginRegistration returns creation options for user and the ceremony id the
// client must echo back to FinishRegistration.
func (s *WebAuthnService) BeginRegistration(user *db.User) (*protocol.CredentialCreation, string, error) {
	if s == nil {
		return nil, "", ErrWebAuthnDisabled
	}
	if user == nil || user.ID == 0 {
		return nil, "", errors.New("auth: WebAuthn registration requires a persisted user")
	}
	credentials, err := s.userCredentials(user.ID)
	if err != nil {
		return nil, "", err
	}
	exclusions := make([]protocol.CredentialDescriptor, 0, len(credentials))
	for _, credential := range credentials {
		exclusions = append(exclusions, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: credential.ID,
		})
	}
	creation, session, err := s.wa.BeginRegistration(
		newWebAuthnUser(user, credentials),
		webauthn.WithExclusions(exclusions),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		}),
	)
	if err != nil {
		return nil, "", err
	}
	ceremonyID, err := s.putCeremony("register", user.ID, user.OrganizationID, session)
	if err != nil {
		return nil, "", err
	}
	return creation, ceremonyID, nil
}

// FinishRegistration validates the attestation response and stores the
// credential for user.
func (s *WebAuthnService) FinishRegistration(user *db.User, ceremonyID string, parsed *protocol.ParsedCredentialCreationData, name string) (*db.WebAuthnCredential, error) {
	if s == nil {
		return nil, ErrWebAuthnDisabled
	}
	if user == nil || user.ID == 0 || parsed == nil {
		return nil, errors.New("auth: WebAuthn registration requires a user and a response")
	}
	ceremony, err := s.takeCeremony(ceremonyID, "register")
	if err != nil {
		return nil, err
	}
	if ceremony.userID != user.ID {
		return nil, ErrWebAuthnCeremony
	}
	credentials, err := s.userCredentials(user.ID)
	if err != nil {
		return nil, err
	}
	credential, err := s.wa.CreateCredential(newWebAuthnUser(user, credentials), ceremony.session, parsed)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Passkey"
	}
	if len(name) > 100 {
		name = name[:100]
	}
	row := &db.WebAuthnCredential{
		UserID:         user.ID,
		OrganizationID: user.OrganizationID,
		CredentialID:   credential.ID,
		PublicKey:      credential.PublicKey,
		SignCount:      credential.Authenticator.SignCount,
		Flags:          uint8(credential.Flags.ProtocolValue()),
		Transports:     joinTransports(credential.Transport),
		AAGUID:         credential.Authenticator.AAGUID,
		Name:           name,
		CreatedAt:      s.now().UTC(),
	}
	if err := s.gdb.Write(func(tx *gorm.DB) error { return tx.Create(row).Error }); err != nil {
		return nil, err
	}
	return row, nil
}

// BeginLogin returns discoverable-credential assertion options. No user is
// known yet; FinishLogin resolves the owner from the credential id.
func (s *WebAuthnService) BeginLogin() (*protocol.CredentialAssertion, string, error) {
	if s == nil {
		return nil, "", ErrWebAuthnDisabled
	}
	assertion, session, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	ceremonyID, err := s.putCeremony("login", 0, 0, session)
	if err != nil {
		return nil, "", err
	}
	return assertion, ceremonyID, nil
}

// FinishLogin validates an assertion and updates the credential's signature
// counter and last-used time. A counter regression is rejected instead of
// being persisted.
func (s *WebAuthnService) FinishLogin(ceremonyID string, parsed *protocol.ParsedCredentialAssertionData) (*db.User, *db.WebAuthnCredential, error) {
	if s == nil {
		return nil, nil, ErrWebAuthnDisabled
	}
	if parsed == nil {
		return nil, nil, errors.New("auth: WebAuthn login requires a response")
	}
	ceremony, err := s.takeCeremony(ceremonyID, "login")
	if err != nil {
		return nil, nil, err
	}

	var resolved db.User
	var resolvedRow db.WebAuthnCredential
	lookup := func(rawID, _ []byte) (webauthn.User, error) {
		row, err := s.credentialByRawID(rawID)
		if err != nil {
			return nil, ErrWebAuthnUnknownCredential
		}
		user, err := s.userByID(row.UserID)
		if err != nil {
			return nil, ErrWebAuthnUnknownCredential
		}
		if user.Disabled {
			return nil, ErrWebAuthnUserDisabled
		}
		credentials, err := s.userCredentials(user.ID)
		if err != nil {
			return nil, err
		}
		resolved = *user
		resolvedRow = *row
		return newWebAuthnUser(user, credentials), nil
	}

	_, credential, err := s.wa.ValidatePasskeyLogin(lookup, ceremony.session, parsed)
	if err != nil {
		return nil, nil, err
	}
	if credential.Authenticator.CloneWarning {
		return nil, nil, ErrWebAuthnSignCount
	}
	now := s.now().UTC()
	if err := s.gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&db.WebAuthnCredential{}).Where("id = ?", resolvedRow.ID).Updates(map[string]any{
			"sign_count":   credential.Authenticator.SignCount,
			"flags":        uint8(credential.Flags.ProtocolValue()),
			"last_used_at": now,
		}).Error
	}); err != nil {
		return nil, nil, err
	}
	resolvedRow.SignCount = credential.Authenticator.SignCount
	resolvedRow.Flags = uint8(credential.Flags.ProtocolValue())
	resolvedRow.LastUsedAt = &now
	return &resolved, &resolvedRow, nil
}

// ListCredentials returns one user's registered passkeys, newest first.
func (s *WebAuthnService) ListCredentials(userID uint) ([]db.WebAuthnCredential, error) {
	if s == nil {
		return nil, ErrWebAuthnDisabled
	}
	var rows []db.WebAuthnCredential
	if err := s.gdb.Where("user_id = ?", userID).Order("created_at DESC, id DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// RenameCredential changes the display name of one of userID's credentials.
func (s *WebAuthnService) RenameCredential(userID, credentialRowID uint, name string) error {
	if s == nil {
		return ErrWebAuthnDisabled
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return errors.New("auth: passkey name must contain 1-100 characters")
	}
	res := s.gdb.Model(&db.WebAuthnCredential{}).
		Where("id = ? AND user_id = ?", credentialRowID, userID).
		Update("name", name)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrWebAuthnUnknownCredential
	}
	return nil
}

// DeleteCredential removes one of userID's credentials.
func (s *WebAuthnService) DeleteCredential(userID, credentialRowID uint) error {
	if s == nil {
		return ErrWebAuthnDisabled
	}
	res := s.gdb.Where("id = ? AND user_id = ?", credentialRowID, userID).Delete(&db.WebAuthnCredential{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrWebAuthnUnknownCredential
	}
	return nil
}

func (s *WebAuthnService) putCeremony(kind string, userID, orgID uint, session *webauthn.SessionData) (string, error) {
	id := generateToken()
	now := s.now()
	if s.flows != nil {
		payload, err := json.Marshal(session)
		if err != nil {
			return "", err
		}
		if err := s.flows.Put(context.Background(), &db.AuthFlow{
			ID: id, Kind: webAuthnFlowKind(kind), UserID: userID, OrganizationID: orgID,
			Payload:   db.EncryptedString(payload),
			ExpiresAt: now.Add(s.ttl), CreatedAt: now.UTC(),
		}); err != nil {
			return "", err
		}
		return id, nil
	}
	s.mu.Lock()
	for key, ceremony := range s.ceremonies {
		if now.After(ceremony.expires) {
			delete(s.ceremonies, key)
		}
	}
	s.ceremonies[id] = &webAuthnCeremony{
		kind: kind, userID: userID, orgID: orgID,
		session: *session, expires: now.Add(s.ttl),
	}
	s.mu.Unlock()
	return id, nil
}

func (s *WebAuthnService) takeCeremony(id, kind string) (*webAuthnCeremony, error) {
	if s.flows != nil {
		flow, err := s.flows.Consume(context.Background(), id, webAuthnFlowKind(kind))
		if err != nil {
			if errors.Is(err, db.ErrAuthFlowNotFound) {
				return nil, ErrWebAuthnCeremony
			}
			return nil, err
		}
		var session webauthn.SessionData
		if err := json.Unmarshal([]byte(flow.Payload), &session); err != nil {
			return nil, ErrWebAuthnCeremony
		}
		return &webAuthnCeremony{
			kind: kind, userID: flow.UserID, orgID: flow.OrganizationID,
			session: session, expires: flow.ExpiresAt,
		}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ceremony, ok := s.ceremonies[id]
	delete(s.ceremonies, id)
	if !ok || ceremony == nil || ceremony.kind != kind || s.now().After(ceremony.expires) {
		return nil, ErrWebAuthnCeremony
	}
	copy := *ceremony
	return &copy, nil
}

// webAuthnFlowKind maps the ceremony's short name to the stored flow kind.
func webAuthnFlowKind(kind string) string {
	if kind == "register" {
		return db.AuthFlowWebAuthnRegister
	}
	return db.AuthFlowWebAuthnLogin
}

func (s *WebAuthnService) credentialByRawID(rawID []byte) (*db.WebAuthnCredential, error) {
	var row db.WebAuthnCredential
	if err := s.gdb.Where("credential_id = ?", rawID).First(&row).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

func (s *WebAuthnService) userByID(id uint) (*db.User, error) {
	var user db.User
	if err := s.gdb.First(&user, id).Error; err != nil {
		return nil, err
	}
	return &user, nil
}

func (s *WebAuthnService) userCredentials(userID uint) ([]webauthn.Credential, error) {
	var rows []db.WebAuthnCredential
	if err := s.gdb.Where("user_id = ?", userID).Order("id").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		out = append(out, webauthn.Credential{
			ID:        row.CredentialID,
			PublicKey: row.PublicKey,
			Flags:     webauthn.CredentialFlagsFromMsgpByte(row.Flags),
			Authenticator: webauthn.Authenticator{
				AAGUID:    row.AAGUID,
				SignCount: row.SignCount,
			},
			Transport: parseTransports(row.Transports),
		})
	}
	return out, nil
}

// webAuthnUser adapts a database user to webauthn.User. The user handle is a
// one-way hash of the row id: opaque to the browser, stable across logins and
// not reversible into a username.
type webAuthnUser struct {
	record      db.User
	id          []byte
	display     string
	credentials []webauthn.Credential
}

func newWebAuthnUser(user *db.User, credentials []webauthn.Credential) *webAuthnUser {
	display := user.DisplayName
	if display == "" {
		display = user.Username
	}
	return &webAuthnUser{record: *user, id: webAuthnUserID(user.ID), display: display, credentials: credentials}
}

func (u *webAuthnUser) WebAuthnID() []byte                         { return u.id }
func (u *webAuthnUser) WebAuthnName() string                       { return u.record.Username }
func (u *webAuthnUser) WebAuthnDisplayName() string                { return u.display }
func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func webAuthnUserID(userID uint) []byte {
	sum := sha256.Sum256([]byte("mailhook-webauthn-user:" + strconv.FormatUint(uint64(userID), 10)))
	return sum[:]
}

func joinTransports(transports []protocol.AuthenticatorTransport) string {
	parts := make([]string, 0, len(transports))
	for _, transport := range transports {
		parts = append(parts, string(transport))
	}
	return strings.Join(parts, ",")
}

func parseTransports(raw string) []protocol.AuthenticatorTransport {
	var out []protocol.AuthenticatorTransport
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, protocol.AuthenticatorTransport(part))
		}
	}
	return out
}

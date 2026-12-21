package db

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
)

// Auth-flow kinds. They are stored in auth_flows.kind and checked on Consume,
// so an OIDC state can never be redeemed as a WebAuthn ceremony (or vice versa)
// even if the two id spaces were ever confused by a caller.
const (
	AuthFlowOIDC             = "oidc"
	AuthFlowWebAuthnRegister = "webauthn_register"
	AuthFlowWebAuthnLogin    = "webauthn_login"
)

// ErrAuthFlowNotFound is returned when a flow id is unknown, expired or was
// already consumed. Callers map it to their own "invalid state/ceremony" error.
var ErrAuthFlowNotFound = errors.New("db: auth flow is unknown, expired or already used")

// AuthFlowStore persists short-lived authentication ceremony state so any
// replica can finish a ceremony another replica started. It is a thin wrapper
// over the auth_flows table; the payload is encrypted by EncryptedString, so
// the store needs the database keyring configured like any other secret column.
type AuthFlowStore struct {
	db  *DB
	now func() time.Time
}

// NewAuthFlowStore returns a store backed by gdb.
func NewAuthFlowStore(gdb *DB) *AuthFlowStore {
	return &AuthFlowStore{db: gdb, now: time.Now}
}

// Put records a new flow. The caller supplies the unguessable ID and the
// expiry; CreatedAt is filled in when unset.
func (s *AuthFlowStore) Put(ctx context.Context, flow *AuthFlow) error {
	if s == nil || s.db == nil {
		return errors.New("db: auth flow store has no database")
	}
	if flow.CreatedAt.IsZero() {
		flow.CreatedAt = s.now().UTC()
	}
	return s.db.WithContext(ctx).Create(flow).Error
}

// Consume atomically deletes and returns one flow. DELETE ... RETURNING makes
// it single-use across replicas: exactly one concurrent caller gets the row,
// every replay gets ErrAuthFlowNotFound. An expired row is still deleted (it
// must not linger) but reported as not found.
func (s *AuthFlowStore) Consume(ctx context.Context, id, kind string) (*AuthFlow, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("db: auth flow store has no database")
	}
	var flow AuthFlow
	err := s.db.Write(func(tx *gorm.DB) error {
		return tx.WithContext(ctx).Raw(`DELETE FROM auth_flows
			WHERE id = ? AND kind = ?
			RETURNING id, kind, user_id, organization_id, payload, expires_at, created_at`,
			id, kind).Scan(&flow).Error
	})
	if err != nil {
		return nil, err
	}
	if flow.ID == "" || !flow.ExpiresAt.After(s.now()) {
		return nil, ErrAuthFlowNotFound
	}
	return &flow, nil
}

// SweepExpired deletes flows whose expiry has passed. It is safe to run from
// every replica: the delete is idempotent and a flow being consumed
// concurrently simply disappears from one of the two statements.
func (s *AuthFlowStore) SweepExpired(ctx context.Context) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("db: auth flow store has no database")
	}
	var removed int64
	err := s.db.Write(func(tx *gorm.DB) error {
		res := tx.WithContext(ctx).Where("expires_at <= ?", s.now().UTC()).Delete(&AuthFlow{})
		removed = res.RowsAffected
		return res.Error
	})
	return removed, err
}

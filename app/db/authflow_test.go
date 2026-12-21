package db

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// useTestEncryptionKeyring installs a throwaway keyring for the duration of a
// test, so encrypted columns (auth_flows.payload) can actually be written.
func useTestEncryptionKeyring(t *testing.T) {
	t.Helper()
	key := bytes.Repeat([]byte{0x5a}, 32)
	if err := SetEncryptionKeyring(DeriveKeyID(key), key, nil); err != nil {
		t.Fatalf("set encryption keyring: %v", err)
	}
	t.Cleanup(func() { _ = SetEncryptionKey(nil) })
}

func newAuthFlowTestDB(t *testing.T) *DB {
	t.Helper()
	gdb := openTestDB(t, filepath.Join(t.TempDir(), "authflow-test.db"))
	useTestEncryptionKeyring(t)
	return gdb
}

// TestAuthFlowConsumeSingleUseAcrossStores: a flow written by one replica is
// consumed by another, and every replay (even from the writer) fails.
func TestAuthFlowConsumeSingleUseAcrossStores(t *testing.T) {
	gdb := newAuthFlowTestDB(t)
	ctx := context.Background()
	replicaA, replicaB := NewAuthFlowStore(gdb), NewAuthFlowStore(gdb)

	flow := &AuthFlow{
		ID: "state-abc", Kind: AuthFlowOIDC,
		Payload:   EncryptedString(`{"nonce":"n-1","verifier":"v-1"}`),
		ExpiresAt: time.Now().Add(time.Minute),
	}
	if err := replicaA.Put(ctx, flow); err != nil {
		t.Fatalf("put: %v", err)
	}
	// A stored payload is ciphertext, never the ceremony secret in clear text.
	var stored string
	if err := gdb.Raw("SELECT payload FROM auth_flows WHERE id = ?", flow.ID).Scan(&stored).Error; err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if stored == string(flow.Payload) || !bytes.Contains([]byte(stored), []byte("enc:v1:")) {
		t.Fatalf("payload is not encrypted at rest: %q", stored)
	}

	got, err := replicaB.Consume(ctx, flow.ID, AuthFlowOIDC)
	if err != nil {
		t.Fatalf("consume on replica B: %v", err)
	}
	if string(got.Payload) != string(flow.Payload) || got.Kind != AuthFlowOIDC {
		t.Fatalf("consumed flow = %+v", got)
	}
	if _, err := replicaA.Consume(ctx, flow.ID, AuthFlowOIDC); !errors.Is(err, ErrAuthFlowNotFound) {
		t.Fatalf("replay error = %v, want ErrAuthFlowNotFound", err)
	}
}

// TestAuthFlowWrongKindDoesNotConsume: an id can only be redeemed as the kind
// it was stored as, and a failed attempt leaves it usable by the right flow.
func TestAuthFlowWrongKindDoesNotConsume(t *testing.T) {
	gdb := newAuthFlowTestDB(t)
	ctx := context.Background()
	store := NewAuthFlowStore(gdb)
	flow := &AuthFlow{ID: "ceremony-1", Kind: AuthFlowWebAuthnLogin, Payload: EncryptedString("session"), ExpiresAt: time.Now().Add(time.Minute)}
	if err := store.Put(ctx, flow); err != nil {
		t.Fatalf("put: %v", err)
	}
	if _, err := store.Consume(ctx, flow.ID, AuthFlowWebAuthnRegister); !errors.Is(err, ErrAuthFlowNotFound) {
		t.Fatalf("wrong-kind error = %v, want ErrAuthFlowNotFound", err)
	}
	if _, err := store.Consume(ctx, flow.ID, AuthFlowWebAuthnLogin); err != nil {
		t.Fatalf("consume with right kind: %v", err)
	}
}

// TestAuthFlowExpiredFailsAndIsDeleted: an expired flow is refused and removed
// so a later replay cannot resurrect it.
func TestAuthFlowExpiredFailsAndIsDeleted(t *testing.T) {
	gdb := newAuthFlowTestDB(t)
	ctx := context.Background()
	store := NewAuthFlowStore(gdb)
	flow := &AuthFlow{ID: "state-old", Kind: AuthFlowOIDC, Payload: EncryptedString("payload"), ExpiresAt: time.Now().Add(-time.Minute)}
	if err := store.Put(ctx, flow); err != nil {
		t.Fatalf("put: %v", err)
	}
	if _, err := store.Consume(ctx, flow.ID, AuthFlowOIDC); !errors.Is(err, ErrAuthFlowNotFound) {
		t.Fatalf("expired consume error = %v, want ErrAuthFlowNotFound", err)
	}
	var count int64
	if err := gdb.Model(&AuthFlow{}).Where("id = ?", flow.ID).Count(&count).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Errorf("expired flow left %d rows behind, want 0", count)
	}
}

// TestAuthFlowSweepOnlyDeletesExpired: the sweep is the only bulk delete and
// must never remove a live flow.
func TestAuthFlowSweepOnlyDeletesExpired(t *testing.T) {
	gdb := newAuthFlowTestDB(t)
	ctx := context.Background()
	store := NewAuthFlowStore(gdb)
	now := time.Now()
	for _, flow := range []*AuthFlow{
		{ID: "expired", Kind: AuthFlowOIDC, Payload: EncryptedString("x"), ExpiresAt: now.Add(-time.Minute)},
		{ID: "live", Kind: AuthFlowOIDC, Payload: EncryptedString("y"), ExpiresAt: now.Add(time.Minute)},
	} {
		if err := store.Put(ctx, flow); err != nil {
			t.Fatalf("put %s: %v", flow.ID, err)
		}
	}
	removed, err := store.SweepExpired(ctx)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if removed != 1 {
		t.Fatalf("sweep removed %d rows, want 1", removed)
	}
	if _, err := store.Consume(ctx, "live", AuthFlowOIDC); err != nil {
		t.Fatalf("live flow was removed by sweep: %v", err)
	}
	if _, err := store.Consume(ctx, "expired", AuthFlowOIDC); !errors.Is(err, ErrAuthFlowNotFound) {
		t.Fatalf("expired flow survived sweep: %v", err)
	}
}

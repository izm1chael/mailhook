package auth

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/izm1chael/mailhook/db"
)

// newReplicaTestDB opens a migrated database with an encryption keyring so
// auth-flow payloads can be persisted, exactly like a production replica.
func newReplicaTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb := newAuthTestDB(t)
	key := bytes.Repeat([]byte{0x6b}, 32)
	if err := db.SetEncryptionKeyring(db.DeriveKeyID(key), key, nil); err != nil {
		t.Fatalf("set encryption keyring: %v", err)
	}
	t.Cleanup(func() { _ = db.SetEncryptionKey(nil) })
	return gdb
}

// TestOIDCFlowAcrossReplicas: Begin on replica A, callback/Exchange on replica
// B succeeds (the state, nonce and PKCE verifier come from the shared table),
// and replaying the state on either replica fails.
func TestOIDCFlowAcrossReplicas(t *testing.T) {
	f := newFakeOIDC(t)
	gdb := newReplicaTestDB(t)
	store := db.NewAuthFlowStore(gdb)
	withStore := func(c *OIDCConfig) { c.Flows = store }
	replicaA := f.provider(t, withStore)
	replicaB := f.provider(t, withStore)

	state := f.begin(t, replicaA)
	identity, err := f.exchange(t, replicaB, state)
	if err != nil {
		t.Fatalf("exchange on replica B: %v", err)
	}
	if identity.Username != "alice" {
		t.Fatalf("identity username = %q", identity.Username)
	}
	for name, replica := range map[string]*OIDCProvider{"A": replicaA, "B": replicaB} {
		if _, err := f.exchange(t, replica, state); !errors.Is(err, ErrOIDCInvalidState) {
			t.Fatalf("replayed state on replica %s: err = %v, want ErrOIDCInvalidState", name, err)
		}
	}
}

// TestOIDCFlowExpires: an expired stored flow is refused even before its state
// could be replayed.
func TestOIDCFlowExpires(t *testing.T) {
	f := newFakeOIDC(t)
	gdb := newReplicaTestDB(t)
	store := db.NewAuthFlowStore(gdb)
	provider := f.provider(t, func(c *OIDCConfig) { c.Flows = store })
	state := f.begin(t, provider)

	if err := gdb.Model(&db.AuthFlow{}).Where("id = ?", state).
		Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatalf("expire flow: %v", err)
	}
	if _, err := f.exchange(t, provider, state); !errors.Is(err, ErrOIDCInvalidState) {
		t.Fatalf("expired flow error = %v, want ErrOIDCInvalidState", err)
	}
}

// newWebAuthnReplica builds one service instance over the shared database.
func newWebAuthnReplica(t *testing.T, gdb *db.DB, flows *db.AuthFlowStore) *WebAuthnService {
	t.Helper()
	service, err := NewWebAuthnService(WebAuthnConfig{
		RPID: testRPID, RPOrigins: []string{testOrigin}, RPDisplayName: "MailHook", Flows: flows,
	}, gdb)
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	return service
}

// TestWebAuthnCeremonyAcrossReplicas: registration begun on replica A finishes
// on replica B, login begun on B finishes on A, and a finished ceremony cannot
// be replayed on the other replica.
func TestWebAuthnCeremonyAcrossReplicas(t *testing.T) {
	gdb := newReplicaTestDB(t)
	flows := db.NewAuthFlowStore(gdb)
	replicaA := newWebAuthnReplica(t, gdb, flows)
	replicaB := newWebAuthnReplica(t, gdb, flows)
	user := &db.User{OrganizationID: 1, Username: "alice", DisplayName: "Alice", PasswordHash: "hash", Role: db.RoleAdmin}
	if err := gdb.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	authenticator := newSoftAuthenticator(t)
	authenticator.signCount = 7

	creation, ceremonyID, err := replicaA.BeginRegistration(user)
	if err != nil {
		t.Fatalf("begin registration on A: %v", err)
	}
	parsedCreation, err := protocol.ParseCredentialCreationResponseBytes(authenticator.registrationResponse(creation.Response.Challenge.String()))
	if err != nil {
		t.Fatalf("parse creation response: %v", err)
	}
	row, err := replicaB.FinishRegistration(user, ceremonyID, parsedCreation, "Shared passkey")
	if err != nil {
		t.Fatalf("finish registration on B: %v", err)
	}
	if _, err := replicaA.FinishRegistration(user, ceremonyID, parsedCreation, "Replay"); !errors.Is(err, ErrWebAuthnCeremony) {
		t.Fatalf("replayed registration error = %v, want ErrWebAuthnCeremony", err)
	}

	assertion, ceremonyID, err := replicaB.BeginLogin()
	if err != nil {
		t.Fatalf("begin login on B: %v", err)
	}
	authenticator.signCount = 8
	parsedAssertion, err := protocol.ParseCredentialRequestResponseBytes(assertionResponseFor(t, assertion, authenticator, user))
	if err != nil {
		t.Fatalf("parse assertion: %v", err)
	}
	gotUser, credential, err := replicaA.FinishLogin(ceremonyID, parsedAssertion)
	if err != nil {
		t.Fatalf("finish login on A: %v", err)
	}
	if gotUser.ID != user.ID || credential.ID != row.ID {
		t.Fatalf("login resolved user %d credential %d, want %d/%d", gotUser.ID, credential.ID, user.ID, row.ID)
	}
	if _, _, err := replicaB.FinishLogin(ceremonyID, parsedAssertion); !errors.Is(err, ErrWebAuthnCeremony) {
		t.Fatalf("replayed login error = %v, want ErrWebAuthnCeremony", err)
	}
}

// TestLoginRateLimiterSharedAcrossInstances: the budget is spent once for the
// whole deployment, not once per replica, and Reset is shared too.
func TestLoginRateLimiterSharedAcrossInstances(t *testing.T) {
	gdb := newAuthTestDB(t)
	instanceA := NewLoginRateLimiter()
	instanceA.AttachDB(gdb)
	instanceB := NewLoginRateLimiter()
	instanceB.AttachDB(gdb)

	for i := 0; i < 5; i++ {
		if ok, _ := instanceA.Allow("192.0.2.50"); !ok {
			t.Fatalf("attempt %d on A should be allowed", i+1)
		}
	}
	ok, retryAfter := instanceB.Allow("192.0.2.50")
	if ok {
		t.Fatal("instance B allowed a sixth attempt: the limit is not shared")
	}
	if retryAfter <= 0 {
		t.Fatalf("retryAfter = %v, want > 0", retryAfter)
	}
	instanceB.Reset("192.0.2.50")
	if ok, _ := instanceA.Allow("192.0.2.50"); !ok {
		t.Fatal("instance A still limited after B reset the bucket")
	}
}

// TestLoginRateLimiterDBConcurrent: parallel Allow calls against the shared
// store hand out exactly the five-attempt budget.
func TestLoginRateLimiterDBConcurrent(t *testing.T) {
	gdb := newAuthTestDB(t)
	limiter := NewLoginRateLimiter()
	limiter.AttachDB(gdb)

	const attempts = 100
	var allowed atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ok, _ := limiter.Allow("192.0.2.51"); ok {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := allowed.Load(); got != 5 {
		t.Fatalf("concurrent Allow handed out %d attempts, want 5", got)
	}
}

// TestLoginRateLimiterFallsBackWithoutDB: an unattached limiter keeps the
// original process-local behaviour (this is the path the existing tests use).
func TestLoginRateLimiterFallsBackWithoutDB(t *testing.T) {
	limiter := NewLoginRateLimiter()
	for i := 0; i < 5; i++ {
		if ok, _ := limiter.Allow("192.0.2.52"); !ok {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
	}
	if ok, _ := limiter.Allow("192.0.2.52"); ok {
		t.Fatal("in-memory limiter allowed a sixth attempt")
	}
}

// TestAuthFlowStoreIsReplicaSafeThroughServices is a guard that the shared
// store really is the only ceremony state: two providers built over the same
// store see each other's flows without sharing any process memory.
func TestAuthFlowStoreIsReplicaSafeThroughServices(t *testing.T) {
	f := newFakeOIDC(t)
	gdb := newReplicaTestDB(t)
	store := db.NewAuthFlowStore(gdb)
	provider := f.provider(t, func(c *OIDCConfig) { c.Flows = store })
	state := f.begin(t, provider)

	var count int64
	if err := gdb.Model(&db.AuthFlow{}).Where("id = ? AND kind = ?", state, db.AuthFlowOIDC).Count(&count).Error; err != nil {
		t.Fatalf("count flows: %v", err)
	}
	if count != 1 {
		t.Fatalf("stored flows for state = %d, want 1", count)
	}
	// The pending map stays empty when the shared store is attached.
	provider.mu.Lock()
	pending := len(provider.pending)
	provider.mu.Unlock()
	if pending != 0 {
		t.Fatalf("in-memory pending flows = %d, want 0 with a shared store", pending)
	}
	if _, err := f.exchange(t, provider, state); err != nil {
		t.Fatalf("exchange: %v", err)
	}
}

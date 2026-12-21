package auth

import (
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

func newTestDB(t *testing.T) (*db.DB, func()) {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "mailhook-auth-test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return gdb, func() { _ = gdb.Close() }
}

func createTestUser(t *testing.T, gdb *db.DB, username, role string) *db.User {
	t.Helper()
	user := db.User{OrganizationID: 1, Username: username, PasswordHash: "x", Role: role}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	return &user
}

// newTestStore returns one store attached to the shared database. Two stores
// over one DB stand in for two replicas: a Store keeps no session state of its
// own once the database is attached.
func newTestStore(t *testing.T, gdb *db.DB) *Store {
	t.Helper()
	store := NewStore(24 * time.Hour)
	store.AttachDB(gdb)
	return store
}

func sessionRow(t *testing.T, gdb *db.DB, token string) db.Session {
	t.Helper()
	var row db.Session
	if err := gdb.Where("token = ?", tokenDigest(token)).First(&row).Error; err != nil {
		t.Fatalf("read session row: %v", err)
	}
	return row
}

func TestSessionVisibleAcrossStores(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "admin", db.RoleAdmin)
	a := newTestStore(t, gdb)
	b := newTestStore(t, gdb)

	token := a.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.10")
	if token == "" {
		t.Fatal("CreateUser returned an empty token")
	}

	sess, ok := b.Get(token)
	if !ok {
		t.Fatal("session created on store A must authenticate on store B")
	}
	if sess.UserID != user.ID || sess.Username != "admin" || sess.Role != db.RoleAdmin {
		t.Fatalf("session = %+v, want user %d admin", sess, user.ID)
	}

	row := sessionRow(t, gdb, token)
	if row.TokenHash == token {
		t.Fatal("database must not contain the raw bearer token")
	}
	if row.TokenHash != tokenDigest(token) {
		t.Fatalf("stored token = %q, want SHA-256(token)", row.TokenHash)
	}
}

func TestRevocationPropagatesAcrossStores(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "analyst", db.RoleAnalyst)
	a := newTestStore(t, gdb)
	b := newTestStore(t, gdb)

	first := a.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.11")
	second := a.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.12")
	if _, ok := b.Get(first); !ok {
		t.Fatal("precondition: first session must be valid")
	}

	// Logout on replica B must be effective on replica A.
	b.Delete(first)
	if _, ok := a.Get(first); ok {
		t.Fatal("logout on one replica must revoke the session everywhere")
	}

	// Admin revoke on B must revoke the user's remaining sessions on A.
	if revoked := b.DeleteUser(user.ID); revoked != 1 {
		t.Fatalf("DeleteUser revoked = %d, want 1", revoked)
	}
	if _, ok := a.Get(second); ok {
		t.Fatal("admin revocation on one replica must revoke the session everywhere")
	}
	if snap := a.Snapshot(); len(snap) != 0 {
		t.Fatalf("snapshot after revocation = %d sessions, want 0", len(snap))
	}
}

func TestDeleteAllPropagatesAcrossStores(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "admin", db.RoleAdmin)
	a := newTestStore(t, gdb)
	b := newTestStore(t, gdb)

	first := a.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.13")
	second := b.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.14")
	b.DeleteAll()

	for _, token := range []string{first, second} {
		if _, ok := a.Get(token); ok {
			t.Fatal("DeleteAll on one replica must revoke every session")
		}
	}
}

func TestStaleRoleRejected(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "demoted", db.RoleAdmin)
	store := newTestStore(t, gdb)

	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.15")
	if _, ok := store.Get(token); !ok {
		t.Fatal("precondition: admin session must be valid")
	}
	if err := gdb.Model(&db.User{}).Where("id = ?", user.ID).Update("role", db.RoleViewer).Error; err != nil {
		t.Fatalf("demote user: %v", err)
	}

	// The stored admin role no longer matches the live user: the session is
	// rejected rather than kept with stale privilege.
	if _, ok := store.Get(token); ok {
		t.Fatal("session with a stale role must be rejected after demotion")
	}
	if snap := store.Snapshot(); len(snap) != 0 {
		t.Fatalf("snapshot includes stale-role session: %+v", snap)
	}

	// A fresh login picks up the current role and works.
	fresh := store.CreateUser(user.ID, user.OrganizationID, user.Username, db.RoleViewer, "192.0.2.15")
	if sess, ok := store.Get(fresh); !ok || sess.Role != db.RoleViewer {
		t.Fatalf("fresh session = %+v, %v; want viewer session", sess, ok)
	}
}

func TestOrganizationMoveRejected(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "moved", db.RoleAnalyst)
	store := newTestStore(t, gdb)
	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.16")

	if err := gdb.Model(&db.User{}).Where("id = ?", user.ID).Update("organization_id", 2).Error; err != nil {
		t.Fatalf("move user: %v", err)
	}
	if _, ok := store.Get(token); ok {
		t.Fatal("session whose organization no longer matches the user must be rejected")
	}
}

func TestDisabledUserRejected(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "disabled", db.RoleAdmin)
	store := newTestStore(t, gdb)
	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.17")

	if err := gdb.Model(&db.User{}).Where("id = ?", user.ID).Update("disabled", true).Error; err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if _, ok := store.Get(token); ok {
		t.Fatal("session for a disabled user must be rejected")
	}
	if snap := store.Snapshot(); len(snap) != 0 {
		t.Fatalf("snapshot includes disabled user's session: %+v", snap)
	}
}

func TestExpiredSessionRejected(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "expired", db.RoleAdmin)
	store := newTestStore(t, gdb)
	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.18")

	if err := gdb.Model(&db.Session{}).Where("token = ?", tokenDigest(token)).
		Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatalf("expire session: %v", err)
	}
	if _, ok := store.Get(token); ok {
		t.Fatal("expired session must be rejected")
	}
}

func TestIdleSessionRejected(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "idle", db.RoleAdmin)
	store := newTestStore(t, gdb)
	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.19")

	if err := gdb.Model(&db.Session{}).Where("token = ?", tokenDigest(token)).
		Update("last_seen_at", time.Now().Add(-defaultIdleTimeout-time.Minute)).Error; err != nil {
		t.Fatalf("age session: %v", err)
	}
	if _, ok := store.Get(token); ok {
		t.Fatal("session idle beyond the idle timeout must be rejected")
	}
}

func TestUnownedSessionRejected(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	now := time.Now()
	row := db.Session{
		TokenHash:  tokenDigest("orphan-token"),
		Username:   "admin",
		Role:       db.RoleAdmin,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}
	if err := gdb.Create(&row).Error; err != nil {
		t.Fatalf("create orphan session: %v", err)
	}

	store := newTestStore(t, gdb)
	if _, ok := store.Get("orphan-token"); ok {
		t.Fatal("session without a live user must be rejected")
	}
	if snap := store.Snapshot(); len(snap) != 0 {
		t.Fatalf("snapshot includes unowned session: %+v", snap)
	}
}

func TestTouchThrottlesWrites(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "toucher", db.RoleAdmin)
	store := newTestStore(t, gdb)
	now := time.Now()
	store.now = func() time.Time { return now }

	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.20")
	created := sessionRow(t, gdb, token).LastSeenAt

	// After the interval the write happens.
	now = now.Add(61 * time.Second)
	store.Touch(token)
	first := sessionRow(t, gdb, token).LastSeenAt
	if !first.After(created) {
		t.Fatalf("touch after the interval did not update last_seen_at (still %v)", first)
	}

	// A second request inside the new interval is again suppressed.
	now = now.Add(30 * time.Second)
	store.Touch(token)
	if got := sessionRow(t, gdb, token).LastSeenAt; !got.Equal(first) {
		t.Fatalf("throttled touch changed last_seen_at from %v to %v", first, got)
	}

	// And once the interval elapses it writes again.
	now = now.Add(31 * time.Second)
	store.Touch(token)
	if got := sessionRow(t, gdb, token).LastSeenAt; !got.After(first) {
		t.Fatalf("touch after the interval did not update last_seen_at (still %v)", got)
	}
}

func TestSnapshotFromDBAcrossStores(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	first := createTestUser(t, gdb, "first", db.RoleAdmin)
	second := createTestUser(t, gdb, "second", db.RoleAuditor)
	a := newTestStore(t, gdb)
	b := newTestStore(t, gdb)

	tokenA := a.CreateUser(first.ID, first.OrganizationID, first.Username, first.Role, "192.0.2.21")
	tokenB := a.CreateUser(second.ID, second.OrganizationID, second.Username, second.Role, "192.0.2.22")

	snap := b.Snapshot()
	if len(snap) != 2 {
		t.Fatalf("snapshot on replica B = %d sessions, want 2", len(snap))
	}
	byUser := make(map[uint]Session, len(snap))
	for _, sess := range snap {
		byUser[sess.UserID] = sess
	}
	if byUser[first.ID].Role != db.RoleAdmin || byUser[second.ID].Role != db.RoleAuditor {
		t.Fatalf("snapshot roles = %+v, want live user roles", byUser)
	}

	// Expired rows disappear from the snapshot on every replica.
	if err := gdb.Model(&db.Session{}).Where("token = ?", tokenDigest(tokenB)).
		Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatalf("expire session: %v", err)
	}
	if snap := a.Snapshot(); len(snap) != 1 || snap[0].UserID != first.ID {
		t.Fatalf("snapshot after expiry = %+v, want only first user", snap)
	}

	// A revocation on B is reflected in A's admin list.
	b.Delete(tokenA)
	if snap := a.Snapshot(); len(snap) != 0 {
		t.Fatalf("snapshot after delete = %d sessions, want 0", len(snap))
	}
}

func TestConcurrentCreateDelete(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "concurrent", db.RoleAdmin)
	a := newTestStore(t, gdb)
	b := newTestStore(t, gdb)
	const n = 24

	tokens := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			store := a
			if i%2 == 1 {
				store = b
			}
			tokens[i] = store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.23")
		}(i)
	}
	wg.Wait()

	for i, token := range tokens {
		if token == "" {
			t.Fatalf("concurrent create %d failed", i)
		}
		if _, ok := b.Get(token); !ok {
			t.Fatalf("concurrently created session %d is missing", i)
		}
	}
	if got := len(a.Snapshot()); got != n {
		t.Fatalf("snapshot after concurrent creates = %d, want %d", got, n)
	}

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				a.Delete(tokens[i])
			} else {
				b.Delete(tokens[i])
			}
		}(i)
	}
	wg.Wait()

	for i, token := range tokens {
		if _, ok := a.Get(token); ok {
			t.Fatalf("concurrently deleted session %d is still valid", i)
		}
	}
	if got := len(b.Snapshot()); got != 0 {
		t.Fatalf("snapshot after concurrent deletes = %d, want 0", got)
	}
}

// TestStaleReplicaSweepDoesNotWipeSharedSessions is the regression for the old
// process-memory authority: every sweep and shutdown rewrote the whole sessions
// table from one replica's in-memory snapshot (DELETE all rows, INSERT that
// snapshot). A replica that had started before a session existed would delete
// it. The new sweep only deletes expired rows, so an old-style replica's
// periodic/shutdown work cannot wipe another replica's session.
func TestStaleReplicaSweepDoesNotWipeSharedSessions(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "shared", db.RoleAdmin)
	owner := newTestStore(t, gdb)
	token := owner.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.24")

	// This replica never saw the session: its in-memory view would have been
	// empty, which is exactly what the old PersistToDB wrote over the table.
	stale := newTestStore(t, gdb)
	stale.Sweep()

	if _, ok := owner.Get(token); !ok {
		t.Fatal("a stale replica's sweep/shutdown wiped another replica's session")
	}

	// Guard against reintroducing the snapshot rewrite.
	if _, ok := reflect.TypeOf((*Store)(nil)).MethodByName("PersistToDB"); ok {
		t.Fatal("Store.PersistToDB must not exist: a process snapshot must never overwrite the shared table")
	}
}

func TestTouchKeepsSessionAliveAcrossStores(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "active", db.RoleAdmin)
	a := newTestStore(t, gdb)
	b := newTestStore(t, gdb)
	token := a.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.25")

	// Nearly idle: still valid, but the next request must refresh it.
	nearIdle := time.Now().Add(-defaultIdleTimeout + time.Minute)
	if err := gdb.Model(&db.Session{}).Where("token = ?", tokenDigest(token)).
		Update("last_seen_at", nearIdle).Error; err != nil {
		t.Fatalf("age session: %v", err)
	}
	a.Touch(token)
	if _, ok := b.Get(token); !ok {
		t.Fatal("touch on one replica must keep the session alive on another")
	}
}

func TestSweepDeletesExpiredRowsAcrossStores(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	user := createTestUser(t, gdb, "sweeper", db.RoleAdmin)
	a := newTestStore(t, gdb)
	b := newTestStore(t, gdb)
	expired := a.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.26")
	fresh := a.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.27")

	if err := gdb.Model(&db.Session{}).Where("token = ?", tokenDigest(expired)).
		Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatalf("expire session: %v", err)
	}
	b.Sweep()

	var count int64
	if err := gdb.Model(&db.Session{}).Count(&count).Error; err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if count != 1 {
		t.Fatalf("rows after sweep = %d, want 1 (only the fresh session)", count)
	}
	if _, ok := a.Get(fresh); !ok {
		t.Fatal("sweep must not delete a live session")
	}
}

func TestStoreRejectsDigestAsBearerToken(t *testing.T) {
	store := NewStore(time.Hour)
	token := store.Create("admin", "127.0.0.1")
	if _, ok := store.Get(tokenDigest(token)); ok {
		t.Fatal("a stolen database digest must not authenticate as a bearer token")
	}
	if _, ok := store.Get(token); !ok {
		t.Fatal("raw bearer token should authenticate")
	}
}

func TestMemoryStoreDeleteUserAndSnapshot(t *testing.T) {
	store := NewStore(time.Hour)
	first := store.CreateUser(10, 1, "analyst", db.RoleAnalyst, "192.0.2.10")
	second := store.CreateUser(10, 1, "analyst", db.RoleAnalyst, "192.0.2.11")
	other := store.CreateUser(20, 1, "auditor", db.RoleAuditor, "192.0.2.12")

	snapshot := store.Snapshot()
	if len(snapshot) != 3 {
		t.Fatalf("snapshot length=%d, want 3", len(snapshot))
	}
	if revoked := store.DeleteUser(10); revoked != 2 {
		t.Fatalf("revoked=%d, want 2", revoked)
	}
	if _, ok := store.Get(first); ok {
		t.Fatal("first user session should be revoked")
	}
	if _, ok := store.Get(second); ok {
		t.Fatal("second user session should be revoked")
	}
	if _, ok := store.Get(other); !ok {
		t.Fatal("other user's session should remain active")
	}
}

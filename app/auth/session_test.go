package auth

import (
	"os"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
	"gorm.io/gorm"
)

func newTestDB(t *testing.T) (*db.DB, func()) {
	t.Helper()
	f, err := os.CreateTemp("", "mailhook-auth-test-*.db")
	if err != nil {
		t.Fatalf("create temp db: %v", err)
	}
	_ = f.Close()
	path := f.Name()

	gdb, err := testdb.OpenPath(t, path)
	if err != nil {
		_ = os.Remove(path)
		t.Fatalf("open db: %v", err)
	}
	if err := gdb.Migrate(); err != nil {
		_ = os.Remove(path)
		t.Fatalf("migrate: %v", err)
	}
	return gdb, func() {
		sqlDB, _ := gdb.DB.DB()
		_ = sqlDB.Close()
		_ = os.Remove(path)
	}
}

func createTestUser(t *testing.T, gdb *db.DB, username, role string) *db.User {
	t.Helper()
	user := db.User{OrganizationID: 1, Username: username, PasswordHash: "x", Role: role}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	return &user
}

func TestLoadFromDB_SessionSurvivesRestart(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	user := createTestUser(t, gdb, "admin", db.RoleAdmin)
	store := NewStore(24 * time.Hour)
	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "127.0.0.1")

	if err := store.PersistToDB(gdb); err != nil {
		t.Fatalf("PersistToDB: %v", err)
	}

	var persisted db.Session
	if err := gdb.First(&persisted).Error; err != nil {
		t.Fatalf("read persisted session: %v", err)
	}
	if persisted.TokenHash == token {
		t.Fatal("database must not contain the raw bearer token")
	}
	if persisted.TokenHash != tokenDigest(token) {
		t.Fatalf("persisted digest = %q, want SHA-256(token)", persisted.TokenHash)
	}

	store2 := NewStore(24 * time.Hour)
	store2.LoadFromDB(gdb)

	sess, ok := store2.Get(token)
	if !ok {
		t.Fatal("session should be present after LoadFromDB")
	}
	if sess.Username != "admin" {
		t.Errorf("username = %q, want %q", sess.Username, "admin")
	}
	if sess.Role != db.RoleAdmin {
		t.Errorf("role = %q, want %q", sess.Role, db.RoleAdmin)
	}
}

func TestLoadFromDB_RejectsUnownedSession(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	// A row with no user_id cannot be re-validated against users and must not
	// be trusted with its persisted admin role.
	raw := "orphan-token"
	row := db.Session{
		TokenHash:  tokenDigest(raw),
		Username:   "admin",
		Role:       db.RoleAdmin,
		CreatedAt:  time.Now(),
		LastSeenAt: time.Now(),
		ExpiresAt:  time.Now().Add(time.Hour),
	}
	if err := gdb.Create(&row).Error; err != nil {
		t.Fatalf("create orphan session: %v", err)
	}

	store := NewStore(24 * time.Hour)
	store.LoadFromDB(gdb)
	if _, ok := store.Get(raw); ok {
		t.Fatal("unowned session must not be restored")
	}
}

func TestRevocationPersistsAcrossReload(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	user := createTestUser(t, gdb, "analyst", db.RoleAnalyst)
	store := NewStore(24 * time.Hour)
	store.AttachDB(gdb)
	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.10")
	if err := store.PersistToDB(gdb); err != nil {
		t.Fatalf("PersistToDB: %v", err)
	}
	if revoked := store.DeleteUser(user.ID); revoked != 1 {
		t.Fatalf("revoked = %d, want 1", revoked)
	}

	reloaded := NewStore(24 * time.Hour)
	reloaded.LoadFromDB(gdb)
	if _, ok := reloaded.Get(token); ok {
		t.Fatal("revoked session was resurrected from the database")
	}
}

func TestLogoutRevocationPersistsAcrossReload(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	user := createTestUser(t, gdb, "admin", db.RoleAdmin)
	store := NewStore(24 * time.Hour)
	store.AttachDB(gdb)
	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.20")
	if err := store.PersistToDB(gdb); err != nil {
		t.Fatalf("PersistToDB: %v", err)
	}
	store.Delete(token)

	// Simulate a crash: a brand-new store must not resurrect the logout.
	reloaded := NewStore(24 * time.Hour)
	reloaded.LoadFromDB(gdb)
	if _, ok := reloaded.Get(token); ok {
		t.Fatal("logged-out session was resurrected from the database")
	}
}

func TestDeleteAllRevocationPersistsAcrossReload(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	first := createTestUser(t, gdb, "admin", db.RoleAdmin)
	second := createTestUser(t, gdb, "analyst", db.RoleAnalyst)
	store := NewStore(24 * time.Hour)
	store.AttachDB(gdb)
	firstToken := store.CreateUser(first.ID, first.OrganizationID, first.Username, first.Role, "192.0.2.21")
	secondToken := store.CreateUser(second.ID, second.OrganizationID, second.Username, second.Role, "192.0.2.22")
	if err := store.PersistToDB(gdb); err != nil {
		t.Fatalf("PersistToDB: %v", err)
	}
	store.DeleteAll()

	reloaded := NewStore(24 * time.Hour)
	reloaded.LoadFromDB(gdb)
	for _, token := range []string{firstToken, secondToken} {
		if _, ok := reloaded.Get(token); ok {
			t.Fatal("session survived DeleteAll after a restart")
		}
	}
}

func TestLoadFromDB_UsesCurrentRole(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	user := createTestUser(t, gdb, "demoted", db.RoleAdmin)
	store := NewStore(24 * time.Hour)
	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.11")
	if err := store.PersistToDB(gdb); err != nil {
		t.Fatalf("PersistToDB: %v", err)
	}
	if err := gdb.Model(&db.User{}).Where("id = ?", user.ID).Update("role", db.RoleViewer).Error; err != nil {
		t.Fatalf("demote user: %v", err)
	}

	reloaded := NewStore(24 * time.Hour)
	reloaded.LoadFromDB(gdb)
	sess, ok := reloaded.Get(token)
	if !ok {
		t.Fatal("session should survive a role change")
	}
	if sess.Role != db.RoleViewer {
		t.Fatalf("role = %q, want %q (persisted admin role must not win)", sess.Role, db.RoleViewer)
	}
}

func TestLoadFromDB_RejectsDisabledUser(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	user := createTestUser(t, gdb, "disabled", db.RoleAdmin)
	store := NewStore(24 * time.Hour)
	token := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.12")
	if err := store.PersistToDB(gdb); err != nil {
		t.Fatalf("PersistToDB: %v", err)
	}
	if err := gdb.Model(&db.User{}).Where("id = ?", user.ID).Update("disabled", true).Error; err != nil {
		t.Fatalf("disable user: %v", err)
	}

	reloaded := NewStore(24 * time.Hour)
	reloaded.LoadFromDB(gdb)
	if _, ok := reloaded.Get(token); ok {
		t.Fatal("session for a disabled user must not be restored")
	}
}

func TestLoadFromDB_ExpiredSessionNotRestored(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	past := time.Now().Add(-time.Hour)
	expiredToken := "expired-token-abc123"
	expired := db.Session{
		TokenHash: tokenDigest(expiredToken),
		Username:  "admin",
		IPAddr:    "127.0.0.1",
		CreatedAt: past.Add(-time.Hour),
		ExpiresAt: past,
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(&expired).Error }); err != nil {
		t.Fatalf("insert expired session: %v", err)
	}

	store := NewStore(24 * time.Hour)
	store.LoadFromDB(gdb)

	if _, ok := store.Get(expiredToken); ok {
		t.Error("expired session should not be restored")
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

func TestLoadFromDB_IdleSessionNotRestored(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	raw := "idle-token"
	row := db.Session{
		TokenHash:  tokenDigest(raw),
		Username:   "admin",
		CreatedAt:  time.Now().Add(-6 * time.Hour),
		LastSeenAt: time.Now().Add(-5 * time.Hour),
		ExpiresAt:  time.Now().Add(time.Hour),
	}
	if err := gdb.Create(&row).Error; err != nil {
		t.Fatalf("create idle session: %v", err)
	}

	store := NewStore(24 * time.Hour)
	store.LoadFromDB(gdb)
	if _, ok := store.Get(raw); ok {
		t.Fatal("idle session should not be restored")
	}
}

func TestStoreDeleteUserAndSnapshot(t *testing.T) {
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

package auth

import (
	"os"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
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

	gdb, err := db.Open(path)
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

func TestLoadFromDB_SessionSurvivesRestart(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	store := NewStore(24 * time.Hour)
	token := store.Create("admin", "127.0.0.1")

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

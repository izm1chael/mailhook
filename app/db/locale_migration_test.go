package db

import (
	"path/filepath"
	"testing"
)

// TestUserLocaleMigration verifies v27 adds users.locale and that the value
// round-trips. It runs on SQLite by default and on Postgres when
// MAILHOOK_TEST_DB_DRIVER=postgres, exercising the same migration path on both
// dialects.
func TestUserLocaleMigration(t *testing.T) {
	gdb := openTestDB(t, filepath.Join(t.TempDir(), "locale.db"))

	if !gdb.Migrator().HasColumn(&User{}, "locale") {
		t.Fatal("users.locale column was not created")
	}
	var version SchemaVersion
	if err := gdb.Order("version desc").First(&version).Error; err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if version.Version < 27 {
		t.Fatalf("schema version = %d, want >= 27", version.Version)
	}

	user := &User{OrganizationID: 1, Username: "locale-user", PasswordHash: "hash", Role: RoleAdmin, Locale: "de"}
	if err := gdb.SaveUser(user); err != nil {
		t.Fatalf("save user: %v", err)
	}
	var got User
	if err := gdb.First(&got, user.ID).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if got.Locale != "de" {
		t.Errorf("locale = %q, want de", got.Locale)
	}

	// Migrate is idempotent: a second run keeps the latest version.
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	var again SchemaVersion
	if err := gdb.Order("version desc").First(&again).Error; err != nil {
		t.Fatalf("read schema version after re-migrate: %v", err)
	}
	if again.Version != version.Version {
		t.Errorf("version changed from %d to %d on re-migrate", version.Version, again.Version)
	}
}

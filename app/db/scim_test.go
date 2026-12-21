package db

import (
	"errors"
	"testing"
	"time"

	"gorm.io/gorm"
)

func TestSCIMIdentityIndexesExist(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	indexes := []string{"idx_users_org_external_id", "idx_scim_groups_org_external_id"}
	if IsPostgres(gdb.DB) {
		for _, name := range indexes {
			var count int64
			if err := gdb.Raw("SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = ?", name).Scan(&count).Error; err != nil {
				t.Fatalf("query index %s: %v", name, err)
			}
			if count != 1 {
				t.Errorf("index %s missing on Postgres", name)
			}
		}
		return
	}
	for _, name := range indexes {
		var count int64
		if err := gdb.Raw("SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?", name).Scan(&count).Error; err != nil {
			t.Fatalf("query index %s: %v", name, err)
		}
		if count != 1 {
			t.Errorf("index %s missing on SQLite", name)
		}
	}
}

func TestSCIMExternalIDPartialUnique(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org1, err := gdb.EnsureOrganization("scim-one", "SCIM One")
	if err != nil {
		t.Fatalf("org1: %v", err)
	}
	org2, err := gdb.EnsureOrganization("scim-two", "SCIM Two")
	if err != nil {
		t.Fatalf("org2: %v", err)
	}
	mk := func(org uint, username, external string) error {
		return gdb.Create(&User{OrganizationID: org, Username: username, PasswordHash: "x", Role: RoleViewer, ExternalID: external}).Error
	}
	// Empty external ids never collide (the partial index excludes them).
	if err := mk(org1.ID, "a", ""); err != nil {
		t.Fatalf("first empty external id: %v", err)
	}
	if err := mk(org1.ID, "b", ""); err != nil {
		t.Fatalf("second empty external id must be allowed: %v", err)
	}
	if err := mk(org1.ID, "c", "ext-1"); err != nil {
		t.Fatalf("first external id: %v", err)
	}
	if err := mk(org1.ID, "d", "ext-1"); err == nil {
		t.Fatal("duplicate external id in one organization was accepted")
	}
	// The same IdP id in another organization is a different tenant.
	if err := mk(org2.ID, "e", "ext-1"); err != nil {
		t.Fatalf("external id in another organization: %v", err)
	}
}

func TestSCIMTokenGroupModelsRoundTrip(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org, err := gdb.EnsureOrganization("scim-models", "SCIM Models")
	if err != nil {
		t.Fatalf("org: %v", err)
	}
	tok := SCIMToken{OrganizationID: org.ID, Name: "idp", Prefix: "mhs_abcd", TokenHash: "hash-1", Scopes: "users:read"}
	if err := gdb.Create(&tok).Error; err != nil {
		t.Fatalf("create token: %v", err)
	}
	var stored SCIMToken
	if err := gdb.First(&stored, tok.ID).Error; err != nil {
		t.Fatalf("reload token: %v", err)
	}
	if stored.TokenHash != "hash-1" || stored.Scopes != "users:read" {
		t.Errorf("stored token = %+v", stored)
	}

	group := SCIMGroup{OrganizationID: org.ID, ExternalID: "g-1", DisplayName: "Engineering"}
	if err := gdb.Create(&group).Error; err != nil {
		t.Fatalf("create group: %v", err)
	}
	user := User{OrganizationID: org.ID, Username: "member", PasswordHash: "x", Role: RoleViewer}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := gdb.Create(&SCIMGroupMember{GroupID: group.ID, UserID: user.ID}).Error; err != nil {
		t.Fatalf("create membership: %v", err)
	}
	// Composite primary key makes a repeated push idempotent at the DB level.
	if err := gdb.Create(&SCIMGroupMember{GroupID: group.ID, UserID: user.ID}).Error; err == nil {
		t.Error("duplicate membership was accepted")
	}
}

func TestSaveUserGuardedTxKeepsLastAdmin(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org, err := gdb.EnsureOrganization("guard-tx", "Guard Tx")
	if err != nil {
		t.Fatalf("org: %v", err)
	}
	admin := User{OrganizationID: org.ID, Username: "solo", PasswordHash: "x", Role: RoleAdmin}
	if err := gdb.SaveUser(&admin); err != nil {
		t.Fatalf("save admin: %v", err)
	}
	demote := func(user *User, role string) error {
		return gdb.Write(func(tx *gorm.DB) error {
			updated := *user
			updated.Role = role
			return gdb.SaveUserGuardedTx(tx, &updated)
		})
	}
	if err := demote(&admin, RoleViewer); !errors.Is(err, ErrLastAdministrator) {
		t.Fatalf("demote last admin error = %v, want ErrLastAdministrator", err)
	}
	second := User{OrganizationID: org.ID, Username: "second", PasswordHash: "x", Role: RoleAdmin}
	if err := gdb.SaveUser(&second); err != nil {
		t.Fatalf("save second admin: %v", err)
	}
	if err := demote(&admin, RoleViewer); err != nil {
		t.Fatalf("demote with another admin: %v", err)
	}
	var stored User
	if err := gdb.First(&stored, admin.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.Role != RoleViewer {
		t.Errorf("role = %q, want viewer", stored.Role)
	}
}

func TestSCIMTokenLastUsedTimestamp(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org, err := gdb.EnsureOrganization("scim-token-time", "SCIM Token Time")
	if err != nil {
		t.Fatalf("org: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	tok := SCIMToken{OrganizationID: org.ID, Name: "idp", Prefix: "mhs_abcd", TokenHash: "hash-time", LastUsedAt: &now}
	if err := gdb.Create(&tok).Error; err != nil {
		t.Fatalf("create token: %v", err)
	}
	var stored SCIMToken
	if err := gdb.First(&stored, tok.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.LastUsedAt == nil || !stored.LastUsedAt.UTC().Equal(now) {
		t.Errorf("last_used_at = %v, want %v", stored.LastUsedAt, now)
	}
}

package handlers

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
)

// TestChangePasswordPersistsBootstrapSetting verifies that a password change
// updates both the User row and the admin_password_bcrypt AppSetting that
// startup reloads, so a restart cannot revert to the old password.
func TestChangePasswordPersistsBootstrapSetting(t *testing.T) {
	gdb := newTestDB(t)
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	oldHash, err := bcrypt.GenerateFromPassword([]byte("old password 123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash old password: %v", err)
	}
	user := &db.User{OrganizationID: org.ID, Username: "admin", PasswordHash: string(oldHash), Role: db.RoleAdmin}
	if err := gdb.SaveUser(user); err != nil {
		t.Fatalf("save user: %v", err)
	}

	store := auth.NewStore(time.Hour)
	token := store.CreateUser(user.ID, org.ID, user.Username, user.Role, "192.0.2.1")
	middleware := auth.NewMiddleware(store, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	h := &SettingsHandler{
		gdb:        gdb,
		sessions:   store,
		middleware: middleware,
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	body := `{"current":"old password 123","new":"new password 456","confirm":"new password 456"}`
	req := httptest.NewRequest(http.MethodPost, "/api/settings/password", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	middleware.Require(h.ChangePassword)(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body.String())
	}

	var got db.User
	if err := gdb.First(&got, user.ID).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if bcrypt.CompareHashAndPassword([]byte(got.PasswordHash), []byte("new password 456")) != nil {
		t.Fatal("User row does not contain the new password hash")
	}

	var setting db.AppSetting
	if err := gdb.Where("key = ?", "admin_password_bcrypt").First(&setting).Error; err != nil {
		t.Fatalf("admin_password_bcrypt setting not persisted: %v", err)
	}
	if setting.Value != got.PasswordHash {
		t.Errorf("setting = %q, User hash = %q; they must match", setting.Value, got.PasswordHash)
	}

	// A restart re-applies the setting through EnsureBootstrapAdmin; it must be
	// a no-op instead of rotating the password back.
	reloaded, err := gdb.EnsureBootstrapAdmin(org.ID, user.Username, setting.Value)
	if err != nil {
		t.Fatalf("bootstrap reload: %v", err)
	}
	if reloaded.PasswordHash != got.PasswordHash {
		t.Error("bootstrap reload reverted the changed password")
	}
}

// TestChangePasswordAllowsNonAdminRole verifies a viewer can rotate their own
// password without being able to touch the bootstrap administrator setting.
func TestChangePasswordAllowsNonAdminRole(t *testing.T) {
	gdb := newTestDB(t)
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	oldHash, err := bcrypt.GenerateFromPassword([]byte("old password 123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash old password: %v", err)
	}
	user := &db.User{OrganizationID: org.ID, Username: "viewer", PasswordHash: string(oldHash), Role: db.RoleViewer}
	if err := gdb.SaveUser(user); err != nil {
		t.Fatalf("save user: %v", err)
	}

	store := auth.NewStore(time.Hour)
	token := store.CreateUser(user.ID, org.ID, user.Username, user.Role, "192.0.2.1")
	middleware := auth.NewMiddleware(store, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	h := &SettingsHandler{
		gdb:        gdb,
		sessions:   store,
		middleware: middleware,
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	body := `{"current":"old password 123","new":"new password 456","confirm":"new password 456"}`
	req := httptest.NewRequest(http.MethodPost, "/api/settings/password", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	middleware.Require(h.ChangePassword)(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body.String())
	}

	var got db.User
	if err := gdb.First(&got, user.ID).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if bcrypt.CompareHashAndPassword([]byte(got.PasswordHash), []byte("new password 456")) != nil {
		t.Fatal("viewer password was not updated")
	}
	var setting db.AppSetting
	if err := gdb.Where("key = ?", "admin_password_bcrypt").First(&setting).Error; err == nil {
		t.Error("non-admin password change must not rotate the bootstrap administrator setting")
	}
}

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
	"github.com/izm1chael/mailhook/web/i18n"
)

// TestUpdateLocalePersistsOwnPreference covers the per-user language endpoint:
// it validates tags, updates only the signed-in user's row and mirrors the
// choice into the preference cookie.
func TestUpdateLocalePersistsOwnPreference(t *testing.T) {
	gdb := newTestDB(t)
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("password 123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	mkUser := func(name string) *db.User {
		user := &db.User{OrganizationID: org.ID, Username: name, PasswordHash: string(hash), Role: db.RoleAdmin}
		if err := gdb.SaveUser(user); err != nil {
			t.Fatalf("save user %s: %v", name, err)
		}
		return user
	}
	user := mkUser("alice")
	other := mkUser("bob")

	store := auth.NewStore(time.Hour)
	token := store.CreateUser(user.ID, org.ID, user.Username, user.Role, "192.0.2.1")
	middleware := auth.NewMiddleware(store, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	h := &SettingsHandler{
		gdb:        gdb,
		sessions:   store,
		middleware: middleware,
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/locale", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
		req.RemoteAddr = "192.0.2.1:1234"
		rec := httptest.NewRecorder()
		middleware.Require(h.UpdateLocale)(rec, req)
		return rec
	}

	rec := post(`{"locale":"de"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var got db.User
	if err := gdb.First(&got, user.ID).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if got.Locale != "de" {
		t.Errorf("locale = %q, want de", got.Locale)
	}
	var untouched db.User
	if err := gdb.First(&untouched, other.ID).Error; err != nil {
		t.Fatalf("reload other user: %v", err)
	}
	if untouched.Locale != "" {
		t.Errorf("another user's locale changed to %q", untouched.Locale)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != i18n.CookieName || cookies[0].Value != "de" {
		t.Fatalf("preference cookie = %+v", cookies)
	}
	if !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie attributes = %+v", cookies[0])
	}

	// Unsupported tags are rejected and leave the stored preference alone.
	rec = post(`{"locale":"zz"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unsupported locale status = %d, want 400", rec.Code)
	}
	if err := gdb.First(&got, user.ID).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if got.Locale != "de" {
		t.Errorf("locale after rejected update = %q, want de", got.Locale)
	}

	// An empty value clears the preference and expires the cookie.
	rec = post(`{"locale":""}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear status = %d", rec.Code)
	}
	if err := gdb.First(&got, user.ID).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if got.Locale != "" {
		t.Errorf("locale after clear = %q", got.Locale)
	}
	cleared := rec.Result().Cookies()
	if len(cleared) == 0 || cleared[0].MaxAge >= 0 {
		t.Errorf("clearing must expire the cookie: %+v", cleared)
	}
}

// TestLoginAppliesUserLocaleCookie verifies a stored preference is reflected
// into the browser cookie at login, so the first page after sign-in is already
// rendered in the user's language.
func TestLoginAppliesUserLocaleCookie(t *testing.T) {
	h, secret := newLoginTestHandler(t)
	if err := h.gdb.Model(&db.User{}).Where("username = ?", "mfa-user").Update("locale", "ar").Error; err != nil {
		t.Fatalf("set locale: %v", err)
	}
	code := testTOTPCode(secret, time.Now().UTC().Unix()/30)
	rec := postLogin(h, "mfa-user", testLoginPassword, code)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d: %s", rec.Code, rec.Body.String())
	}
	var found *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == i18n.CookieName {
			found = cookie
		}
	}
	if found == nil || found.Value != "ar" {
		t.Fatalf("login did not set the locale cookie: %+v", rec.Result().Cookies())
	}
}

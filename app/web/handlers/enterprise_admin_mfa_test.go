package handlers

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
)

const testAdminPassword = "correct horse battery"

type mfaTestEnv struct {
	handler    *EnterpriseAdminHandler
	gdb        *db.DB
	store      *auth.Store
	middleware *auth.Middleware
	admin      *db.User
	target     *db.User
	token      string
}

func newMFATestEnv(t *testing.T) *mfaTestEnv {
	t.Helper()
	gdb := newTestDB(t)

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if err := db.SetEncryptionKey(key); err != nil {
		t.Fatalf("set encryption key: %v", err)
	}
	t.Cleanup(func() { _ = db.SetEncryptionKey(nil) })
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}

	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(testAdminPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash admin password: %v", err)
	}
	admin := &db.User{OrganizationID: org.ID, Username: "admin", PasswordHash: string(hash), Role: db.RoleAdmin}
	if err := gdb.SaveUser(admin); err != nil {
		t.Fatalf("save admin: %v", err)
	}
	target := &db.User{OrganizationID: org.ID, Username: "operator", PasswordHash: "$2a$04$unused", Role: db.RoleViewer}
	if err := gdb.SaveUser(target); err != nil {
		t.Fatalf("save target: %v", err)
	}

	store := auth.NewStore(time.Hour)
	token := store.CreateUser(admin.ID, org.ID, admin.Username, admin.Role, "192.0.2.1")
	middleware := auth.NewMiddleware(store, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	handler := NewEnterpriseAdminHandler(gdb, middleware, store, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return &mfaTestEnv{handler: handler, gdb: gdb, store: store, middleware: middleware, admin: admin, target: target, token: token}
}

func (e *mfaTestEnv) request(t *testing.T, method string, handler http.HandlerFunc, path string, form url.Values, accept string) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: e.token})
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	e.middleware.Require(handler)(rec, req)
	return rec
}

func (e *mfaTestEnv) userPath(userID uint, suffix string) string {
	return fmt.Sprintf("/api/enterprise/users/%d/%s", userID, suffix)
}

func (e *mfaTestEnv) reload(t *testing.T, id uint) db.User {
	t.Helper()
	var user db.User
	if err := e.gdb.First(&user, id).Error; err != nil {
		t.Fatalf("reload user %d: %v", id, err)
	}
	return user
}

func TestSetupUserMFARedirectsBrowserAndUsersPageShowsPending(t *testing.T) {
	env := newMFATestEnv(t)

	rec := env.request(t, http.MethodPost, env.handler.SetupUserMFA, env.userPath(env.target.ID, "mfa/setup"), nil, "text/html")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("setup status = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/enterprise/users" {
		t.Errorf("redirect location = %q", loc)
	}

	pending := string(env.reload(t, env.target.ID).TOTPSecretPending)
	if pending == "" {
		t.Fatal("pending MFA secret was not stored")
	}

	page := env.request(t, http.MethodGet, env.handler.GetUsers, "/enterprise/users", nil, "text/html")
	if page.Code != http.StatusOK {
		t.Fatalf("users page status = %d: %s", page.Code, page.Body.String())
	}
	body := page.Body.String()
	if !strings.Contains(body, pending) {
		t.Error("users page does not show the pending MFA secret")
	}
	if !strings.Contains(body, "otpauth://totp/MailHook:operator") {
		t.Error("users page does not show the pending otpauth URI")
	}
	// Only the user with a pending secret gets the confirm form, and that user
	// no longer gets a second "issue secret" form.
	if got := strings.Count(body, "/mfa/enable"); got != 1 {
		t.Errorf("confirm MFA forms = %d, want 1", got)
	}
	if got := strings.Count(body, "/mfa/setup"); got != 1 {
		t.Errorf("setup MFA forms = %d, want 1 (only the user without a pending secret)", got)
	}
}

func TestGetUsersHidesConfirmMFAWithoutPendingSecret(t *testing.T) {
	env := newMFATestEnv(t)
	page := env.request(t, http.MethodGet, env.handler.GetUsers, "/enterprise/users", nil, "text/html")
	if page.Code != http.StatusOK {
		t.Fatalf("users page status = %d", page.Code)
	}
	if strings.Contains(page.Body.String(), "/mfa/enable") {
		t.Error("confirm MFA form rendered without a pending secret")
	}
}

func TestEnableUserMFAWithoutPendingReturnsClearConflict(t *testing.T) {
	env := newMFATestEnv(t)
	rec := env.request(t, http.MethodPost, env.handler.EnableUserMFA, env.userPath(env.target.ID, "mfa/enable"), url.Values{"code": {"123456"}}, "text/html")
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "issue an MFA secret first") {
		t.Errorf("409 body is not explicit: %q", rec.Body.String())
	}
}

func TestEnableUserMFAConfirmsPendingSecret(t *testing.T) {
	env := newMFATestEnv(t)
	if rec := env.request(t, http.MethodPost, env.handler.SetupUserMFA, env.userPath(env.target.ID, "mfa/setup"), nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("setup status = %d: %s", rec.Code, rec.Body.String())
	}
	pending := string(env.reload(t, env.target.ID).TOTPSecretPending)
	code := testTOTPCode(pending, auth.TOTPStep(time.Now().UTC()))

	rec := env.request(t, http.MethodPost, env.handler.EnableUserMFA, env.userPath(env.target.ID, "mfa/enable"), url.Values{"code": {code}}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("enable status = %d: %s", rec.Code, rec.Body.String())
	}
	got := env.reload(t, env.target.ID)
	if !got.MFAEnabled || string(got.TOTPSecret) != pending || got.TOTPSecretPending != "" {
		t.Errorf("MFA state = enabled:%v secret:%q pending:%q", got.MFAEnabled, string(got.TOTPSecret), string(got.TOTPSecretPending))
	}
}

func TestDisableUserMFARequiresReauthForOtherUser(t *testing.T) {
	env := newMFATestEnv(t)
	target := env.reload(t, env.target.ID)
	target.MFAEnabled = true
	target.TOTPSecret = db.EncryptedString("JBSWY3DPEHPK3PXP")
	if err := env.gdb.SaveUser(&target); err != nil {
		t.Fatalf("enable target MFA: %v", err)
	}

	rec := env.request(t, http.MethodPost, env.handler.DisableUserMFA, env.userPath(target.ID, "mfa/disable"), url.Values{"password": {"wrong password"}}, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong password status = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	if !env.reload(t, target.ID).MFAEnabled {
		t.Fatal("MFA disabled despite failed re-authentication")
	}

	rec = env.request(t, http.MethodPost, env.handler.DisableUserMFA, env.userPath(target.ID, "mfa/disable"), url.Values{"password": {testAdminPassword}}, "text/html")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("correct password status = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	got := env.reload(t, target.ID)
	if got.MFAEnabled || got.TOTPSecret != "" {
		t.Errorf("MFA state after disable = enabled:%v secret:%q", got.MFAEnabled, string(got.TOTPSecret))
	}
}

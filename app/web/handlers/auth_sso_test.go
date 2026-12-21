package handlers

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
	"github.com/izm1chael/mailhook/web"
)

const ssoTestPassword = "correct horse battery"

type ssoTestEnv struct {
	handler *AuthHandler
	gdb     *db.DB
	user    *db.User
	cfg     *config.Config
}

func newSSOTestEnv(t *testing.T) *ssoTestEnv {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "sso-handler-test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() {
		sqlDB, _ := gdb.DB.DB()
		_ = sqlDB.Close()
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(ssoTestPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user := &db.User{OrganizationID: 1, Username: "alice", PasswordHash: string(hash), Role: db.RoleAdmin}
	if err := gdb.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	cfg := &config.Config{
		OIDCEnabled:           true,
		OIDCIssuerURL:         "https://idp.example.com",
		WebAuthnEnabled:       true,
		WebAuthnRPID:          "example.com",
		WebAuthnRPOrigins:     []string{"https://example.com"},
		WebAuthnRPDisplayName: "MailHook",
	}
	store := auth.NewStore(time.Hour)
	middleware := auth.NewMiddleware(store, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	handler := NewAuthHandler(gdb, cfg, store, auth.NewLoginRateLimiter(), middleware,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	return &ssoTestEnv{handler: handler, gdb: gdb, user: user, cfg: cfg}
}

func (e *ssoTestEnv) enableOIDC(t *testing.T) {
	t.Helper()
	provider, err := auth.NewOIDCProvider(auth.OIDCConfig{
		IssuerURL:    e.cfg.OIDCIssuerURL,
		ClientID:     "client",
		ClientSecret: "secret",
		RedirectURL:  "https://app.example.com/auth/oidc/callback",
	})
	if err != nil {
		t.Fatalf("NewOIDCProvider: %v", err)
	}
	e.handler.SetOIDC(provider)
}

func (e *ssoTestEnv) enableWebAuthn(t *testing.T) {
	t.Helper()
	service, err := auth.NewWebAuthnService(auth.WebAuthnConfig{
		RPID:          e.cfg.WebAuthnRPID,
		RPOrigins:     e.cfg.WebAuthnRPOrigins,
		RPDisplayName: e.cfg.WebAuthnRPDisplayName,
	}, e.gdb)
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	e.handler.SetWebAuthn(service)
}

func (e *ssoTestEnv) sessionRequest(method, target, body string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.10:4321"
	return req.WithContext(auth.WithSession(req.Context(), &auth.Session{
		UserID: e.user.ID, OrganizationID: e.user.OrganizationID,
		Username: e.user.Username, Role: e.user.Role,
	}))
}

func TestGetLoginShowsSSOAndPasskeyButtons(t *testing.T) {
	env := newSSOTestEnv(t)
	env.enableOIDC(t)
	env.enableWebAuthn(t)

	rec := httptest.NewRecorder()
	env.handler.GetLogin(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "Sign in with SSO") {
		t.Error("login page is missing the SSO button")
	}
	if !strings.Contains(body, "passkey-login") {
		t.Error("login page is missing the passkey button")
	}
	if !strings.Contains(body, "nonce=") {
		t.Error("login page passkey script is not nonce-signed")
	}
}

func TestGetLoginHidesHalfConfiguredProviders(t *testing.T) {
	env := newSSOTestEnv(t)
	// Config says enabled but no provider/service was wired: no dead buttons.
	rec := httptest.NewRecorder()
	env.handler.GetLogin(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	body := rec.Body.String()
	if strings.Contains(body, "Sign in with SSO") || strings.Contains(body, "passkey-login") {
		t.Error("login page advertises providers that are not configured")
	}
}

func TestOIDCCallbackInvalidStateIsAudited(t *testing.T) {
	env := newSSOTestEnv(t)
	env.enableOIDC(t)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback?code=abc&state=forged", nil)
	env.handler.GetOIDCCallback(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SSO sign-in failed") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	var entries []db.EnterpriseAuditLog
	if err := env.gdb.Where("action = ?", "SSO_DENIED").Find(&entries).Error; err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("SSO_DENIED rows = %d, want 1", len(entries))
	}
}

func TestOIDCCallbackWithoutProviderIsNotFound(t *testing.T) {
	env := newSSOTestEnv(t)
	rec := httptest.NewRecorder()
	env.handler.GetOIDCLogin(rec, httptest.NewRequest(http.MethodGet, "/auth/oidc/login", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestWebAuthnLoginBeginDisabled(t *testing.T) {
	env := newSSOTestEnv(t)
	rec := httptest.NewRecorder()
	env.handler.PostWebAuthnLoginBegin(rec, httptest.NewRequest(http.MethodPost, "/auth/webauthn/login/begin", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestWebAuthnLoginBeginReturnsOptions(t *testing.T) {
	env := newSSOTestEnv(t)
	env.enableWebAuthn(t)
	rec := httptest.NewRecorder()
	env.handler.PostWebAuthnLoginBegin(rec, httptest.NewRequest(http.MethodPost, "/auth/webauthn/login/begin", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "ceremony_id") || !strings.Contains(body, "challenge") {
		t.Errorf("begin response = %s", body)
	}
}

func TestWebAuthnRegisterBeginRequiresPassword(t *testing.T) {
	env := newSSOTestEnv(t)
	env.enableWebAuthn(t)

	rec := httptest.NewRecorder()
	env.handler.PostWebAuthnRegisterBegin(rec, env.sessionRequest(http.MethodPost, "/api/settings/webauthn/register/begin", `{"password":"wrong"}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong password status = %d body %s, want 403", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	env.handler.PostWebAuthnRegisterBegin(rec, env.sessionRequest(http.MethodPost, "/api/settings/webauthn/register/begin", `{"password":"`+ssoTestPassword+`"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("correct password status = %d body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "ceremony_id") || !strings.Contains(rec.Body.String(), "publicKey") {
		t.Errorf("register begin response = %s", rec.Body.String())
	}
}

func TestWebAuthnRegisterBeginRequiresSession(t *testing.T) {
	env := newSSOTestEnv(t)
	env.enableWebAuthn(t)
	req := httptest.NewRequest(http.MethodPost, "/api/settings/webauthn/register/begin", strings.NewReader(`{"password":"x"}`))
	rec := httptest.NewRecorder()
	env.handler.PostWebAuthnRegisterBegin(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestWebAuthnCredentialListRenameDelete(t *testing.T) {
	env := newSSOTestEnv(t)
	env.enableWebAuthn(t)
	row := db.WebAuthnCredential{
		UserID: env.user.ID, OrganizationID: env.user.OrganizationID,
		CredentialID: []byte{1, 2, 3, 4}, PublicKey: []byte{5, 6}, Name: "Laptop",
		CreatedAt: time.Now().UTC(),
	}
	if err := env.gdb.Create(&row).Error; err != nil {
		t.Fatalf("create credential: %v", err)
	}

	rec := httptest.NewRecorder()
	env.handler.GetWebAuthnCredentials(rec, env.sessionRequest(http.MethodGet, "/api/settings/webauthn/credentials", ""))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Laptop") {
		t.Fatalf("list status %d body %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	env.handler.PostWebAuthnCredentialRename(rec, env.sessionRequest(http.MethodPost, "/api/settings/webauthn/credentials/1/rename", `{"name":"Desktop"}`))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("rename status = %d body %s", rec.Code, rec.Body.String())
	}
	var reloaded db.WebAuthnCredential
	if err := env.gdb.First(&reloaded, row.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Name != "Desktop" {
		t.Errorf("Name = %q, want Desktop", reloaded.Name)
	}

	// Another user's credential id must not be mutable.
	other := db.WebAuthnCredential{
		UserID: env.user.ID + 1, OrganizationID: env.user.OrganizationID,
		CredentialID: []byte{9, 9, 9}, PublicKey: []byte{1}, Name: "Other", CreatedAt: time.Now().UTC(),
	}
	if err := env.gdb.Create(&other).Error; err != nil {
		t.Fatalf("create other credential: %v", err)
	}
	rec = httptest.NewRecorder()
	env.handler.DeleteWebAuthnCredential(rec, env.sessionRequest(http.MethodDelete, "/api/settings/webauthn/credentials/2", ""))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete another user's credential status = %d, want 404", rec.Code)
	}

	rec = httptest.NewRecorder()
	env.handler.DeleteWebAuthnCredential(rec, env.sessionRequest(http.MethodDelete, "/api/settings/webauthn/credentials/1", ""))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d body %s", rec.Code, rec.Body.String())
	}
}

func TestGetSecuritySettingsReportsFeatureState(t *testing.T) {
	env := newSSOTestEnv(t)
	env.enableOIDC(t)
	env.enableWebAuthn(t)
	rec := httptest.NewRecorder()
	env.handler.GetSecuritySettings(rec, env.sessionRequest(http.MethodGet, "/api/settings/security", ""))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `"oidc_enabled":true`) || !strings.Contains(body, `"webauthn_enabled":true`) {
		t.Fatalf("status %d body %s", rec.Code, body)
	}
	if strings.Contains(body, "client_secret") {
		t.Error("security settings leaked the OIDC client secret")
	}
}

func TestWebAuthnLoginFinishRejectsMalformedBody(t *testing.T) {
	env := newSSOTestEnv(t)
	env.enableWebAuthn(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/webauthn/login/finish", strings.NewReader(`{"ceremony_id":""}`))
	env.handler.PostWebAuthnLoginFinish(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

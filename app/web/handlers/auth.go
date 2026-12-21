package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/util"
	"github.com/izm1chael/mailhook/web"
	"github.com/izm1chael/mailhook/web/i18n"
)

// #nosec G101 -- fixed dummy bcrypt hash used only to equalise login timing; not a real credential
const dummyPasswordHash = "$2a$12$xqLQZ/2i8H59mTKZt.uRY.rVwhDZHEJG5C0ap3BnoRNkIfX3WQeVm" // nosemgrep: generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash

// AuthHandler handles role-aware login and logout.
type AuthHandler struct {
	gdb         *db.DB
	cfg         *config.Config
	sessions    *auth.Store
	rateLimiter *auth.LoginRateLimiter
	middleware  *auth.Middleware
	log         *slog.Logger
	// oidc and webauthn are optional. They stay nil (and their routes answer
	// 404) unless main enables them, so existing constructors keep working.
	oidc     *auth.OIDCProvider
	webauthn *auth.WebAuthnService
}

// SetOIDC enables single sign-on handlers.
func (h *AuthHandler) SetOIDC(provider *auth.OIDCProvider) { h.oidc = provider }

// SetWebAuthn enables passkey handlers.
func (h *AuthHandler) SetWebAuthn(service *auth.WebAuthnService) { h.webauthn = service }

func NewAuthHandler(gdb *db.DB, cfg *config.Config, sessions *auth.Store, rl *auth.LoginRateLimiter, middleware *auth.Middleware, log *slog.Logger) *AuthHandler {
	return &AuthHandler{gdb: gdb, cfg: cfg, sessions: sessions, rateLimiter: rl, middleware: middleware, log: log}
}

func (h *AuthHandler) GetLogin(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.sessions.Get(sessionToken(r)); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	web.Render(w, r, "login.html", h.loginData(r.URL.Query().Get("error")))
}

// loginData is the template payload shared by the login page and every
// authentication error path. Feature flags only light up when the backing
// service exists, so a half-configured deployment never shows a dead button.
func (h *AuthHandler) loginData(errMsg string) map[string]interface{} {
	return map[string]interface{}{
		"Error":           errMsg,
		"OIDCEnabled":     h.cfg != nil && h.cfg.OIDCEnabled && h.oidc != nil,
		"WebAuthnEnabled": h.cfg != nil && h.cfg.WebAuthnEnabled && h.webauthn != nil,
	}
}

func (h *AuthHandler) PostLogin(w http.ResponseWriter, r *http.Request) {
	ip := h.middleware.ClientIP(r)
	allowed, retryAfter := h.rateLimiter.Allow(ip)
	if !allowed {
		h.log.Warn("login rate limit exceeded", "ip", util.LogSafe(ip), "retry_after", retryAfter)
		web.Render(w, r, "login.html", map[string]interface{}{"Error": "Too many failed attempts. Please try again later."})
		return
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	mfaCode := strings.TrimSpace(r.FormValue("totp"))

	// Login is not yet organization-scoped; orgID 0 keeps the legacy global
	// lookup, which now refuses ambiguous usernames instead of guessing a tenant.
	user, err := h.gdb.FindEnabledUser(0, username)
	if errors.Is(err, db.ErrAmbiguousUsername) {
		h.rateLimiter.Record(ip)
		h.log.Warn("login rejected: ambiguous username", "ip", util.LogSafe(ip), "username", util.LogSafe(username))
		web.Render(w, r, "login.html", map[string]interface{}{
			"Error": "This username exists in more than one organization. Ask your administrator to make it unique.",
		})
		return
	}
	targetHash := dummyPasswordHash
	if err == nil {
		targetHash = user.PasswordHash
	}
	passwordOK := auth.VerifyPassword(password, targetHash)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		h.log.Error("login user lookup failed", "err", err)
	}
	mfaOK := false
	if user != nil && passwordOK {
		if !user.MFAEnabled {
			mfaOK = true
		} else if step, ok := auth.VerifyTOTPStep(string(user.TOTPSecret), mfaCode, time.Now().UTC()); ok {
			// Consume the matched step atomically so a code cannot be replayed,
			// even by two concurrent logins racing with the same code.
			consumed, err := auth.ConsumeTOTPStep(h.gdb, user.ID, step)
			if err != nil {
				h.log.Error("TOTP replay tracking failed", "err", err, "user_id", user.ID)
			}
			mfaOK = consumed
		}
	}
	if !passwordOK || user == nil || !mfaOK {
		h.rateLimiter.Record(ip)
		h.log.Warn("failed login attempt", "ip", util.LogSafe(ip), "username", util.LogSafe(username), "mfa_required", user != nil && user.MFAEnabled)
		_ = h.gdb.AuditEnterprise(&db.EnterpriseAuditLog{
			OrganizationID: func() uint {
				if user != nil {
					return user.OrganizationID
				}
				return 0
			}(),
			Actor: username, Action: "AUTH_LOGIN_FAILED", ResourceType: "user", IPAddress: ip,
			UserAgent: r.UserAgent(), Details: db.AuditDetails(map[string]any{"mfa_required": user != nil && user.MFAEnabled}),
		})
		web.Render(w, r, "login.html", map[string]interface{}{"Error": "Invalid credentials or authentication code"})
		return
	}

	now := time.Now().UTC()
	h.rateLimiter.Reset(ip)
	_ = h.gdb.Model(&db.User{}).Where("id = ?", user.ID).Update("last_login_at", now).Error
	token := h.sessions.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, ip)
	h.middleware.SetSessionCookie(w, token, int(h.sessions.TTL().Seconds()))
	h.middleware.SetCSRFCookie(w)
	i18n.SetCookie(w, r, user.Locale)
	_ = h.gdb.AuditEnterprise(&db.EnterpriseAuditLog{
		OrganizationID: user.OrganizationID, UserID: user.ID, Actor: "user:" + user.Username,
		Action: "AUTH_LOGIN", ResourceType: "user", ResourceID: user.Username, IPAddress: ip, UserAgent: r.UserAgent(),
	})
	h.log.Info("login successful", "ip", util.LogSafe(ip), "username", util.LogSafe(username), "role", user.Role)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *AuthHandler) PostLogout(w http.ResponseWriter, r *http.Request) {
	if token := sessionToken(r); token != "" {
		if sess, ok := h.sessions.Get(token); ok {
			_ = h.gdb.AuditEnterprise(&db.EnterpriseAuditLog{
				OrganizationID: sess.OrganizationID, UserID: sess.UserID, Actor: "user:" + sess.Username,
				Action: "AUTH_LOGOUT", ResourceType: "session", IPAddress: h.middleware.ClientIP(r), UserAgent: r.UserAgent(),
			})
		}
		h.sessions.Delete(token)
	}
	h.middleware.SetSessionCookie(w, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func sessionToken(r *http.Request) string {
	c, err := r.Cookie("mailhook_session")
	if err != nil {
		return ""
	}
	return c.Value
}

// clientIP is nil-safe so handlers stay usable in unit tests without a
// middleware.
func (h *AuthHandler) clientIP(r *http.Request) string {
	if h.middleware == nil {
		return ""
	}
	return h.middleware.ClientIP(r)
}

// allowAttempt reserves one rate-limiter slot for key. A nil limiter (tests)
// allows everything.
func (h *AuthHandler) allowAttempt(key string) bool {
	if h.rateLimiter == nil {
		return true
	}
	allowed, _ := h.rateLimiter.Allow(key)
	return allowed
}

func (h *AuthHandler) resetAttempt(key string) {
	if h.rateLimiter != nil {
		h.rateLimiter.Reset(key)
	}
}

// defaultOrgID returns the first organization. SSO is a deployment-wide
// setting, so auto-provisioned users land in the default (first) organization.
func (h *AuthHandler) defaultOrgID() uint {
	var org db.Organization
	if h.gdb.Order("id").First(&org).Error == nil {
		return org.ID
	}
	return 0
}

// auditAuth writes one enterprise-audit row for an authentication event.
// Details must never contain tokens, codes or secrets.
func (h *AuthHandler) auditAuth(r *http.Request, action, actor string, orgID, userID uint, details map[string]any) {
	if h.gdb == nil {
		return
	}
	entry := &db.EnterpriseAuditLog{
		OrganizationID: orgID, UserID: userID, Actor: actor, Action: action,
		ResourceType: "auth", IPAddress: h.clientIP(r), UserAgent: r.UserAgent(),
	}
	if details != nil {
		entry.Details = db.AuditDetails(details)
	}
	_ = h.gdb.AuditEnterprise(entry)
}

// startSession creates the session, sets both cookies and records last_login.
func (h *AuthHandler) startSession(w http.ResponseWriter, r *http.Request, user *db.User) {
	now := time.Now().UTC()
	_ = h.gdb.Model(&db.User{}).Where("id = ?", user.ID).Update("last_login_at", now).Error
	token := h.sessions.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, h.clientIP(r))
	h.middleware.SetSessionCookie(w, token, int(h.sessions.TTL().Seconds()))
	h.middleware.SetCSRFCookie(w)
	i18n.SetCookie(w, r, user.Locale)
}

// GetOIDCLogin starts the authorization-code flow (GET /auth/oidc/login).
func (h *AuthHandler) GetOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if h.oidc == nil {
		http.Error(w, "SSO is not configured", http.StatusNotFound)
		return
	}
	ip := h.clientIP(r)
	if !h.allowAttempt("oidc:" + ip) {
		web.Render(w, r, "login.html", h.loginData("Too many sign-in attempts. Please try again later."))
		return
	}
	target, err := h.oidc.Begin(r.Context())
	if err != nil {
		h.log.Error("OIDC begin failed", "err", util.LogSafe(err.Error()), "ip", util.LogSafe(ip))
		web.Render(w, r, "login.html", h.loginData("SSO sign-in is temporarily unavailable."))
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// GetOIDCCallback completes the flow (GET /auth/oidc/callback). It is public:
// the state value, not a session, binds the callback to the initiating browser.
func (h *AuthHandler) GetOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if h.oidc == nil {
		http.Error(w, "SSO is not configured", http.StatusNotFound)
		return
	}
	ip := h.clientIP(r)
	if !h.allowAttempt("oidc-cb:" + ip) {
		web.Render(w, r, "login.html", h.loginData("Too many sign-in attempts. Please try again later."))
		return
	}
	if idpErr := r.URL.Query().Get("error"); idpErr != "" {
		h.auditAuth(r, "SSO_DENIED", "anonymous", 0, 0, map[string]any{"reason": "idp_error"})
		web.Render(w, r, "login.html", h.loginData("SSO sign-in was cancelled or denied."))
		return
	}
	identity, err := h.oidc.Exchange(r.Context(), r.URL.Query().Get("code"), r.URL.Query().Get("state"))
	if err != nil {
		h.log.Warn("OIDC token exchange failed", "err", util.LogSafe(err.Error()), "ip", util.LogSafe(ip))
		h.auditAuth(r, "SSO_DENIED", "anonymous", 0, 0, map[string]any{"reason": "token_exchange_failed"})
		web.Render(w, r, "login.html", h.loginData("SSO sign-in failed. Please try again."))
		return
	}
	if err := h.oidc.CheckAccess(identity); err != nil {
		h.log.Warn("OIDC identity denied by policy", "err", util.LogSafe(err.Error()), "ip", util.LogSafe(ip))
		h.auditAuth(r, "SSO_DENIED", "anonymous", 0, 0, map[string]any{"reason": err.Error()})
		web.Render(w, r, "login.html", h.loginData("Your account is not permitted to sign in with SSO."))
		return
	}
	result, err := h.oidc.ResolveUser(h.gdb, h.defaultOrgID(), identity)
	if err != nil {
		h.log.Warn("OIDC user resolution failed", "err", util.LogSafe(err.Error()), "ip", util.LogSafe(ip))
		h.auditAuth(r, "SSO_DENIED", "anonymous", 0, 0, map[string]any{"reason": err.Error()})
		web.Render(w, r, "login.html", h.loginData("SSO sign-in failed. Please contact your administrator."))
		return
	}
	if result.Created {
		h.auditAuth(r, "SSO_USER_CREATED", "user:"+result.User.Username, result.User.OrganizationID, result.User.ID,
			map[string]any{"role": result.User.Role})
	}
	h.resetAttempt("oidc:" + ip)
	h.resetAttempt("oidc-cb:" + ip)
	h.startSession(w, r, &result.User)
	h.auditAuth(r, "SSO_LOGIN", "user:"+result.User.Username, result.User.OrganizationID, result.User.ID,
		map[string]any{"role": result.User.Role})
	h.log.Info("SSO login successful", "ip", util.LogSafe(ip), "username", util.LogSafe(result.User.Username), "role", result.User.Role)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// PostWebAuthnLoginBegin returns discoverable-credential assertion options
// (POST /auth/webauthn/login/begin, public).
func (h *AuthHandler) PostWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "passkey login is disabled"})
		return
	}
	ip := h.clientIP(r)
	if !h.allowAttempt("webauthn:" + ip) {
		respondJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts"})
		return
	}
	assertion, ceremonyID, err := h.webauthn.BeginLogin()
	if err != nil {
		h.log.Error("WebAuthn login begin failed", "err", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "passkey login is unavailable"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ceremony_id": ceremonyID, "publicKey": assertion.Response})
}

// PostWebAuthnLoginFinish validates the assertion and creates a session
// (POST /auth/webauthn/login/finish, public).
func (h *AuthHandler) PostWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "passkey login is disabled"})
		return
	}
	body, ok := readLimitedBody(w, r)
	if !ok {
		return
	}
	var meta struct {
		CeremonyID string `json:"ceremony_id"`
	}
	if err := json.Unmarshal(body, &meta); err != nil || meta.CeremonyID == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid passkey response"})
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid passkey response"})
		return
	}
	user, credential, err := h.webauthn.FinishLogin(meta.CeremonyID, parsed)
	if err != nil {
		h.log.Warn("passkey login failed", "err", util.LogSafe(err.Error()), "ip", util.LogSafe(h.clientIP(r)))
		h.auditAuth(r, "WEBAUTHN_LOGIN_FAILED", "anonymous", 0, 0, map[string]any{"reason": authFailureReason(err)})
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "passkey login failed"})
		return
	}
	h.resetAttempt("webauthn:" + h.clientIP(r))
	h.startSession(w, r, user)
	h.auditAuth(r, "WEBAUTHN_LOGIN", "user:"+user.Username, user.OrganizationID, user.ID,
		map[string]any{"credential": credential.Name})
	h.log.Info("passkey login successful", "ip", util.LogSafe(h.clientIP(r)), "username", util.LogSafe(user.Username))
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": "/"})
}

// authFailureReason classifies an auth error for the audit trail without
// recording attacker-controlled error text.
func authFailureReason(err error) string {
	switch {
	case errors.Is(err, auth.ErrWebAuthnSignCount):
		return "sign_count_regression"
	case errors.Is(err, auth.ErrWebAuthnUnknownCredential):
		return "unknown_credential"
	case errors.Is(err, auth.ErrWebAuthnCeremony):
		return "invalid_ceremony"
	case errors.Is(err, auth.ErrWebAuthnUserDisabled):
		return "user_disabled"
	default:
		return "verification_failed"
	}
}

// PostWebAuthnRegisterBegin re-authenticates the current user with their
// password before issuing registration options
// (POST /api/settings/webauthn/register/begin).
func (h *AuthHandler) PostWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "passkeys are disabled"})
		return
	}
	sess := auth.SessionFromContext(r)
	if sess == nil || sess.UserID == 0 {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "named user session required"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	ip := h.clientIP(r)
	if !h.allowAttempt("webauthn-reg:" + ip) {
		respondJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts"})
		return
	}
	var user db.User
	if err := h.gdb.First(&user, sess.UserID).Error; err != nil {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "user not found"})
		return
	}
	if !auth.VerifyPassword(req.Password, user.PasswordHash) {
		respondJSON(w, http.StatusForbidden, map[string]string{"error": "password is incorrect"})
		return
	}
	creation, ceremonyID, err := h.webauthn.BeginRegistration(&user)
	if err != nil {
		h.log.Error("WebAuthn registration begin failed", "err", err, "user_id", user.ID)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "passkey registration is unavailable"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ceremony_id": ceremonyID, "publicKey": creation.Response})
}

// PostWebAuthnRegisterFinish stores a newly attested credential
// (POST /api/settings/webauthn/register/finish).
func (h *AuthHandler) PostWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "passkeys are disabled"})
		return
	}
	sess := auth.SessionFromContext(r)
	if sess == nil || sess.UserID == 0 {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "named user session required"})
		return
	}
	body, ok := readLimitedBody(w, r)
	if !ok {
		return
	}
	var meta struct {
		CeremonyID string `json:"ceremony_id"`
		Name       string `json:"name"`
	}
	if err := json.Unmarshal(body, &meta); err != nil || meta.CeremonyID == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid passkey response"})
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid passkey response"})
		return
	}
	var user db.User
	if err := h.gdb.First(&user, sess.UserID).Error; err != nil {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "user not found"})
		return
	}
	row, err := h.webauthn.FinishRegistration(&user, meta.CeremonyID, parsed, meta.Name)
	if err != nil {
		h.log.Warn("WebAuthn registration failed", "err", err, "user_id", user.ID)
		h.auditAuth(r, "WEBAUTHN_REGISTER_FAILED", "user:"+user.Username, user.OrganizationID, user.ID, nil)
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey registration failed"})
		return
	}
	h.resetAttempt("webauthn-reg:" + h.clientIP(r))
	h.auditAuth(r, "WEBAUTHN_CREDENTIAL_REGISTERED", "user:"+user.Username, user.OrganizationID, user.ID,
		map[string]any{"name": row.Name})
	respondJSON(w, http.StatusCreated, webAuthnCredentialView(*row))
}

// GetWebAuthnCredentials lists the current user's passkeys
// (GET /api/settings/webauthn/credentials).
func (h *AuthHandler) GetWebAuthnCredentials(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "passkeys are disabled"})
		return
	}
	sess := auth.SessionFromContext(r)
	if sess == nil || sess.UserID == 0 {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "named user session required"})
		return
	}
	rows, err := h.webauthn.ListCredentials(sess.UserID)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "database error"})
		return
	}
	views := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		views = append(views, webAuthnCredentialView(row))
	}
	respondJSON(w, http.StatusOK, map[string]any{"credentials": views})
}

// PostWebAuthnCredentialRename renames a passkey
// (POST /api/settings/webauthn/credentials/{id}/rename).
func (h *AuthHandler) PostWebAuthnCredentialRename(w http.ResponseWriter, r *http.Request) {
	h.mutateWebAuthnCredential(w, r, func(userID, id uint) error {
		var req struct {
			Name string `json:"name"`
		}
		if !decodeJSON(w, r, &req) {
			return errResponseHandled
		}
		return h.webauthn.RenameCredential(userID, id, req.Name)
	}, "WEBAUTHN_CREDENTIAL_RENAMED")
}

// DeleteWebAuthnCredential removes a passkey
// (DELETE /api/settings/webauthn/credentials/{id}).
func (h *AuthHandler) DeleteWebAuthnCredential(w http.ResponseWriter, r *http.Request) {
	h.mutateWebAuthnCredential(w, r, func(userID, id uint) error {
		return h.webauthn.DeleteCredential(userID, id)
	}, "WEBAUTHN_CREDENTIAL_DELETED")
}

// errResponseHandled signals that a nested helper already wrote the response.
var errResponseHandled = errors.New("response already handled")

func (h *AuthHandler) mutateWebAuthnCredential(w http.ResponseWriter, r *http.Request, mutate func(userID, id uint) error, auditAction string) {
	if h.webauthn == nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "passkeys are disabled"})
		return
	}
	sess := auth.SessionFromContext(r)
	if sess == nil || sess.UserID == 0 {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "named user session required"})
		return
	}
	id, _, ok := webAuthnCredentialPath(r)
	if !ok {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid credential id"})
		return
	}
	if err := mutate(sess.UserID, id); err != nil {
		if errors.Is(err, errResponseHandled) {
			return
		}
		if errors.Is(err, auth.ErrWebAuthnUnknownCredential) {
			respondJSON(w, http.StatusNotFound, map[string]string{"error": "credential not found"})
			return
		}
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	h.auditAuth(r, auditAction, "user:"+sess.Username, sess.OrganizationID, sess.UserID, map[string]any{"credential_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func webAuthnCredentialPath(r *http.Request) (id uint, action string, ok bool) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/settings/webauthn/credentials/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		return 0, "", false
	}
	n, err := strconv.Atoi(parts[0])
	if err != nil || n <= 0 {
		return 0, "", false
	}
	if len(parts) > 1 {
		action = parts[1]
	}
	return uint(n), action, true
}

func webAuthnCredentialView(row db.WebAuthnCredential) map[string]any {
	return map[string]any{
		"id": row.ID, "name": row.Name, "transports": row.Transports,
		"created_at": row.CreatedAt, "last_used_at": row.LastUsedAt,
	}
}

// GetSecuritySettings reports SSO/passkey availability and the current user's
// credentials for the settings page (GET /api/settings/security).
func (h *AuthHandler) GetSecuritySettings(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"oidc_enabled":     h.cfg != nil && h.cfg.OIDCEnabled && h.oidc != nil,
		"webauthn_enabled": h.cfg != nil && h.cfg.WebAuthnEnabled && h.webauthn != nil,
		"credentials":      []map[string]any{},
	}
	if h.cfg != nil && h.cfg.OIDCEnabled && h.cfg.OIDCIssuerURL != "" {
		out["oidc_issuer"] = h.cfg.OIDCIssuerURL
	}
	if h.webauthn != nil {
		if sess := auth.SessionFromContext(r); sess != nil && sess.UserID != 0 {
			if rows, err := h.webauthn.ListCredentials(sess.UserID); err == nil {
				views := make([]map[string]any, 0, len(rows))
				for _, row := range rows {
					views = append(views, webAuthnCredentialView(row))
				}
				out["credentials"] = views
			}
		}
	}
	respondJSON(w, http.StatusOK, out)
}

// readLimitedBody reads at most 1 MiB and writes a 400 response on failure.
func readLimitedBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "could not read request body"})
		return nil, false
	}
	return body, true
}

package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
)

const dummyPasswordHash = "$2a$12$xqLQZ/2i8H59mTKZt.uRY.rVwhDZHEJG5C0ap3BnoRNkIfX3WQeVm" // nosemgrep: generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash

// AuthHandler handles role-aware login and logout.
type AuthHandler struct {
	gdb         *db.DB
	cfg         *config.Config
	sessions    *auth.Store
	rateLimiter *auth.LoginRateLimiter
	middleware  *auth.Middleware
	log         *slog.Logger
}

func NewAuthHandler(gdb *db.DB, cfg *config.Config, sessions *auth.Store, rl *auth.LoginRateLimiter, middleware *auth.Middleware, log *slog.Logger) *AuthHandler {
	return &AuthHandler{gdb: gdb, cfg: cfg, sessions: sessions, rateLimiter: rl, middleware: middleware, log: log}
}

func (h *AuthHandler) GetLogin(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.sessions.Get(sessionToken(r)); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	web.Render(w, r, "login.html", map[string]interface{}{
		"Error": r.URL.Query().Get("error"),
	})
}

func (h *AuthHandler) PostLogin(w http.ResponseWriter, r *http.Request) {
	ip := h.middleware.ClientIP(r)
	allowed, retryAfter := h.rateLimiter.Allow(ip)
	if !allowed {
		h.log.Warn("login rate limit exceeded", "ip", ip, "retry_after", retryAfter)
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
		h.log.Warn("login rejected: ambiguous username", "ip", ip, "username", username)
		web.Render(w, r, "login.html", map[string]interface{}{
			"Error": "This username exists in more than one organization. Ask your administrator to make it unique.",
		})
		return
	}
	targetHash := dummyPasswordHash
	if err == nil {
		targetHash = user.PasswordHash
	}
	passwordOK := bcrypt.CompareHashAndPassword([]byte(targetHash), []byte(password)) == nil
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
		h.log.Warn("failed login attempt", "ip", ip, "username", username, "mfa_required", user != nil && user.MFAEnabled)
		_ = h.gdb.AuditEnterprise(&db.EnterpriseAuditLog{
			OrganizationID: func() uint {
				if user != nil {
					return user.OrganizationID
				}
				return 0
			}(),
			Actor: username, Action: "AUTH_LOGIN_FAILED", ResourceType: "user", IPAddress: ip,
			UserAgent: r.UserAgent(), Details: db.JSONDetails(map[string]any{"mfa_required": user != nil && user.MFAEnabled}),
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
	_ = h.gdb.AuditEnterprise(&db.EnterpriseAuditLog{
		OrganizationID: user.OrganizationID, UserID: user.ID, Actor: "user:" + user.Username,
		Action: "AUTH_LOGIN", ResourceType: "user", ResourceID: user.Username, IPAddress: ip, UserAgent: r.UserAgent(),
	})
	h.log.Info("login successful", "ip", ip, "username", username, "role", user.Role)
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

package handlers

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
	"github.com/izm1chael/mailhook/web"
)

const testLoginPassword = "correct horse battery"

// newLoginTestHandler builds an AuthHandler backed by a real SQLite database
// containing one MFA-enabled administrator.
func newLoginTestHandler(t *testing.T) (*AuthHandler, string) {
	t.Helper()
	f, err := os.CreateTemp("", "mailhook-login-test-*.db")
	if err != nil {
		t.Fatalf("create temp db: %v", err)
	}
	_ = f.Close()
	path := f.Name()
	t.Cleanup(func() { _ = os.Remove(path) })

	gdb, err := testdb.OpenPath(t, path)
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

	// TOTP seeds are stored encrypted; tests need a key just like production.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	db.SetEncryptionKey(key)
	t.Cleanup(func() { db.SetEncryptionKey(nil) })

	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate TOTP secret: %v", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(testLoginPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user := db.User{
		OrganizationID: 1,
		Username:       "mfa-user",
		PasswordHash:   string(hash),
		Role:           db.RoleAdmin,
		MFAEnabled:     true,
		TOTPSecret:     db.EncryptedString(secret),
	}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	store := auth.NewStore(time.Hour)
	middleware := auth.NewMiddleware(store, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	h := NewAuthHandler(gdb, nil, store, auth.NewLoginRateLimiter(), middleware,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	return h, secret
}

// testTOTPCode mirrors auth's unexported HOTP truncation so handler tests can
// produce a valid code without exporting production helpers.
func testTOTPCode(secret string, counter int64) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) < 10 {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", code%1_000_000)
}

func postLogin(h *AuthHandler, username, password, code string) *httptest.ResponseRecorder {
	form := url.Values{"username": {username}, "password": {password}, "totp": {code}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.0.2.10:4321"
	rec := httptest.NewRecorder()
	h.PostLogin(rec, req)
	return rec
}

func TestPostLoginRejectsTOTPReplay(t *testing.T) {
	h, secret := newLoginTestHandler(t)
	code := testTOTPCode(secret, time.Now().UTC().Unix()/30)

	if rec := postLogin(h, "mfa-user", testLoginPassword, code); rec.Code != http.StatusSeeOther {
		t.Fatalf("first login: status %d body %s, want 303", rec.Code, rec.Body.String())
	}
	if n := len(h.sessions.Snapshot()); n != 1 {
		t.Fatalf("sessions after first login = %d, want 1", n)
	}

	// The same code must not authenticate a second time.
	if rec := postLogin(h, "mfa-user", testLoginPassword, code); rec.Code != http.StatusOK {
		t.Fatalf("replayed login: status %d, want 200 (rejected form)", rec.Code)
	}
	if n := len(h.sessions.Snapshot()); n != 1 {
		t.Fatalf("replay created a session: count = %d, want 1", n)
	}
}

func TestPostLoginRejectsAmbiguousUsername(t *testing.T) {
	h, _ := newLoginTestHandler(t)
	// The helper already has "mfa-user" in org 1; a second enabled user with the
	// same name in another org must make login refuse to guess a tenant.
	second := db.User{OrganizationID: 2, Username: "mfa-user", PasswordHash: "$2a$04$unused", Role: db.RoleViewer}
	if err := h.gdb.Create(&second).Error; err != nil {
		t.Fatalf("create second user: %v", err)
	}
	rec := postLogin(h, "mfa-user", testLoginPassword, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("ambiguous login status = %d, want 200 (rejected form)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "more than one organization") {
		t.Errorf("ambiguous login error = %q, want a clear multi-organization message", rec.Body.String())
	}
	if n := len(h.sessions.Snapshot()); n != 0 {
		t.Fatalf("ambiguous login created %d sessions, want 0", n)
	}
}

func TestPostLoginDoesNotConsumeTOTPOnBadPassword(t *testing.T) {
	h, secret := newLoginTestHandler(t)
	code := testTOTPCode(secret, time.Now().UTC().Unix()/30)

	// A valid code with the wrong password must fail without burning the step.
	if rec := postLogin(h, "mfa-user", "wrong password", code); rec.Code != http.StatusOK {
		t.Fatalf("bad password: status %d, want 200", rec.Code)
	}
	if rec := postLogin(h, "mfa-user", testLoginPassword, code); rec.Code != http.StatusSeeOther {
		t.Fatalf("valid login after bad-password attempt: status %d body %s, want 303", rec.Code, rec.Body.String())
	}
}

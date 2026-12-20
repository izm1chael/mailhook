package auth

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
)

var testCSRFSecret = []byte("0123456789abcdef0123456789abcdef")

func seedAPIToken(t *testing.T, gdb *db.DB, user *db.User, role string) (string, *db.APIToken) {
	t.Helper()
	raw, prefix, hash := GenerateAPIToken()
	tok := &db.APIToken{
		OrganizationID: user.OrganizationID,
		UserID:         user.ID,
		Name:           "test-token",
		Prefix:         prefix,
		TokenHash:      hash,
		Role:           role,
	}
	if err := gdb.Create(tok).Error; err != nil {
		t.Fatalf("create token: %v", err)
	}
	return raw, tok
}

func newTokenMiddleware(t *testing.T, gdb *db.DB) *Middleware {
	t.Helper()
	m := NewMiddleware(NewStore(time.Hour), nil, testCSRFSecret, false)
	m.SetAPITokenAuth(NewAPITokenAuth(gdb))
	return m
}

func TestGenerateAPITokenFormat(t *testing.T) {
	raw, prefix, hash := GenerateAPIToken()
	if !strings.HasPrefix(raw, APITokenPrefix) {
		t.Fatalf("token %q does not start with %q", raw, APITokenPrefix)
	}
	wantLen := len(APITokenPrefix) + base64.RawURLEncoding.EncodedLen(32)
	if len(raw) != wantLen {
		t.Errorf("token length = %d, want %d", len(raw), wantLen)
	}
	if prefix != raw[:8] {
		t.Errorf("prefix = %q, want first 8 chars %q", prefix, raw[:8])
	}
	if hash != HashAPIToken(raw) {
		t.Errorf("hash = %q, want SHA-256(raw)", hash)
	}
	if len(hash) != 64 {
		t.Errorf("hash length = %d, want 64 hex chars", len(hash))
	}
	raw2, _, hash2 := GenerateAPIToken()
	if raw2 == raw || hash2 == hash {
		t.Fatal("two generated tokens must differ")
	}
}

func TestRoleAtMost(t *testing.T) {
	cases := []struct {
		role, ceiling string
		want          bool
	}{
		{db.RoleAdmin, db.RoleAdmin, true},
		{db.RoleAnalyst, db.RoleAdmin, true},
		{db.RoleViewer, db.RoleAnalyst, true},
		{db.RoleAdmin, db.RoleAnalyst, false},
		{db.RoleAnalyst, db.RoleViewer, false},
		{"superadmin", db.RoleAdmin, false},
		{db.RoleViewer, "bogus", false},
	}
	for _, tc := range cases {
		if got := RoleAtMost(tc.role, tc.ceiling); got != tc.want {
			t.Errorf("RoleAtMost(%q, %q) = %v, want %v", tc.role, tc.ceiling, got, tc.want)
		}
	}
	if got := AssignableRoles(db.RoleAnalyst); len(got) != 3 || got[0] != db.RoleAnalyst {
		t.Errorf("AssignableRoles(analyst) = %v, want analyst,auditor,viewer", got)
	}
}

func TestRequireAcceptsAPIToken(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	user := createTestUser(t, gdb, "admin", db.RoleAdmin)
	raw, _ := seedAPIToken(t, gdb, user, db.RoleAdmin)
	m := newTokenMiddleware(t, gdb)

	cases := []struct {
		name string
		set  func(*http.Request)
	}{
		{"bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+raw) }},
		{"x-api-key", func(r *http.Request) { r.Header.Set("X-API-Key", raw) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got *Session
			h := m.Require(func(w http.ResponseWriter, r *http.Request) {
				got = SessionFromContext(r)
				if !TokenAuthenticated(r) {
					t.Error("request not marked as token-authenticated")
				}
				w.WriteHeader(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodGet, "/api/scans", nil)
			tc.set(req)
			rec := httptest.NewRecorder()
			h(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body.String())
			}
			if got == nil {
				t.Fatal("session missing from context")
			}
			if got.UserID != user.ID || got.OrganizationID != user.OrganizationID {
				t.Errorf("session identity = (%d,%d), want (%d,%d)", got.UserID, got.OrganizationID, user.ID, user.OrganizationID)
			}
			if got.Username != user.Username || got.Role != db.RoleAdmin {
				t.Errorf("session = %+v, want username %q role admin", got, user.Username)
			}
		})
	}
}

func TestAPITokenAuthRejections(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	cases := []struct {
		name      string
		userRole  string
		tokenRole string
		mutate    func(t *testing.T, gdb *db.DB, user *db.User, tok *db.APIToken)
	}{
		{"expired", db.RoleAdmin, db.RoleAdmin, func(t *testing.T, gdb *db.DB, _ *db.User, tok *db.APIToken) {
			tok.ExpiresAt = &past
			if err := gdb.Save(tok).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"revoked", db.RoleAdmin, db.RoleAdmin, func(t *testing.T, gdb *db.DB, _ *db.User, tok *db.APIToken) {
			tok.RevokedAt = &now
			if err := gdb.Save(tok).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"foreign organization", db.RoleAdmin, db.RoleAdmin, func(t *testing.T, gdb *db.DB, user *db.User, tok *db.APIToken) {
			tok.OrganizationID = user.OrganizationID + 1
			if err := gdb.Save(tok).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"disabled user", db.RoleAdmin, db.RoleAdmin, func(t *testing.T, gdb *db.DB, user *db.User, _ *db.APIToken) {
			if err := gdb.Model(&db.User{}).Where("id = ?", user.ID).Update("disabled", true).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"role downgraded", db.RoleViewer, db.RoleAdmin, nil},
		{"unknown token role", db.RoleAdmin, "superadmin", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gdb, cleanup := newTestDB(t)
			defer cleanup()
			user := createTestUser(t, gdb, "case-user", tc.userRole)
			raw, tok := seedAPIToken(t, gdb, user, tc.tokenRole)
			if tc.mutate != nil {
				tc.mutate(t, gdb, user, tok)
			}
			if _, ok := NewAPITokenAuth(gdb).Authenticate(raw); ok {
				t.Fatal("token must be rejected")
			}
		})
	}
}

func TestUnknownAPITokenRejected(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	m := newTokenMiddleware(t, gdb)
	h := m.Require(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	req := httptest.NewRequest(http.MethodGet, "/api/scans", nil)
	req.Header.Set("Authorization", "Bearer mh_not-a-real-token")
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestCSRFExemptsTokenAuthButNotCookieAuth(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	user := createTestUser(t, gdb, "admin", db.RoleAdmin)
	raw, _ := seedAPIToken(t, gdb, user, db.RoleAdmin)

	store := NewStore(time.Hour)
	m := NewMiddleware(store, nil, testCSRFSecret, false)
	m.SetAPITokenAuth(NewAPITokenAuth(gdb))
	h := m.Require(m.CSRF(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))

	t.Run("token without csrf", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tokens", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body.String())
		}
	})

	sessionToken := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "192.0.2.1")
	t.Run("cookie without csrf", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tokens", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionToken})
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("cookie with csrf", func(t *testing.T) {
		cookieRec := httptest.NewRecorder()
		nonce := m.SetCSRFCookie(cookieRec)
		cookies := cookieRec.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("csrf cookies = %d, want 1", len(cookies))
		}
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tokens", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionToken})
		req.AddCookie(cookies[0])
		req.Header.Set(csrfHeaderName, nonce)
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body.String())
		}
	})
}

func TestAPITokenLastUsedThrottled(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	user := createTestUser(t, gdb, "admin", db.RoleAdmin)
	raw, tok := seedAPIToken(t, gdb, user, db.RoleAdmin)

	a := NewAPITokenAuth(gdb)
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	now := base
	a.now = func() time.Time { return now }

	assertLastUsed := func(want time.Time) {
		t.Helper()
		var row db.APIToken
		if err := gdb.First(&row, tok.ID).Error; err != nil {
			t.Fatalf("reload token: %v", err)
		}
		if row.LastUsedAt == nil || !row.LastUsedAt.Equal(want) {
			t.Fatalf("last_used_at = %v, want %v", row.LastUsedAt, want)
		}
	}

	if _, ok := a.Authenticate(raw); !ok {
		t.Fatal("first authentication failed")
	}
	assertLastUsed(base)

	// Within the throttle window: authenticated, but no write.
	now = base.Add(time.Minute)
	if _, ok := a.Authenticate(raw); !ok {
		t.Fatal("second authentication failed")
	}
	assertLastUsed(base)

	// Past the window: the timestamp advances.
	now = base.Add(6 * time.Minute)
	if _, ok := a.Authenticate(raw); !ok {
		t.Fatal("third authentication failed")
	}
	assertLastUsed(now)
}

func TestAPITokenFailuresRateLimited(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	m := newTokenMiddleware(t, gdb)
	m.SetTokenRateLimiter(NewLoginRateLimiter())
	h := m.Require(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	attempt := func() int {
		req := httptest.NewRequest(http.MethodGet, "/api/scans", nil)
		req.Header.Set("X-API-Key", "mh_invalid")
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Code
	}
	for i := 0; i < 5; i++ {
		if code := attempt(); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, code)
		}
	}
	if code := attempt(); code != http.StatusTooManyRequests {
		t.Fatalf("sixth attempt status = %d, want 429", code)
	}
}

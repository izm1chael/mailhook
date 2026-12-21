package auth

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"golang.org/x/time/rate"
)

func createTestOrg(t *testing.T, gdb *db.DB) db.Organization {
	t.Helper()
	org := db.Organization{Slug: "scim-test", Name: "SCIM Test", Enabled: true}
	if err := gdb.Create(&org).Error; err != nil {
		t.Fatalf("create organization: %v", err)
	}
	return org
}

func seedSCIMToken(t *testing.T, gdb *db.DB, orgID uint, scopes string) (string, *db.SCIMToken) {
	t.Helper()
	raw, prefix, hash := GenerateSCIMToken()
	tok := &db.SCIMToken{
		OrganizationID: orgID,
		Name:           "idp",
		Prefix:         prefix,
		TokenHash:      hash,
		Scopes:         scopes,
	}
	if err := gdb.Create(tok).Error; err != nil {
		t.Fatalf("create SCIM token: %v", err)
	}
	return raw, tok
}

func TestGenerateSCIMTokenFormat(t *testing.T) {
	raw, prefix, hash := GenerateSCIMToken()
	if !strings.HasPrefix(raw, SCIMTokenPrefix) {
		t.Fatalf("token %q does not start with %q", raw, SCIMTokenPrefix)
	}
	wantLen := len(SCIMTokenPrefix) + base64.RawURLEncoding.EncodedLen(32)
	if len(raw) != wantLen {
		t.Errorf("token length = %d, want %d", len(raw), wantLen)
	}
	if prefix != raw[:8] {
		t.Errorf("prefix = %q, want first 8 chars %q", prefix, raw[:8])
	}
	if hash != HashAPIToken(raw) {
		t.Errorf("hash = %q, want SHA-256(raw)", hash)
	}
	if _, _, again := GenerateSCIMToken(); again == hash {
		t.Error("two generated tokens share a hash")
	}
}

func TestSCIMScopes(t *testing.T) {
	all := SCIMScopes()
	if len(all) != 4 {
		t.Fatalf("SCIMScopes() = %v", all)
	}
	for _, scope := range all {
		if !ValidSCIMScope(scope) {
			t.Errorf("scope %q not valid", scope)
		}
	}
	if ValidSCIMScope("users:delete") {
		t.Error("unknown scope accepted")
	}
	got := ParseSCIMScopes("users:read, users:write users:read,bogus,")
	if strings.Join(got, "|") != "users:read|users:write" {
		t.Errorf("ParseSCIMScopes = %v", got)
	}
	principal := &SCIMPrincipal{Scopes: got}
	if !principal.HasScope(SCIMScopeUsersRead) || principal.HasScope(SCIMScopeGroupsWrite) {
		t.Errorf("HasScope with %v", got)
	}
	unrestricted := &SCIMPrincipal{}
	if !unrestricted.HasScope(SCIMScopeGroupsWrite) {
		t.Error("empty scope list must be unrestricted")
	}
	var nilPrincipal *SCIMPrincipal
	if nilPrincipal.HasScope(SCIMScopeUsersRead) {
		t.Error("nil principal must have no scope")
	}
}

func TestSCIMTokenAuthRejections(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	cases := []struct {
		name   string
		mutate func(t *testing.T, gdb *db.DB, org *db.Organization, tok *db.SCIMToken)
	}{
		{"revoked", func(t *testing.T, gdb *db.DB, _ *db.Organization, tok *db.SCIMToken) {
			tok.RevokedAt = &now
			if err := gdb.Save(tok).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"expired", func(t *testing.T, gdb *db.DB, _ *db.Organization, tok *db.SCIMToken) {
			tok.ExpiresAt = &past
			if err := gdb.Save(tok).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"disabled organization", func(t *testing.T, gdb *db.DB, org *db.Organization, _ *db.SCIMToken) {
			if err := gdb.Model(org).Update("enabled", false).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"missing organization", func(t *testing.T, gdb *db.DB, org *db.Organization, tok *db.SCIMToken) {
			if err := gdb.Delete(org).Error; err != nil {
				t.Fatal(err)
			}
			_ = tok
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gdb, cleanup := newTestDB(t)
			defer cleanup()
			org := createTestOrg(t, gdb)
			raw, tok := seedSCIMToken(t, gdb, org.ID, "")
			tc.mutate(t, gdb, &org, tok)
			if _, ok := NewSCIMTokenAuth(gdb).Authenticate(raw); ok {
				t.Fatal("token must be rejected")
			}
		})
	}
}

func TestSCIMTokenAuthAcceptsValidToken(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org := createTestOrg(t, gdb)
	raw, tok := seedSCIMToken(t, gdb, org.ID, "users:read")

	authn := NewSCIMTokenAuth(gdb)
	principal, ok := authn.Authenticate(raw)
	if !ok {
		t.Fatal("valid token rejected")
	}
	if principal.TokenID != tok.ID || principal.OrganizationID != org.ID || principal.Name != "idp" {
		t.Fatalf("principal = %+v", principal)
	}
	if !principal.HasScope(SCIMScopeUsersRead) || principal.HasScope(SCIMScopeUsersWrite) {
		t.Errorf("principal scopes = %v", principal.Scopes)
	}
	// last_used_at is written asynchronously by the throttled updater.
	var stored db.SCIMToken
	if err := gdb.First(&stored, tok.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.LastUsedAt == nil {
		t.Error("last_used_at was not recorded")
	}
}

func TestSCIMBearerOnly(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org := createTestOrg(t, gdb)
	raw, _ := seedSCIMToken(t, gdb, org.ID, "")
	// An API token must never authenticate the SCIM endpoint, even though it
	// is a valid MailHook bearer elsewhere.
	user := createTestUser(t, gdb, "admin", db.RoleAdmin)
	apiRaw, _ := seedAPIToken(t, gdb, user, db.RoleAdmin)

	store := NewStore(time.Hour)
	cookie := store.CreateUser(user.ID, user.OrganizationID, user.Username, user.Role, "127.0.0.1")

	cases := []struct {
		name   string
		set    func(*http.Request)
		status int
	}{
		{"bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+raw) }, http.StatusNoContent},
		{"lowercase bearer", func(r *http.Request) { r.Header.Set("Authorization", "bearer "+raw) }, http.StatusNoContent},
		{"api token", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+apiRaw) }, http.StatusUnauthorized},
		{"x-api-key", func(r *http.Request) { r.Header.Set("X-API-Key", raw) }, http.StatusUnauthorized},
		{"session cookie", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "mailhook_session", Value: cookie}) }, http.StatusUnauthorized},
		{"query token", func(r *http.Request) { r.URL.RawQuery = "access_token=" + raw }, http.StatusUnauthorized},
		{"missing", func(r *http.Request) {}, http.StatusUnauthorized},
		{"basic scheme", func(r *http.Request) { r.Header.Set("Authorization", "Basic "+raw) }, http.StatusUnauthorized},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := NewSCIMTokenAuth(gdb).Require(nil, func(w http.ResponseWriter, r *http.Request) {
				if SCIMPrincipalFromContext(r) == nil {
					t.Error("principal missing from context")
				}
				w.WriteHeader(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodGet, "/scim/Users", nil)
			// The failure limiter is shared through the database, so each case
			// uses its own client IP to stay independent of the others.
			req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", i+10)
			tc.set(req)
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status == http.StatusUnauthorized {
				if rec.Header().Get("WWW-Authenticate") == "" {
					t.Error("401 is missing WWW-Authenticate")
				}
				if got := rec.Header().Get("Content-Type"); got != "application/scim+json" {
					t.Errorf("content type = %q", got)
				}
			}
		})
	}
}

func TestSCIMTokenLastUsedThrottled(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org := createTestOrg(t, gdb)
	raw, tok := seedSCIMToken(t, gdb, org.ID, "")

	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	authn := NewSCIMTokenAuth(gdb)
	authn.SetNow(func() time.Time { return base })
	if _, ok := authn.Authenticate(raw); !ok {
		t.Fatal("first authenticate failed")
	}
	first := base
	var stored db.SCIMToken
	if err := gdb.First(&stored, tok.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.LastUsedAt == nil || !stored.LastUsedAt.Equal(first) {
		t.Fatalf("last_used_at = %v, want %v", stored.LastUsedAt, first)
	}

	// Within the throttle interval no write may happen.
	authn.SetNow(func() time.Time { return base.Add(time.Minute) })
	if _, ok := authn.Authenticate(raw); !ok {
		t.Fatal("second authenticate failed")
	}
	if err := gdb.First(&stored, tok.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !stored.LastUsedAt.Equal(first) {
		t.Errorf("last_used_at moved inside the throttle window: %v", stored.LastUsedAt)
	}

	// After the interval the write is allowed again.
	authn.SetNow(func() time.Time { return base.Add(6 * time.Minute) })
	if _, ok := authn.Authenticate(raw); !ok {
		t.Fatal("third authenticate failed")
	}
	if err := gdb.First(&stored, tok.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !stored.LastUsedAt.Equal(base.Add(6 * time.Minute)) {
		t.Errorf("last_used_at = %v, want refreshed value", stored.LastUsedAt)
	}
}

func TestSCIMTokenRateLimited(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org := createTestOrg(t, gdb)
	raw, _ := seedSCIMToken(t, gdb, org.ID, "")

	authn := NewSCIMTokenAuth(gdb)
	authn.SetTokenRate(rate.Limit(1), 1)
	handler := authn.Require(nil, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/scim/Users", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}
	if rec := request(); rec.Code != http.StatusNoContent {
		t.Fatalf("first status = %d", rec.Code)
	}
	rec := request()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("429 is missing Retry-After")
	}
}

func TestSCIMFailuresRateLimited(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	authn := NewSCIMTokenAuth(gdb)
	handler := authn.Require(nil, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodGet, "/scim/Users", nil)
		req.Header.Set("Authorization", "Bearer mhs_not-a-real-token")
		rec := httptest.NewRecorder()
		handler(rec, req)
		want := http.StatusUnauthorized
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("attempt %d status = %d, want %d", i+1, rec.Code, want)
		}
	}
}

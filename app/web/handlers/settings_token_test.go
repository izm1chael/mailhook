package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
)

func newAPITokenHandler(t *testing.T, gdb *db.DB) *SettingsHandler {
	t.Helper()
	mw := auth.NewMiddleware(auth.NewStore(time.Hour), nil, []byte("0123456789abcdef0123456789abcdef"), false)
	return &SettingsHandler{gdb: gdb, middleware: mw, log: testLogger()}
}

func apiTokenSession(user *db.User) *auth.Session {
	return &auth.Session{UserID: user.ID, OrganizationID: user.OrganizationID, Username: user.Username, Role: user.Role}
}

func requestWithSession(req *http.Request, sess *auth.Session) *http.Request {
	return req.WithContext(auth.WithSession(req.Context(), sess))
}

func seedHandlerToken(t *testing.T, gdb *db.DB, user *db.User, role string) *db.APIToken {
	t.Helper()
	_, prefix, hash := auth.GenerateAPIToken()
	tok := &db.APIToken{
		OrganizationID: user.OrganizationID,
		UserID:         user.ID,
		Name:           "seed-" + user.Username,
		Prefix:         prefix,
		TokenHash:      hash,
		Role:           role,
		CreatedAt:      time.Now().UTC(),
	}
	if err := gdb.Create(tok).Error; err != nil {
		t.Fatalf("seed token: %v", err)
	}
	return tok
}

func TestCreateAPITokenReturnsRawOnceAndStoresHash(t *testing.T) {
	gdb := newTestDB(t)
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	admin := &db.User{OrganizationID: org.ID, Username: "admin", PasswordHash: "x", Role: db.RoleAdmin}
	if err := gdb.SaveUser(admin); err != nil {
		t.Fatalf("save user: %v", err)
	}
	h := newAPITokenHandler(t, gdb)

	body := `{"name":"ci-pipeline","role":"analyst","expires_in_days":30}`
	req := httptest.NewRequest(http.MethodPost, "/api/settings/tokens", strings.NewReader(body))
	req = requestWithSession(req, apiTokenSession(admin))
	rec := httptest.NewRecorder()
	h.CreateAPIToken(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	raw, _ := resp["token"].(string)
	if !strings.HasPrefix(raw, auth.APITokenPrefix) {
		t.Fatalf("returned token %q does not start with %q", raw, auth.APITokenPrefix)
	}
	if resp["token_type"] != "Bearer" {
		t.Errorf("token_type = %v, want Bearer", resp["token_type"])
	}

	var tok db.APIToken
	if err := gdb.Where("token_hash = ?", auth.HashAPIToken(raw)).First(&tok).Error; err != nil {
		t.Fatalf("stored token: %v", err)
	}
	if tok.TokenHash == raw || strings.Contains(tok.TokenHash, raw) {
		t.Fatal("database contains the raw token")
	}
	if tok.Prefix != raw[:8] {
		t.Errorf("prefix = %q, want %q", tok.Prefix, raw[:8])
	}
	if tok.OrganizationID != org.ID || tok.UserID != admin.ID {
		t.Errorf("owner = (%d,%d), want (%d,%d)", tok.OrganizationID, tok.UserID, org.ID, admin.ID)
	}
	if tok.Role != db.RoleAnalyst {
		t.Errorf("role = %q, want analyst", tok.Role)
	}
	if tok.ExpiresAt == nil || time.Until(*tok.ExpiresAt) < 29*24*time.Hour {
		t.Errorf("expires_at = %v, want ~30 days out", tok.ExpiresAt)
	}

	var audit db.EnterpriseAuditLog
	if err := gdb.Where("action = ? AND organization_id = ?", "TOKEN_CREATE", org.ID).First(&audit).Error; err != nil {
		t.Fatalf("TOKEN_CREATE audit row: %v", err)
	}
	if audit.UserID != admin.ID || audit.ResourceID != strconv.FormatUint(uint64(tok.ID), 10) {
		t.Errorf("audit = %+v, want user %d token %d", audit, admin.ID, tok.ID)
	}
	if strings.Contains(string(audit.Details), raw) {
		t.Error("audit details contain the raw token")
	}
}

func TestCreateAPITokenRejectsRoleEscalation(t *testing.T) {
	gdb := newTestDB(t)
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	analyst := &db.User{OrganizationID: org.ID, Username: "analyst", PasswordHash: "x", Role: db.RoleAnalyst}
	if err := gdb.SaveUser(analyst); err != nil {
		t.Fatalf("save user: %v", err)
	}
	h := newAPITokenHandler(t, gdb)

	req := httptest.NewRequest(http.MethodPost, "/api/settings/tokens",
		strings.NewReader(`{"name":"escalated","role":"admin"}`))
	req = requestWithSession(req, apiTokenSession(analyst))
	rec := httptest.NewRecorder()
	h.CreateAPIToken(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	var count int64
	gdb.Model(&db.APIToken{}).Count(&count)
	if count != 0 {
		t.Fatalf("tokens created = %d, want 0", count)
	}
}

func TestListAPITokensScopesByOrganizationAndRole(t *testing.T) {
	gdb := newTestDB(t)
	orgA, _ := gdb.EnsureOrganization("a", "A")
	orgB, _ := gdb.EnsureOrganization("b", "B")
	adminA := &db.User{OrganizationID: orgA.ID, Username: "admin-a", PasswordHash: "x", Role: db.RoleAdmin}
	analystA := &db.User{OrganizationID: orgA.ID, Username: "analyst-a", PasswordHash: "x", Role: db.RoleAnalyst}
	adminB := &db.User{OrganizationID: orgB.ID, Username: "admin-b", PasswordHash: "x", Role: db.RoleAdmin}
	for _, u := range []*db.User{adminA, analystA, adminB} {
		if err := gdb.SaveUser(u); err != nil {
			t.Fatalf("save %s: %v", u.Username, err)
		}
	}
	adminToken := seedHandlerToken(t, gdb, adminA, db.RoleAdmin)
	analystToken := seedHandlerToken(t, gdb, analystA, db.RoleAnalyst)
	foreignToken := seedHandlerToken(t, gdb, adminB, db.RoleAdmin)
	h := newAPITokenHandler(t, gdb)

	list := func(user *db.User) (int, []byte) {
		req := httptest.NewRequest(http.MethodGet, "/api/settings/tokens", nil)
		req = requestWithSession(req, apiTokenSession(user))
		rec := httptest.NewRecorder()
		h.ListAPITokens(rec, req)
		return rec.Code, rec.Body.Bytes()
	}

	code, body := list(adminA)
	if code != http.StatusOK {
		t.Fatalf("admin list status = %d: %s", code, body)
	}
	var adminView []apiTokenResponse
	if err := json.Unmarshal(body, &adminView); err != nil {
		t.Fatalf("decode admin list: %v", err)
	}
	if len(adminView) != 2 {
		t.Fatalf("admin sees %d tokens, want 2 (own org only)", len(adminView))
	}
	for _, tok := range adminView {
		if tok.Prefix == "" || tok.Username == "" {
			t.Errorf("token view missing display fields: %+v", tok)
		}
	}
	for _, secret := range []string{adminToken.TokenHash, analystToken.TokenHash, foreignToken.TokenHash} {
		if strings.Contains(string(body), secret) {
			t.Fatal("list response leaked a token hash")
		}
	}

	code, body = list(analystA)
	if code != http.StatusOK {
		t.Fatalf("analyst list status = %d: %s", code, body)
	}
	var analystView []apiTokenResponse
	if err := json.Unmarshal(body, &analystView); err != nil {
		t.Fatalf("decode analyst list: %v", err)
	}
	if len(analystView) != 1 || analystView[0].ID != analystToken.ID {
		t.Fatalf("analyst sees %+v, want only token %d", analystView, analystToken.ID)
	}
}

func TestRevokeAPITokenEnforcesOwnership(t *testing.T) {
	gdb := newTestDB(t)
	orgA, _ := gdb.EnsureOrganization("a", "A")
	orgB, _ := gdb.EnsureOrganization("b", "B")
	adminA := &db.User{OrganizationID: orgA.ID, Username: "admin-a", PasswordHash: "x", Role: db.RoleAdmin}
	analystA := &db.User{OrganizationID: orgA.ID, Username: "analyst-a", PasswordHash: "x", Role: db.RoleAnalyst}
	adminB := &db.User{OrganizationID: orgB.ID, Username: "admin-b", PasswordHash: "x", Role: db.RoleAdmin}
	for _, u := range []*db.User{adminA, analystA, adminB} {
		if err := gdb.SaveUser(u); err != nil {
			t.Fatalf("save %s: %v", u.Username, err)
		}
	}
	adminToken := seedHandlerToken(t, gdb, adminA, db.RoleAdmin)
	analystToken := seedHandlerToken(t, gdb, analystA, db.RoleAnalyst)
	foreignToken := seedHandlerToken(t, gdb, adminB, db.RoleAdmin)
	h := newAPITokenHandler(t, gdb)

	revoke := func(user *db.User, id uint) int {
		req := httptest.NewRequest(http.MethodDelete, "/api/settings/tokens/"+strconv.FormatUint(uint64(id), 10), nil)
		req = requestWithSession(req, apiTokenSession(user))
		rec := httptest.NewRecorder()
		h.RevokeAPIToken(rec, req)
		return rec.Code
	}

	// Analysts cannot revoke another user's token even in their own org.
	if code := revoke(analystA, adminToken.ID); code != http.StatusNotFound {
		t.Fatalf("analyst revoking admin token = %d, want 404", code)
	}
	// Admins cannot reach into another organization.
	if code := revoke(adminA, foreignToken.ID); code != http.StatusNotFound {
		t.Fatalf("admin revoking foreign token = %d, want 404", code)
	}
	// Admins can revoke a same-org user's token.
	if code := revoke(adminA, analystToken.ID); code != http.StatusOK {
		t.Fatalf("admin revoking analyst token = %d, want 200", code)
	}
	var reloaded db.APIToken
	if err := gdb.First(&reloaded, analystToken.ID).Error; err != nil {
		t.Fatalf("reload token: %v", err)
	}
	if reloaded.RevokedAt == nil {
		t.Fatal("token was not marked revoked")
	}
	// Revoking again is idempotent and must not append a second audit row.
	if code := revoke(adminA, analystToken.ID); code != http.StatusOK {
		t.Fatalf("second revoke = %d, want 200", code)
	}
	var auditCount int64
	gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ? AND resource_id = ?", "TOKEN_REVOKE",
		strconv.FormatUint(uint64(analystToken.ID), 10)).Count(&auditCount)
	if auditCount != 1 {
		t.Fatalf("TOKEN_REVOKE audit rows = %d, want 1", auditCount)
	}
}

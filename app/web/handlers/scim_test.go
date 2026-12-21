package handlers

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/scim"
)

// scimTestEnv is a fully wired SCIM endpoint: migrated database, one
// organization, a token authenticator and an admin-scoped SCIM token.
type scimTestEnv struct {
	t          *testing.T
	gdb        *db.DB
	handler    http.Handler
	tokenAuth  *auth.SCIMTokenAuth
	sessions   *auth.Store
	middleware *auth.Middleware
	cfg        *config.Config
	org        db.Organization
	rawToken   string
	token      db.SCIMToken
}

func newSCIMTestEnv(t *testing.T, mutate ...func(*config.Config)) *scimTestEnv {
	t.Helper()
	gdb := newTestDB(t)
	org := defaultTestOrg(t, gdb)
	cfg := &config.Config{SCIMEnabled: true, SCIMBaseURL: "https://mail.example/scim/v2"}
	for _, fn := range mutate {
		fn(cfg)
	}
	sessions := auth.NewStore(time.Hour)
	middleware := auth.NewMiddleware(sessions, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	handler := NewSCIMHandler(gdb, cfg, sessions, middleware, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tokenAuth := auth.NewSCIMTokenAuth(gdb)
	env := &scimTestEnv{t: t, gdb: gdb, tokenAuth: tokenAuth, sessions: sessions, middleware: middleware, cfg: cfg, org: org}
	env.seedToken(strings.Join(auth.SCIMScopes(), ","))
	mux := http.NewServeMux()
	mux.Handle("/scim/", http.StripPrefix("/scim", handler.Routes(tokenAuth)))
	env.handler = mux
	return env
}

// seedToken mints a SCIM token with the given scopes and makes it the default
// credential of the environment.
func (e *scimTestEnv) seedToken(scopes string) {
	e.t.Helper()
	raw, prefix, hash := auth.GenerateSCIMToken()
	tok := db.SCIMToken{OrganizationID: e.org.ID, Name: "idp", Prefix: prefix, TokenHash: hash, Scopes: scopes}
	if err := e.gdb.Create(&tok).Error; err != nil {
		e.t.Fatalf("create SCIM token: %v", err)
	}
	e.rawToken, e.token = raw, tok
}

// do performs a request against the SCIM endpoint with the default token.
func (e *scimTestEnv) do(method, path string, body any, headers ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.doToken(e.rawToken, method, path, body, headers...)
}

func (e *scimTestEnv) doToken(token, method, path string, body any, headers ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			reader = strings.NewReader(v)
		case []byte:
			reader = bytes.NewReader(v)
		default:
			payload, err := json.Marshal(v)
			if err != nil {
				e.t.Fatalf("marshal body: %v", err)
			}
			reader = bytes.NewReader(payload)
		}
	}
	req := httptest.NewRequest(method, "/scim"+path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", scim.ContentType)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func decodeSCIM[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode SCIM response: %v: %s", err, rec.Body.String())
	}
	return out
}

func requireSCIMContentType(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != scim.ContentType {
		t.Errorf("content type = %q, want %q", got, scim.ContentType)
	}
}

func (e *scimTestEnv) createUser(payload map[string]any) scim.User {
	e.t.Helper()
	rec := e.do(http.MethodPost, "/Users", payload)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("create user status = %d: %s", rec.Code, rec.Body.String())
	}
	return decodeSCIM[scim.User](e.t, rec)
}

func (e *scimTestEnv) countAudit(action string) int64 {
	e.t.Helper()
	var count int64
	if err := e.gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ?", action).Count(&count).Error; err != nil {
		e.t.Fatalf("count audit %s: %v", action, err)
	}
	return count
}

func userPath(id string) string { return "/Users/" + id }

func TestSCIMDisabledAnswers404(t *testing.T) {
	env := newSCIMTestEnv(t, func(c *config.Config) { c.SCIMEnabled = false })
	rec := env.do(http.MethodGet, "/Users", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: %s", rec.Code, rec.Body.String())
	}
	requireSCIMContentType(t, rec)
	errDoc := decodeSCIM[scim.Error](t, rec)
	if errDoc.Status != "404" {
		t.Errorf("status field = %q", errDoc.Status)
	}
}

func TestSCIMAuthentication(t *testing.T) {
	env := newSCIMTestEnv(t)
	apiUser := db.User{OrganizationID: env.org.ID, Username: "api", PasswordHash: "x", Role: db.RoleAdmin}
	if err := env.gdb.Create(&apiUser).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	apiRaw, apiPrefix, apiHash := auth.GenerateAPIToken()
	if err := env.gdb.Create(&db.APIToken{
		OrganizationID: env.org.ID, UserID: apiUser.ID, Name: "api",
		Prefix: apiPrefix, TokenHash: apiHash, Role: db.RoleAdmin,
	}).Error; err != nil {
		t.Fatalf("create API token: %v", err)
	}
	cookie := env.sessions.CreateUser(apiUser.ID, env.org.ID, apiUser.Username, apiUser.Role, "127.0.0.1")

	cases := []struct {
		name   string
		token  string
		header func(*http.Request)
		status int
	}{
		{"valid", env.rawToken, nil, http.StatusOK},
		{"missing", "", nil, http.StatusUnauthorized},
		{"bad", "mhs_not-a-token", nil, http.StatusUnauthorized},
		{"api token cross-rejection", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+apiRaw) }, http.StatusUnauthorized},
		{"x-api-key", "", func(r *http.Request) { r.Header.Set("X-API-Key", env.rawToken) }, http.StatusUnauthorized},
		{"cookie", "", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "mailhook_session", Value: cookie}) }, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/scim/ServiceProviderConfig", nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.header != nil {
				tc.header(req)
			}
			rec := httptest.NewRecorder()
			env.handler.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			requireSCIMContentType(t, rec)
		})
	}
}

func TestSCIMScopeEnforcement(t *testing.T) {
	env := newSCIMTestEnv(t)
	env.seedToken(auth.SCIMScopeUsersRead)
	rec := env.do(http.MethodGet, "/Users", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("read with users:read status = %d: %s", rec.Code, rec.Body.String())
	}
	rec = env.do(http.MethodPost, "/Users", map[string]any{"userName": "scoped@example.com"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("create with users:read status = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	requireSCIMContentType(t, rec)
}

func TestSCIMDiscovery(t *testing.T) {
	env := newSCIMTestEnv(t)
	cases := []struct {
		path   string
		status int
	}{
		{"/ServiceProviderConfig", http.StatusOK},
		{"/ResourceTypes", http.StatusOK},
		{"/ResourceTypes/User", http.StatusOK},
		{"/ResourceTypes/Group", http.StatusOK},
		{"/ResourceTypes/Unknown", http.StatusNotFound},
		{"/Schemas", http.StatusOK},
		{"/Schemas/urn:ietf:params:scim:schemas:core:2.0:User", http.StatusOK},
		{"/Schemas/urn:ietf:params:scim:schemas:core:2.0:Group", http.StatusOK},
		{"/Schemas/urn:unknown", http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			rec := env.do(http.MethodGet, tc.path, nil)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			requireSCIMContentType(t, rec)
			if tc.status == http.StatusOK && !json.Valid(rec.Body.Bytes()) {
				t.Errorf("discovery body is not valid JSON: %s", rec.Body.String())
			}
			if tc.status == http.StatusNotFound {
				errDoc := decodeSCIM[scim.Error](t, rec)
				if errDoc.Status != "404" {
					t.Errorf("error status = %q", errDoc.Status)
				}
			}
		})
	}
}

func TestSCIMResponseGuard(t *testing.T) {
	env := newSCIMTestEnv(t)
	cases := []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/NoSuchResource", http.StatusNotFound},
		{http.MethodDelete, "/ServiceProviderConfig", http.StatusMethodNotAllowed},
		{http.MethodPut, "/Users", http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		rec := env.do(tc.method, tc.path, nil)
		if rec.Code != tc.status {
			t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, rec.Code, tc.status, rec.Body.String())
		}
		requireSCIMContentType(t, rec)
		errDoc := decodeSCIM[scim.Error](t, rec)
		if errDoc.Status != strconv.Itoa(tc.status) || len(errDoc.Schemas) != 1 {
			t.Errorf("error document = %+v", errDoc)
		}
	}
}

func TestSCIMResponseGuardKeepsHandlerErrors(t *testing.T) {
	env := newSCIMTestEnv(t)
	rec := env.do(http.MethodGet, "/Users/999999", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	doc := decodeSCIM[scim.Error](t, rec)
	if doc.Detail != "user not found" {
		t.Errorf("detail = %q, the guard overwrote the handler's SCIM error", doc.Detail)
	}
}

func TestSCIMUserCreateGetAndFilter(t *testing.T) {
	env := newSCIMTestEnv(t)
	created := env.createUser(map[string]any{
		"schemas":     []string{scim.SchemaUser},
		"userName":    "Alice@Example.com",
		"externalId":  "ext-alice",
		"displayName": "Alice Anderson",
		"emails":      []map[string]any{{"value": "alice@example.com", "type": "work", "primary": true}},
		"roles":       []map[string]any{{"value": "analyst", "primary": true}},
		"active":      true,
	})
	if created.ID == "" || created.UserName != "Alice@Example.com" || created.ExternalID != "ext-alice" {
		t.Fatalf("created = %+v", created)
	}

	var stored db.User
	if err := env.gdb.First(&stored, created.ID).Error; err != nil {
		t.Fatalf("load user: %v", err)
	}
	if stored.PasswordHash != scim.SCIMNoPasswordHash {
		t.Errorf("password hash = %q, want the SCIM sentinel", stored.PasswordHash)
	}
	if stored.Email != "alice@example.com" || stored.ExternalID != "ext-alice" || stored.Role != db.RoleAnalyst {
		t.Errorf("stored = %+v", stored)
	}
	if stored.DisplayName != "Alice Anderson" {
		t.Errorf("display name = %q", stored.DisplayName)
	}

	rec := env.do(http.MethodGet, userPath(created.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("ETag") == "" {
		t.Error("GET is missing ETag")
	}

	filters := []struct {
		filter string
		want   int
	}{
		{`userName eq "alice@example.COM"`, 1}, // case-insensitive
		{`externalId eq "ext-alice"`, 1},       // exact
		{`externalId eq "EXT-ALICE"`, 0},       // exact is case-sensitive
		{`active eq true`, 1},
		{`active eq false`, 0},
		{`id eq ` + created.ID, 1},
		{`userName eq "nobody"`, 0},
	}
	for _, tc := range filters {
		rec := env.do(http.MethodGet, "/Users?filter="+url.QueryEscape(tc.filter), nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("filter %q status = %d: %s", tc.filter, rec.Code, rec.Body.String())
		}
		list := decodeSCIM[struct {
			TotalResults int `json:"totalResults"`
		}](t, rec)
		if list.TotalResults != tc.want {
			t.Errorf("filter %q total = %d, want %d", tc.filter, list.TotalResults, tc.want)
		}
	}

	for _, bad := range []string{`userName ne "x"`, `nickName eq "x"`, `active eq maybe`, `id eq abc`} {
		rec := env.do(http.MethodGet, "/Users?filter="+url.QueryEscape(bad), nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("filter %q status = %d, want 400", bad, rec.Code)
		}
		requireSCIMContentType(t, rec)
		errDoc := decodeSCIM[scim.Error](t, rec)
		if errDoc.ScimType != "invalidFilter" {
			t.Errorf("filter %q scimType = %q", bad, errDoc.ScimType)
		}
	}
}

func TestSCIMUserPaginationAndSort(t *testing.T) {
	env := newSCIMTestEnv(t)
	for _, name := range []string{"charlie", "alice", "bob"} {
		env.createUser(map[string]any{"userName": name + "@example.com"})
	}

	rec := env.do(http.MethodGet, "/Users?startIndex=2&count=1", nil)
	list := decodeSCIM[struct {
		TotalResults int         `json:"totalResults"`
		StartIndex   int         `json:"startIndex"`
		ItemsPerPage int         `json:"itemsPerPage"`
		Resources    []scim.User `json:"Resources"`
	}](t, rec)
	if list.TotalResults != 3 || list.StartIndex != 2 || list.ItemsPerPage != 1 || len(list.Resources) != 1 {
		t.Fatalf("page = %+v", list)
	}
	if list.Resources[0].UserName != "bob@example.com" {
		t.Errorf("page 2 first = %q, want bob", list.Resources[0].UserName)
	}

	// count=0 returns no resources but keeps the totals.
	rec = env.do(http.MethodGet, "/Users?count=0", nil)
	zero := decodeSCIM[struct {
		TotalResults int             `json:"totalResults"`
		ItemsPerPage int             `json:"itemsPerPage"`
		Resources    json.RawMessage `json:"Resources"`
	}](t, rec)
	if zero.TotalResults != 3 || zero.ItemsPerPage != 0 || string(zero.Resources) != "[]" {
		t.Errorf("count=0 response = %+v resources=%s", zero, zero.Resources)
	}

	rec = env.do(http.MethodGet, "/Users?sortBy=userName&sortOrder=descending", nil)
	sorted := decodeSCIM[struct {
		Resources []scim.User `json:"Resources"`
	}](t, rec)
	if len(sorted.Resources) != 3 || sorted.Resources[0].UserName != "charlie@example.com" {
		t.Errorf("descending sort = %+v", sorted.Resources)
	}

	for _, bad := range []string{"/Users?startIndex=0", "/Users?count=-1", "/Users?sortBy=password", "/Users?sortOrder=sideways"} {
		if rec := env.do(http.MethodGet, bad, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s status = %d, want 400", bad, rec.Code)
		}
	}
}

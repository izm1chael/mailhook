package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/scim"
)

// seedLocalUser inserts a user directly (as if it predated SCIM).
func (e *scimTestEnv) seedLocalUser(username, passwordHash, role string) db.User {
	e.t.Helper()
	user := db.User{OrganizationID: e.org.ID, Username: username, PasswordHash: passwordHash, Role: role}
	if err := e.gdb.Create(&user).Error; err != nil {
		e.t.Fatalf("seed user: %v", err)
	}
	return user
}

func (e *scimTestEnv) loadUser(id string) db.User {
	e.t.Helper()
	var user db.User
	if err := e.gdb.First(&user, id).Error; err != nil {
		e.t.Fatalf("load user %s: %v", id, err)
	}
	return user
}

func TestSCIMUserAdoption(t *testing.T) {
	env := newSCIMTestEnv(t)
	env.seedLocalUser("bootstrap-admin", "hash", db.RoleAdmin)
	local := env.seedLocalUser("adopt@example.com", "local-password-hash", db.RoleAnalyst)

	rec := env.do(http.MethodPost, "/Users", map[string]any{
		"userName":    "Adopt@Example.com",
		"externalId":  "idp-adopt",
		"displayName": "Adopted User",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("adopt status = %d: %s", rec.Code, rec.Body.String())
	}
	adopted := decodeSCIM[scim.User](t, rec)
	if adopted.ID != fmt.Sprint(local.ID) {
		t.Fatalf("adopted id = %s, want %d", adopted.ID, local.ID)
	}
	stored := env.loadUser(adopted.ID)
	if stored.PasswordHash != "local-password-hash" {
		t.Errorf("password hash = %q, adoption must never replace it", stored.PasswordHash)
	}
	if stored.ExternalID != "idp-adopt" || stored.DisplayName != "Adopted User" {
		t.Errorf("stored = %+v", stored)
	}
	if env.countAudit(ActionSCIMUserAdopted) != 1 {
		t.Error("adoption was not audited")
	}

	// A second POST is a no-op adoption: same ETag, no duplicate audit.
	before := env.countAudit(ActionSCIMUserAdopted)
	rec = env.do(http.MethodPost, "/Users", map[string]any{
		"userName":    "Adopt@Example.com",
		"externalId":  "idp-adopt",
		"displayName": "Adopted User",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("repeat adopt status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := env.countAudit(ActionSCIMUserAdopted); got != before {
		t.Errorf("repeat adoption wrote %d new audit rows", got-before)
	}

	// externalId of one user + userName of another is a conflict, not a merge.
	env.createUser(map[string]any{"userName": "other@example.com", "externalId": "idp-other"})
	rec = env.do(http.MethodPost, "/Users", map[string]any{
		"userName":   "other@example.com",
		"externalId": "idp-adopt",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflicting adoption status = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	errDoc := decodeSCIM[scim.Error](t, rec)
	if errDoc.ScimType != "uniqueness" {
		t.Errorf("scimType = %q", errDoc.ScimType)
	}
}

func TestSCIMUserPutReplacesAndKeepsETagOnNoop(t *testing.T) {
	env := newSCIMTestEnv(t)
	env.seedLocalUser("bootstrap-admin", "hash", db.RoleAdmin)
	created := env.createUser(map[string]any{
		"userName":    "put@example.com",
		"externalId":  "ext-put",
		"displayName": "Put User",
		"emails":      []map[string]any{{"value": "put@example.com", "type": "work", "primary": true}},
		"roles":       []map[string]any{{"value": "analyst"}},
	})
	etag := env.do(http.MethodGet, userPath(created.ID), nil).Header().Get("ETag")

	// PUT with only userName+active resets externalId, email and displayName.
	rec := env.do(http.MethodPut, userPath(created.ID), map[string]any{
		"userName": "put@example.com",
		"active":   true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put status = %d: %s", rec.Code, rec.Body.String())
	}
	updated := decodeSCIM[scim.User](t, rec)
	if updated.ExternalID != "" || len(updated.Emails) != 0 {
		t.Errorf("PUT did not reset writable attributes: %+v", updated)
	}
	stored := env.loadUser(created.ID)
	if stored.ExternalID != "" || stored.Email != "" {
		t.Errorf("stored after PUT = %+v", stored)
	}
	if updated.Meta == nil || updated.Meta.Version == etag {
		t.Error("ETag did not change after a real write")
	}

	// No-op PUT: same representation in, same ETag out, no audit row.
	current := env.do(http.MethodGet, userPath(created.ID), nil)
	currentETag := current.Header().Get("ETag")
	var representation scim.User
	if err := json.Unmarshal(current.Body.Bytes(), &representation); err != nil {
		t.Fatalf("decode current: %v", err)
	}
	auditBefore := env.countAudit(ActionSCIMUserUpdated)
	rec = env.do(http.MethodPut, userPath(created.ID), representation)
	if rec.Code != http.StatusOK {
		t.Fatalf("no-op put status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("ETag"); got != currentETag {
		t.Errorf("no-op PUT ETag = %q, want %q", got, currentETag)
	}
	if got := env.countAudit(ActionSCIMUserUpdated); got != auditBefore {
		t.Errorf("no-op PUT wrote %d audit rows", got-auditBefore)
	}

	// Stale If-Match is a 412.
	rec = env.do(http.MethodPut, userPath(created.ID), map[string]any{
		"userName": "put@example.com", "active": true,
	}, "If-Match", etag)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale If-Match status = %d, want 412: %s", rec.Code, rec.Body.String())
	}
	errDoc := decodeSCIM[scim.Error](t, rec)
	if errDoc.ScimType != "preconditionFailed" {
		t.Errorf("scimType = %q", errDoc.ScimType)
	}

	// Matching If-Match succeeds.
	rec = env.do(http.MethodPut, userPath(created.ID), map[string]any{
		"userName": "put@example.com", "active": true, "displayName": "Renamed",
	}, "If-Match", currentETag)
	if rec.Code != http.StatusOK {
		t.Fatalf("matching If-Match status = %d: %s", rec.Code, rec.Body.String())
	}

	// Duplicate userName is a uniqueness conflict.
	env.createUser(map[string]any{"userName": "taken@example.com"})
	rec = env.do(http.MethodPut, userPath(created.ID), map[string]any{"userName": "taken@example.com"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate userName status = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// Unknown id is a 404.
	if rec := env.do(http.MethodGet, userPath("999999"), nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown user status = %d, want 404", rec.Code)
	}
}

func TestSCIMUserPatch(t *testing.T) {
	env := newSCIMTestEnv(t)
	env.seedLocalUser("bootstrap-admin", "hash", db.RoleAdmin)
	created := env.createUser(map[string]any{
		"userName": "patch@example.com",
		"emails":   []map[string]any{{"value": "old@example.com", "type": "work", "primary": true}},
		"roles":    []map[string]any{{"value": "viewer", "primary": true}},
	})

	patch := func(ops ...map[string]any) *httptest.ResponseRecorder {
		return env.do(http.MethodPatch, userPath(created.ID), map[string]any{
			"schemas": []string{scim.SchemaPatchOp}, "Operations": ops,
		})
	}

	rec := patch(map[string]any{"op": "replace", "path": "active", "value": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch active status = %d: %s", rec.Code, rec.Body.String())
	}
	if stored := env.loadUser(created.ID); !stored.Disabled {
		t.Error("active=false did not disable the user")
	}

	rec = patch(map[string]any{"op": "replace", "path": `emails[type eq "work"].value`, "value": "new@example.com"})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch email status = %d: %s", rec.Code, rec.Body.String())
	}
	if stored := env.loadUser(created.ID); stored.Email != "new@example.com" {
		t.Errorf("email = %q, want new@example.com", stored.Email)
	}

	// A second admin keeps the last-admin guard from rejecting this demotion.
	other := env.seedLocalUser("other-admin@example.com", "hash", db.RoleAdmin)
	if err := env.gdb.Model(&db.User{}).Where("id = ?", created.ID).Update("role", db.RoleAdmin).Error; err != nil {
		t.Fatalf("promote: %v", err)
	}
	_ = other
	rec = patch(map[string]any{"op": "replace", "path": `roles[primary eq true].value`, "value": "viewer"})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch roles status = %d: %s", rec.Code, rec.Body.String())
	}
	if stored := env.loadUser(created.ID); stored.Role != db.RoleViewer {
		t.Errorf("role = %q, want viewer", stored.Role)
	}

	// Path-less replace with an object value.
	rec = patch(map[string]any{"op": "replace", "value": map[string]any{"displayName": "Patched Name", "externalId": "patched-ext"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("path-less patch status = %d: %s", rec.Code, rec.Body.String())
	}
	if stored := env.loadUser(created.ID); stored.DisplayName != "Patched Name" || stored.ExternalID != "patched-ext" {
		t.Errorf("stored after path-less patch = %+v", stored)
	}

	// Users are replace-only; unknown paths are rejected.
	for _, op := range []map[string]any{
		{"op": "add", "path": "active", "value": true},
		{"op": "replace", "path": "password", "value": "x"},
		{"op": "replace", "path": `emails[type eq "home"].value`, "value": "x"},
		{"op": "remove", "path": "active"},
	} {
		rec := patch(op)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("op %v status = %d, want 400: %s", op, rec.Code, rec.Body.String())
		}
		requireSCIMContentType(t, rec)
	}
}

func TestSCIMUserRenamesRevokeSessions(t *testing.T) {
	env := newSCIMTestEnv(t)
	env.seedLocalUser("bootstrap-admin", "hash", db.RoleAdmin)
	created := env.createUser(map[string]any{"userName": "session@example.com"})
	var stored db.User
	if err := env.gdb.First(&stored, created.ID).Error; err != nil {
		t.Fatalf("load: %v", err)
	}
	token := env.sessions.CreateUser(stored.ID, stored.OrganizationID, stored.Username, stored.Role, "127.0.0.1")
	if _, ok := env.sessions.Get(token); !ok {
		t.Fatal("session not created")
	}
	rec := env.do(http.MethodPatch, userPath(created.ID), map[string]any{
		"Operations": []map[string]any{{"op": "replace", "path": "userName", "value": "renamed@example.com"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename status = %d: %s", rec.Code, rec.Body.String())
	}
	if _, ok := env.sessions.Get(token); ok {
		t.Error("renaming a user must revoke their sessions")
	}
}

func TestSCIMUserDeleteDeprovisions(t *testing.T) {
	env := newSCIMTestEnv(t)
	env.seedLocalUser("bootstrap-admin", "hash", db.RoleAdmin)
	created := env.createUser(map[string]any{"userName": "delete@example.com"})
	var stored db.User
	if err := env.gdb.First(&stored, created.ID).Error; err != nil {
		t.Fatalf("load: %v", err)
	}
	token := env.sessions.CreateUser(stored.ID, stored.OrganizationID, stored.Username, stored.Role, "127.0.0.1")

	rec := env.do(http.MethodDelete, userPath(created.ID), nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := env.loadUser(created.ID); !got.Disabled {
		t.Error("DELETE did not disable the user")
	}
	if _, ok := env.sessions.Get(token); ok {
		t.Error("DELETE must revoke sessions")
	}
	if env.countAudit(ActionSCIMUserDisabled) != 1 {
		t.Errorf("disable audit rows = %d, want 1", env.countAudit(ActionSCIMUserDisabled))
	}

	// Idempotent: second DELETE is 204 with no duplicate audit row.
	rec = env.do(http.MethodDelete, userPath(created.ID), nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("second delete status = %d", rec.Code)
	}
	if env.countAudit(ActionSCIMUserDisabled) != 1 {
		t.Errorf("second DELETE duplicated the audit row")
	}

	if rec := env.do(http.MethodDelete, userPath("999999"), nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown delete status = %d, want 404", rec.Code)
	}
}

func TestSCIMLastAdminProtection(t *testing.T) {
	env := newSCIMTestEnv(t)
	admin := env.seedLocalUser("solo-admin@example.com", "hash", db.RoleAdmin)

	rec := env.do(http.MethodPatch, userPath(fmt.Sprint(admin.ID)), map[string]any{
		"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("disable last admin status = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	errDoc := decodeSCIM[scim.Error](t, rec)
	if errDoc.ScimType != "mutability" {
		t.Errorf("scimType = %q, want mutability", errDoc.ScimType)
	}

	rec = env.do(http.MethodDelete, userPath(fmt.Sprint(admin.ID)), nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("delete last admin status = %d, want 409", rec.Code)
	}
}

func TestSCIMRequestBodyCap(t *testing.T) {
	env := newSCIMTestEnv(t)
	huge := `{"userName":"big@example.com","displayName":"` + strings.Repeat("a", 1<<20) + `"}`
	rec := env.do(http.MethodPost, "/Users", huge)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413: %s", rec.Code, rec.Body.String()[:min(200, rec.Body.Len())])
	}
	requireSCIMContentType(t, rec)
}

func TestSCIMAuditChainVerifies(t *testing.T) {
	env := newSCIMTestEnv(t)
	env.seedLocalUser("bootstrap-admin", "hash", db.RoleAdmin)
	created := env.createUser(map[string]any{"userName": "audit@example.com", "roles": []map[string]any{{"value": "viewer"}}})
	env.do(http.MethodPatch, userPath(created.ID), map[string]any{
		"Operations": []map[string]any{{"op": "replace", "path": "displayName", "value": "Audited"}},
	})
	env.do(http.MethodDelete, userPath(created.ID), nil)

	status, err := env.gdb.VerifyEnterpriseAuditChain(env.org.ID)
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if !status.OK {
		t.Fatalf("audit chain broken at %d: %s", status.BrokenAt, status.Reason)
	}
	if status.Entries < 3 {
		t.Errorf("audit entries = %d, want at least 3", status.Entries)
	}
}

func TestSCIMTokenAdminAPI(t *testing.T) {
	env := newSCIMTestEnv(t)
	sess := &auth.Session{UserID: 1, OrganizationID: env.org.ID, Username: "admin", Role: db.RoleAdmin}
	settings := NewSettingsHandler(env.gdb, env.cfg, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, env.middleware, slog.New(slog.NewTextHandler(io.Discard, nil)))
	withSession := func(req *http.Request) *http.Request {
		return req.WithContext(auth.WithSession(req.Context(), sess))
	}

	rec := httptest.NewRecorder()
	settings.ListSCIMTokens(rec, withSession(httptest.NewRequest(http.MethodGet, "/api/settings/scim-tokens", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", rec.Code, rec.Body.String())
	}

	body := `{"name":"okta","expires_in_days":30}`
	rec = httptest.NewRecorder()
	settings.CreateSCIMToken(rec, withSession(httptest.NewRequest(http.MethodPost, "/api/settings/scim-tokens", strings.NewReader(body))))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Token  string   `json:"token"`
		ID     uint     `json:"id"`
		Scopes []string `json:"scopes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created token: %v", err)
	}
	if !strings.HasPrefix(created.Token, auth.SCIMTokenPrefix) || created.ID == 0 || len(created.Scopes) != 4 {
		t.Fatalf("created = %+v", created)
	}
	var stored db.SCIMToken
	if err := env.gdb.First(&stored, created.ID).Error; err != nil {
		t.Fatalf("load token: %v", err)
	}
	if stored.TokenHash == created.Token || stored.TokenHash != auth.HashAPIToken(created.Token) {
		t.Error("stored hash is not SHA-256(raw token)")
	}
	if stored.ExpiresAt == nil {
		t.Error("expiry not stored")
	}
	// The new token authenticates.
	if _, ok := env.tokenAuth.Authenticate(created.Token); !ok {
		t.Error("created token does not authenticate")
	}

	// Invalid scopes are rejected.
	rec = httptest.NewRecorder()
	settings.CreateSCIMToken(rec, withSession(httptest.NewRequest(http.MethodPost, "/api/settings/scim-tokens", strings.NewReader(`{"name":"bad","scopes":["root"]}`))))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("invalid scope status = %d, want 400", rec.Code)
	}

	// Revoke is idempotent and audited once.
	revokePath := "/api/settings/scim-tokens/" + fmt.Sprint(created.ID)
	for i := 0; i < 2; i++ {
		rec = httptest.NewRecorder()
		settings.RevokeSCIMToken(rec, withSession(httptest.NewRequest(http.MethodDelete, revokePath, nil)))
		if rec.Code != http.StatusOK {
			t.Fatalf("revoke %d status = %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	if got := env.countAudit("SCIM_TOKEN_REVOKED"); got != 1 {
		t.Errorf("revoke audit rows = %d, want 1", got)
	}
	if _, ok := env.tokenAuth.Authenticate(created.Token); ok {
		t.Error("revoked token still authenticates")
	}
}

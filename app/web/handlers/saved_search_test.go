package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
)

func newSavedSearchFixture(t *testing.T) (*SavedSearchHandler, *db.DB, db.Organization) {
	t.Helper()
	gdb := newTestDB(t)
	org, err := gdb.EnsureOrganization("saved-org", "Saved Org")
	if err != nil {
		t.Fatalf("org: %v", err)
	}
	return NewSavedSearchHandler(gdb, nil, mailTestLogger()), gdb, *org
}

func savedSearchSession(orgID, userID uint, role string) *auth.Session {
	return &auth.Session{
		OrganizationID: orgID, UserID: userID,
		Username: fmt.Sprintf("user-%d", userID), Role: role,
	}
}

func savedSearchRequest(t *testing.T, method, target string, body any, sess *auth.Session) *http.Request {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if sess != nil {
		req = req.WithContext(auth.WithSession(req.Context(), sess))
	}
	return req
}

func createSavedSearchViaAPI(t *testing.T, h *SavedSearchHandler, sess *auth.Session, name, query string, shared bool) *db.SavedSearch {
	t.Helper()
	rec := httptest.NewRecorder()
	h.Create(rec, savedSearchRequest(t, http.MethodPost, "/api/saved-searches",
		map[string]any{"name": name, "query": query, "shared": shared}, sess))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create %q status = %d: %s", name, rec.Code, rec.Body.String())
	}
	var search db.SavedSearch
	if err := json.Unmarshal(rec.Body.Bytes(), &search); err != nil {
		t.Fatalf("decode created search: %v", err)
	}
	return &search
}

func TestSavedSearchCreateListAndDedup(t *testing.T) {
	h, gdb, org := newSavedSearchFixture(t)
	alice := savedSearchSession(org.ID, 1, db.RoleViewer)
	bob := savedSearchSession(org.ID, 2, db.RoleAnalyst)
	carol := savedSearchSession(org.ID, 3, db.RoleAuditor)

	mine := createSavedSearchViaAPI(t, h, alice, "Mine", "status=quarantined&page=2", false)
	if mine.Query != "status=QUARANTINED" {
		t.Errorf("stored query = %q, want canonical status=QUARANTINED", mine.Query)
	}
	if mine.OwnerID != 1 || mine.Owner != "user-1" {
		t.Errorf("owner snapshot = %d/%q, want 1/user-1", mine.OwnerID, mine.Owner)
	}

	// Duplicate name for the same owner is a conflict; another owner may reuse it.
	rec := httptest.NewRecorder()
	h.Create(rec, savedSearchRequest(t, http.MethodPost, "/api/saved-searches",
		map[string]any{"name": "Mine", "query": "q=x"}, alice))
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate status = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	createSavedSearchViaAPI(t, h, bob, "Mine", "q=bob", false)
	shared := createSavedSearchViaAPI(t, h, bob, "Shared", "verdict=PHISH", true)

	// Validation failures.
	for _, body := range []map[string]any{
		{"name": "", "query": ""},
		{"name": strings.Repeat("n", 129), "query": ""},
		{"name": "bad query", "query": "unknown=1"},
		{"name": "bad enum", "query": "status=nope"},
	} {
		rec := httptest.NewRecorder()
		h.Create(rec, savedSearchRequest(t, http.MethodPost, "/api/saved-searches", body, alice))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("create %v status = %d, want 400", body, rec.Code)
		}
	}

	list := func(sess *auth.Session) []db.SavedSearch {
		rec := httptest.NewRecorder()
		h.List(rec, savedSearchRequest(t, http.MethodGet, "/api/saved-searches", nil, sess))
		if rec.Code != http.StatusOK {
			t.Fatalf("list status = %d: %s", rec.Code, rec.Body.String())
		}
		var payload struct {
			SavedSearches []db.SavedSearch `json:"saved_searches"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode list: %v", err)
		}
		return payload.SavedSearches
	}

	// Alice sees her own search plus the shared one, never Bob's private one.
	names := func(rows []db.SavedSearch) string {
		var out []string
		for _, row := range rows {
			out = append(out, row.Name)
		}
		return strings.Join(out, ",")
	}
	if got := names(list(alice)); got != "Mine,Shared" {
		t.Errorf("alice list = %q, want Mine,Shared", got)
	}
	// Apply-time revalidation silently drops filters this build no longer knows.
	legacy := &db.SavedSearch{OrganizationID: org.ID, OwnerID: 1, Owner: "user-1", Name: "Legacy", Query: "retired=1&status=INBOX"}
	if err := gdb.Create(legacy).Error; err != nil {
		t.Fatalf("create legacy search: %v", err)
	}
	for _, row := range list(alice) {
		if row.Name == "Legacy" && row.Query != "status=INBOX" {
			t.Errorf("legacy query = %q, want status=INBOX", row.Query)
		}
	}
	// Carol only sees the shared one.
	if got := names(list(carol)); got != "Shared" {
		t.Errorf("carol list = %q, want Shared", got)
	}
	if shared.OwnerID != bob.UserID || !shared.Shared {
		t.Errorf("shared search = %+v", shared)
	}

	// Organization isolation: another org sees nothing.
	otherOrg, err := gdb.EnsureOrganization("other-org", "Other Org")
	if err != nil {
		t.Fatalf("other org: %v", err)
	}
	if got := list(savedSearchSession(otherOrg.ID, 1, db.RoleAdmin)); len(got) != 0 {
		t.Errorf("other org list = %+v, want empty", got)
	}
}

func TestSavedSearchUpdateDeletePermissions(t *testing.T) {
	h, _, org := newSavedSearchFixture(t)
	owner := savedSearchSession(org.ID, 10, db.RoleViewer)

	patch := func(id uint, sess *auth.Session, body any) int {
		req := savedSearchRequest(t, http.MethodPatch, "/api/saved-searches/"+strconv.FormatUint(uint64(id), 10), body, sess)
		req.SetPathValue("id", strconv.FormatUint(uint64(id), 10))
		rec := httptest.NewRecorder()
		h.Update(rec, req)
		return rec.Code
	}
	del := func(id uint, sess *auth.Session) int {
		req := savedSearchRequest(t, http.MethodDelete, "/api/saved-searches/"+strconv.FormatUint(uint64(id), 10), nil, sess)
		req.SetPathValue("id", strconv.FormatUint(uint64(id), 10))
		rec := httptest.NewRecorder()
		h.Delete(rec, req)
		return rec.Code
	}

	search := createSavedSearchViaAPI(t, h, owner, "Perm", "q=x", false)

	for _, tc := range []struct {
		name string
		role string
		user uint
		want int
	}{
		{"owner viewer", db.RoleViewer, 10, http.StatusOK},
		{"admin other", db.RoleAdmin, 11, http.StatusOK},
		{"analyst other", db.RoleAnalyst, 12, http.StatusForbidden},
		{"auditor other", db.RoleAuditor, 13, http.StatusForbidden},
		{"viewer other", db.RoleViewer, 14, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := patch(search.ID, savedSearchSession(org.ID, tc.user, tc.role), map[string]any{"shared": true}); got != tc.want {
				t.Errorf("patch status = %d, want %d", got, tc.want)
			}
		})
	}

	// Cross-organization ids are 404 even for an admin.
	foreignOrg, err := h.gdb.EnsureOrganization("perm-other", "Perm Other")
	if err != nil {
		t.Fatalf("foreign org: %v", err)
	}
	foreignAdmin := savedSearchSession(foreignOrg.ID, 99, db.RoleAdmin)
	if got := patch(search.ID, foreignAdmin, map[string]any{"name": "hijack"}); got != http.StatusNotFound {
		t.Errorf("cross-org patch = %d, want 404", got)
	}
	if got := del(search.ID, foreignAdmin); got != http.StatusNotFound {
		t.Errorf("cross-org delete = %d, want 404", got)
	}
	if stored, err := h.gdb.GetSavedSearch(org.ID, search.ID); err != nil || stored.Name != "Perm" {
		t.Fatalf("cross-org mutation changed the row: %+v (err %v)", stored, err)
	}

	if got := del(search.ID, savedSearchSession(org.ID, 14, db.RoleViewer)); got != http.StatusForbidden {
		t.Errorf("other delete = %d, want 403", got)
	}
	if got := del(search.ID, savedSearchSession(org.ID, 11, db.RoleAdmin)); got != http.StatusNoContent {
		t.Errorf("admin delete = %d, want 204", got)
	}

	// Rename collision and validation on update.
	one := createSavedSearchViaAPI(t, h, owner, "One", "q=1", false)
	createSavedSearchViaAPI(t, h, owner, "Two", "q=2", false)
	if got := patch(one.ID, owner, map[string]any{"name": "Two"}); got != http.StatusConflict {
		t.Errorf("rename collision = %d, want 409", got)
	}
	if got := patch(one.ID, owner, map[string]any{"query": "bogus=1"}); got != http.StatusBadRequest {
		t.Errorf("invalid query = %d, want 400", got)
	}
	if got := patch(one.ID, owner, map[string]any{}); got != http.StatusBadRequest {
		t.Errorf("empty patch = %d, want 400", got)
	}
}

func TestSavedSearchRequiresCSRF(t *testing.T) {
	h, _, org := newSavedSearchFixture(t)
	store := auth.NewStore(time.Hour)
	secret := []byte("0123456789abcdef0123456789abcdef")
	mw := auth.NewMiddleware(store, nil, secret, false)
	protected := mw.Require(mw.CSRF(h.Create))

	body := `{"name":"csrf","query":"q=x"}`
	token := store.CreateUser(1, org.ID, "viewer", db.RoleViewer, "127.0.0.1")
	cookie, header := signedCampaignCSRF(secret, "0a1b2c3d")

	withCSRF := httptest.NewRequest(http.MethodPost, "/api/saved-searches", strings.NewReader(body))
	withCSRF.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
	withCSRF.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: cookie})
	withCSRF.Header.Set("X-CSRF-Token", header)
	rec := httptest.NewRecorder()
	protected(rec, withCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("with CSRF status = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	withoutCSRF := httptest.NewRequest(http.MethodPost, "/api/saved-searches", strings.NewReader(body))
	withoutCSRF.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
	rec = httptest.NewRecorder()
	protected(rec, withoutCSRF)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("without CSRF status = %d, want 403", rec.Code)
	}
}

func TestSavedSearchAuditRowsAndChain(t *testing.T) {
	h, gdb, org := newSavedSearchFixture(t)
	owner := savedSearchSession(org.ID, 7, db.RoleAnalyst)

	search := createSavedSearchViaAPI(t, h, owner, "Audited", "from=secret@example.com&status=INBOX", false)

	patch := savedSearchRequest(t, http.MethodPatch, "/api/saved-searches/"+strconv.FormatUint(uint64(search.ID), 10),
		map[string]any{"name": "Audited renamed", "shared": true}, owner)
	patch.SetPathValue("id", strconv.FormatUint(uint64(search.ID), 10))
	rec := httptest.NewRecorder()
	h.Update(rec, patch)
	if rec.Code != http.StatusOK {
		t.Fatalf("update failed: %s", rec.Body.String())
	}

	del := savedSearchRequest(t, http.MethodDelete, "/api/saved-searches/"+strconv.FormatUint(uint64(search.ID), 10), nil, owner)
	del.SetPathValue("id", strconv.FormatUint(uint64(search.ID), 10))
	rec = httptest.NewRecorder()
	h.Delete(rec, del)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete failed: %s", rec.Body.String())
	}

	var rows []db.EnterpriseAuditLog
	if err := gdb.Where("organization_id = ? AND action IN ?", org.ID,
		[]string{db.ActionSavedSearchCreated, db.ActionSavedSearchUpdated, db.ActionSavedSearchDeleted}).
		Order("id ASC").Find(&rows).Error; err != nil {
		t.Fatalf("load audit rows: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("audit rows = %d, want 3", len(rows))
	}
	for _, row := range rows {
		if strings.Contains(string(row.Details), "secret@example.com") {
			t.Errorf("%s audit details leak the raw filter value: %s", row.Action, row.Details)
		}
		var payload struct {
			Name        string   `json:"name"`
			Shared      bool     `json:"shared"`
			Filters     []string `json:"filters"`
			QuerySHA256 string   `json:"query_sha256"`
		}
		if err := json.Unmarshal(row.Details, &payload); err != nil {
			t.Fatalf("%s details: %v", row.Action, err)
		}
		if payload.QuerySHA256 == "" || len(payload.Filters) == 0 {
			t.Errorf("%s details missing digest/filter keys: %s", row.Action, row.Details)
		}
	}
	if rows[0].Action != db.ActionSavedSearchCreated || rows[2].Action != db.ActionSavedSearchDeleted {
		t.Errorf("audit actions = %s..%s", rows[0].Action, rows[2].Action)
	}

	status, err := gdb.VerifyEnterpriseAuditChain(org.ID)
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if !status.OK {
		t.Fatalf("enterprise audit chain broken: %+v", status)
	}
}

func TestSavedSearchPagesRender(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, _, org := newSavedSearchFixture(t)
	createSavedSearchViaAPI(t, h, savedSearchSession(org.ID, 2, db.RoleAdmin), "Shared phish", "verdict=PHISH", true)
	dashboard := NewDashboardHandler(h.gdb, nil, t.TempDir(), mailTestLogger())

	viewer := savedSearchSession(org.ID, 1, db.RoleViewer)
	for _, tc := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
	}{
		{"dashboard", dashboard.GetDashboard},
		{"quarantine", dashboard.GetQuarantine},
		{"mail", dashboard.GetMail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := mailRequest(t, "/")
			req = req.WithContext(auth.WithSession(req.Context(), viewer))
			rec := httptest.NewRecorder()
			tc.call(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			for _, want := range []string{
				"Saved searches", "Save current search", "Shared phish",
				"Alpine.data('savedSearches'",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("page is missing %q", want)
				}
			}
			if strings.Contains(body, "x-html") {
				t.Error("saved-search UI must not use x-html")
			}
		})
	}
}

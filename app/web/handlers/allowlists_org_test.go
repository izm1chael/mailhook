package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/db"
)

func postAllowlist(t *testing.T, h func(http.ResponseWriter, *http.Request), path, body string, orgID uint) *httptest.ResponseRecorder {
	t.Helper()
	req := requestForOrg(http.MethodPost, path, orgID, 1)
	req.Body = io.NopCloser(strings.NewReader(body))
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

// TestAllowlistsAreOrganizationScoped covers create, list and delete for both
// lists: entries are owned by the session organization, the same entry may
// exist in two organizations, and a foreign id is indistinguishable from a
// missing one.
func TestAllowlistsAreOrganizationScoped(t *testing.T) {
	gdb := newTestDB(t)
	orgA, orgB := twoTestOrgs(t, gdb)
	h := NewAllowlistsHandler(gdb, nil, orgScopeTestLogger())

	for _, tc := range []struct {
		name      string
		path      string
		body      string
		add       func(http.ResponseWriter, *http.Request)
		list      func(http.ResponseWriter, *http.Request)
		delete    func(http.ResponseWriter, *http.Request)
		remaining func(id uint) int64
	}{
		{
			name: "whitelist", path: "/api/whitelist", body: `{"entry":"shared@example.com"}`,
			add: h.AddWhitelist, list: h.ListWhitelist, delete: h.DeleteWhitelist,
			remaining: func(id uint) int64 {
				var n int64
				gdb.Model(&db.Whitelist{}).Where("id = ?", id).Count(&n)
				return n
			},
		},
		{
			name: "blocklist", path: "/api/blocklist", body: `{"entry":"shared@example.com"}`,
			add: h.AddBlocklist, list: h.ListBlocklist, delete: h.DeleteBlocklist,
			remaining: func(id uint) int64 {
				var n int64
				gdb.Model(&db.Blocklist{}).Where("id = ?", id).Count(&n)
				return n
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recA := postAllowlist(t, tc.add, tc.path, tc.body, orgA.ID)
			if recA.Code != http.StatusCreated {
				t.Fatalf("create in A = %d: %s", recA.Code, recA.Body.String())
			}
			var entryA struct {
				ID             uint `json:"ID"`
				OrganizationID uint `json:"OrganizationID"`
			}
			if err := json.NewDecoder(recA.Body).Decode(&entryA); err != nil {
				t.Fatalf("decode A: %v", err)
			}
			if entryA.OrganizationID != orgA.ID {
				t.Errorf("created organization = %d, want %d", entryA.OrganizationID, orgA.ID)
			}

			// The same value is a distinct entry in another organization...
			recB := postAllowlist(t, tc.add, tc.path, tc.body, orgB.ID)
			if recB.Code != http.StatusCreated {
				t.Fatalf("same entry in B = %d: %s", recB.Code, recB.Body.String())
			}
			var entryB struct {
				ID uint `json:"ID"`
			}
			if err := json.NewDecoder(recB.Body).Decode(&entryB); err != nil {
				t.Fatalf("decode B: %v", err)
			}
			// ...but a duplicate inside one organization still conflicts.
			if rec := postAllowlist(t, tc.add, tc.path, tc.body, orgA.ID); rec.Code != http.StatusConflict {
				t.Errorf("duplicate in A = %d, want %d", rec.Code, http.StatusConflict)
			}

			rec := httptest.NewRecorder()
			tc.list(rec, requestForOrg(http.MethodGet, tc.path, orgA.ID, 1))
			var listed []struct {
				ID             uint `json:"ID"`
				OrganizationID uint `json:"OrganizationID"`
			}
			if err := json.NewDecoder(rec.Body).Decode(&listed); err != nil {
				t.Fatalf("decode list: %v", err)
			}
			if len(listed) != 1 || listed[0].ID != entryA.ID || listed[0].OrganizationID != orgA.ID {
				t.Fatalf("list for A = %+v, want only entry %d", listed, entryA.ID)
			}

			// Deleting B's entry as A looks like a 404 and leaves it intact.
			rec = httptest.NewRecorder()
			tc.delete(rec, requestForOrg(http.MethodDelete, tc.path+"/"+uintString(entryB.ID), orgA.ID, 1))
			if rec.Code != http.StatusNotFound {
				t.Errorf("foreign delete = %d, want 404", rec.Code)
			}
			if remaining := tc.remaining(entryB.ID); remaining != 1 {
				t.Errorf("foreign entry was deleted (remaining = %d)", remaining)
			}

			// Deleting your own entry works.
			rec = httptest.NewRecorder()
			tc.delete(rec, requestForOrg(http.MethodDelete, tc.path+"/"+uintString(entryA.ID), orgA.ID, 1))
			if rec.Code != http.StatusOK {
				t.Errorf("own delete = %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func uintString(v uint) string {
	return strconv.FormatUint(uint64(v), 10)
}

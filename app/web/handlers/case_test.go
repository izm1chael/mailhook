package handlers

import (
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

func newCaseHandlerFixture(t *testing.T) (*CaseHandler, *db.DB, db.Organization) {
	t.Helper()
	gdb := newTestDB(t)
	org := defaultTestOrg(t, gdb)
	return NewCaseHandler(gdb, orgScopeTestLogger()), gdb, org
}

func caseReq(method, target, body string, orgID uint, role string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	return req.WithContext(auth.WithSession(req.Context(), &auth.Session{
		OrganizationID: orgID, UserID: 1, Username: "tester", Role: role,
	}))
}

func withPath(req *http.Request, values map[string]string) *http.Request {
	for key, value := range values {
		req.SetPathValue(key, value)
	}
	return req
}

func decodeCaseResponse[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return out
}

func seedCase(t *testing.T, gdb *db.DB, orgID uint, title, status, severity, assignee string) db.Case {
	t.Helper()
	c := db.Case{
		OrganizationID: orgID, Title: title, Status: status, Severity: severity,
		Assignee: assignee, CreatedBy: "user:tester",
	}
	if err := gdb.Create(&c).Error; err != nil {
		t.Fatalf("create case: %v", err)
	}
	return c
}

func casePathID(id uint) map[string]string {
	return map[string]string{"id": strconv.FormatUint(uint64(id), 10)}
}

func TestCaseCreateAndUpdate(t *testing.T) {
	h, gdb, org := newCaseHandlerFixture(t)

	rec := httptest.NewRecorder()
	h.CreateCase(rec, caseReq(http.MethodPost, "/api/cases",
		`{"title":"  Investigate CEO fraud  ","severity":"high"}`, org.ID, db.RoleAdmin))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d body = %s", rec.Code, rec.Body.String())
	}
	created := decodeCaseResponse[db.Case](t, rec)
	if created.ID == 0 || created.Title != "Investigate CEO fraud" ||
		created.Status != db.CaseStatusOpen || created.Severity != db.CaseSeverityHigh ||
		created.CreatedBy != "user:tester" {
		t.Fatalf("created case = %+v", created)
	}

	for _, body := range []string{
		`{"title":""}`,
		`{"title":"x","severity":"urgent"}`,
		`{"title":"x","status":"new"}`,
		fmt.Sprintf(`{"title":%q}`, strings.Repeat("a", db.CaseTitleMax+1)),
		fmt.Sprintf(`{"title":"x","assignee":%q}`, strings.Repeat("a", caseAssigneeMax+1)),
	} {
		rec := httptest.NewRecorder()
		h.CreateCase(rec, caseReq(http.MethodPost, "/api/cases", body, org.ID, db.RoleAdmin))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("create %q status = %d, want 400", body, rec.Code)
		}
	}

	// Exactly the title limit is accepted.
	rec = httptest.NewRecorder()
	h.CreateCase(rec, caseReq(http.MethodPost, "/api/cases",
		fmt.Sprintf(`{"title":%q}`, strings.Repeat("b", db.CaseTitleMax)), org.ID, db.RoleAdmin))
	if rec.Code != http.StatusCreated {
		t.Fatalf("max title create status = %d", rec.Code)
	}

	req := withPath(caseReq(http.MethodPatch, fmt.Sprintf("/api/cases/%d", created.ID),
		`{"status":"investigating","severity":"critical","assignee":"alice"}`, org.ID, db.RoleAnalyst), casePathID(created.ID))
	rec = httptest.NewRecorder()
	h.UpdateCase(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("update status = %d body = %s", rec.Code, rec.Body.String())
	}
	updated := decodeCaseResponse[caseRow](t, rec)
	if updated.Status != db.CaseStatusInvestigating || updated.Severity != db.CaseSeverityCritical || updated.Assignee != "alice" {
		t.Fatalf("updated = %+v", updated)
	}

	// A no-op PATCH writes no audit row.
	req = withPath(caseReq(http.MethodPatch, fmt.Sprintf("/api/cases/%d", created.ID),
		`{"status":"investigating"}`, org.ID, db.RoleAnalyst), casePathID(created.ID))
	rec = httptest.NewRecorder()
	h.UpdateCase(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("no-op update status = %d", rec.Code)
	}

	var audits []db.EnterpriseAuditLog
	if err := gdb.Where("resource_type = ? AND resource_id = ?", "case", strconv.FormatUint(uint64(created.ID), 10)).
		Order("id ASC").Find(&audits).Error; err != nil {
		t.Fatal(err)
	}
	var opened, changed int
	for _, audit := range audits {
		switch audit.Action {
		case db.ActionCaseOpened:
			opened++
		case db.ActionCaseUpdated:
			changed++
			var details map[string]any
			if err := json.Unmarshal(audit.Details, &details); err != nil {
				t.Fatal(err)
			}
			if details["field"] == nil || details["old"] == nil || details["new"] == nil {
				t.Fatalf("CASE_UPDATED details = %s, want field/old/new", audit.Details)
			}
		}
	}
	if opened != 1 || changed != 3 {
		t.Fatalf("CASE_OPENED/CASE_UPDATED = %d/%d, want 1/3", opened, changed)
	}
	status, err := gdb.VerifyEnterpriseAuditChain(org.ID)
	if err != nil || !status.OK {
		t.Fatalf("audit chain = %+v err = %v, want intact", status, err)
	}
}

func TestCaseListFiltersAndPagination(t *testing.T) {
	h, gdb, org := newCaseHandlerFixture(t)
	other, err := gdb.EnsureOrganization("case-list-other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	open := seedCase(t, gdb, org.ID, "Invoice phish wave", db.CaseStatusOpen, db.CaseSeverityHigh, "alice")
	closed := seedCase(t, gdb, org.ID, "ATO resolved", db.CaseStatusClosed, db.CaseSeverityLow, "bob")
	foreign := seedCase(t, gdb, other.ID, "Other tenant", db.CaseStatusOpen, db.CaseSeverityCritical, "alice")
	for id, updated := range map[uint]time.Time{
		open.ID: now.Add(-48 * time.Hour), closed.ID: now, foreign.ID: now,
	} {
		if err := gdb.Model(&db.Case{}).Where("id = ?", id).UpdateColumn("updated_at", updated).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := gdb.Create(&db.CaseTag{CaseID: open.ID, Tag: "phish"}).Error; err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		query string
		want  []uint
	}{
		{"all org only", "", []uint{closed.ID, open.ID}},
		{"status", "?status=open", []uint{open.ID}},
		{"severity", "?severity=low", []uint{closed.ID}},
		{"assignee", "?assignee=bob", []uint{closed.ID}},
		{"tag", "?tag=PHISH", []uint{open.ID}},
		{"q", "?q=invoice", []uint{open.ID}},
		{"from date", "?from_date=" + now.Add(-24*time.Hour).Format("2006-01-02"), []uint{closed.ID}},
		{"to date", "?to_date=" + now.Add(-24*time.Hour).Format("2006-01-02"), []uint{open.ID}},
		{"invalid enum ignored", "?status=bogus", []uint{closed.ID, open.ID}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ListCases(rec, caseReq(http.MethodGet, "/api/cases"+tc.query, "", org.ID, db.RoleAdmin))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
			}
			var payload struct {
				Total int64     `json:"total"`
				Cases []caseRow `json:"cases"`
			}
			payload = decodeCaseResponse[struct {
				Total int64     `json:"total"`
				Cases []caseRow `json:"cases"`
			}](t, rec)
			if int(payload.Total) != len(tc.want) || len(payload.Cases) != len(tc.want) {
				t.Fatalf("total/cases = %d/%d, want %d", payload.Total, len(payload.Cases), len(tc.want))
			}
			for i, want := range tc.want {
				if payload.Cases[i].ID != want {
					t.Fatalf("case[%d] = %d, want %d", i, payload.Cases[i].ID, want)
				}
			}
		})
	}

	// Tag and link-count projections on the list row.
	rec := httptest.NewRecorder()
	h.ListCases(rec, caseReq(http.MethodGet, "/api/cases?tag=phish", "", org.ID, db.RoleAdmin))
	row := decodeCaseResponse[struct {
		Cases []caseRow `json:"cases"`
	}](t, rec).Cases[0]
	if len(row.Tags) != 1 || row.Tags[0] != "phish" || row.LinkCount != 0 {
		t.Fatalf("projected row = %+v", row)
	}

	// Pagination keeps the ordering stable and bounds the page size.
	rec = httptest.NewRecorder()
	h.ListCases(rec, caseReq(http.MethodGet, "/api/cases?page_size=1&page=2", "", org.ID, db.RoleAdmin))
	paged := decodeCaseResponse[struct {
		Total int64     `json:"total"`
		Pages int       `json:"pages"`
		Cases []caseRow `json:"cases"`
	}](t, rec)
	if paged.Total != 2 || paged.Pages != 2 || len(paged.Cases) != 1 || paged.Cases[0].ID != open.ID {
		t.Fatalf("paged = %+v, want second row (oldest updated) on page 2", paged)
	}
}

func TestCaseCrossOrganizationNotFound(t *testing.T) {
	h, gdb, org := newCaseHandlerFixture(t)
	other, err := gdb.EnsureOrganization("case-cross-other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	foreign := seedCase(t, gdb, other.ID, "Foreign case", db.CaseStatusOpen, db.CaseSeverityHigh, "")
	ownScan := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct"})

	id := casePathID(foreign.ID)
	type call struct {
		name    string
		handler func(http.ResponseWriter, *http.Request)
		req     *http.Request
	}
	calls := []call{
		{"get api", h.GetCaseAPI, withPath(caseReq(http.MethodGet, "/api/cases/1", "", org.ID, db.RoleAdmin), id)},
		{"update", h.UpdateCase, withPath(caseReq(http.MethodPatch, "/api/cases/1", `{"status":"closed"}`, org.ID, db.RoleAdmin), id)},
		{"note", h.AddNote, withPath(caseReq(http.MethodPost, "/api/cases/1/notes", `{"body":"hello"}`, org.ID, db.RoleAdmin), id)},
		{"link", h.AddLink, withPath(caseReq(http.MethodPost, "/api/cases/1/links",
			fmt.Sprintf(`{"link_type":"scan","link_id":%d}`, ownScan.ID), org.ID, db.RoleAdmin), id)},
		{"tag", h.AddTag, withPath(caseReq(http.MethodPost, "/api/cases/1/tags", `{"tag":"x"}`, org.ID, db.RoleAdmin), id)},
		{"remove tag", h.RemoveTag, withPath(caseReq(http.MethodDelete, "/api/cases/1/tags/x", "", org.ID, db.RoleAdmin),
			map[string]string{"id": strconv.FormatUint(uint64(foreign.ID), 10), "tag": "x"})},
		{"remove link", h.RemoveLink, withPath(caseReq(http.MethodDelete, "/api/cases/1/links/1", "", org.ID, db.RoleAdmin),
			map[string]string{"id": strconv.FormatUint(uint64(foreign.ID), 10), "linkID": "1"})},
	}
	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tc.handler(rec, tc.req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404 (body %s)", rec.Code, rec.Body.String())
			}
		})
	}
	// The page hides a foreign case behind a 404 too.
	rec := httptest.NewRecorder()
	h.GetCase(rec, withPath(caseReq(http.MethodGet, "/cases/1", "", org.ID, db.RoleAdmin), id))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("page status = %d, want 404", rec.Code)
	}
	// Nothing foreign was mutated.
	var notes, links, tags int64
	gdb.Model(&db.CaseNote{}).Where("case_id = ?", foreign.ID).Count(&notes)
	gdb.Model(&db.CaseLink{}).Where("case_id = ?", foreign.ID).Count(&links)
	gdb.Model(&db.CaseTag{}).Where("case_id = ?", foreign.ID).Count(&tags)
	if notes+links+tags != 0 {
		t.Fatalf("foreign case was mutated: notes=%d links=%d tags=%d", notes, links, tags)
	}
}

func TestCaseDetailBoundsLinksAndNotes(t *testing.T) {
	h, gdb, org := newCaseHandlerFixture(t)
	c := seedCase(t, gdb, org.ID, "Bounded", db.CaseStatusOpen, db.CaseSeverityHigh, "")
	for i := 1; i <= caseLinksPerType+5; i++ {
		if err := gdb.Create(&db.CaseLink{
			CaseID: c.ID, LinkType: db.CaseLinkScan, LinkID: uint(1000 + i),
			AddedBy: "user:tester", CreatedAt: time.Now().UTC(),
		}).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= caseNotesPage+5; i++ {
		if err := gdb.Create(&db.CaseNote{
			CaseID: c.ID, Author: "user:tester", Body: fmt.Sprintf("note %d", i), CreatedAt: time.Now().UTC(),
		}).Error; err != nil {
			t.Fatal(err)
		}
	}

	rec := httptest.NewRecorder()
	h.GetCaseAPI(rec, withPath(caseReq(http.MethodGet, "/api/cases/1", "", org.ID, db.RoleViewer), casePathID(c.ID)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	detail := decodeCaseResponse[caseDetail](t, rec)
	var scanGroup *caseLinkGroup
	for i := range detail.LinkGroups {
		if detail.LinkGroups[i].Type == db.CaseLinkScan {
			scanGroup = &detail.LinkGroups[i]
		}
	}
	if scanGroup == nil || scanGroup.Total != caseLinksPerType+5 || len(scanGroup.Links) != caseLinksPerType {
		t.Fatalf("scan group = %+v, want total %d bounded to %d", scanGroup, caseLinksPerType+5, caseLinksPerType)
	}
	if detail.NoteTotal != int64(caseNotesPage+5) || len(detail.Notes) != caseNotesPage {
		t.Fatalf("notes = %d of %d, want %d of %d", len(detail.Notes), detail.NoteTotal, caseNotesPage, caseNotesPage+5)
	}
	if detail.Notes[0].Body != "note 6" || detail.Notes[len(detail.Notes)-1].Body != fmt.Sprintf("note %d", caseNotesPage+5) {
		t.Fatalf("notes window = %q .. %q, want the newest %d in ascending order",
			detail.Notes[0].Body, detail.Notes[len(detail.Notes)-1].Body, caseNotesPage)
	}
}

func TestCaseLinkLifecycle(t *testing.T) {
	h, gdb, org := newCaseHandlerFixture(t)
	other, err := gdb.EnsureOrganization("case-link-other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	first := seedCase(t, gdb, org.ID, "First", db.CaseStatusOpen, db.CaseSeverityHigh, "")
	second := seedCase(t, gdb, org.ID, "Second", db.CaseStatusOpen, db.CaseSeverityLow, "")
	scan := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct"})
	foreign := createScan(t, gdb, &db.Scan{OrganizationID: other.ID, AccountName: "other"})

	add := func(caseID, scanID uint) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.AddLink(rec, withPath(caseReq(http.MethodPost, "/api/cases/1/links",
			fmt.Sprintf(`{"link_type":"scan","link_id":%d}`, scanID), org.ID, db.RoleAnalyst), casePathID(caseID)))
		return rec
	}

	if rec := add(first.ID, foreign.ID); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign target status = %d, want 404", rec.Code)
	}
	if rec := add(first.ID, 999999); rec.Code != http.StatusNotFound {
		t.Fatalf("missing target status = %d, want 404", rec.Code)
	}
	rec := httptest.NewRecorder()
	h.AddLink(rec, withPath(caseReq(http.MethodPost, "/api/cases/1/links", `{"link_type":"bogus","link_id":1}`, org.ID, db.RoleAnalyst), casePathID(first.ID)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid type status = %d, want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.AddLink(rec, withPath(caseReq(http.MethodPost, "/api/cases/1/links", `{"link_type":"scan","link_id":0}`, org.ID, db.RoleAnalyst), casePathID(first.ID)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("zero target status = %d, want 400", rec.Code)
	}

	rec = add(first.ID, scan.ID)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add status = %d body = %s", rec.Code, rec.Body.String())
	}
	link := decodeCaseResponse[db.CaseLink](t, rec)
	if rec := add(first.ID, scan.ID); rec.Code != http.StatusOK {
		t.Fatalf("idempotent add status = %d, want 200", rec.Code)
	}
	if rec := add(second.ID, scan.ID); rec.Code != http.StatusConflict {
		t.Fatalf("conflicting add status = %d, want 409", rec.Code)
	}

	// The detail projection resolves a scan link to its evidence URLs.
	rec = httptest.NewRecorder()
	h.GetCaseAPI(rec, withPath(caseReq(http.MethodGet, "/api/cases/1", "", org.ID, db.RoleViewer), casePathID(first.ID)))
	detail := decodeCaseResponse[caseDetail](t, rec)
	var resolved *caseLinkRow
	for i := range detail.LinkGroups {
		if detail.LinkGroups[i].Type == db.CaseLinkScan && len(detail.LinkGroups[i].Links) > 0 {
			resolved = &detail.LinkGroups[i].Links[0]
		}
	}
	if resolved == nil {
		t.Fatal("scan link was not projected")
	}
	if want := fmt.Sprintf("/?scan=%d", scan.ID); resolved.Href != want {
		t.Fatalf("scan href = %q, want %q", resolved.Href, want)
	}
	if want := fmt.Sprintf("/api/eml/%d", scan.ID); resolved.AltHref != want {
		t.Fatalf("scan alt href = %q, want %q", resolved.AltHref, want)
	}

	remove := func(caseID, linkID uint) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.RemoveLink(rec, withPath(caseReq(http.MethodDelete, "/api/cases/1/links/1", "", org.ID, db.RoleAnalyst),
			map[string]string{"id": strconv.FormatUint(uint64(caseID), 10), "linkID": strconv.FormatUint(uint64(linkID), 10)}))
		return rec
	}
	if rec := remove(first.ID, link.ID); rec.Code != http.StatusNoContent {
		t.Fatalf("remove status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec := remove(first.ID, link.ID); rec.Code != http.StatusNotFound {
		t.Fatalf("second remove status = %d, want 404", rec.Code)
	}

	var added, removed int64
	gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ?", db.ActionCaseLinkAdded).Count(&added)
	gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ?", db.ActionCaseLinkRemoved).Count(&removed)
	if added != 1 || removed != 1 {
		t.Fatalf("CASE_LINK_ADDED/REMOVED = %d/%d, want 1/1", added, removed)
	}
}

func TestCaseTagIdempotence(t *testing.T) {
	h, gdb, org := newCaseHandlerFixture(t)
	c := seedCase(t, gdb, org.ID, "Tagged", db.CaseStatusOpen, db.CaseSeverityMedium, "")
	add := func(raw string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"tag": raw})
		rec := httptest.NewRecorder()
		h.AddTag(rec, withPath(caseReq(http.MethodPost, "/api/cases/1/tags", string(body), org.ID, db.RoleAnalyst), casePathID(c.ID)))
		return rec
	}
	if rec := add("Phish"); rec.Code != http.StatusCreated {
		t.Fatalf("first add status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec := add("  phish "); rec.Code != http.StatusOK {
		t.Fatalf("second add status = %d, want 200", rec.Code)
	}
	var tags []db.CaseTag
	if err := gdb.Where("case_id = ?", c.ID).Find(&tags).Error; err != nil {
		t.Fatal(err)
	}
	if len(tags) != 1 || tags[0].Tag != "phish" {
		t.Fatalf("tags = %+v, want one normalized phish tag", tags)
	}
	var added int64
	gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ?", db.ActionCaseTagAdded).Count(&added)
	if added != 1 {
		t.Fatalf("CASE_TAG_ADDED = %d, want 1", added)
	}
	if rec := add(strings.Repeat("a", caseTagMaxBytes+1)); rec.Code != http.StatusBadRequest {
		t.Fatalf("long tag status = %d, want 400", rec.Code)
	}
	if rec := add("bad\x01tag"); rec.Code != http.StatusBadRequest {
		t.Fatalf("control tag status = %d, want 400", rec.Code)
	}

	remove := func(tag string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.RemoveTag(rec, withPath(caseReq(http.MethodDelete, "/api/cases/1/tags/"+tag, "", org.ID, db.RoleAnalyst),
			map[string]string{"id": strconv.FormatUint(uint64(c.ID), 10), "tag": tag}))
		return rec
	}
	if rec := remove("PHISH"); rec.Code != http.StatusNoContent {
		t.Fatalf("remove status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec := remove("phish"); rec.Code != http.StatusNotFound {
		t.Fatalf("second remove status = %d, want 404", rec.Code)
	}
}

func TestCaseNoteSizeAndAudit(t *testing.T) {
	h, gdb, org := newCaseHandlerFixture(t)
	c := seedCase(t, gdb, org.ID, "Notes", db.CaseStatusOpen, db.CaseSeverityHigh, "")
	note := func(body string) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(map[string]string{"body": body})
		rec := httptest.NewRecorder()
		h.AddNote(rec, withPath(caseReq(http.MethodPost, "/api/cases/1/notes", string(payload), org.ID, db.RoleAnalyst), casePathID(c.ID)))
		return rec
	}
	if rec := note(strings.Repeat("a", caseNoteMaxBytes)); rec.Code != http.StatusCreated {
		t.Fatalf("max note status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec := note(strings.Repeat("a", caseNoteMaxBytes+1)); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized note status = %d, want 400", rec.Code)
	}
	if rec := note("   "); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty note status = %d, want 400", rec.Code)
	}

	const secret = "token-should-never-be-audited"
	if rec := note(secret); rec.Code != http.StatusCreated {
		t.Fatalf("secret note status = %d", rec.Code)
	}
	var audits []db.EnterpriseAuditLog
	if err := gdb.Where("action = ?", db.ActionCaseNoteAdded).Order("id ASC").Find(&audits).Error; err != nil {
		t.Fatal(err)
	}
	if len(audits) != 2 {
		t.Fatalf("CASE_NOTE_ADDED = %d, want 2", len(audits))
	}
	for _, audit := range audits {
		if strings.Contains(string(audit.Details), secret) {
			t.Fatalf("audit leaked the note body: %s", audit.Details)
		}
		var details map[string]any
		if err := json.Unmarshal(audit.Details, &details); err != nil {
			t.Fatal(err)
		}
		if details["note_id"] == nil || details["length"] == nil {
			t.Fatalf("audit details = %s, want note_id and length", audit.Details)
		}
	}
	var notes int64
	gdb.Model(&db.CaseNote{}).Where("case_id = ?", c.ID).Count(&notes)
	if notes != 2 {
		t.Fatalf("notes = %d, want 2", notes)
	}
}

func TestCaseMutationsRequireRoleAndCSRF(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, gdb, org := newCaseHandlerFixture(t)
	c := seedCase(t, gdb, org.ID, "Roles", db.CaseStatusOpen, db.CaseSeverityHigh, "")
	store := auth.NewStore(time.Hour)
	secret := []byte("0123456789abcdef0123456789abcdef")
	mw := auth.NewMiddleware(store, nil, secret, false)
	protected := mw.RequireRole(db.RoleAdmin, db.RoleAnalyst)(mw.CSRF(h.AddNote))

	for i, tc := range []struct {
		role string
		want int
	}{
		{db.RoleViewer, http.StatusForbidden},
		{db.RoleAuditor, http.StatusForbidden},
		{db.RoleAnalyst, http.StatusCreated},
		{db.RoleAdmin, http.StatusCreated},
	} {
		token := store.CreateUser(uint(i+1), org.ID, "user-"+tc.role, tc.role, "127.0.0.1")
		cookie, header := signedCampaignCSRF(secret, fmt.Sprintf("0a1b2c3d%d", i))
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/cases/%d/notes", c.ID),
			strings.NewReader(`{"body":"role test"}`))
		req.SetPathValue("id", strconv.FormatUint(uint64(c.ID), 10))
		req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
		req.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: cookie})
		req.Header.Set("X-CSRF-Token", header)
		rec := httptest.NewRecorder()
		protected(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s status = %d, want %d (body %s)", tc.role, rec.Code, tc.want, rec.Body.String())
		}
	}

	// An admin without the CSRF token is rejected.
	token := store.CreateUser(99, org.ID, "admin-no-csrf", db.RoleAdmin, "127.0.0.1")
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/cases/%d/notes", c.ID), strings.NewReader(`{"body":"x"}`))
	req.SetPathValue("id", strconv.FormatUint(uint64(c.ID), 10))
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
	rec := httptest.NewRecorder()
	protected(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin without CSRF status = %d, want 403", rec.Code)
	}

	// The page is readable by auditor but not viewer.
	page := mw.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(h.GetCases)
	auditorToken := store.CreateUser(100, org.ID, "auditor", db.RoleAuditor, "127.0.0.1")
	req = httptest.NewRequest(http.MethodGet, "/cases", nil)
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: auditorToken})
	rec = httptest.NewRecorder()
	page(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("auditor page status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	viewerToken := store.CreateUser(101, org.ID, "viewer", db.RoleViewer, "127.0.0.1")
	req = httptest.NewRequest(http.MethodGet, "/cases", nil)
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: viewerToken})
	rec = httptest.NewRecorder()
	page(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer page status = %d, want 403", rec.Code)
	}
}

func TestCasePagesRenderAndEscape(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, gdb, org := newCaseHandlerFixture(t)
	c := seedCase(t, gdb, org.ID, `<script>alert(1)</script>`, db.CaseStatusOpen, db.CaseSeverityHigh, "")
	if err := gdb.Create(&db.CaseTag{CaseID: c.ID, Tag: `<b>tag</b>`}).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&db.CaseNote{
		CaseID: c.ID, Author: "user:tester", Body: `<img src=x onerror=alert(1)>`, CreatedAt: time.Now().UTC(),
	}).Error; err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.GetCases(rec, caseReq(http.MethodGet, "/cases", "", org.ID, db.RoleAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d body = %s", rec.Code, rec.Body.String())
	}
	list := rec.Body.String()
	if !strings.Contains(list, "&lt;script&gt;alert(1)&lt;/script&gt;") || strings.Contains(list, "<script>alert(1)</script>") {
		t.Fatalf("list did not escape the case title")
	}
	if !strings.Contains(list, "&lt;b&gt;tag&lt;/b&gt;") {
		t.Fatalf("list did not escape the tag")
	}

	rec = httptest.NewRecorder()
	h.GetCase(rec, withPath(caseReq(http.MethodGet, "/cases/1", "", org.ID, db.RoleAdmin), casePathID(c.ID)))
	if rec.Code != http.StatusOK {
		t.Fatalf("detail status = %d body = %s", rec.Code, rec.Body.String())
	}
	detail := rec.Body.String()
	if strings.Contains(detail, "<img src=x onerror=alert(1)>") || !strings.Contains(detail, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Fatalf("detail did not escape the note body")
	}
	if strings.Contains(detail, "x-html") {
		t.Fatalf("detail uses x-html")
	}

	// A read-only role renders the same page without the editor.
	rec = httptest.NewRecorder()
	h.GetCase(rec, withPath(caseReq(http.MethodGet, "/cases/1", "", org.ID, db.RoleAuditor), casePathID(c.ID)))
	if rec.Code != http.StatusOK {
		t.Fatalf("auditor detail status = %d body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "caseEditor(") {
		t.Fatalf("auditor detail rendered the editor")
	}
}

func TestCampaignDetailShowsLinkedCase(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, gdb, org, _ := newCampaignHandlerFixture(t)
	campaign := createCampaignForHandler(t, gdb, org.ID, "url:case-badge", db.VerdictPhish, db.CampaignStatusOpen)
	c, err := db.EnsureCaseForLink(gdb, db.CaseSeed{
		OrganizationID: org.ID, Title: "PHISH campaign: url:case-badge",
		Severity: db.CaseSeverityHigh, LinkType: db.CaseLinkCampaign,
		LinkID: campaign.ID, Actor: "system:campaign",
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.GetCampaign(rec, requestForOrg(http.MethodGet, fmt.Sprintf("/campaigns/%d", campaign.ID), org.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), fmt.Sprintf("Case #%d", c.ID)) {
		t.Fatalf("campaign detail does not link case %d", c.ID)
	}
}

func TestATOPageShowsCaseLink(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	org := defaultTestOrg(t, gdb)
	event := seedHandlerATOEvent(t, gdb, org.ID, "alice@example.com", "inbox_rule_forward", db.ATOSeverityCritical, db.ATOStatusOpen)
	c, err := db.EnsureCaseForLink(gdb, db.CaseSeed{
		OrganizationID: org.ID, Title: "ATO: inbox_rule_forward on alice@example.com",
		Severity: db.CaseSeverityCritical, LinkType: db.CaseLinkATOEvent,
		LinkID: event.ID, Actor: "system:ato",
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewATOHandler(gdb, orgScopeTestLogger())
	rec := httptest.NewRecorder()
	handler.GetPage(rec, atoRequest(http.MethodGet, "/ato", org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), fmt.Sprintf("/cases/%d", c.ID)) {
		t.Fatalf("ato page does not link case %d", c.ID)
	}
}

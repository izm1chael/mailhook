package handlers

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/util"
	"github.com/izm1chael/mailhook/web"
)

func seedScanBody(t *testing.T, gdb *db.DB, scan *db.Scan, content string) {
	t.Helper()
	body := &db.ScanBody{
		ScanID:         scan.ID,
		OrganizationID: scan.OrganizationID,
		Content:        content,
		ContentBytes:   len(content),
		Extractor:      db.BodyExtractorV1,
		IndexedAt:      time.Now().UTC(),
	}
	if err := gdb.Create(body).Error; err != nil {
		t.Fatalf("create scan body: %v", err)
	}
}

// listScans decodes the /api/scans response into scope, total and ids.
func listScans(t *testing.T, h *EmailsHandler, target string, orgID uint) (string, int64, []uint) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ListScans(rec, requestForOrg(http.MethodGet, target, orgID, 7))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Total       int64  `json:"total"`
		SearchScope string `json:"search_scope"`
		Scans       []struct {
			ID uint `json:"ID"`
		} `json:"scans"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	ids := make([]uint, len(resp.Scans))
	for i, scan := range resp.Scans {
		ids[i] = scan.ID
	}
	return resp.SearchScope, resp.Total, ids
}

func TestListScansBodyScope(t *testing.T) {
	gdb := newTestDB(t)
	if !db.BodySearchAvailable(gdb.DB) {
		t.Skip("body search index unavailable (SQLite driver built without FTS5)")
	}
	orgA, orgB := twoTestOrgs(t, gdb)

	bodyMatch := createScan(t, gdb, &db.Scan{
		OrganizationID: orgA.ID, AccountName: "a@example.com", Subject: "metadata has invoice",
		MessageID: "<body1@test>", Verdict: db.VerdictClean, Status: db.StatusInbox,
	})
	createScan(t, gdb, &db.Scan{
		OrganizationID: orgA.ID, AccountName: "a@example.com", Subject: "invoice only in subject",
		MessageID: "<body2@test>", Verdict: db.VerdictClean, Status: db.StatusInbox,
	})
	foreign := createScan(t, gdb, &db.Scan{
		OrganizationID: orgB.ID, AccountName: "b@example.com", Subject: "foreign",
		MessageID: "<body3@test>", Verdict: db.VerdictClean, Status: db.StatusInbox,
	})
	seedScanBody(t, gdb, bodyMatch, "quarterly invoice needle")
	seedScanBody(t, gdb, foreign, "quarterly invoice needle")

	h := NewEmailsHandler(gdb, nil)

	scope, total, ids := listScans(t, h, "/api/scans?q=invoice&body=1", orgA.ID)
	if scope != db.SearchScopeBody || total != 1 || len(ids) != 1 || ids[0] != bodyMatch.ID {
		t.Fatalf("body scope = %q total %d ids %v, want body/1/[%d]", scope, total, ids, bodyMatch.ID)
	}

	// Without body=1 the metadata index is searched: both org A subjects match.
	scope, total, _ = listScans(t, h, "/api/scans?q=invoice", orgA.ID)
	if scope != db.SearchScopeMetadata || total != 2 {
		t.Errorf("metadata scope = %q total %d, want metadata/2", scope, total)
	}

	// body is only meaningful with q: alone it changes nothing.
	scope, total, _ = listScans(t, h, "/api/scans?body=1", orgA.ID)
	if scope != db.SearchScopeMetadata || total != 2 {
		t.Errorf("body without q = %q total %d, want metadata/2", scope, total)
	}

	// body=1 excludes the metadata-only match even when its subject matches.
	if _, total, _ := listScans(t, h, "/api/scans?q=invoice&body=1&subject=only", orgA.ID); total != 0 {
		t.Errorf("body+subject filter total = %d, want 0", total)
	}

	// The CSV export honours the same scope.
	rec := httptest.NewRecorder()
	h.Export(rec, requestForOrg(http.MethodGet, "/api/export?q=invoice&body=1", orgA.ID, 7))
	rows, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(rows) != 2 || rows[1][0] != fmt.Sprintf("%d", bodyMatch.ID) {
		t.Errorf("export rows = %v, want header + body match %d", rows, bodyMatch.ID)
	}
}

func TestBodySearchAuditRedactsTerms(t *testing.T) {
	gdb := newTestDB(t)
	if !db.BodySearchAvailable(gdb.DB) {
		t.Skip("body search index unavailable (SQLite driver built without FTS5)")
	}
	orgA, _ := twoTestOrgs(t, gdb)
	scan := createScan(t, gdb, &db.Scan{
		OrganizationID: orgA.ID, AccountName: "a@example.com", Subject: "s",
		MessageID: "<audit-body@test>", Verdict: db.VerdictClean, Status: db.StatusInbox,
	})
	seedScanBody(t, gdb, scan, "secret invoice")

	h := NewEmailsHandler(gdb, nil)
	req := requestForOrg(http.MethodGet,
		"/api/scans?"+url.Values{"q": {"secret invoice"}, "body": {"1"}, "verdict": {"CLEAN"}}.Encode(),
		orgA.ID, 7)
	rec := httptest.NewRecorder()
	h.ListScans(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}

	var entry db.EnterpriseAuditLog
	if err := gdb.Where("action = ?", db.ActionEMLBodySearch).First(&entry).Error; err != nil {
		t.Fatalf("body search audit row missing: %v", err)
	}
	if entry.ResourceType != "scan_search" || entry.Actor != "user:tester" {
		t.Errorf("audit = %+v, want resource scan_search actor user:tester", entry)
	}
	details := string(entry.Details)
	for _, raw := range []string{"secret", "invoice"} {
		if strings.Contains(details, raw) {
			t.Errorf("audit details leak the raw term %q: %s", raw, details)
		}
	}
	var payload map[string]any
	if err := json.Unmarshal(entry.Details, &payload); err != nil {
		t.Fatalf("decode details: %v", err)
	}
	if payload["terms_sha256"] == "" || payload["term_count"] != float64(2) || payload["result_count"] != float64(1) {
		t.Errorf("audit details = %v, want hash, 2 terms, 1 result", payload)
	}
	filters, _ := payload["filters"].(map[string]any)
	if filters["body"] != "1" || filters["verdict"] != "CLEAN" {
		t.Errorf("audit filters = %v, want body=1 verdict=CLEAN", filters)
	}
	if _, ok := filters["q"]; ok {
		t.Error("audit filters contain the raw q value")
	}
}

// TestQuarantineTemplateEscapesSnippet renders an attacker-controlled snippet:
// only the <mark> tags survive, everything else is escaped by SafeHighlight.
func TestQuarantineTemplateEscapesSnippet(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	data := map[string]interface{}{
		"Filters":        map[string]string{},
		"VerdictOptions": []string{},
		"Pages":          1,
		"Page":           1,
		"Scans": []db.ScanSearchHit{{
			Scan:          db.Scan{ID: 1, Subject: "s"},
			SearchSnippet: `<script>alert(1)</script><mark>invoice</mark>`,
		}},
		"Highlight": util.SafeHighlight,
	}
	var buf bytes.Buffer
	if err := web.Templates.ExecuteTemplate(&buf, "quarantine.html", data); err != nil {
		t.Fatalf("execute quarantine.html: %v", err)
	}
	body := buf.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Error("snippet script tag was rendered unescaped")
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Error("snippet script tag is not escaped")
	}
	if !strings.Contains(body, "<mark>invoice</mark>") {
		t.Error("snippet mark tags are not preserved")
	}
}

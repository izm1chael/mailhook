package handlers

import (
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
)

func TestSearchScansCombinesFiltersAndOrganizationScope(t *testing.T) {
	gdb := newTestDB(t)
	orgA, orgB := twoTestOrgs(t, gdb)
	now := time.Now()
	createScan(t, gdb, &db.Scan{
		OrganizationID: orgA.ID, AccountName: "a@example.com", Subject: "Invoice payment",
		From: "billing@evil.test", To: "a@example.com", MessageID: "<s1@evil.test>",
		Verdict: db.VerdictPhish, Status: db.StatusQuarantined, CreatedAt: now.Add(-2 * time.Hour),
	})
	createScan(t, gdb, &db.Scan{
		OrganizationID: orgA.ID, AccountName: "a@example.com", Subject: "Invoice draft",
		From: "billing@good.test", To: "a@example.com", MessageID: "<s2@good.test>",
		Verdict: db.VerdictClean, Status: db.StatusInbox, CreatedAt: now.Add(-72 * time.Hour),
	})
	createScan(t, gdb, &db.Scan{
		OrganizationID: orgB.ID, AccountName: "b@example.com", Subject: "Invoice payment",
		From: "billing@evil.test", To: "b@example.com", MessageID: "<s3@evil.test>",
		Verdict: db.VerdictPhish, Status: db.StatusQuarantined, CreatedAt: now,
	})

	h := NewEmailsHandler(gdb, nil)
	list := func(values url.Values) (int64, []db.Scan) {
		t.Helper()
		req := requestForOrg(http.MethodGet, "/api/scans?"+values.Encode(), orgA.ID, 1)
		rec := httptest.NewRecorder()
		h.ListScans(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Total int64     `json:"total"`
			Scans []db.Scan `json:"scans"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp.Total, resp.Scans
	}

	cases := []struct {
		name  string
		query url.Values
		want  int64
	}{
		{"free text is organization scoped", url.Values{"q": {"invoice"}}, 2},
		{"combined with verdict", url.Values{"q": {"invoice"}, "verdict": {"phish"}}, 1},
		{"combined with status", url.Values{"q": {"invoice"}, "status": {"inbox"}}, 1},
		{"combined with account", url.Values{"q": {"invoice"}, "account": {"a@"}}, 2},
		{"combined with date window", url.Values{"q": {"invoice"}, "from_date": {now.Add(-48 * time.Hour).Format("2006-01-02")}}, 1},
		{"multi-term narrows", url.Values{"q": {"invoice payment"}}, 1},
		{"no match", url.Values{"q": {"nonexistent"}}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			total, scans := list(tc.query)
			if total != tc.want || int64(len(scans)) != tc.want {
				t.Fatalf("total=%d len=%d, want %d", total, len(scans), tc.want)
			}
			for _, scan := range scans {
				if scan.OrganizationID != orgA.ID {
					t.Errorf("scan %d leaked organization %d", scan.ID, scan.OrganizationID)
				}
			}
		})
	}
}

func TestSearchScansPagination(t *testing.T) {
	gdb := newTestDB(t)
	for i := 0; i < 5; i++ {
		createScan(t, gdb, &db.Scan{
			AccountName: "a@example.com",
			Subject:     fmt.Sprintf("paged invoice %d", i),
			MessageID:   fmt.Sprintf("<page%d@example.test>", i),
			CreatedAt:   time.Now().Add(time.Duration(i) * time.Minute),
		})
	}
	h := NewEmailsHandler(gdb, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/scans?q=invoice&page_size=2&page=2", nil)
	rec := httptest.NewRecorder()
	h.ListScans(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Total int64     `json:"total"`
		Page  int       `json:"page"`
		Pages int       `json:"pages"`
		Scans []db.Scan `json:"scans"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Total != 5 || resp.Page != 2 || resp.Pages != 3 || len(resp.Scans) != 2 {
		t.Fatalf("pagination = %+v, want total 5 page 2 pages 3 len 2", resp)
	}
}

func TestSearchScansInjectionSafety(t *testing.T) {
	gdb := newTestDB(t)
	want := createScan(t, gdb, &db.Scan{
		AccountName: "a@example.com", Subject: "Quarterly invoice",
		From: "billing@evil.test", MessageID: "<inj1@evil.test>",
	})
	createScan(t, gdb, &db.Scan{
		AccountName: "b@example.com", Subject: "Lunch",
		From: "boss@good.test", MessageID: "<inj2@good.test>",
	})
	h := NewEmailsHandler(gdb, nil)

	for _, raw := range []string{
		`"`, `""`, `invoice" OR "lunch`, `invoice OR lunch`, `-lunch`, `NEVER`,
		`NEAR(invoice lunch)`, `subject:lunch`, `(invoice`, `invoice)`, `invoice*`,
		`"; DROP TABLE scans; --`, `%`, `_`,
	} {
		t.Run(raw, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/scans?"+url.Values{"q": {raw}}.Encode(), nil)
			rec := httptest.NewRecorder()
			h.ListScans(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("q=%q status = %d: %s", raw, rec.Code, rec.Body.String())
			}
			var resp struct {
				Scans []db.Scan `json:"scans"`
			}
			if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			for _, scan := range resp.Scans {
				// Quoted terms are literal text: the only rows a query may
				// match are ones containing its words. "-lunch" tokenizes to
				// lunch, so allow the lunch row whenever the input names it.
				if scan.ID != want.ID && !strings.Contains(strings.ToLower(raw), "lunch") {
					t.Errorf("q=%q matched unrelated scan %d", raw, scan.ID)
				}
			}
			var remaining int64
			if err := gdb.Model(&db.Scan{}).Count(&remaining).Error; err != nil {
				t.Fatalf("scans table damaged: %v", err)
			}
			if remaining != 2 {
				t.Fatalf("q=%q changed the scans table: %d rows", raw, remaining)
			}
		})
	}
}

func TestSearchScansSnippet(t *testing.T) {
	gdb := newTestDB(t)
	if !db.FTSAvailable(gdb.DB) {
		t.Skip("SQLite driver built without FTS5 (build with -tags sqlite_fts5)")
	}
	createScan(t, gdb, &db.Scan{
		AccountName: "a@example.com", Subject: "Snippet invoice",
		From: "billing@evil.test", MessageID: "<snip@evil.test>",
	})
	h := NewEmailsHandler(gdb, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/scans?q=invoice", nil)
	rec := httptest.NewRecorder()
	h.ListScans(rec, req)

	var resp struct {
		Scans []struct {
			ID            uint   `json:"ID"`
			SearchSnippet string `json:"search_snippet"`
		} `json:"scans"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Scans) != 1 {
		t.Fatalf("scans = %+v, want 1", resp.Scans)
	}
	if !strings.Contains(resp.Scans[0].SearchSnippet, "<mark>") {
		t.Errorf("snippet = %q, want highlighted match", resp.Scans[0].SearchSnippet)
	}
}

func TestExportSearchUsesQ(t *testing.T) {
	gdb := newTestDB(t)
	match := createScan(t, gdb, &db.Scan{
		AccountName: "a@example.com", Subject: "Export invoice",
		MessageID: "<exp1@example.test>",
	})
	createScan(t, gdb, &db.Scan{
		AccountName: "b@example.com", Subject: "Lunch",
		MessageID: "<exp2@example.test>",
	})
	h := NewEmailsHandler(gdb, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/export?q=invoice", nil)
	rec := httptest.NewRecorder()
	h.Export(rec, req)
	rows, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("export rows = %d, want header + 1 match", len(rows))
	}
	if rows[1][0] != fmt.Sprintf("%d", match.ID) {
		t.Errorf("exported ID = %q, want %d", rows[1][0], match.ID)
	}
}

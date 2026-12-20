package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/dmarc"
)

func dmarcRequest(target string, orgID uint) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	return req.WithContext(auth.WithSession(req.Context(), &auth.Session{
		OrganizationID: orgID, UserID: 1, Username: "analyst", Role: db.RoleAnalyst,
	}))
}

func seedDMARCReport(t *testing.T, gdb *db.DB, orgID uint, reportID, domain string, begin time.Time, records ...dmarc.Record) {
	t.Helper()
	report := &dmarc.Report{
		ReportID:  reportID,
		OrgName:   "Example Reporter",
		DateBegin: begin,
		DateEnd:   begin.Add(24 * time.Hour),
		Policy:    dmarc.Policy{Domain: domain, P: "reject"},
		Records:   records,
	}
	if _, err := dmarc.StoreReport(gdb, orgID, "report.xml", report); err != nil {
		t.Fatalf("seed DMARC report: %v", err)
	}
}

func TestDMARCHandlerSummary(t *testing.T) {
	gdb := newTestDB(t)
	day := time.Date(2024, 1, 5, 0, 0, 0, 0, time.UTC)
	seedDMARCReport(t, gdb, 1, "a", "example.com", day,
		dmarc.Record{SourceIP: "192.0.2.1", Count: 3, DKIMResult: "pass", SPFResult: "fail", HeaderFrom: "example.com"},
		dmarc.Record{SourceIP: "192.0.2.2", Count: 1, DKIMResult: "fail", SPFResult: "fail", HeaderFrom: "example.com"},
	)
	seedDMARCReport(t, gdb, 1, "b", "other.example", day,
		dmarc.Record{SourceIP: "198.51.100.1", Count: 2, DKIMResult: "fail", SPFResult: "pass", HeaderFrom: "other.example"},
	)
	seedDMARCReport(t, gdb, 2, "a", "example.com", day,
		dmarc.Record{SourceIP: "203.0.113.5", Count: 9, DKIMResult: "pass", SPFResult: "pass", HeaderFrom: "example.com"},
	)

	h := NewDMARCHandler(gdb)
	rec := httptest.NewRecorder()
	h.GetSummary(rec, dmarcRequest("/api/dmarc/summary?domain=example.com&from=2024-01-01&to=2024-01-31", 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	var summary dmarc.Summary
	if err := json.NewDecoder(rec.Body).Decode(&summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary.Domain != "example.com" || summary.From != "2024-01-01" || summary.To != "2024-01-31" {
		t.Errorf("summary header = %+v", summary)
	}
	if summary.Totals.Messages != 4 || summary.Totals.DMARCPass != 3 || summary.Totals.DMARCFail != 1 {
		t.Errorf("totals = %+v", summary.Totals)
	}
	if len(summary.PerDomainDay) != 1 || summary.PerDomainDay[0].Date != "2024-01-05" {
		t.Errorf("per_domain_day = %+v", summary.PerDomainDay)
	}
	if len(summary.TopFailingIPs) != 1 || summary.TopFailingIPs[0].SourceIP != "192.0.2.2" {
		t.Errorf("top_failing_ips = %+v", summary.TopFailingIPs)
	}
}

func TestDMARCHandlerDefaults(t *testing.T) {
	gdb := newTestDB(t)
	h := NewDMARCHandler(gdb)
	rec := httptest.NewRecorder()
	h.GetSummary(rec, dmarcRequest("/api/dmarc/summary", 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	var summary dmarc.Summary
	if err := json.NewDecoder(rec.Body).Decode(&summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary.From == "" || summary.To == "" {
		t.Errorf("default range missing: %+v", summary)
	}
	if summary.Totals.Messages != 0 || summary.PerDomainDay == nil || summary.Trend == nil || summary.TopFailingIPs == nil {
		t.Errorf("empty summary = %+v", summary)
	}
}

func TestDMARCHandlerRejectsBadParams(t *testing.T) {
	gdb := newTestDB(t)
	h := NewDMARCHandler(gdb)
	for _, target := range []string{
		"/api/dmarc/summary?from=yesterday",
		"/api/dmarc/summary?to=not-a-date",
		"/api/dmarc/summary?from=2024-02-01&to=2024-01-01",
		"/api/dmarc/summary?domain=" + "%20bad%20domain",
	} {
		rec := httptest.NewRecorder()
		h.GetSummary(rec, dmarcRequest(target, 1))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s status = %d, want 400", target, rec.Code)
		}
	}
}

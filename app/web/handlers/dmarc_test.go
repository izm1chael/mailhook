package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/dmarc"
	"github.com/izm1chael/mailhook/web"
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

func TestDMARCHandlerPageRendersSummary(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	day := time.Date(2024, 1, 5, 0, 0, 0, 0, time.UTC)
	seedDMARCReport(t, gdb, 1, "a", "example.com", day,
		dmarc.Record{SourceIP: "192.0.2.1", Count: 37, DKIMResult: "pass", SPFResult: "fail", Disposition: "none", HeaderFrom: "example.com"},
		dmarc.Record{SourceIP: "192.0.2.2", Count: 11, DKIMResult: "fail", SPFResult: "fail", Disposition: "quarantine", HeaderFrom: "example.com"},
	)
	seedDMARCReport(t, gdb, 1, "b", "other.example", day.AddDate(0, 0, 1),
		dmarc.Record{SourceIP: "198.51.100.1", Count: 23, DKIMResult: "fail", SPFResult: "fail", Disposition: "reject", HeaderFrom: "other.example"},
	)
	// Another organization's report must never leak into the page.
	seedDMARCReport(t, gdb, 2, "a", "example.com", day,
		dmarc.Record{SourceIP: "203.0.113.9", Count: 999, DKIMResult: "pass", SPFResult: "pass", HeaderFrom: "example.com"},
	)

	h := NewDMARCHandler(gdb)
	rec := httptest.NewRecorder()
	h.GetPage(rec, dmarcRequest("/dmarc?from=2024-01-01&to=2024-01-31", 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, want := range []string{
		// Cards: 71 messages, 37 pass, 34 fail, 52.1% pass rate, 11 quarantined, 23 rejected.
		">71<", ">37<", ">34<", "52.1%", ">11<", ">23<",
		"2024-01-05", "2024-01-06",
		"192.0.2.1", "192.0.2.2", "198.51.100.1",
		"quarantine 11", "reject 23",
		"example.com", "other.example",
		"Example Reporter", "report.xml",
		"Daily trend", "Top failing source IPs", "Recent aggregate reports",
		".dmarc-pass-0{", ".dmarc-fail-0{",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("DMARC page is missing %q", want)
		}
	}
	for _, unwanted := range []string{"203.0.113.9", ">999<"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("DMARC page leaked another organization's data: %q", unwanted)
		}
	}
}

func TestDMARCHandlerPageFilters(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	seedDMARCReport(t, gdb, 1, "a", "example.com", time.Date(2024, 1, 5, 0, 0, 0, 0, time.UTC),
		dmarc.Record{SourceIP: "192.0.2.10", Count: 5, DKIMResult: "pass", SPFResult: "pass", HeaderFrom: "example.com"},
	)
	seedDMARCReport(t, gdb, 1, "b", "other.example", time.Date(2024, 1, 20, 0, 0, 0, 0, time.UTC),
		dmarc.Record{SourceIP: "198.51.100.20", Count: 7, DKIMResult: "fail", SPFResult: "fail", HeaderFrom: "other.example"},
	)

	h := NewDMARCHandler(gdb)
	rec := httptest.NewRecorder()
	h.GetPage(rec, dmarcRequest("/dmarc?domain=example.com&from=2024-01-01&to=2024-01-10", 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, want := range []string{"192.0.2.10", "2024-01-05", `value="example.com"`, `value="2024-01-01"`, `value="2024-01-10"`} {
		if !strings.Contains(body, want) {
			t.Errorf("filtered DMARC page is missing %q", want)
		}
	}
	for _, unwanted := range []string{"198.51.100.20", "2024-01-20", "other.example"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("filtered DMARC page contains excluded %q", unwanted)
		}
	}
}

func TestDMARCHandlerPageEmptyState(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	h := NewDMARCHandler(gdb)
	rec := httptest.NewRecorder()
	h.GetPage(rec, dmarcRequest("/dmarc", 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"No DMARC reports received in this range.",
		"No aggregate reports in this range.",
		">0<",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("empty DMARC page is missing %q", want)
		}
	}
}

func TestDMARCHandlerPageRequiresRole(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	h := NewDMARCHandler(gdb)
	store := auth.NewStore(time.Hour)
	mw := auth.NewMiddleware(store, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	protected := mw.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(h.GetPage)

	for i, tc := range []struct {
		role string
		want int
	}{
		{db.RoleViewer, http.StatusForbidden},
		{db.RoleAnalyst, http.StatusOK},
		{db.RoleAuditor, http.StatusOK},
		{db.RoleAdmin, http.StatusOK},
	} {
		token := store.CreateUser(uint(i+1), 1, "user-"+tc.role, tc.role, "127.0.0.1")
		req := httptest.NewRequest(http.MethodGet, "/dmarc", nil)
		req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
		rec := httptest.NewRecorder()
		protected(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s status = %d, want %d", tc.role, rec.Code, tc.want)
		}
	}
}

func TestDMARCHandlerPageMatchesSummaryAPI(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	day := time.Date(2024, 1, 5, 0, 0, 0, 0, time.UTC)
	seedDMARCReport(t, gdb, 1, "a", "example.com", day,
		dmarc.Record{SourceIP: "192.0.2.1", Count: 37, DKIMResult: "pass", SPFResult: "fail", HeaderFrom: "example.com"},
		dmarc.Record{SourceIP: "192.0.2.2", Count: 11, DKIMResult: "fail", SPFResult: "fail", HeaderFrom: "example.com"},
	)
	h := NewDMARCHandler(gdb)
	query := "domain=example.com&from=2024-01-01&to=2024-01-31"

	apiRec := httptest.NewRecorder()
	h.GetSummary(apiRec, dmarcRequest("/api/dmarc/summary?"+query, 1))
	if apiRec.Code != http.StatusOK {
		t.Fatalf("summary status = %d, body = %s", apiRec.Code, apiRec.Body)
	}
	var summary dmarc.Summary
	if err := json.NewDecoder(apiRec.Body).Decode(&summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}

	pageRec := httptest.NewRecorder()
	h.GetPage(pageRec, dmarcRequest("/dmarc?"+query, 1))
	if pageRec.Code != http.StatusOK {
		t.Fatalf("page status = %d, body = %s", pageRec.Code, pageRec.Body)
	}
	body := pageRec.Body.String()
	want := []string{
		summary.Domain,
		fmt.Sprintf(">%d<", summary.Totals.Messages),
		fmt.Sprintf(">%d<", summary.Totals.DMARCPass),
		fmt.Sprintf(">%d<", summary.Totals.DMARCFail),
		fmt.Sprintf("%.1f%%", float64(summary.Totals.DMARCPass)/float64(summary.Totals.Messages)*100),
	}
	for _, point := range summary.Trend {
		want = append(want, point.Date)
	}
	for _, ip := range summary.TopFailingIPs {
		want = append(want, ip.SourceIP)
	}
	for _, value := range want {
		if !strings.Contains(body, value) {
			t.Errorf("page does not agree with the JSON summary: missing %q", value)
		}
	}
}

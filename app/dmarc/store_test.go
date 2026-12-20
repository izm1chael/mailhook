package dmarc

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

func newTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "dmarc-test.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	return gdb
}

func testReport(reportID, domain string, begin time.Time, records ...Record) *Report {
	return &Report{
		ReportID:      reportID,
		OrgName:       "Example Reporter",
		ReporterEmail: "reports@example.net",
		DateBegin:     begin,
		DateEnd:       begin.Add(24 * time.Hour),
		Policy:        Policy{Domain: domain, P: "reject", SP: "quarantine", NP: "none"},
		Records:       records,
	}
}

func TestStoreReportDeduplicates(t *testing.T) {
	gdb := newTestDB(t)
	begin := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	report := testReport("r1", "example.com", begin,
		Record{SourceIP: "192.0.2.1", Count: 5, DKIMResult: "pass", SPFResult: "fail", HeaderFrom: "example.com"},
		Record{SourceIP: "192.0.2.2", Count: 2, DKIMResult: "fail", SPFResult: "fail", HeaderFrom: "example.com"},
	)

	inserted, err := StoreReport(gdb, 1, "report.xml", report)
	if err != nil || !inserted {
		t.Fatalf("first StoreReport = %v, %v; want true, nil", inserted, err)
	}
	inserted, err = StoreReport(gdb, 1, "report.xml", report)
	if err != nil || inserted {
		t.Fatalf("duplicate StoreReport = %v, %v; want false, nil", inserted, err)
	}

	// The same report received by another organization is a distinct row.
	inserted, err = StoreReport(gdb, 2, "report.xml", report)
	if err != nil || !inserted {
		t.Fatalf("other-org StoreReport = %v, %v; want true, nil", inserted, err)
	}

	var reports int64
	var records int64
	gdb.Model(&db.DMARCAggregateReport{}).Count(&reports)
	gdb.Model(&db.DMARCRecord{}).Count(&records)
	if reports != 2 {
		t.Errorf("aggregate reports = %d, want 2", reports)
	}
	if records != 4 {
		t.Errorf("records = %d, want 4 (duplicate must not insert records)", records)
	}
}

func TestStoreReportRequiresIdentity(t *testing.T) {
	gdb := newTestDB(t)
	if _, err := StoreReport(gdb, 1, "x", &Report{}); err == nil {
		t.Fatal("StoreReport accepted a report without identity")
	}
	if _, err := StoreReport(gdb, 1, "x", nil); err == nil {
		t.Fatal("StoreReport accepted a nil report")
	}
	if _, err := StoreReport(nil, 1, "x", testReport("r", "d", time.Now())); err == nil {
		t.Fatal("StoreReport accepted a nil database")
	}
}

func TestSummarize(t *testing.T) {
	gdb := newTestDB(t)
	day1 := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	day2 := day1.AddDate(0, 0, 1)
	mustStore := func(org uint, report *Report) {
		t.Helper()
		if _, err := StoreReport(gdb, org, "report.xml", report); err != nil {
			t.Fatalf("StoreReport(%s): %v", report.ReportID, err)
		}
	}
	mustStore(1, testReport("r1", "example.com", day1,
		Record{SourceIP: "192.0.2.1", Count: 5, Disposition: "none", DKIMResult: "pass", SPFResult: "fail", HeaderFrom: "example.com"},
		Record{SourceIP: "192.0.2.2", Count: 2, Disposition: "quarantine", DKIMResult: "fail", SPFResult: "fail", HeaderFrom: "example.com"},
	))
	mustStore(1, testReport("r2", "example.com", day2,
		Record{SourceIP: "192.0.2.1", Count: 3, Disposition: "reject", DKIMResult: "fail", SPFResult: "pass", HeaderFrom: "example.com"},
	))
	mustStore(1, testReport("r3", "other.example", day1,
		Record{SourceIP: "198.51.100.1", Count: 4, Disposition: "none", DKIMResult: "fail", SPFResult: "fail", HeaderFrom: "other.example"},
	))
	mustStore(2, testReport("r1", "example.com", day1,
		Record{SourceIP: "203.0.113.9", Count: 7, DKIMResult: "pass", SPFResult: "pass", HeaderFrom: "example.com"},
	))

	summary, err := Summarize(gdb, SummaryOptions{OrganizationID: 1, From: day1, To: day2, TopIPs: 10})
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	want := Counts{Messages: 14, DMARCPass: 8, DMARCFail: 6, DKIMPass: 5, SPFPass: 3, Quarantined: 2, Rejected: 3}
	if summary.Totals != want {
		t.Errorf("Totals = %+v, want %+v", summary.Totals, want)
	}
	if summary.From != "2024-01-01" || summary.To != "2024-01-02" {
		t.Errorf("range = %s..%s", summary.From, summary.To)
	}
	if len(summary.PerDomainDay) != 3 {
		t.Fatalf("PerDomainDay = %+v, want 3 buckets", summary.PerDomainDay)
	}
	if len(summary.Trend) != 2 || summary.Trend[0].Date != "2024-01-01" || summary.Trend[0].Messages != 11 || summary.Trend[1].Messages != 3 {
		t.Errorf("Trend = %+v", summary.Trend)
	}
	if len(summary.TopFailingIPs) != 2 {
		t.Fatalf("TopFailingIPs = %+v, want 2", summary.TopFailingIPs)
	}
	if summary.TopFailingIPs[0].SourceIP != "198.51.100.1" || summary.TopFailingIPs[0].Failures != 4 {
		t.Errorf("top failing IP = %+v, want 198.51.100.1 with 4 failures", summary.TopFailingIPs[0])
	}
	if summary.TopFailingIPs[1].SourceIP != "192.0.2.2" || summary.TopFailingIPs[1].Failures != 2 {
		t.Errorf("second failing IP = %+v", summary.TopFailingIPs[1])
	}

	// Domain filter.
	filtered, err := Summarize(gdb, SummaryOptions{OrganizationID: 1, Domain: "example.com", From: day1, To: day2})
	if err != nil {
		t.Fatalf("Summarize(domain): %v", err)
	}
	if filtered.Totals.Messages != 10 {
		t.Errorf("filtered messages = %d, want 10", filtered.Totals.Messages)
	}

	// Single-day range excludes the second day's report.
	oneDay, err := Summarize(gdb, SummaryOptions{OrganizationID: 1, From: day1, To: day1})
	if err != nil {
		t.Fatalf("Summarize(one day): %v", err)
	}
	if oneDay.Totals.Messages != 11 {
		t.Errorf("one-day messages = %d, want 11", oneDay.Totals.Messages)
	}

	// Organization scoping: org 2 only has the 7-message report.
	otherOrg, err := Summarize(gdb, SummaryOptions{OrganizationID: 2, From: day1, To: day2})
	if err != nil {
		t.Fatalf("Summarize(org 2): %v", err)
	}
	if otherOrg.Totals.Messages != 7 || otherOrg.Totals.DMARCPass != 7 {
		t.Errorf("org 2 totals = %+v", otherOrg.Totals)
	}

	// Empty result must marshal as empty arrays, not null.
	empty, err := Summarize(gdb, SummaryOptions{OrganizationID: 99, From: day1, To: day2})
	if err != nil {
		t.Fatalf("Summarize(empty): %v", err)
	}
	if empty.PerDomainDay == nil || empty.Trend == nil || empty.TopFailingIPs == nil {
		t.Errorf("empty summary slices must be non-nil: %+v", empty)
	}
}

func TestSummarizeRejectsInvertedRange(t *testing.T) {
	gdb := newTestDB(t)
	day := time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)
	if _, err := Summarize(gdb, SummaryOptions{OrganizationID: 1, From: day, To: day.AddDate(0, 0, -1)}); err == nil {
		t.Fatal("Summarize accepted from > to")
	}
}

func TestSummarizeDefaultsRange(t *testing.T) {
	gdb := newTestDB(t)
	summary, err := Summarize(gdb, SummaryOptions{OrganizationID: 1})
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if summary.From == "" || summary.To == "" {
		t.Errorf("default range not populated: %+v", summary)
	}
	if summary.From > summary.To {
		t.Errorf("default range inverted: %s > %s", summary.From, summary.To)
	}
}

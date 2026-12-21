package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
)

func mailTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func mailRequest(t *testing.T, target string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	// A signed CSRF cookie is present, so csrfFromRequest does not need middleware.
	req.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: "testnonce.signature"})
	return req
}

func TestMailPageIncludesEveryLifecycleStatus(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	createScan(t, gdb, &db.Scan{AccountName: "alice@example.com", From: "a@evil.test", To: "alice@example.com", Subject: "Quarantined invoice", MessageID: "<q1@evil.test>", Verdict: db.VerdictPhish, Status: db.StatusQuarantined})
	createScan(t, gdb, &db.Scan{AccountName: "bob@example.com", From: "b@good.test", To: "bob@example.com", Subject: "Released lunch", MessageID: "<r1@good.test>", Verdict: db.VerdictClean, Status: db.StatusReleased})
	createScan(t, gdb, &db.Scan{AccountName: "carol@example.com", From: "c@spam.test", To: "carol@example.com", Subject: "Deleted spam", MessageID: "<d1@spam.test>", Verdict: db.VerdictSpam, Status: db.StatusDeleted})

	h := NewDashboardHandler(gdb, nil, t.TempDir(), mailTestLogger())
	rec := httptest.NewRecorder()
	h.GetMail(rec, mailRequest(t, "/mail"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"Quarantined invoice", "Released lunch", "Deleted spam", "3 messages"} {
		if !strings.Contains(body, want) {
			t.Errorf("all-mail page is missing %q", want)
		}
	}
}

func TestMailPageFilters(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	createScan(t, gdb, &db.Scan{AccountName: "alice@example.com", From: "billing@evil.test", To: "alice@example.com", Subject: "Invoice", MessageID: "<a1@evil.test>", Verdict: db.VerdictPhish, Status: db.StatusQuarantined})
	createScan(t, gdb, &db.Scan{AccountName: "bob@example.com", From: "boss@good.test", To: "bob@example.com", Subject: "Lunch", MessageID: "<b1@good.test>", Verdict: db.VerdictClean, Status: db.StatusInbox})

	h := NewDashboardHandler(gdb, nil, t.TempDir(), mailTestLogger())
	cases := []struct {
		name    string
		query   url.Values
		want    string
		notWant string
	}{
		{"account", url.Values{"account": {"alice@"}}, "Invoice", "Lunch"},
		{"verdict", url.Values{"verdict": {"clean"}}, "Lunch", "Invoice"},
		{"status", url.Values{"status": {"quarantined"}}, "Invoice", "Lunch"},
		{"message id", url.Values{"message_id": {"b1@good"}}, "Lunch", "Invoice"},
		{"free text", url.Values{"q": {"invoice"}}, "Invoice", "Lunch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.GetMail(rec, mailRequest(t, "/mail?"+tc.query.Encode()))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if !strings.Contains(body, tc.want) {
				t.Errorf("filtered page is missing %q", tc.want)
			}
			if strings.Contains(body, tc.notWant) {
				t.Errorf("filtered page still contains %q", tc.notWant)
			}
		})
	}

	// Source filter narrows to backfill scans while the unfiltered view keeps both.
	createScan(t, gdb, &db.Scan{AccountName: "carol@example.com", Subject: "Backfilled", Source: db.SourceBackfill, Status: db.StatusInbox})
	rec := httptest.NewRecorder()
	h.GetMail(rec, mailRequest(t, "/mail?source="+db.SourceBackfill))
	body := rec.Body.String()
	if !strings.Contains(body, "Backfilled") || strings.Contains(body, "Invoice") {
		t.Errorf("source filter did not isolate backfill rows: %s", body)
	}
}

func TestMailPaginationBounds(t *testing.T) {
	cases := []struct {
		target    string
		wantPage  int
		wantLimit int
	}{
		{"/mail", 1, 50},
		{"/mail?page=3&page_size=25", 3, 25},
		{"/mail?page=0&page_size=0", 1, 50},
		{"/mail?page=-2&page_size=-5", 1, 50},
		{"/mail?page=abc&page_size=abc", 1, 50},
		{"/mail?page=10001&page_size=1000", 1, maxPageSize},
		{"/mail?page=2&limit=7", 2, 7},
		{"/mail?page=2&limit=7&page_size=3", 2, 3},
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			page, limit := paginationParams(httptest.NewRequest(http.MethodGet, tc.target, nil), 50)
			if page != tc.wantPage || limit != tc.wantLimit {
				t.Errorf("page/limit = %d/%d, want %d/%d", page, limit, tc.wantPage, tc.wantLimit)
			}
		})
	}
}

func TestMailPaginationWalksBeyondDashboardWindow(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	// More rows than the dashboard's fixed 100-scan window.
	for i := 0; i < 105; i++ {
		createScan(t, gdb, &db.Scan{
			AccountName: "bulk@example.com",
			Subject:     fmt.Sprintf("bulk-%03d", i),
			Status:      db.StatusInbox,
			CreatedAt:   time.Now().Add(-time.Duration(i) * time.Minute),
		})
	}
	h := NewDashboardHandler(gdb, nil, t.TempDir(), mailTestLogger())

	rec := httptest.NewRecorder()
	h.GetMail(rec, mailRequest(t, "/mail?page_size=50&page=3"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "105 messages") || !strings.Contains(body, "Page 3 of 3") {
		t.Errorf("page 3 does not report the full 105-row result set: %s", body)
	}
	// Page 3 holds the five oldest fixtures.
	if !strings.Contains(body, "bulk-104") || strings.Contains(body, "bulk-000") {
		t.Errorf("page 3 has the wrong rows")
	}
}

func TestMailPaginationPreservesFilters(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	for i := 0; i < 3; i++ {
		createScan(t, gdb, &db.Scan{
			AccountName: "alice@example.com", Subject: fmt.Sprintf("phish-%d", i),
			Verdict: db.VerdictPhish, Status: db.StatusQuarantined,
		})
	}
	h := NewDashboardHandler(gdb, nil, t.TempDir(), mailTestLogger())
	rec := httptest.NewRecorder()
	h.GetMail(rec, mailRequest(t, "/mail?account=alice&verdict=PHISH&page=2&page_size=1"))
	body := rec.Body.String()
	// url.Values.Encode sorts keys, and html/template escapes the ampersands.
	for _, want := range []string{
		"account=alice&amp;page=1&amp;page_size=1&amp;verdict=PHISH",
		"account=alice&amp;page=3&amp;page_size=1&amp;verdict=PHISH",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("pagination link is missing %q", want)
		}
	}
}

func TestListMailJSONMirrorsPage(t *testing.T) {
	gdb := newTestDB(t)
	createScan(t, gdb, &db.Scan{AccountName: "alice@example.com", Subject: "one", Status: db.StatusReleased})
	createScan(t, gdb, &db.Scan{AccountName: "alice@example.com", Subject: "two", Status: db.StatusDeleted})
	createScan(t, gdb, &db.Scan{AccountName: "bob@example.com", Subject: "three", Status: db.StatusInbox})

	h := NewEmailsHandler(gdb, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/mail?account=alice&page_size=1&page=2", nil)
	rec := httptest.NewRecorder()
	h.ListMail(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Total int64     `json:"total"`
		Page  int       `json:"page"`
		Pages int       `json:"pages"`
		Limit int       `json:"limit"`
		Scans []db.Scan `json:"scans"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Total != 2 || resp.Page != 2 || resp.Pages != 2 || resp.Limit != 1 {
		t.Fatalf("response = %+v, want total 2 page 2 pages 2 limit 1", resp)
	}
	if len(resp.Scans) != 1 || resp.Scans[0].AccountName != "alice@example.com" {
		t.Fatalf("scans = %+v, want the second alice row", resp.Scans)
	}
}

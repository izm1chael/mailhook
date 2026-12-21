package handlers

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/policy"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/testdb"
	"github.com/izm1chael/mailhook/web"
	"gorm.io/datatypes"
)

// newTestDB opens a fully migrated temporary SQLite database.
func newTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "mailhook-test.db"))
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate test db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return gdb
}

func newTestStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	return store
}

var testScanUID uint32

func createScan(t *testing.T, gdb *db.DB, scan *db.Scan) *db.Scan {
	t.Helper()
	if scan.CreatedAt.IsZero() {
		scan.CreatedAt = time.Now()
	}
	// (account_uid, imap_uid) is unique; give each fixture its own pair.
	if scan.IMAPUID == 0 && scan.AccountUID == "" {
		testScanUID++
		scan.IMAPUID = testScanUID
		scan.AccountUID = fmt.Sprintf("%s:INBOX:%d", scan.AccountName, testScanUID)
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func TestListScansFilters(t *testing.T) {
	gdb := newTestDB(t)
	h := NewEmailsHandler(gdb, nil)
	alice := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com", From: "billing@evil.test", To: "alice@example.com",
		Subject: "Invoice", MessageID: "<a1@evil.test>",
		Verdict: db.VerdictPhish, Status: db.StatusQuarantined,
	})
	bob := createScan(t, gdb, &db.Scan{
		AccountName: "bob@example.com", From: "boss@good.test", To: "bob@example.com",
		Subject: "Lunch", MessageID: "<b1@good.test>",
		Verdict: db.VerdictClean, Status: db.StatusInbox,
	})

	cases := []struct {
		name  string
		query url.Values
		want  uint
	}{
		{"recipient", url.Values{"to": {"alice@example.com"}}, alice.ID},
		{"message id", url.Values{"message_id": {"<a1@evil.test>"}}, alice.ID},
		{"account", url.Values{"account": {"bob@"}}, bob.ID},
		{"free text matches subject", url.Values{"q": {"lunch"}}, bob.ID},
		{"like wildcard is escaped", url.Values{"to": {"%"}}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/scans?"+tc.query.Encode(), nil)
			rec := httptest.NewRecorder()
			h.ListScans(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			var resp struct {
				Total int64     `json:"total"`
				Scans []db.Scan `json:"scans"`
			}
			if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if tc.want == 0 {
				if resp.Total != 0 || len(resp.Scans) != 0 {
					t.Fatalf("got total=%d scans=%d, want no matches", resp.Total, len(resp.Scans))
				}
				return
			}
			if resp.Total != 1 || len(resp.Scans) != 1 || resp.Scans[0].ID != tc.want {
				t.Fatalf("got total=%d scans=%v, want only scan %d", resp.Total, resp.Scans, tc.want)
			}
		})
	}
}

func TestExportFiltersAndIdentifierColumns(t *testing.T) {
	gdb := newTestDB(t)
	h := NewEmailsHandler(gdb, nil)
	want := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com", From: "billing@evil.test", To: "alice@example.com",
		Subject: "Invoice", MessageID: "<a1@evil.test>",
		Verdict: db.VerdictPhish, Status: db.StatusQuarantined,
	})
	createScan(t, gdb, &db.Scan{
		AccountName: "bob@example.com", From: "boss@good.test", To: "bob@example.com",
		Subject: "Lunch", MessageID: "<b1@good.test>",
		Verdict: db.VerdictClean, Status: db.StatusInbox,
	})

	query := url.Values{
		"to":         {"alice@example.com"},
		"message_id": {"a1@evil.test"},
		"account":    {"alice"},
	}.Encode()
	req := httptest.NewRequest(http.MethodGet, "/api/export?"+query, nil)
	rec := httptest.NewRecorder()
	h.Export(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	rows, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d csv rows, want header + 1 match", len(rows))
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[name] = i
	}
	for _, name := range []string{"MessageID", "Account"} {
		if _, ok := col[name]; !ok {
			t.Errorf("csv header is missing %q: %v", name, rows[0])
		}
	}
	if got := rows[1][col["ID"]]; got != fmt.Sprintf("%d", want.ID) {
		t.Errorf("ID = %q, want %d", got, want.ID)
	}
	if got := rows[1][col["MessageID"]]; got != want.MessageID {
		t.Errorf("MessageID = %q, want %q", got, want.MessageID)
	}
	if got := rows[1][col["Account"]]; got != want.AccountName {
		t.Errorf("Account = %q, want %q", got, want.AccountName)
	}
}

func TestDownloadEMLWritesAuditLog(t *testing.T) {
	gdb := newTestDB(t)
	store := newTestStore(t)
	h := NewEmailsHandler(gdb, store)

	raw := []byte("From: sender@example.com\r\nSubject: hi\r\n\r\nbody")
	path, err := store.WriteKey(context.Background(), "alice@example.com", "<a1@evil.test>", "alice@example.com:INBOX:7", raw)
	if err != nil {
		t.Fatalf("store eml: %v", err)
	}
	scan := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com", MessageID: "<a1@evil.test>",
		EMLPath: path, Status: db.StatusQuarantined,
	})

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/eml/%d", scan.ID), nil)
	rec := httptest.NewRecorder()
	h.DownloadEML(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !bytes.Equal(rec.Body.Bytes(), raw) {
		t.Errorf("downloaded body = %q, want %q", rec.Body.Bytes(), raw)
	}
	assertAudit(t, gdb, AuditActionEMLDownload, scan.ID)
}

func TestPreviewEMLWritesAuditLog(t *testing.T) {
	gdb := newTestDB(t)
	store := newTestStore(t)
	h := NewEmailsHandler(gdb, store)

	raw := []byte("From: sender@example.com\r\nSubject: hi\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello <b>world</b></p>")
	path, err := store.WriteKey(context.Background(), "alice@example.com", "<a1@evil.test>", "alice@example.com:INBOX:7", raw)
	if err != nil {
		t.Fatalf("store eml: %v", err)
	}
	scan := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com", MessageID: "<a1@evil.test>",
		EMLPath: path, Status: db.StatusQuarantined,
	})

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/preview/%d", scan.ID), nil)
	rec := httptest.NewRecorder()
	h.PreviewHTML(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), "Hello") {
		t.Errorf("preview body missing sanitized content: %q", rec.Body.String())
	}
	assertAudit(t, gdb, AuditActionEMLPreview, scan.ID)
}

func assertAudit(t *testing.T, gdb *db.DB, action string, scanID uint) {
	t.Helper()
	var logs []db.AuditLog
	if err := gdb.Order("id").Find(&logs).Error; err != nil {
		t.Fatalf("load audit logs: %v", err)
	}
	if len(logs) != 1 {
		t.Fatalf("got %d audit rows, want 1: %+v", len(logs), logs)
	}
	got := logs[0]
	if got.Action != action {
		t.Errorf("audit action = %q, want %q", got.Action, action)
	}
	if got.ScanID != scanID {
		t.Errorf("audit scan id = %d, want %d", got.ScanID, scanID)
	}
	if got.Actor != "user:unknown" {
		t.Errorf("audit actor = %q, want user:unknown", got.Actor)
	}
	if !strings.Contains(got.Note, fmt.Sprintf("%d", scanID)) {
		t.Errorf("audit note = %q, want it to mention scan %d", got.Note, scanID)
	}
}

func TestGetScanIncludesMailboxAddress(t *testing.T) {
	gdb := newTestDB(t)
	mailbox := db.ManagedMailbox{
		OrganizationID: 1, ConnectorID: 1, ExternalID: "mbx-1",
		Address: "alice@example.com", Enabled: true,
	}
	if err := gdb.Create(&mailbox).Error; err != nil {
		t.Fatalf("create mailbox: %v", err)
	}
	scan := createScan(t, gdb, &db.Scan{AccountName: "alice@example.com", MailboxID: mailbox.ID})

	h := NewEmailsHandler(gdb, nil)
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/scans/%d", scan.ID), nil)
	rec := httptest.NewRecorder()
	h.GetScan(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	var resp struct {
		ID             uint   `json:"ID"`
		MailboxAddress string `json:"MailboxAddress"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.ID != scan.ID || resp.MailboxAddress != mailbox.Address {
		t.Errorf("got id=%d mailbox=%q, want id=%d mailbox=%q", resp.ID, resp.MailboxAddress, scan.ID, mailbox.Address)
	}
}

// getScanEvidence calls GetScan and decodes the evidence DTO.
func getScanEvidence(t *testing.T, h *EmailsHandler, id uint, query string) *ScanEvidence {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/scans/%d%s", id, query), nil)
	rec := httptest.NewRecorder()
	h.GetScan(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var resp struct {
		db.Scan
		Evidence *ScanEvidence `json:"Evidence"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp.Evidence
}

func mustJSON(t *testing.T, v any) datatypes.JSON {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	return datatypes.JSON(raw)
}

func TestGetScanReturnsEvidenceDTO(t *testing.T) {
	gdb := newTestDB(t)
	scan := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com",
		SPFResult:   "fail", DKIMResult: "pass", DMARCResult: "fail",
		Verdict: db.VerdictPhish, RiskScore: 42, Confidence: 0.9,
		DetectionSignals: mustJSON(t, []policy.DetectionSignal{
			{Type: "phishing_url", Source: "urlcheck", Severity: "high", Score: 22, Detail: "feed match"},
			{Type: "spam_score", Source: "rspamd", Severity: "medium", Score: 8, Detail: "score 8"},
			{Type: "auth_fail", Source: "urlcheck", Severity: "critical", Score: 10, Detail: "bad"},
		}),
		PolicyMatches: mustJSON(t, []policy.PolicyMatch{
			{RuleID: "r1", RuleName: "Block phishing", Action: "quarantine", Verdict: db.VerdictPhish, Mode: "enforce"},
		}),
		URLHits: mustJSON(t, []db.URLHit{
			{URL: "https://evil.example/x", Domain: "evil.example", Feed: "urlhaus", ThreatType: "malware"},
		}),
		Attachments: mustJSON(t, []db.AttachmentInfo{
			{Filename: "invoice.pdf", Extension: "pdf", ContentType: "application/pdf", SizeBytes: 2048, SHA256: strings.Repeat("a", 64), IsDangerous: true, ClamAVResult: "VIRUS:test", YARAMatches: []string{"pdf_js"}},
		}),
		IPReputation:     mustJSON(t, db.IPReputationResult{IP: "203.0.113.9", AbuseScore: 80, TotalReports: 12, CountryCode: "RU", ISP: "Evil ISP", Source: "api"}),
		YARAMatches:      datatypes.JSON(`["rule_one"]`),
		ScannedURLs:      datatypes.JSON(`["https://a.example","https://b.example"]`),
		DMARCReportCount: 2,
	})

	h := NewEmailsHandler(gdb, nil)
	ev := getScanEvidence(t, h, scan.ID, "")
	if ev == nil {
		t.Fatal("Evidence is nil")
	}
	if ev.SignalTotal != 3 {
		t.Errorf("SignalTotal = %d, want 3", ev.SignalTotal)
	}
	if len(ev.Signals) != 2 {
		t.Fatalf("got %d signal groups, want 2 (one per source)", len(ev.Signals))
	}
	// Groups are ordered by score: urlcheck (32) before rspamd (8).
	if ev.Signals[0].Source != "urlcheck" || ev.Signals[0].Count != 2 || ev.Signals[0].Score != 32 {
		t.Errorf("first group = %+v, want urlcheck count=2 score=32", ev.Signals[0])
	}
	if ev.Signals[1].Source != "rspamd" {
		t.Errorf("second group source = %q, want rspamd", ev.Signals[1].Source)
	}
	if len(ev.SeverityCounts) == 0 || ev.SeverityCounts[0].Severity != "critical" {
		t.Errorf("severity counts = %+v, want critical first", ev.SeverityCounts)
	}
	if len(ev.PolicyMatches) != 1 || ev.PolicyMatches[0].RuleName != "Block phishing" || ev.PolicyMatches[0].Action != "quarantine" || ev.PolicyTotal != 1 {
		t.Errorf("policy matches = %+v total=%d", ev.PolicyMatches, ev.PolicyTotal)
	}
	if len(ev.Auth) != 3 || ev.Auth[0].Mechanism != "SPF" || ev.Auth[0].Severity != "fail" {
		t.Errorf("auth = %+v, want SPF fail, DKIM pass, DMARC fail", ev.Auth)
	}
	if len(ev.URLHits) != 1 || ev.URLHits[0].Feed != "urlhaus" {
		t.Errorf("url hits = %+v", ev.URLHits)
	}
	if len(ev.Attachments) != 1 || ev.Attachments[0].SizeLabel != "2.0 KB" || ev.Attachments[0].YARA != "pdf_js" {
		t.Errorf("attachments = %+v", ev.Attachments)
	}
	if ev.IPReputation == nil || ev.IPReputation.AbuseScore != 80 {
		t.Errorf("ip reputation = %+v", ev.IPReputation)
	}
	if ev.ScannedURLsTotal != 2 || len(ev.ScannedURLs) != 2 {
		t.Errorf("scanned urls = %v total=%d", ev.ScannedURLs, ev.ScannedURLsTotal)
	}
	if ev.DMARCReportCount != 2 {
		t.Errorf("DMARCReportCount = %d, want 2", ev.DMARCReportCount)
	}
}

func TestGetScanEvidenceBoundsAndOptOut(t *testing.T) {
	gdb := newTestDB(t)
	signals := make([]policy.DetectionSignal, 0, 60)
	for i := 0; i < 60; i++ {
		signals = append(signals, policy.DetectionSignal{
			Type: fmt.Sprintf("signal_%d", i), Source: "bulk", Severity: "info",
			Score: 1, Detail: strings.Repeat("x", evidenceMaxDetail+100),
		})
	}
	urlHits := make([]db.URLHit, 0, 40)
	for i := 0; i < 40; i++ {
		urlHits = append(urlHits, db.URLHit{URL: "https://h" + fmt.Sprint(i) + ".example/" + strings.Repeat("u", evidenceMaxString+100)})
	}
	attachments := make([]db.AttachmentInfo, 0, 30)
	for i := 0; i < 30; i++ {
		attachments = append(attachments, db.AttachmentInfo{Filename: strings.Repeat("f", evidenceMaxString+20), SHA256: fmt.Sprintf("%064d", i)})
	}
	scan := createScan(t, gdb, &db.Scan{
		AccountName:      "alice@example.com",
		DetectionSignals: mustJSON(t, signals),
		URLHits:          mustJSON(t, urlHits),
		Attachments:      mustJSON(t, attachments),
	})

	h := NewEmailsHandler(gdb, nil)
	ev := getScanEvidence(t, h, scan.ID, "")
	if ev == nil {
		t.Fatal("Evidence is nil")
	}
	if len(ev.Signals) != 1 || !ev.Signals[0].Truncated || !ev.SignalsTruncated {
		t.Fatalf("groups = %+v truncated=%v, want one truncated group", ev.Signals, ev.SignalsTruncated)
	}
	if got := len(ev.Signals[0].Signals); got != evidenceMaxSignals {
		t.Errorf("got %d signals, want cap %d", got, evidenceMaxSignals)
	}
	if !strings.HasSuffix(ev.Signals[0].Signals[0].Detail, "…") {
		t.Errorf("signal detail was not truncated: %q", ev.Signals[0].Signals[0].Detail)
	}
	if got := len(ev.URLHits); got != evidenceMaxURLHits {
		t.Errorf("got %d url hits, want cap %d", got, evidenceMaxURLHits)
	}
	if !strings.HasSuffix(ev.URLHits[0].URL, "…") {
		t.Errorf("url was not truncated: %q", ev.URLHits[0].URL)
	}
	if got := len(ev.Attachments); got != evidenceMaxAttachments || !ev.AttachmentsTruncated {
		t.Errorf("got %d attachments truncated=%v, want cap %d and marker", got, ev.AttachmentsTruncated, evidenceMaxAttachments)
	}
	if !ev.Attachments[0].Truncated {
		t.Error("attachment filename truncation marker missing")
	}

	// ?evidence=0 keeps the detail response small for non-drawer consumers.
	if ev := getScanEvidence(t, h, scan.ID, "?evidence=0"); ev != nil {
		t.Errorf("Evidence = %+v, want nil with evidence=0", ev)
	}
}

func TestGetScanEvidenceEmpty(t *testing.T) {
	gdb := newTestDB(t)
	scan := createScan(t, gdb, &db.Scan{AccountName: "alice@example.com"})

	h := NewEmailsHandler(gdb, nil)
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/scans/%d", scan.ID), nil)
	rec := httptest.NewRecorder()
	h.GetScan(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	var resp struct {
		Evidence *ScanEvidence `json:"Evidence"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Evidence == nil {
		t.Fatal("Evidence is nil for an empty scan")
	}
	ev := resp.Evidence
	if ev.SignalTotal != 0 || len(ev.Signals) != 0 || len(ev.PolicyMatches) != 0 ||
		len(ev.Auth) != 0 || len(ev.URLHits) != 0 || len(ev.Attachments) != 0 ||
		len(ev.SandboxResults) != 0 || ev.IPReputation != nil {
		t.Errorf("empty scan evidence is not empty: %+v", ev)
	}
	// Lists must serialise as [] (not null) so the template can iterate them.
	for _, empty := range []string{`"Signals":[]`, `"PolicyMatches":[]`, `"URLHits":[]`, `"Attachments":[]`, `"SandboxResults":[]`} {
		if !strings.Contains(body, empty) {
			t.Errorf("response is missing %s", empty)
		}
	}
}

func TestScanDetailTemplateShowsEvidencePanels(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	var buf bytes.Buffer
	if err := web.Templates.ExecuteTemplate(&buf, "scan-detail", map[string]interface{}{}); err != nil {
		t.Fatalf("execute scan-detail: %v", err)
	}
	body := buf.String()
	for _, want := range []string{
		"Why was this flagged?",
		"Scanner evidence",
		"detailScan.Evidence.SignalTotal",
		"detailScan.Evidence.SeverityCounts",
		"detailScan.Evidence.Signals",
		"detailScan.Evidence.PolicyMatches",
		"detailScan.Evidence.Auth",
		"detailScan.Evidence.URLHits",
		"detailScan.Evidence.ResolvedURLHits",
		"detailScan.Evidence.NRDHits",
		"detailScan.Evidence.Attachments",
		"detailScan.Evidence.YARAMatches",
		"detailScan.Evidence.VTResults",
		"detailScan.Evidence.MBResults",
		"detailScan.Evidence.HTMLSmuggling",
		"detailScan.Evidence.HiddenText",
		"detailScan.Evidence.IPReputation",
		"detailScan.Evidence.OLEFindings",
		"detailScan.Evidence.PDFFindings",
		"detailScan.Evidence.PDFQRHits",
		"detailScan.Evidence.SandboxResults",
		"detailScan.Evidence.ScannedURLs",
		"detailScan.Evidence.DMARCReportCount",
		"detailScan.Evidence.RspamdSymbols",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scan-detail is missing %q", want)
		}
	}
	if strings.Contains(body, "x-html") {
		t.Error("scan-detail must not use x-html")
	}
	// The traceability block must survive the new panels.
	for _, want := range []string{"detailScan.MessageID", "detailScan.AccountUID", "detailScan.MailboxAddress"} {
		if !strings.Contains(body, want) {
			t.Errorf("scan-detail lost traceability field %q", want)
		}
	}
}

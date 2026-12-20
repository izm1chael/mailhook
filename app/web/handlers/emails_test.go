package handlers

import (
	"bytes"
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
	"github.com/izm1chael/mailhook/storage"
)

// newTestDB opens a fully migrated temporary SQLite database.
func newTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := db.Open(filepath.Join(t.TempDir(), "mailhook-test.db"))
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
	path, err := store.WriteKey("alice@example.com", "<a1@evil.test>", "alice@example.com:INBOX:7", raw)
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
	path, err := store.WriteKey("alice@example.com", "<a1@evil.test>", "alice@example.com:INBOX:7", raw)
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

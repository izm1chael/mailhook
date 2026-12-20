package handlers

import (
	"bytes"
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

func TestAuditActionVocabularyCoversScanLifecycle(t *testing.T) {
	options := map[string]bool{}
	for _, action := range auditActionOptions() {
		options[action] = true
	}
	for _, status := range []string{
		db.StatusQuarantined, db.StatusReleased, db.StatusDeleted,
		db.StatusLearnedHam, db.StatusLearnedSpam, db.ActionRescan,
	} {
		if action := auditActionForStatus(status); !options[action] {
			t.Errorf("audit action %q for status %q is missing from the filter options", action, status)
		}
	}
	if got := auditActionForStatus("PROVIDER_FAIL"); got != "PROVIDER_FAIL" {
		t.Errorf("unknown action = %q, want passthrough PROVIDER_FAIL", got)
	}
}

func TestAuditActionOptionsCoverEveryAuditAction(t *testing.T) {
	want := []string{
		AuditActionEMLDownload, AuditActionEMLPreview, AuditActionSandboxReplay,
		AuditActionProviderFail, AuditActionQuarantineDesync, AuditActionPass,
		db.ActionQuarantine, db.ActionBackfill, db.ActionRelease, db.ActionDelete,
		db.ActionLearnHam, db.ActionLearnSpam, db.ActionWhitelist,
		db.ActionBlocklist, db.ActionRetroQuarantine, db.ActionSandboxMalicious,
	}
	options := map[string]bool{}
	for _, action := range auditActionOptions() {
		if options[action] {
			t.Errorf("duplicate audit action option %q", action)
		}
		options[action] = true
	}
	for _, action := range want {
		if !options[action] {
			t.Errorf("audit action %q is missing from the filter options", action)
		}
	}
}

func TestGetAuditLogFiltersAndLinksScan(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	scan := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com", From: "sender@evil.test",
		Subject: "Invoice", MessageID: "<a1@evil.test>",
	})

	now := time.Now()
	for _, entry := range []db.AuditLog{
		{ScanID: scan.ID, Action: AuditActionRelease, Actor: "user:alice", CreatedAt: now},
		{ScanID: scan.ID, Action: AuditActionDelete, Actor: "user:bob", CreatedAt: now},
	} {
		entry := entry
		if err := gdb.Create(&entry).Error; err != nil {
			t.Fatalf("create audit log: %v", err)
		}
	}

	h := NewDashboardHandler(gdb, nil, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	query := url.Values{"action": {AuditActionRelease}, "actor": {"alice"}}.Encode()
	req := httptest.NewRequest(http.MethodGet, "/audit?"+query, nil)
	// A signed CSRF cookie is present, so csrfFromRequest does not need the middleware.
	req.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: "testnonce.signature"})
	rec := httptest.NewRecorder()
	h.GetAuditLog(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"user:alice", AuditActionRelease, "a1@evil.test", fmt.Sprintf("/?scan=%d", scan.ID)} {
		if !strings.Contains(body, want) {
			t.Errorf("audit page is missing %q", want)
		}
	}
	if strings.Contains(body, "user:bob") {
		t.Error("actor filter did not exclude the other actor's row")
	}
}

func TestQuarantineTemplateShowsAccountColumn(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	var buf bytes.Buffer
	data := map[string]interface{}{
		"Filters":        map[string]string{},
		"VerdictOptions": []string{},
		"Pages":          1,
		"Page":           1,
	}
	if err := web.Templates.ExecuteTemplate(&buf, "quarantine.html", data); err != nil {
		t.Fatalf("execute quarantine.html: %v", err)
	}
	body := buf.String()
	if !strings.Contains(body, ">Account</th>") {
		t.Error("quarantine table is missing the Account column")
	}
	for _, want := range []string{"name=\"to\"", "name=\"message_id\"", "name=\"account\""} {
		if !strings.Contains(body, want) {
			t.Errorf("quarantine filter bar is missing %q", want)
		}
	}
}

func TestScanDetailTemplateShowsTraceabilityFields(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	var buf bytes.Buffer
	if err := web.Templates.ExecuteTemplate(&buf, "scan-detail", map[string]interface{}{}); err != nil {
		t.Fatalf("execute scan-detail: %v", err)
	}
	body := buf.String()
	for _, want := range []string{
		"detailScan.MessageID", "detailScan.ProviderMessageID", "detailScan.IMAPUID",
		"detailScan.IMAPMailbox", "detailScan.AccountUID", "detailScan.MailboxID",
		"detailScan.MailboxAddress", "detailScan.EMLPath", "detailScan.Status",
		"detailScan.ActionedBy", "detailScan.ActionedAt",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scan-detail is missing %q", want)
		}
	}
	if strings.Contains(body, "x-html") {
		t.Error("scan-detail must not use x-html")
	}
}

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/sandbox"
	"github.com/izm1chael/mailhook/web"
)

func createSandboxJob(t *testing.T, gdb *db.DB, orgID, scanID uint, status, filename string) *db.SandboxJob {
	t.Helper()
	lease := time.Now().Add(time.Minute)
	job := &db.SandboxJob{
		ScanID:         scanID,
		OrganizationID: orgID,
		SHA256:         fmt.Sprintf("%064x", scanID),
		Filename:       filename,
		ArtifactPath:   fmt.Sprintf("sandbox/%02d/%064x", scanID%100, scanID),
		Status:         status,
		Attempts:       5,
		LeaseUntil:     &lease,
		SandboxTaskID:  "task-1",
		LastError:      "provider timeout",
	}
	if err := gdb.Create(job).Error; err != nil {
		t.Fatalf("create sandbox job: %v", err)
	}
	return job
}

func sandboxCookieRequest(t *testing.T, method, target string, orgID, userID uint) *http.Request {
	t.Helper()
	req := requestForOrg(method, target, orgID, userID)
	req.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: "testnonce.signature"})
	return req
}

func TestSandboxPageRendersDeadLetterAndFailedRows(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, gdb := newEnterpriseTestHandler(t)
	orgA, orgB := twoTestOrgs(t, gdb)
	scanA := createScan(t, gdb, &db.Scan{OrganizationID: orgA.ID, AccountName: "a@example.com"})
	scanB := createScan(t, gdb, &db.Scan{OrganizationID: orgB.ID, AccountName: "b@example.com"})

	dead := createSandboxJob(t, gdb, orgA.ID, scanA.ID, db.SandboxJobDeadLetter, "dead-letter.exe")
	failed := createSandboxJob(t, gdb, orgA.ID, scanA.ID+1000, db.SandboxJobFailed, "retry-me.exe")
	createSandboxJob(t, gdb, orgA.ID, scanA.ID+2000, db.SandboxJobCompleted, "completed.exe")
	createSandboxJob(t, gdb, orgB.ID, scanB.ID, db.SandboxJobDeadLetter, "foreign.exe")

	rec := httptest.NewRecorder()
	h.GetSandbox(rec, sandboxCookieRequest(t, http.MethodGet, "/enterprise/sandbox", orgA.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"dead-letter.exe", "retry-me.exe", "2 jobs", fmt.Sprintf("/?scan=%d", scanA.ID), fmt.Sprintf(`data-job-id="%d"`, dead.ID)} {
		if !strings.Contains(body, want) {
			t.Errorf("sandbox page is missing %q", want)
		}
	}
	if strings.Contains(body, fmt.Sprintf(`data-job-id="%d"`, failed.ID)) {
		t.Error("failed job should show its retry state, not a replay button")
	}
	for _, notWant := range []string{"completed.exe", "foreign.exe"} {
		if strings.Contains(body, notWant) {
			t.Errorf("sandbox page leaked %q", notWant)
		}
	}
}

func TestSandboxPageShowsEscalationOutcome(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, gdb := newEnterpriseTestHandler(t)
	orgA, _ := twoTestOrgs(t, gdb)

	held := createScan(t, gdb, &db.Scan{OrganizationID: orgA.ID, AccountName: "a@example.com", Status: db.StatusQuarantined, Verdict: db.VerdictMalware})
	heldJob := createSandboxJob(t, gdb, orgA.ID, held.ID, db.SandboxJobDeadLetter, "held.exe")
	if err := gdb.Model(&db.SandboxJob{}).Where("id = ?", heldJob.ID).
		Updates(map[string]any{"verdict": "malicious", "score": 9.5}).Error; err != nil {
		t.Fatalf("set held job verdict: %v", err)
	}
	released := createScan(t, gdb, &db.Scan{OrganizationID: orgA.ID, AccountName: "a@example.com", Status: db.StatusReleased, Verdict: db.VerdictSuspicious})
	releasedJob := createSandboxJob(t, gdb, orgA.ID, released.ID, db.SandboxJobFailed, "released.exe")
	if err := gdb.Model(&db.SandboxJob{}).Where("id = ?", releasedJob.ID).
		Updates(map[string]any{"verdict": "suspicious", "score": 4.0}).Error; err != nil {
		t.Fatalf("set released job verdict: %v", err)
	}

	rec := httptest.NewRecorder()
	h.GetSandbox(rec, sandboxCookieRequest(t, http.MethodGet, "/enterprise/sandbox", orgA.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"held.exe", "malicious", "9.5/10", "quarantined",
		"released.exe", "suspicious", "4.0/10", "scan RELEASED", "verdict SUSPICIOUS",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("sandbox page is missing %q", want)
		}
	}
}

func TestSandboxReplayResetsDeadLetterJob(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	orgA, _ := twoTestOrgs(t, gdb)
	scan := createScan(t, gdb, &db.Scan{OrganizationID: orgA.ID, AccountName: "a@example.com"})
	job := createSandboxJob(t, gdb, orgA.ID, scan.ID, db.SandboxJobDeadLetter, "dead.exe")

	form := url.Values{"id": {fmt.Sprintf("%d", job.ID)}}
	req := sandboxCookieRequest(t, http.MethodPost, "/api/enterprise/sandbox/replay", orgA.ID, 1)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Body = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode())).Body
	rec := httptest.NewRecorder()
	h.ReplaySandbox(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK bool `json:"ok"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil || !resp.OK {
		t.Fatalf("response = %+v err %v, want ok", resp, err)
	}

	var reloaded db.SandboxJob
	if err := gdb.First(&reloaded, job.ID).Error; err != nil {
		t.Fatalf("reload job: %v", err)
	}
	if reloaded.Status != db.SandboxJobPending || reloaded.Attempts != 0 || reloaded.LeaseUntil != nil ||
		reloaded.SandboxTaskID != "" || reloaded.LastError != "" {
		t.Fatalf("replayed job = %+v, want pending/attempts 0/no lease", reloaded)
	}

	var audits []db.AuditLog
	if err := gdb.Where("action = ?", sandbox.AuditActionReplay).Find(&audits).Error; err != nil {
		t.Fatalf("load audit: %v", err)
	}
	if len(audits) != 1 || audits[0].ScanID != scan.ID || audits[0].Actor != "user:tester" || audits[0].OrganizationID != orgA.ID {
		t.Fatalf("audit = %+v, want one SANDBOX_REPLAY for scan %d by user:tester", audits, scan.ID)
	}
}

func TestSandboxReplayIsOrganizationScoped(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	orgA, orgB := twoTestOrgs(t, gdb)
	foreignScan := createScan(t, gdb, &db.Scan{OrganizationID: orgB.ID, AccountName: "b@example.com"})
	foreign := createSandboxJob(t, gdb, orgB.ID, foreignScan.ID, db.SandboxJobDeadLetter, "foreign.exe")

	form := url.Values{"id": {fmt.Sprintf("%d", foreign.ID)}}
	req := sandboxCookieRequest(t, http.MethodPost, "/api/enterprise/sandbox/replay", orgA.ID, 1)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Body = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode())).Body
	rec := httptest.NewRecorder()
	h.ReplaySandbox(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign replay status = %d, want 404: %s", rec.Code, rec.Body.String())
	}
	var reloaded db.SandboxJob
	if err := gdb.First(&reloaded, foreign.ID).Error; err != nil {
		t.Fatalf("reload foreign job: %v", err)
	}
	if reloaded.Status != db.SandboxJobDeadLetter {
		t.Fatalf("foreign job status = %q, want unchanged dead_letter", reloaded.Status)
	}
}

func TestSandboxReplayRejectsNonDeadLetter(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	orgA, _ := twoTestOrgs(t, gdb)
	scan := createScan(t, gdb, &db.Scan{OrganizationID: orgA.ID, AccountName: "a@example.com"})
	job := createSandboxJob(t, gdb, orgA.ID, scan.ID, db.SandboxJobFailed, "retry.exe")

	form := url.Values{"id": {fmt.Sprintf("%d", job.ID)}}
	req := sandboxCookieRequest(t, http.MethodPost, "/api/enterprise/sandbox/replay", orgA.ID, 1)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Body = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode())).Body
	rec := httptest.NewRecorder()
	h.ReplaySandbox(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409: %s", rec.Code, rec.Body.String())
	}
}

func TestSandboxReplayRequiresAdminAndCSRF(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	orgA, _ := twoTestOrgs(t, gdb)
	scan := createScan(t, gdb, &db.Scan{OrganizationID: orgA.ID, AccountName: "a@example.com"})
	job := createSandboxJob(t, gdb, orgA.ID, scan.ID, db.SandboxJobDeadLetter, "dead.exe")
	form := url.Values{"id": {fmt.Sprintf("%d", job.ID)}}

	store := auth.NewStore(time.Hour)
	mw := auth.NewMiddleware(store, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	protected := mw.RequireRole(db.RoleAdmin)(mw.CSRF(h.ReplaySandbox))

	do := func(role string) (*httptest.ResponseRecorder, string) {
		token := store.CreateUser(7, orgA.ID, role+"-user", role, "127.0.0.1")
		req := httptest.NewRequest(http.MethodPost, "/api/enterprise/sandbox/replay", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
		rec := httptest.NewRecorder()
		protected(rec, req)
		return rec, token
	}

	// A non-admin never reaches the handler.
	rec, _ := do(db.RoleAnalyst)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("analyst status = %d, want 403", rec.Code)
	}

	// An admin without a CSRF token is rejected by the CSRF middleware.
	rec, _ = do(db.RoleAdmin)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CSRF") {
		t.Fatalf("admin without CSRF = %d %s, want CSRF 403", rec.Code, rec.Body.String())
	}

	// A valid signed CSRF cookie plus header lets the admin replay.
	token := store.CreateUser(8, orgA.ID, "admin-user", db.RoleAdmin, "127.0.0.1")
	csrfRec := httptest.NewRecorder()
	csrfToken := mw.SetCSRFCookie(csrfRec)
	var csrfCookie *http.Cookie
	for _, c := range csrfRec.Result().Cookies() {
		if c.Name == "mailhook_csrf" {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("CSRF cookie was not set")
	}
	req := httptest.NewRequest(http.MethodPost, "/api/enterprise/sandbox/replay", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
	req.AddCookie(csrfCookie)
	rec = httptest.NewRecorder()
	protected(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin replay status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

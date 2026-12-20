package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
)

// fakeReportLearner records Bayes submissions.
type fakeReportLearner struct {
	mu   sync.Mutex
	ham  [][]byte
	spam [][]byte
}

func (f *fakeReportLearner) LearnHam(_ context.Context, raw []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ham = append(f.ham, append([]byte(nil), raw...))
	return nil
}

func (f *fakeReportLearner) LearnSpam(_ context.Context, raw []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.spam = append(f.spam, append([]byte(nil), raw...))
	return nil
}

func (f *fakeReportLearner) hamCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.ham)
}

type reportFixture struct {
	handler *ReportsHandler
	gdb     *db.DB
	org     db.Organization
	actions *campaignStubActions
	learner *fakeReportLearner
}

func newReportFixture(t *testing.T) *reportFixture {
	t.Helper()
	gdb := newTestDB(t)
	org := defaultTestOrg(t, gdb)
	actions := newCampaignStubActions()
	registry := NewAccountRegistry()
	registry.Add("acct", actions, nil)
	learner := &fakeReportLearner{}
	intake := db.NewReportIntake(gdb, t.TempDir())
	h := NewReportsHandler(gdb, newTestStore(t), registry, learner, intake, orgScopeTestLogger())
	return &reportFixture{handler: h, gdb: gdb, org: org, actions: actions, learner: learner}
}

// reportRequest builds a request carrying the session the middleware would
// normally attach.
func reportRequest(method, target, body string, orgID uint, role string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req = req.WithContext(auth.WithSession(req.Context(), &auth.Session{
		OrganizationID: orgID, UserID: 1, Username: "analyst", Role: role,
	}))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func (f *reportFixture) newReport(t *testing.T, orgID uint, messageID, reporter string, scanID uint, raw []byte) *db.UserReport {
	t.Helper()
	report, _, err := f.handler.intake.Intake(db.ReportSubmission{
		OrganizationID: orgID,
		ScanID:         scanID,
		MessageID:      messageID,
		ReporterEmail:  reporter,
		Source:         db.ReportSourceAPI,
		RawEML:         raw,
	}, "user:test")
	if err != nil {
		t.Fatalf("create report: %v", err)
	}
	return report
}

func TestPostReportJSONAndDedup(t *testing.T) {
	f := newReportFixture(t)
	scan := createScan(t, f.gdb, &db.Scan{OrganizationID: f.org.ID, AccountName: "acct", Status: db.StatusInbox})
	body := fmt.Sprintf(`{"scan_id":%d,"reporter":{"email":"User@Example.com","name":"User"},"note":"looks phishy"}`, scan.ID)

	rec := httptest.NewRecorder()
	f.handler.PostReport(rec, reportRequest(http.MethodPost, "/api/report", body, f.org.ID, db.RoleViewer))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var first struct {
		ID        uint  `json:"id"`
		Duplicate bool  `json:"duplicate"`
		ScanID    *uint `json:"scan_id"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&first); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if first.ID == 0 || first.Duplicate {
		t.Fatalf("first response = %+v", first)
	}
	if first.ScanID == nil || *first.ScanID != scan.ID {
		t.Fatalf("scan_id = %v, want %d", first.ScanID, scan.ID)
	}

	rec = httptest.NewRecorder()
	f.handler.PostReport(rec, reportRequest(http.MethodPost, "/api/report", body, f.org.ID, db.RoleViewer))
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var second struct {
		ID        uint `json:"id"`
		Duplicate bool `json:"duplicate"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&second); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !second.Duplicate || second.ID != first.ID {
		t.Fatalf("duplicate = %+v, want id %d duplicate true", second, first.ID)
	}

	var stored db.UserReport
	if err := f.gdb.First(&stored, first.ID).Error; err != nil {
		t.Fatalf("reload report: %v", err)
	}
	if stored.ReporterEmail != "user@example.com" || stored.Source != db.ReportSourceAPI || stored.Status != db.ReportStatusNew {
		t.Fatalf("stored = %+v", stored)
	}
	var audits int64
	f.gdb.Model(&db.AuditLog{}).Where("action = ?", db.ActionReportReceived).Count(&audits)
	if audits != 1 {
		t.Fatalf("REPORT_RECEIVED audits = %d, want 1", audits)
	}
}

func TestPostReportMultipartRawEML(t *testing.T) {
	f := newReportFixture(t)
	raw := []byte("From: victim@example.com\r\nMessage-ID: <multipart@example.com>\r\n\r\nbody\r\n")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("message_id", "multipart@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := mw.WriteField("reporter", "Victim <victim@example.com>"); err != nil {
		t.Fatal(err)
	}
	part, err := mw.CreateFormFile("raw_eml", "message.eml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/report", &buf)
	req = req.WithContext(auth.WithSession(req.Context(), &auth.Session{
		OrganizationID: f.org.ID, UserID: 1, Username: "analyst", Role: db.RoleAnalyst,
	}))
	req.Header.Set("Content-Type", mw.FormDataContentType())

	rec := httptest.NewRecorder()
	f.handler.PostReport(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID uint `json:"id"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var stored db.UserReport
	if err := f.gdb.First(&stored, created.ID).Error; err != nil {
		t.Fatalf("reload report: %v", err)
	}
	if stored.RawEMLPath == "" {
		t.Fatal("multipart raw EML was not stored")
	}
	if stored.ReporterEmail != "victim@example.com" || stored.ReporterName != "Victim" {
		t.Fatalf("reporter = %q <%q>", stored.ReporterName, stored.ReporterEmail)
	}
	if got, err := f.handler.intake.ReadRawEML(stored.RawEMLPath); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("stored raw EML = %q err=%v", got, err)
	}
}

func TestPostReportValidationAndBounds(t *testing.T) {
	f := newReportFixture(t)
	rec := httptest.NewRecorder()
	f.handler.PostReport(rec, reportRequest(http.MethodPost, "/api/report", `{"note":"no message"}`, f.org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing identifier status = %d, want 400", rec.Code)
	}

	f.handler.maxBody = 16
	rec = httptest.NewRecorder()
	f.handler.PostReport(rec, reportRequest(http.MethodPost, "/api/report",
		`{"message_id":"a-much-longer-body-than-sixteen-bytes"}`, f.org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize status = %d, want 413 (body %s)", rec.Code, rec.Body.String())
	}
}

func TestPostReportRateLimitedPerCredential(t *testing.T) {
	f := newReportFixture(t)
	f.handler.limiter.limit = 1
	first := reportRequest(http.MethodPost, "/api/report", `{"message_id":"one@example.com"}`, f.org.ID, db.RoleAnalyst)
	rec := httptest.NewRecorder()
	f.handler.PostReport(rec, first)
	if rec.Code != http.StatusCreated {
		t.Fatalf("first status = %d, body = %s", rec.Code, rec.Body.String())
	}
	second := reportRequest(http.MethodPost, "/api/report", `{"message_id":"two@example.com"}`, f.org.ID, db.RoleAnalyst)
	rec = httptest.NewRecorder()
	f.handler.PostReport(rec, second)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 response is missing Retry-After")
	}
}

func TestReportConfirmQuarantinesLinkedMessage(t *testing.T) {
	f := newReportFixture(t)
	scan := createScan(t, f.gdb, &db.Scan{OrganizationID: f.org.ID, AccountName: "acct", Status: db.StatusInbox, MessageID: "confirm@example.com"})
	report := f.newReport(t, f.org.ID, "confirm@example.com", "r@example.com", scan.ID, nil)

	rec := httptest.NewRecorder()
	f.handler.PostReportAction(rec, reportRequest(http.MethodPost,
		fmt.Sprintf("/api/reports/%d/action", report.ID), `{"action":"confirm","disposition":"quarantine"}`, f.org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	moved, _ := f.actions.snapshot()
	if len(moved) != 1 {
		t.Fatalf("provider moves = %v, want one", moved)
	}
	var reloaded db.Scan
	if err := f.gdb.First(&reloaded, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if reloaded.Status != db.StatusQuarantined {
		t.Fatalf("scan status = %q, want QUARANTINED", reloaded.Status)
	}
	var stored db.UserReport
	if err := f.gdb.First(&stored, report.ID).Error; err != nil {
		t.Fatalf("reload report: %v", err)
	}
	if stored.Status != db.ReportStatusConfirmed || stored.HandledBy == "" || stored.HandledAt == nil {
		t.Fatalf("report = %+v", stored)
	}
	var confirmed, quarantine int64
	f.gdb.Model(&db.AuditLog{}).Where("action = ?", db.ActionReportConfirmed).Count(&confirmed)
	f.gdb.Model(&db.AuditLog{}).Where("action = ? AND scan_id = ?", AuditActionQuarantine, scan.ID).Count(&quarantine)
	if confirmed != 1 || quarantine == 0 {
		t.Fatalf("audits confirmed=%d quarantine=%d", confirmed, quarantine)
	}

	// A second confirm loses the CAS and must not act again.
	rec = httptest.NewRecorder()
	f.handler.PostReportAction(rec, reportRequest(http.MethodPost,
		fmt.Sprintf("/api/reports/%d/action", report.ID), `{"action":"confirm"}`, f.org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusConflict {
		t.Fatalf("second confirm status = %d, want 409", rec.Code)
	}
	if moved, _ := f.actions.snapshot(); len(moved) != 1 {
		t.Fatalf("provider moves after second confirm = %v", moved)
	}
}

func TestReportNoteTriage(t *testing.T) {
	f := newReportFixture(t)
	report := f.newReport(t, f.org.ID, "note@example.com", "r@example.com", 0, nil)

	rec := httptest.NewRecorder()
	f.handler.PostReportAction(rec, reportRequest(http.MethodPost,
		fmt.Sprintf("/api/reports/%d/action", report.ID), `{"action":"note","note":"needs a second look"}`, f.org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var stored db.UserReport
	if err := f.gdb.First(&stored, report.ID).Error; err != nil {
		t.Fatalf("reload report: %v", err)
	}
	if stored.Status != db.ReportStatusTriaged || !strings.Contains(stored.Notes, "needs a second look") {
		t.Fatalf("report = %+v, want triaged with the note", stored)
	}
	var audits int64
	f.gdb.Model(&db.AuditLog{}).Where("action = ?", db.ActionReportTriaged).Count(&audits)
	if audits != 1 {
		t.Fatalf("REPORT_TRIAGED audits = %d, want 1", audits)
	}

	rec = httptest.NewRecorder()
	f.handler.PostReportAction(rec, reportRequest(http.MethodPost,
		fmt.Sprintf("/api/reports/%d/action", report.ID), `{"action":"note"}`, f.org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty note status = %d, want 400", rec.Code)
	}
}

func TestReportConfirmDelete(t *testing.T) {
	f := newReportFixture(t)
	scan := createScan(t, f.gdb, &db.Scan{OrganizationID: f.org.ID, AccountName: "acct", Status: db.StatusInbox})
	report := f.newReport(t, f.org.ID, "delete-me@example.com", "r@example.com", scan.ID, nil)
	rec := httptest.NewRecorder()
	f.handler.PostReportAction(rec, reportRequest(http.MethodPost,
		fmt.Sprintf("/api/reports/%d/action", report.ID), `{"action":"confirm","disposition":"delete"}`, f.org.ID, db.RoleAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if _, deleted := f.actions.snapshot(); len(deleted) != 1 {
		t.Fatalf("provider deletes = %v, want one", deleted)
	}
	var reloaded db.Scan
	if err := f.gdb.First(&reloaded, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if reloaded.Status != db.StatusDeleted {
		t.Fatalf("scan status = %q, want DELETED", reloaded.Status)
	}
}

func TestReportFalsePositiveLearnsHam(t *testing.T) {
	f := newReportFixture(t)
	raw := []byte("From: victim@example.com\r\nMessage-ID: <fp@example.com>\r\n\r\nlegit\r\n")
	report := f.newReport(t, f.org.ID, "fp@example.com", "r@example.com", 0, raw)
	rec := httptest.NewRecorder()
	f.handler.PostReportAction(rec, reportRequest(http.MethodPost,
		fmt.Sprintf("/api/reports/%d/action", report.ID), `{"action":"false_positive","note":"newsletter"}`, f.org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		LearnedHam bool `json:"learned_ham"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp.LearnedHam || f.learner.hamCount() != 1 {
		t.Fatalf("learned_ham = %v, learner calls = %d", resp.LearnedHam, f.learner.hamCount())
	}
	var stored db.UserReport
	if err := f.gdb.First(&stored, report.ID).Error; err != nil {
		t.Fatalf("reload report: %v", err)
	}
	if stored.Status != db.ReportStatusFalsePositive {
		t.Fatalf("report status = %q", stored.Status)
	}
	var audits int64
	f.gdb.Model(&db.AuditLog{}).Where("action = ?", db.ActionReportFalsePositive).Count(&audits)
	if audits != 1 {
		t.Fatalf("REPORT_FALSE_POSITIVE audits = %d, want 1", audits)
	}
}

func TestReportActionsAreOrganizationScoped(t *testing.T) {
	f := newReportFixture(t)
	report := f.newReport(t, f.org.ID, "foreign@example.com", "r@example.com", 0, nil)
	foreignOrg := f.org.ID + 100

	rec := httptest.NewRecorder()
	f.handler.PostReportAction(rec, reportRequest(http.MethodPost,
		fmt.Sprintf("/api/reports/%d/action", report.ID), `{"action":"note","note":"from another org"}`, foreignOrg, db.RoleAdmin))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign action status = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	f.handler.GetReportAPI(rec, requestForOrg(http.MethodGet, fmt.Sprintf("/api/reports/%d", report.ID), foreignOrg, 1))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign detail status = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	f.handler.DownloadReportEML(rec, requestForOrg(http.MethodGet, fmt.Sprintf("/api/reports/%d/eml", report.ID), foreignOrg, 1))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign download status = %d, want 404", rec.Code)
	}
	var stored db.UserReport
	if err := f.gdb.First(&stored, report.ID).Error; err != nil {
		t.Fatalf("reload report: %v", err)
	}
	if stored.Status != db.ReportStatusNew || stored.Notes != "" {
		t.Fatalf("foreign action changed report: %+v", stored)
	}
}

func TestReportActionRequiresRoleAndCSRF(t *testing.T) {
	f := newReportFixture(t)
	store := auth.NewStore(time.Hour)
	secret := []byte("0123456789abcdef0123456789abcdef")
	mw := auth.NewMiddleware(store, nil, secret, false)
	protected := mw.RequireRole(db.RoleAdmin, db.RoleAnalyst)(mw.CSRF(f.handler.PostReportAction))

	cases := []struct {
		role     string
		csrf     bool
		want     int
		withBody bool
	}{
		{db.RoleViewer, true, http.StatusForbidden, false},
		{db.RoleAnalyst, true, http.StatusOK, true},
		{db.RoleAdmin, false, http.StatusForbidden, false},
	}
	for i, tc := range cases {
		var reportID uint
		if tc.withBody {
			report := f.newReport(t, f.org.ID, fmt.Sprintf("role-%d@example.com", i), "r@example.com", 0, nil)
			reportID = report.ID
		} else {
			reportID = 999999
		}
		token := store.CreateUser(uint(i+1), f.org.ID, "user-"+tc.role, tc.role, "127.0.0.1")
		req := httptest.NewRequest(http.MethodPost,
			fmt.Sprintf("/api/reports/%d/action", reportID), strings.NewReader(`{"action":"confirm"}`))
		req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
		if tc.csrf {
			cookie, header := signedCampaignCSRF(secret, fmt.Sprintf("csrf-%d", i))
			req.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: cookie})
			req.Header.Set("X-CSRF-Token", header)
		}
		rec := httptest.NewRecorder()
		protected(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s csrf=%v status = %d, want %d (body %s)", tc.role, tc.csrf, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestReportsPageRenders(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	f := newReportFixture(t)
	f.newReport(t, f.org.ID, "render@example.com", "reporter@example.com", 0, nil)

	rec := httptest.NewRecorder()
	f.handler.GetReports(rec, requestForOrg(http.MethodGet, "/reports", f.org.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"User reports", "reporter@example.com", "render@example.com", "Confirm report"} {
		if !strings.Contains(body, want) {
			t.Errorf("page is missing %q", want)
		}
	}

	viewer := httptest.NewRequest(http.MethodGet, "/reports", nil)
	viewer = viewer.WithContext(auth.WithSession(viewer.Context(), &auth.Session{
		OrganizationID: f.org.ID, UserID: 2, Username: "viewer", Role: db.RoleViewer,
	}))
	rec = httptest.NewRecorder()
	f.handler.GetReports(rec, viewer)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "Confirm report") {
		t.Error("viewer page exposes the confirm control")
	}
}

func TestListReportsFiltersAndScopes(t *testing.T) {
	f := newReportFixture(t)
	f.newReport(t, f.org.ID, "new@example.com", "a@example.com", 0, nil)
	confirmed := f.newReport(t, f.org.ID, "confirmed@example.com", "b@example.com", 0, nil)
	if err := f.gdb.Model(&db.UserReport{}).Where("id = ?", confirmed.ID).Update("status", db.ReportStatusConfirmed).Error; err != nil {
		t.Fatal(err)
	}
	f.newReport(t, f.org.ID+100, "foreign@example.com", "c@example.com", 0, nil)

	rec := httptest.NewRecorder()
	f.handler.ListReports(rec, requestForOrg(http.MethodGet, "/api/reports?status=new", f.org.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Total   int64 `json:"total"`
		Reports []struct {
			MessageID string `json:"message_id"`
		} `json:"reports"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&page); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if page.Total != 1 || len(page.Reports) != 1 || page.Reports[0].MessageID != "new@example.com" {
		t.Fatalf("filtered page = %+v", page)
	}
}

func TestDownloadReportEMLIsAudited(t *testing.T) {
	f := newReportFixture(t)
	raw := []byte("From: victim@example.com\r\nMessage-ID: <download@example.com>\r\n\r\nbody\r\n")
	report := f.newReport(t, f.org.ID, "download@example.com", "r@example.com", 0, raw)

	rec := httptest.NewRecorder()
	f.handler.DownloadReportEML(rec, requestForOrg(http.MethodGet, fmt.Sprintf("/api/reports/%d/eml", report.ID), f.org.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), raw) {
		t.Fatalf("downloaded %q, want raw bytes", rec.Body.String())
	}
	var audits int64
	f.gdb.Model(&db.AuditLog{}).Where("action = ? AND organization_id = ?", db.ActionReportEMLDownload, f.org.ID).Count(&audits)
	if audits != 1 {
		t.Fatalf("REPORT_EML_DOWNLOAD audits = %d, want 1", audits)
	}
}

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/selfservice"
	"github.com/izm1chael/mailhook/web"
)

const selfServiceTestKey = "0123456789abcdef0123456789abcdef" // 32 bytes

// selfServiceFakeActions records provider releases and can be made to fail.
type selfServiceFakeActions struct {
	mu         sync.Mutex
	released   []connectors.MessageRef
	releaseErr error
}

func (f *selfServiceFakeActions) MoveToQuarantine(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	return ref, nil
}

func (f *selfServiceFakeActions) ReleaseToInbox(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.releaseErr != nil {
		return connectors.MessageRef{}, f.releaseErr
	}
	f.released = append(f.released, ref)
	moved := ref
	moved.FolderID = "INBOX"
	moved.ExternalID = "inbox-" + ref.ExternalID
	return moved, nil
}

func (f *selfServiceFakeActions) DeleteMessage(context.Context, connectors.MessageRef) error {
	return nil
}
func (f *selfServiceFakeActions) FlagMessage(context.Context, connectors.MessageRef) error {
	return nil
}
func (f *selfServiceFakeActions) BulkReleaseToInbox(context.Context, []connectors.MessageRef) error {
	return nil
}
func (f *selfServiceFakeActions) BulkDeleteMessages(context.Context, []connectors.MessageRef) error {
	return nil
}

func (f *selfServiceFakeActions) releasedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.released)
}

// selfServiceHarness wires the public handler and the operator queue against a
// real migrated database and a fake provider.
type selfServiceHarness struct {
	handler  *SelfServiceHandler
	queue    *ReleaseRequestsHandler
	actions  *ActionsHandler
	provider *selfServiceFakeActions
	registry *AccountRegistry
	gdb      *db.DB
	cfg      *config.Config
	scan     *db.Scan
	org      db.Organization
}

func newSelfServiceHarness(t *testing.T) *selfServiceHarness {
	t.Helper()
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	org, err := gdb.EnsureOrganization("org-a", "Org A")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	store := newTestStore(t)
	scan := createScan(t, gdb, &db.Scan{
		OrganizationID:    org.ID,
		AccountName:       "acct",
		Provider:          connectors.ProviderIMAP,
		ProviderMessageID: "77",
		ProviderFolderID:  "Quarantine",
		IMAPMailbox:       "Quarantine",
		IMAPUID:           77,
		From:              "sender@example.com",
		To:                "alice@example.com",
		Subject:           "Invoice",
		Verdict:           db.VerdictSpam,
		Status:            db.StatusQuarantined,
	})
	// A real stored EML whose body must never reach the public page.
	if _, err := store.WriteKey(context.Background(), "acct", "<msg@example.com>", scan.AccountUID, []byte("SECRET-BODY-CONTENT")); err != nil {
		t.Fatalf("store EML: %v", err)
	}
	var reloaded db.Scan
	if err := gdb.First(&reloaded, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	scan = &reloaded

	cfg := &config.Config{
		SelfServiceEnabled:             true,
		PublicBaseURL:                  "https://mail.example.com",
		UserActionKey:                  selfServiceTestKey,
		UserActionTTL:                  time.Hour,
		SelfServiceAutoApprove:         false,
		SelfServiceAutoApproveDailyCap: 5,
	}
	registry := NewAccountRegistry()
	provider := &selfServiceFakeActions{}
	registry.Add("acct", provider, nil)
	actions := NewActionsHandler(gdb, store, registry, nil, orgScopeTestLogger())

	handler, err := NewSelfServiceHandler(gdb, db.NewReportIntake(gdb, t.TempDir()), actions, cfg, orgScopeTestLogger())
	if err != nil {
		t.Fatalf("self-service handler: %v", err)
	}
	return &selfServiceHarness{
		handler:  handler,
		queue:    NewReleaseRequestsHandler(gdb, actions, cfg, orgScopeTestLogger()),
		actions:  actions,
		provider: provider,
		registry: registry,
		gdb:      gdb,
		cfg:      cfg,
		scan:     scan,
		org:      *org,
	}
}

// token mints a link for the harness scan and returns the last path segment.
func (h *selfServiceHarness) token(t *testing.T, purpose selfservice.Purpose) string {
	t.Helper()
	release, report := h.handler.MintLinks(h.scan)
	link := release
	if purpose == selfservice.PurposeReport {
		link = report
	}
	if link == "" {
		t.Fatalf("no %s link was minted", purpose)
	}
	return link[strings.LastIndex(link, "/")+1:]
}

func (h *selfServiceHarness) get(t *testing.T, purpose selfservice.Purpose, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/u/"+string(purpose)+"/"+token, nil)
	req.SetPathValue("token", token)
	rec := httptest.NewRecorder()
	if purpose == selfservice.PurposeRelease {
		h.handler.GetRelease(rec, req)
	} else {
		h.handler.GetReport(rec, req)
	}
	return rec
}

func (h *selfServiceHarness) post(t *testing.T, purpose selfservice.Purpose, token, confirm string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{}
	if confirm != "" {
		form.Set("confirm", confirm)
	}
	req := httptest.NewRequest(http.MethodPost, "/u/"+string(purpose)+"/"+token, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetPathValue("token", token)
	rec := httptest.NewRecorder()
	if purpose == selfservice.PurposeRelease {
		h.handler.PostRelease(rec, req)
	} else {
		h.handler.PostReport(rec, req)
	}
	return rec
}

var confirmInput = regexp.MustCompile(`name="confirm" value="([^"]+)"`)

// confirm reads the hidden nonce from a rendered confirmation page, exactly as
// a browser would submit it.
func (h *selfServiceHarness) confirm(t *testing.T, purpose selfservice.Purpose, token string) string {
	t.Helper()
	rec := h.get(t, purpose, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET confirm page = %d, want 200", rec.Code)
	}
	m := confirmInput.FindStringSubmatch(rec.Body.String())
	if len(m) != 2 {
		t.Fatalf("confirm input missing from page: %s", rec.Body.String())
	}
	return m[1]
}

func (h *selfServiceHarness) request(t *testing.T, orgID uint) *db.ReleaseRequest {
	t.Helper()
	var rows []db.ReleaseRequest
	if err := h.gdb.Where("organization_id = ?", orgID).Order("id").Find(&rows).Error; err != nil {
		t.Fatalf("load release requests: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("no release request was created")
	}
	return &rows[len(rows)-1]
}

func TestSelfServicePageRendersOnlyMetadata(t *testing.T) {
	h := newSelfServiceHarness(t)
	longSubject := strings.Repeat("s", 350) + "TAIL-MUST-NOT-APPEAR"
	if err := h.gdb.Model(&db.Scan{}).Where("id = ?", h.scan.ID).
		Update("subject", longSubject).Error; err != nil {
		t.Fatalf("update subject: %v", err)
	}
	h.scan.Subject = longSubject

	token := h.token(t, selfservice.PurposeRelease)
	rec := h.get(t, selfservice.PurposeRelease, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"sender@example.com", "alice@example.com", strings.Repeat("s", 50)} {
		if !strings.Contains(body, want) {
			t.Fatalf("page is missing %q", want)
		}
	}
	if strings.Contains(body, "TAIL-MUST-NOT-APPEAR") {
		t.Fatal("subject was not truncated to the metadata bound")
	}
	if strings.Contains(body, "SECRET-BODY-CONTENT") {
		t.Fatal("message body leaked into the public page")
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", rec.Header().Get("Referrer-Policy"))
	}
}

func TestSelfServiceUniform404(t *testing.T) {
	h := newSelfServiceHarness(t)
	releaseToken := h.token(t, selfservice.PurposeRelease)

	// Foreign: a real token whose stored row was moved to another organization
	// (as if the database disagreed with the signed payload).
	foreignToken := h.token(t, selfservice.PurposeRelease)
	foreignPayload, err := h.handler.signer.Verify(foreignToken, selfservice.PurposeRelease, time.Now())
	if err != nil {
		t.Fatalf("verify foreign token: %v", err)
	}
	if err := h.gdb.Model(&db.UserActionToken{}).Where("jti = ?", foreignPayload.JTI).
		Update("organization_id", h.org.ID+1).Error; err != nil {
		t.Fatalf("move token org: %v", err)
	}
	expiredSigner := h.handler.signer
	expired, _, err := expiredSigner.Sign(selfservice.PurposeRelease, h.org.ID, h.scan.ID, time.Now().Add(-2*time.Hour))
	if err != nil {
		t.Fatalf("sign expired: %v", err)
	}

	cases := map[string]struct {
		purpose selfservice.Purpose
		token   string
	}{
		"malformed":     {selfservice.PurposeRelease, "not-a-token"},
		"expired":       {selfservice.PurposeRelease, expired},
		"wrong purpose": {selfservice.PurposeReport, releaseToken},
		"foreign":       {selfservice.PurposeRelease, foreignToken},
	}
	var bodies []string
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := h.get(t, tc.purpose, tc.token)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", rec.Code)
			}
			bodies = append(bodies, rec.Body.String())
		})
	}
	for i := 1; i < len(bodies); i++ {
		if bodies[i] != bodies[0] {
			t.Fatalf("404 bodies differ: %q vs %q", bodies[0], bodies[i])
		}
	}
}

func TestSelfServiceAlreadyHandled(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	confirm := h.confirm(t, selfservice.PurposeRelease, token)
	if rec := h.post(t, selfservice.PurposeRelease, token, confirm); rec.Code != http.StatusOK {
		t.Fatalf("first POST = %d, want 200", rec.Code)
	}
	rec := h.get(t, selfservice.PurposeRelease, token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "already used") {
		t.Fatalf("handled page = %d %q, want the already-used state", rec.Code, rec.Body.String())
	}
}

func TestSelfServicePostIsOneTime(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	confirm := h.confirm(t, selfservice.PurposeRelease, token)
	if rec := h.post(t, selfservice.PurposeRelease, token, confirm); rec.Code != http.StatusOK {
		t.Fatalf("first POST = %d, want 200", rec.Code)
	}
	if rec := h.post(t, selfservice.PurposeRelease, token, confirm); rec.Code != http.StatusConflict {
		t.Fatalf("second POST = %d, want 409", rec.Code)
	}
}

func TestSelfServicePostRequiresConfirm(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	if rec := h.post(t, selfservice.PurposeRelease, token, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("POST without confirm = %d, want 403", rec.Code)
	}
	if rec := h.post(t, selfservice.PurposeRelease, token, "forged"); rec.Code != http.StatusForbidden {
		t.Fatalf("POST with forged confirm = %d, want 403", rec.Code)
	}
	var count int64
	h.gdb.Model(&db.ReleaseRequest{}).Count(&count)
	if count != 0 {
		t.Fatalf("release requests = %d, want none for unconfirmed posts", count)
	}
}

func TestSelfServicePostCrossOrigin(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	confirm := h.confirm(t, selfservice.PurposeRelease, token)
	mw := auth.NewMiddleware(auth.NewStore(time.Hour), nil, []byte(selfServiceTestKey), false)

	post := func(origin string) *httptest.ResponseRecorder {
		form := url.Values{"confirm": {confirm}}
		req := httptest.NewRequest(http.MethodPost, "/u/release/"+token, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		req.SetPathValue("token", token)
		rec := httptest.NewRecorder()
		mw.SameOrigin(h.handler.PostRelease)(rec, req)
		return rec
	}
	if rec := post("https://evil.example"); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", rec.Code)
	}
	if rec := post("https://" + httptest.NewRequest(http.MethodPost, "/", nil).Host); rec.Code != http.StatusOK {
		t.Fatalf("same-origin POST = %d, want 200", rec.Code)
	}
}

func TestSelfServiceRateLimit(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	h.handler.tokenLimiter.limit = 1
	if rec := h.get(t, selfservice.PurposeRelease, token); rec.Code != http.StatusOK {
		t.Fatalf("first GET = %d, want 200", rec.Code)
	}
	rec := h.get(t, selfservice.PurposeRelease, token)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second GET = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 response has no Retry-After")
	}
}

func TestSelfServiceDisabledIs404(t *testing.T) {
	h := newSelfServiceHarness(t)
	h.cfg.SelfServiceEnabled = false
	token := h.token(t, selfservice.PurposeRelease)
	if rec := h.get(t, selfservice.PurposeRelease, token); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled GET = %d, want 404", rec.Code)
	}
}

func TestSelfServiceReportIntakeDeduplicates(t *testing.T) {
	h := newSelfServiceHarness(t)
	// Two separate links for the same message: dedup happens in the intake,
	// not in the token, so both POSTs succeed but only one report exists.
	for i := 0; i < 2; i++ {
		token := h.token(t, selfservice.PurposeReport)
		confirm := h.confirm(t, selfservice.PurposeReport, token)
		if rec := h.post(t, selfservice.PurposeReport, token, confirm); rec.Code != http.StatusOK {
			t.Fatalf("report POST %d = %d, want 200", i, rec.Code)
		}
	}
	var reports []db.UserReport
	if err := h.gdb.Where("scan_id = ?", h.scan.ID).Find(&reports).Error; err != nil {
		t.Fatalf("load reports: %v", err)
	}
	if len(reports) != 1 {
		t.Fatalf("reports = %d, want 1 after dedup", len(reports))
	}
	if reports[0].Source != db.ReportSourceEndUser {
		t.Fatalf("source = %q, want %q", reports[0].Source, db.ReportSourceEndUser)
	}
	var audits []db.AuditLog
	h.gdb.Where("scan_id = ? AND action = ?", h.scan.ID, db.ActionPhishReported).Find(&audits)
	if len(audits) != 2 {
		t.Fatalf("PHISH_REPORTED audits = %d, want one per confirmed report", len(audits))
	}
}

func TestSelfServiceTokenIsNeverStored(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	confirm := h.confirm(t, selfservice.PurposeRelease, token)
	h.post(t, selfservice.PurposeRelease, token, confirm)

	var rows []db.UserActionToken
	if err := h.gdb.Find(&rows).Error; err != nil {
		t.Fatalf("load tokens: %v", err)
	}
	for _, row := range rows {
		if strings.Contains(row.JTI, token) || row.JTI == token {
			t.Fatal("the token itself was stored")
		}
	}
	var audits []db.AuditLog
	h.gdb.Find(&audits)
	for _, entry := range audits {
		if strings.Contains(entry.Note, token) {
			t.Fatal("the token was written to the audit log")
		}
	}
}

// TestSelfServiceEndToEnd walks the whole feature: quarantine -> mint ->
// public confirmation -> pending request -> analyst approval -> provider
// release.
func TestSelfServiceEndToEnd(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	if rec := h.get(t, selfservice.PurposeRelease, token); rec.Code != http.StatusOK {
		t.Fatalf("public GET = %d, want 200", rec.Code)
	}
	confirm := h.confirm(t, selfservice.PurposeRelease, token)
	if rec := h.post(t, selfservice.PurposeRelease, token, confirm); rec.Code != http.StatusOK {
		t.Fatalf("public POST = %d, want 200", rec.Code)
	}
	request := h.request(t, h.org.ID)
	if request.Status != db.ReleaseRequestPending {
		t.Fatalf("request status = %q, want pending", request.Status)
	}
	if h.provider.releasedCount() != 0 {
		t.Fatal("provider released before analyst approval")
	}

	req := requestForOrg(http.MethodPost, fmt.Sprintf("/api/release-requests/%d/approve", request.ID), h.org.ID, 1)
	req.SetPathValue("id", fmt.Sprint(request.ID))
	rec := httptest.NewRecorder()
	h.queue.Approve(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if h.provider.releasedCount() != 1 {
		t.Fatalf("provider releases = %d, want 1", h.provider.releasedCount())
	}
	var scan db.Scan
	if err := h.gdb.First(&scan, h.scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if scan.Status != db.StatusReleased {
		t.Fatalf("scan status = %q, want RELEASED", scan.Status)
	}
	var reloaded db.ReleaseRequest
	h.gdb.First(&reloaded, request.ID)
	if reloaded.Status != db.ReleaseRequestApproved || reloaded.DecidedBy == "" {
		t.Fatalf("request = %+v, want approved", reloaded)
	}
	// Both audit chains recorded the decision.
	var enterprise int64
	h.gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ?", db.ActionReleaseApproved).Count(&enterprise)
	if enterprise != 1 {
		t.Fatalf("enterprise RELEASE_APPROVED rows = %d, want 1", enterprise)
	}
}

func TestReleaseRequestApproveIsOrganizationScoped(t *testing.T) {
	h := newSelfServiceHarness(t)
	other, err := h.gdb.EnsureOrganization("org-b", "Org B")
	if err != nil {
		t.Fatalf("org b: %v", err)
	}
	foreign := &db.ReleaseRequest{OrganizationID: other.ID, ScanID: h.scan.ID, Status: db.ReleaseRequestPending, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := h.gdb.Create(foreign).Error; err != nil {
		t.Fatalf("create foreign request: %v", err)
	}
	req := requestForOrg(http.MethodPost, fmt.Sprintf("/api/release-requests/%d/approve", foreign.ID), h.org.ID, 1)
	req.SetPathValue("id", fmt.Sprint(foreign.ID))
	rec := httptest.NewRecorder()
	h.queue.Approve(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign approve = %d, want 404", rec.Code)
	}
	var reloaded db.ReleaseRequest
	h.gdb.First(&reloaded, foreign.ID)
	if reloaded.Status != db.ReleaseRequestPending {
		t.Fatalf("foreign request status = %q, want untouched pending", reloaded.Status)
	}
	if h.provider.releasedCount() != 0 {
		t.Fatal("foreign request performed a provider release")
	}
}

func TestReleaseRequestDecisionCAS(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	confirm := h.confirm(t, selfservice.PurposeRelease, token)
	h.post(t, selfservice.PurposeRelease, token, confirm)
	request := h.request(t, h.org.ID)

	deny := requestForOrg(http.MethodPost, fmt.Sprintf("/api/release-requests/%d/deny", request.ID), h.org.ID, 1)
	deny.SetPathValue("id", fmt.Sprint(request.ID))
	rec := httptest.NewRecorder()
	h.queue.Deny(rec, deny)
	if rec.Code != http.StatusOK {
		t.Fatalf("deny = %d, want 200", rec.Code)
	}
	// A decided request can no longer be approved.
	approve := requestForOrg(http.MethodPost, fmt.Sprintf("/api/release-requests/%d/approve", request.ID), h.org.ID, 1)
	approve.SetPathValue("id", fmt.Sprint(request.ID))
	rec = httptest.NewRecorder()
	h.queue.Approve(rec, approve)
	if rec.Code != http.StatusConflict {
		t.Fatalf("approve after deny = %d, want 409", rec.Code)
	}
	if h.provider.releasedCount() != 0 {
		t.Fatal("denied request performed a provider release")
	}
}

func TestReleaseRequestRevertsOnProviderError(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	confirm := h.confirm(t, selfservice.PurposeRelease, token)
	h.post(t, selfservice.PurposeRelease, token, confirm)
	request := h.request(t, h.org.ID)

	h.provider.releaseErr = errors.New("imap is down")
	req := requestForOrg(http.MethodPost, fmt.Sprintf("/api/release-requests/%d/approve", request.ID), h.org.ID, 1)
	req.SetPathValue("id", fmt.Sprint(request.ID))
	rec := httptest.NewRecorder()
	h.queue.Approve(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("approve with provider error = %d, want 502", rec.Code)
	}
	var reloaded db.ReleaseRequest
	h.gdb.First(&reloaded, request.ID)
	if reloaded.Status != db.ReleaseRequestPending || reloaded.DecidedAt != nil {
		t.Fatalf("request = %+v, want reverted pending", reloaded)
	}
	var failed int64
	h.gdb.Model(&db.AuditLog{}).Where("action = ?", db.ActionReleaseRequestFail).Count(&failed)
	if failed != 1 {
		t.Fatalf("RELEASE_REQUEST_FAILED rows = %d, want 1", failed)
	}
}

func TestAutoApproveConditions(t *testing.T) {
	submit := func(t *testing.T, h *selfServiceHarness) *db.ReleaseRequest {
		t.Helper()
		token := h.token(t, selfservice.PurposeRelease)
		confirm := h.confirm(t, selfservice.PurposeRelease, token)
		if rec := h.post(t, selfservice.PurposeRelease, token, confirm); rec.Code != http.StatusOK {
			t.Fatalf("release POST = %d, want 200", rec.Code)
		}
		return h.request(t, h.org.ID)
	}

	t.Run("allowlisted spam is released", func(t *testing.T) {
		h := newSelfServiceHarness(t)
		h.cfg.SelfServiceAutoApprove = true
		if err := h.gdb.Create(&db.Whitelist{OrganizationID: h.org.ID, Entry: "sender@example.com", EntryType: "address"}).Error; err != nil {
			t.Fatalf("allowlist: %v", err)
		}
		request := submit(t, h)
		if request.Status != db.ReleaseRequestApproved || h.provider.releasedCount() != 1 {
			t.Fatalf("request = %+v released = %d, want auto-approved and released", request, h.provider.releasedCount())
		}
		var audits int64
		h.gdb.Model(&db.AuditLog{}).Where("action = ?", db.ActionReleaseAutoApproved).Count(&audits)
		if audits != 1 {
			t.Fatalf("RELEASE_AUTO_APPROVED rows = %d, want 1", audits)
		}
	})

	t.Run("phish is never auto-approved", func(t *testing.T) {
		h := newSelfServiceHarness(t)
		h.cfg.SelfServiceAutoApprove = true
		h.scan.Verdict = db.VerdictPhish
		h.gdb.Model(&db.Scan{}).Where("id = ?", h.scan.ID).Update("verdict", db.VerdictPhish)
		h.gdb.Create(&db.Whitelist{OrganizationID: h.org.ID, Entry: "sender@example.com", EntryType: "address"})
		request := submit(t, h)
		if request.Status != db.ReleaseRequestPending || h.provider.releasedCount() != 0 {
			t.Fatalf("request = %+v released = %d, want pending", request, h.provider.releasedCount())
		}
	})

	t.Run("non-allowlisted sender is not auto-approved", func(t *testing.T) {
		h := newSelfServiceHarness(t)
		h.cfg.SelfServiceAutoApprove = true
		request := submit(t, h)
		if request.Status != db.ReleaseRequestPending {
			t.Fatalf("request status = %q, want pending", request.Status)
		}
	})

	t.Run("daily cap stops auto-approval", func(t *testing.T) {
		h := newSelfServiceHarness(t)
		h.cfg.SelfServiceAutoApprove = true
		h.cfg.SelfServiceAutoApproveDailyCap = 1
		h.gdb.Create(&db.Whitelist{OrganizationID: h.org.ID, Entry: "sender@example.com", EntryType: "address"})
		now := time.Now()
		h.gdb.Create(&db.ReleaseRequest{OrganizationID: h.org.ID, ScanID: h.scan.ID, RequestedBy: "alice@example.com",
			Status: db.ReleaseRequestApproved, DecidedAt: &now, CreatedAt: now, UpdatedAt: now})
		request := submit(t, h)
		if request.Status != db.ReleaseRequestPending {
			t.Fatalf("request status = %q, want pending at the daily cap", request.Status)
		}
	})
}

// TestSelfServiceConcurrentPost exercises the one-time CAS under -race: many
// simultaneous submissions of the same token must produce exactly one action.
func TestSelfServiceConcurrentPost(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	confirm := h.confirm(t, selfservice.PurposeRelease, token)

	const workers = 5
	var ok, conflict int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := h.post(t, selfservice.PurposeRelease, token, confirm)
			switch rec.Code {
			case http.StatusOK:
				atomic.AddInt32(&ok, 1)
			case http.StatusConflict:
				atomic.AddInt32(&conflict, 1)
			default:
				t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok != 1 || conflict != workers-1 {
		t.Fatalf("ok = %d conflict = %d, want exactly one winner", ok, conflict)
	}
	var requests int64
	h.gdb.Model(&db.ReleaseRequest{}).Count(&requests)
	if requests != 1 {
		t.Fatalf("release requests = %d, want 1", requests)
	}
}

func TestReleaseRequestPageAndAPIList(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	confirm := h.confirm(t, selfservice.PurposeRelease, token)
	h.post(t, selfservice.PurposeRelease, token, confirm)

	rec := httptest.NewRecorder()
	h.queue.GetPage(rec, requestForOrg(http.MethodGet, "/release-requests", h.org.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("page = %d, want 200", rec.Code)
	}
	for _, want := range []string{"Invoice", "alice@example.com", "pending"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("page is missing %q", want)
		}
	}

	decodeList := func(orgID uint) (int64, int) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.queue.List(rec, requestForOrg(http.MethodGet, "/api/release-requests", orgID, 1))
		if rec.Code != http.StatusOK {
			t.Fatalf("list = %d, want 200", rec.Code)
		}
		var resp struct {
			Total    int64               `json:"total"`
			Requests []releaseRequestRow `json:"release_requests"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode list: %v", err)
		}
		return resp.Total, len(resp.Requests)
	}
	if total, n := decodeList(h.org.ID); total != 1 || n != 1 {
		t.Fatalf("own list = %d/%d, want 1/1", total, n)
	}
	if total, n := decodeList(h.org.ID + 1); total != 0 || n != 0 {
		t.Fatalf("foreign list = %d/%d, want empty", total, n)
	}
}

func TestApproveRefusesNonQuarantinedScan(t *testing.T) {
	h := newSelfServiceHarness(t)
	token := h.token(t, selfservice.PurposeRelease)
	confirm := h.confirm(t, selfservice.PurposeRelease, token)
	h.post(t, selfservice.PurposeRelease, token, confirm)
	request := h.request(t, h.org.ID)

	// An analyst released (or deleted) the message between request and approval.
	if err := h.gdb.Model(&db.Scan{}).Where("id = ?", h.scan.ID).Update("status", db.StatusReleased).Error; err != nil {
		t.Fatalf("update scan: %v", err)
	}
	req := requestForOrg(http.MethodPost, fmt.Sprintf("/api/release-requests/%d/approve", request.ID), h.org.ID, 1)
	req.SetPathValue("id", fmt.Sprint(request.ID))
	rec := httptest.NewRecorder()
	h.queue.Approve(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("approve = %d, want 409", rec.Code)
	}
	var reloaded db.ReleaseRequest
	h.gdb.First(&reloaded, request.ID)
	if reloaded.Status != db.ReleaseRequestPending {
		t.Fatalf("request status = %q, want reverted pending", reloaded.Status)
	}
	if h.provider.releasedCount() != 0 {
		t.Fatal("provider was called for a non-quarantined message")
	}
}

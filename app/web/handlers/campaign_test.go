package handlers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
	"gorm.io/gorm"
)

// campaignStubActions records provider calls and can fail selected messages.
type campaignStubActions struct {
	mu      sync.Mutex
	failUID map[uint32]error
	moved   []uint32
	deleted []uint32
}

func newCampaignStubActions() *campaignStubActions {
	return &campaignStubActions{failUID: map[uint32]error{}}
}

func (s *campaignStubActions) MoveToQuarantine(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.failUID[ref.LegacyUID]; err != nil {
		return ref, err
	}
	s.moved = append(s.moved, ref.LegacyUID)
	ref.FolderID = "Quarantine"
	return ref, nil
}

func (s *campaignStubActions) DeleteMessage(_ context.Context, ref connectors.MessageRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.failUID[ref.LegacyUID]; err != nil {
		return err
	}
	s.deleted = append(s.deleted, ref.LegacyUID)
	return nil
}

func (s *campaignStubActions) ReleaseToInbox(context.Context, connectors.MessageRef) (connectors.MessageRef, error) {
	return connectors.MessageRef{}, nil
}
func (s *campaignStubActions) FlagMessage(context.Context, connectors.MessageRef) error { return nil }
func (s *campaignStubActions) BulkReleaseToInbox(context.Context, []connectors.MessageRef) error {
	return nil
}
func (s *campaignStubActions) BulkDeleteMessages(context.Context, []connectors.MessageRef) error {
	return nil
}

func (s *campaignStubActions) snapshot() (moved, deleted []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint32(nil), s.moved...), append([]uint32(nil), s.deleted...)
}

// newCampaignHandlerFixture builds a migrated DB with a default org and a live
// IMAP account registry backed by stub provider actions.
func newCampaignHandlerFixture(t *testing.T) (*CampaignHandler, *db.DB, db.Organization, *campaignStubActions) {
	t.Helper()
	gdb := newTestDB(t)
	org := defaultTestOrg(t, gdb)
	actions := newCampaignStubActions()
	registry := NewAccountRegistry()
	registry.Add("acct", actions, nil)
	return NewCampaignHandler(gdb, registry, orgScopeTestLogger()), gdb, org, actions
}

func createCampaignForHandler(t *testing.T, gdb *db.DB, orgID uint, key, verdict, status string) *db.Campaign {
	t.Helper()
	campaign := &db.Campaign{
		OrganizationID: orgID,
		Key:            key,
		Kind:           db.CampaignKindURL,
		FirstSeen:      time.Now().Add(-time.Hour),
		LastSeen:       time.Now(),
		Verdict:        verdict,
		Status:         status,
		Risk:           80,
	}
	if err := gdb.Create(campaign).Error; err != nil {
		t.Fatalf("create campaign: %v", err)
	}
	return campaign
}

func addCampaignMember(t *testing.T, gdb *db.DB, campaignID, scanID uint) {
	t.Helper()
	if err := gdb.Create(&db.CampaignMember{
		CampaignID: campaignID,
		ScanID:     scanID,
		Indicator:  fmt.Sprintf("scan:%d", scanID),
		AddedAt:    time.Now(),
	}).Error; err != nil {
		t.Fatalf("add campaign member: %v", err)
	}
	if err := gdb.Model(&db.Campaign{}).Where("id = ?", campaignID).
		UpdateColumn("message_count", gorm.Expr("message_count + 1")).Error; err != nil {
		t.Fatalf("update campaign count: %v", err)
	}
}

func campaignRequest(method, target, body string, orgID uint, role string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req = req.WithContext(auth.WithSession(req.Context(), &auth.Session{
		OrganizationID: orgID, UserID: 1, Username: "tester", Role: role,
	}))
	req.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: "nonce.signature"})
	return req
}

func signedCampaignCSRF(secret []byte, nonce string) (cookieValue, headerValue string) {
	nonceBytes := []byte(nonce)
	mac := hmac.New(sha256.New, secret)
	mac.Write(nonceBytes)
	hexNonce := hex.EncodeToString(nonceBytes)
	return hexNonce + "." + hex.EncodeToString(mac.Sum(nil)), hexNonce
}

func TestCampaignPurgeMixedStatuses(t *testing.T) {
	h, gdb, org, actions := newCampaignHandlerFixture(t)
	campaign := createCampaignForHandler(t, gdb, org.ID, "url:mixed", db.VerdictPhish, db.CampaignStatusOpen)
	inbox := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct", Status: db.StatusInbox})
	quarantined := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct", Status: db.StatusQuarantined})
	released := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct", Status: db.StatusReleased})
	deleted := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct", Status: db.StatusDeleted})
	for _, scan := range []*db.Scan{inbox, quarantined, released, deleted} {
		addCampaignMember(t, gdb, campaign.ID, scan.ID)
	}

	rec := httptest.NewRecorder()
	h.Purge(rec, campaignRequest(http.MethodPost,
		fmt.Sprintf("/api/campaigns/%d/purge", campaign.ID), `{"action":"quarantine"}`, org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var summary campaignPurgeSummary
	if err := json.NewDecoder(rec.Body).Decode(&summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary.Attempted != 1 || summary.Quarantined != 1 || summary.Skipped != 3 || summary.Failed != 0 {
		t.Fatalf("summary = %+v, want attempted 1 quarantined 1 skipped 3 failed 0", summary)
	}

	var reloaded db.Scan
	if err := gdb.First(&reloaded, inbox.ID).Error; err != nil {
		t.Fatalf("reload inbox scan: %v", err)
	}
	if reloaded.Status != db.StatusQuarantined {
		t.Fatalf("inbox scan status = %q, want QUARANTINED", reloaded.Status)
	}
	for _, scan := range []*db.Scan{quarantined, released, deleted} {
		var got db.Scan
		if err := gdb.First(&got, scan.ID).Error; err != nil {
			t.Fatalf("reload scan %d: %v", scan.ID, err)
		}
		if got.Status != scan.Status {
			t.Fatalf("scan %d status = %q, want unchanged %q", scan.ID, got.Status, scan.Status)
		}
	}
	if moved, _ := actions.snapshot(); len(moved) != 1 {
		t.Fatalf("provider moves = %v, want exactly one", moved)
	}

	var audits int64
	gdb.Model(&db.AuditLog{}).Where("scan_id = ?", inbox.ID).Count(&audits)
	if audits == 0 {
		t.Fatal("no audit row written for the purged message")
	}
	var stored db.Campaign
	if err := gdb.First(&stored, campaign.ID).Error; err != nil {
		t.Fatalf("reload campaign: %v", err)
	}
	if stored.Status != db.CampaignStatusPurged {
		t.Fatalf("campaign status = %q, want purged", stored.Status)
	}
}

func TestCampaignPurgePartialProviderFailure(t *testing.T) {
	h, gdb, org, actions := newCampaignHandlerFixture(t)
	campaign := createCampaignForHandler(t, gdb, org.ID, "url:partial", db.VerdictPhish, db.CampaignStatusOpen)
	okScan := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct", Status: db.StatusInbox})
	failScan := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct", Status: db.StatusInbox})
	addCampaignMember(t, gdb, campaign.ID, okScan.ID)
	addCampaignMember(t, gdb, campaign.ID, failScan.ID)
	actions.failUID[failScan.IMAPUID] = errors.New("provider unavailable")

	rec := httptest.NewRecorder()
	h.Purge(rec, campaignRequest(http.MethodPost,
		fmt.Sprintf("/api/campaigns/%d/purge", campaign.ID), `{}`, org.ID, db.RoleAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var summary campaignPurgeSummary
	if err := json.NewDecoder(rec.Body).Decode(&summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary.Attempted != 2 || summary.Quarantined != 1 || summary.Failed != 1 {
		t.Fatalf("summary = %+v, want attempted 2 quarantined 1 failed 1", summary)
	}
	if len(summary.Errors) != 1 || !strings.Contains(summary.Errors[0], "provider unavailable") {
		t.Fatalf("errors = %v, want one provider error", summary.Errors)
	}

	var failed db.Scan
	if err := gdb.First(&failed, failScan.ID).Error; err != nil {
		t.Fatalf("reload failed scan: %v", err)
	}
	if failed.Status != db.StatusInbox {
		t.Fatalf("failed scan status = %q, want INBOX after revert", failed.Status)
	}
	var ok db.Scan
	if err := gdb.First(&ok, okScan.ID).Error; err != nil {
		t.Fatalf("reload ok scan: %v", err)
	}
	if ok.Status != db.StatusQuarantined {
		t.Fatalf("ok scan status = %q, want QUARANTINED", ok.Status)
	}
	var providerFailAudits int64
	gdb.Model(&db.AuditLog{}).Where("scan_id = ? AND action = ?", failScan.ID, AuditActionProviderFail).
		Count(&providerFailAudits)
	if providerFailAudits != 1 {
		t.Fatalf("PROVIDER_FAIL audit rows = %d, want 1", providerFailAudits)
	}
}

func TestCampaignPurgeDelete(t *testing.T) {
	h, gdb, org, actions := newCampaignHandlerFixture(t)
	campaign := createCampaignForHandler(t, gdb, org.ID, "url:delete", db.VerdictMalware, db.CampaignStatusOpen)
	scan := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct", Status: db.StatusInbox})
	addCampaignMember(t, gdb, campaign.ID, scan.ID)

	rec := httptest.NewRecorder()
	h.Purge(rec, campaignRequest(http.MethodPost,
		fmt.Sprintf("/api/campaigns/%d/purge", campaign.ID), `{"action":"delete"}`, org.ID, db.RoleAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var summary campaignPurgeSummary
	if err := json.NewDecoder(rec.Body).Decode(&summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary.Deleted != 1 || summary.Quarantined != 0 {
		t.Fatalf("summary = %+v, want deleted 1", summary)
	}
	var reloaded db.Scan
	if err := gdb.First(&reloaded, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if reloaded.Status != db.StatusDeleted {
		t.Fatalf("status = %q, want DELETED", reloaded.Status)
	}
	if _, deleted := actions.snapshot(); len(deleted) != 1 {
		t.Fatalf("provider deletes = %v, want exactly one", deleted)
	}
}

func TestCampaignPurgeIsBounded(t *testing.T) {
	h, gdb, org, actions := newCampaignHandlerFixture(t)
	campaign := createCampaignForHandler(t, gdb, org.ID, "url:large", db.VerdictPhish, db.CampaignStatusOpen)
	for i := 0; i < campaignPurgeBatch+5; i++ {
		scan := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct", Status: db.StatusInbox})
		addCampaignMember(t, gdb, campaign.ID, scan.ID)
	}

	rec := httptest.NewRecorder()
	h.Purge(rec, campaignRequest(http.MethodPost,
		fmt.Sprintf("/api/campaigns/%d/purge", campaign.ID), `{}`, org.ID, db.RoleAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var summary campaignPurgeSummary
	if err := json.NewDecoder(rec.Body).Decode(&summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if summary.Attempted != campaignPurgeBatch || summary.Quarantined != campaignPurgeBatch {
		t.Fatalf("summary = %+v, want %d attempted/quarantined", summary, campaignPurgeBatch)
	}
	if summary.Remaining != 5 {
		t.Fatalf("remaining = %d, want 5", summary.Remaining)
	}
	if moved, _ := actions.snapshot(); len(moved) != campaignPurgeBatch {
		t.Fatalf("provider moves = %d, want %d", len(moved), campaignPurgeBatch)
	}
}

func TestCampaignPurgeRejectsForeignCampaign(t *testing.T) {
	h, gdb, org, actions := newCampaignHandlerFixture(t)
	campaign := createCampaignForHandler(t, gdb, org.ID, "url:foreign", db.VerdictPhish, db.CampaignStatusOpen)
	scan := createScan(t, gdb, &db.Scan{OrganizationID: org.ID, AccountName: "acct", Status: db.StatusInbox})
	addCampaignMember(t, gdb, campaign.ID, scan.ID)

	rec := httptest.NewRecorder()
	h.Purge(rec, campaignRequest(http.MethodPost,
		fmt.Sprintf("/api/campaigns/%d/purge", campaign.ID), `{}`, org.ID+100, db.RoleAdmin))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if moved, deleted := actions.snapshot(); len(moved) != 0 || len(deleted) != 0 {
		t.Fatalf("foreign purge acted: moved=%v deleted=%v", moved, deleted)
	}
}

func TestCampaignPurgeRequiresRoleAndCSRF(t *testing.T) {
	h, gdb, org, _ := newCampaignHandlerFixture(t)
	store := auth.NewStore(time.Hour)
	secret := []byte("0123456789abcdef0123456789abcdef")
	mw := auth.NewMiddleware(store, nil, secret, false)
	protected := mw.RequireRole(db.RoleAdmin, db.RoleAnalyst)(mw.CSRF(h.Purge))

	for i, tc := range []struct {
		role string
		want int
	}{
		{db.RoleViewer, http.StatusForbidden},
		{db.RoleAnalyst, http.StatusOK},
		{db.RoleAdmin, http.StatusOK},
	} {
		campaign := createCampaignForHandler(t, gdb, org.ID, fmt.Sprintf("url:role-%d", i), db.VerdictPhish, db.CampaignStatusOpen)
		token := store.CreateUser(uint(i+1), org.ID, "user-"+tc.role, tc.role, "127.0.0.1")
		cookie, header := signedCampaignCSRF(secret, fmt.Sprintf("0a1b2c3d%d", i))
		req := httptest.NewRequest(http.MethodPost,
			fmt.Sprintf("/api/campaigns/%d/purge", campaign.ID), strings.NewReader(`{}`))
		req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
		req.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: cookie})
		req.Header.Set("X-CSRF-Token", header)
		rec := httptest.NewRecorder()
		protected(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s status = %d, want %d (body %s)", tc.role, rec.Code, tc.want, rec.Body.String())
		}
	}

	// An admin without a CSRF token is still rejected.
	campaign := createCampaignForHandler(t, gdb, org.ID, "url:no-csrf", db.VerdictPhish, db.CampaignStatusOpen)
	token := store.CreateUser(99, org.ID, "admin-no-csrf", db.RoleAdmin, "127.0.0.1")
	req := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("/api/campaigns/%d/purge", campaign.ID), strings.NewReader(`{}`))
	req.AddCookie(&http.Cookie{Name: "mailhook_session", Value: token})
	rec := httptest.NewRecorder()
	protected(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin without CSRF status = %d, want 403", rec.Code)
	}
}

func TestCampaignPagesRender(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, gdb, org, _ := newCampaignHandlerFixture(t)
	campaign := createCampaignForHandler(t, gdb, org.ID, "url:render-me", db.VerdictPhish, db.CampaignStatusOpen)
	scan := createScan(t, gdb, &db.Scan{
		OrganizationID: org.ID, AccountName: "acct", Status: db.StatusInbox,
		Subject: "Render me", From: "bad@evil.example",
	})
	addCampaignMember(t, gdb, campaign.ID, scan.ID)

	rec := httptest.NewRecorder()
	h.GetCampaigns(rec, requestForOrg(http.MethodGet, "/campaigns", org.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d, body = %s", rec.Code, rec.Body.String())
	}
	for _, want := range []string{"Campaigns", "url:render-me", ">1<"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("campaign list is missing %q", want)
		}
	}

	rec = httptest.NewRecorder()
	h.GetCampaign(rec, requestForOrg(http.MethodGet, fmt.Sprintf("/campaigns/%d", campaign.ID), org.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("detail status = %d, body = %s", rec.Code, rec.Body.String())
	}
	for _, want := range []string{"url:render-me", "Render me", "bad@evil.example", "Purge campaign", "Members (1)"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("campaign detail is missing %q", want)
		}
	}

	// Viewers can read the page but must not see the purge control.
	viewerReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/campaigns/%d", campaign.ID), nil)
	viewerReq = viewerReq.WithContext(auth.WithSession(viewerReq.Context(), &auth.Session{
		OrganizationID: org.ID, UserID: 2, Username: "viewer", Role: db.RoleViewer,
	}))
	rec = httptest.NewRecorder()
	h.GetCampaign(rec, viewerReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer detail status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "Purge campaign") {
		t.Error("viewer detail exposes the purge control")
	}
}

func TestCampaignPagesEmptyStateAndOrgIsolation(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, gdb, org, _ := newCampaignHandlerFixture(t)

	rec := httptest.NewRecorder()
	h.GetCampaigns(rec, requestForOrg(http.MethodGet, "/campaigns", org.ID, 1))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "No campaigns yet") {
		t.Fatalf("empty list status = %d, body = %s", rec.Code, rec.Body.String())
	}

	foreign := createCampaignForHandler(t, gdb, org.ID+100, "url:foreign", db.VerdictPhish, db.CampaignStatusOpen)
	rec = httptest.NewRecorder()
	h.GetCampaign(rec, requestForOrg(http.MethodGet, fmt.Sprintf("/campaigns/%d", foreign.ID), org.ID, 1))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign detail status = %d, want 404", rec.Code)
	}
}

func TestCampaignAPIListFiltersAndPagination(t *testing.T) {
	h, gdb, org, _ := newCampaignHandlerFixture(t)
	old := createCampaignForHandler(t, gdb, org.ID, "url:first", db.VerdictPhish, db.CampaignStatusOpen)
	mid := createCampaignForHandler(t, gdb, org.ID, "url:second", db.VerdictPhish, db.CampaignStatusPurged)
	newest := createCampaignForHandler(t, gdb, org.ID, "url:third", db.VerdictSpam, db.CampaignStatusOpen)
	// Distinct last_seen values make the ordering deterministic.
	gdb.Model(&db.Campaign{}).Where("id = ?", old.ID).Update("last_seen", time.Now().Add(-3*time.Hour))
	gdb.Model(&db.Campaign{}).Where("id = ?", mid.ID).Update("last_seen", time.Now().Add(-2*time.Hour))
	gdb.Model(&db.Campaign{}).Where("id = ?", newest.ID).Update("last_seen", time.Now().Add(-time.Hour))
	createCampaignForHandler(t, gdb, org.ID+100, "url:foreign", db.VerdictPhish, db.CampaignStatusOpen)

	rec := httptest.NewRecorder()
	h.ListCampaigns(rec, requestForOrg(http.MethodGet, "/api/campaigns?verdict=PHISH&page_size=1", org.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Total     int64
		Page      int
		Pages     int
		Limit     int
		Campaigns []db.Campaign
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Total != 2 || resp.Pages != 2 || resp.Page != 1 || resp.Limit != 1 {
		t.Fatalf("pagination = %+v, want total 2 pages 2 page 1 limit 1", resp)
	}
	if len(resp.Campaigns) != 1 || resp.Campaigns[0].ID != mid.ID {
		t.Fatalf("campaigns = %+v, want most recent PHISH campaign %d", resp.Campaigns, mid.ID)
	}

	rec = httptest.NewRecorder()
	h.ListCampaigns(rec, requestForOrg(http.MethodGet, "/api/campaigns?status=open&q=third", org.ID, 1))
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode filtered: %v", err)
	}
	if resp.Total != 1 || len(resp.Campaigns) != 1 || resp.Campaigns[0].ID != newest.ID {
		t.Fatalf("filtered campaigns = %+v, want only %d", resp.Campaigns, newest.ID)
	}
}

func TestCampaignAPIDetailIsOrganizationScoped(t *testing.T) {
	h, gdb, org, _ := newCampaignHandlerFixture(t)
	campaign := createCampaignForHandler(t, gdb, org.ID, "url:detail", db.VerdictPhish, db.CampaignStatusOpen)
	scan := createScan(t, gdb, &db.Scan{
		OrganizationID: org.ID, AccountName: "acct", Status: db.StatusQuarantined,
		Subject: "Detail member", From: "member@evil.example",
	})
	addCampaignMember(t, gdb, campaign.ID, scan.ID)

	rec := httptest.NewRecorder()
	h.GetCampaignAPI(rec, requestForOrg(http.MethodGet, fmt.Sprintf("/api/campaigns/%d", campaign.ID), org.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Campaign db.Campaign
		Members  []campaignMemberRow
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Campaign.ID != campaign.ID || len(resp.Members) != 1 {
		t.Fatalf("detail = %+v, want campaign %d with one member", resp, campaign.ID)
	}
	if resp.Members[0].Subject != "Detail member" || resp.Members[0].ScanStatus != db.StatusQuarantined {
		t.Fatalf("member = %+v, want joined scan fields", resp.Members[0])
	}

	rec = httptest.NewRecorder()
	h.GetCampaignAPI(rec, requestForOrg(http.MethodGet, fmt.Sprintf("/api/campaigns/%d", campaign.ID), org.ID+100, 1))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign detail status = %d, want 404", rec.Code)
	}
}

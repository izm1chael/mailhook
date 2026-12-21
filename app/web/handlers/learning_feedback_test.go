package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
)

// learningReviewFixture creates an analyst feedback row awaiting review.
func learningReviewFixture(t *testing.T) (*EnterpriseAdminHandler, *db.DB, db.Organization, db.Scan, db.DetectionFeedback, db.User, db.User) {
	t.Helper()
	h, gdb := newEnterpriseTestHandler(t)
	org := defaultTestOrg(t, gdb)
	author := db.User{OrganizationID: org.ID, Username: "author", PasswordHash: "x", Role: db.RoleAnalyst, Email: "author@example.com"}
	reviewer := db.User{OrganizationID: org.ID, Username: "reviewer", PasswordHash: "x", Role: db.RoleAnalyst, Email: "reviewer@example.com"}
	if err := gdb.Create(&author).Error; err != nil {
		t.Fatalf("author: %v", err)
	}
	if err := gdb.Create(&reviewer).Error; err != nil {
		t.Fatalf("reviewer: %v", err)
	}
	scan := db.Scan{OrganizationID: org.ID, CreatedAt: time.Now(), Verdict: db.VerdictSuspicious, Status: db.StatusQuarantined, Provider: "imap", AccountName: "primary"}
	if err := gdb.Create(&scan).Error; err != nil {
		t.Fatalf("scan: %v", err)
	}
	feedback := db.DetectionFeedback{
		OrganizationID: org.ID, ScanID: scan.ID, UserID: author.ID,
		Disposition: "true_positive", Status: db.FeedbackStatusPending, Source: db.FeedbackSourceAnalyst, Weight: 1,
	}
	if err := gdb.Create(&feedback).Error; err != nil {
		t.Fatalf("feedback: %v", err)
	}
	return h, gdb, org, scan, feedback, author, reviewer
}

// reviewRequest builds a POST with the path id and an optional session.
func reviewRequest(id uint, sess *auth.Session) *http.Request {
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/enterprise/feedback/%d/confirm", id), nil)
	req.SetPathValue("id", strconv.FormatUint(uint64(id), 10))
	if sess != nil {
		req = req.WithContext(auth.WithSession(req.Context(), sess))
	}
	return req
}

func TestFeedbackReviewSelfForbidden(t *testing.T) {
	h, _, org, _, feedback, author, _ := learningReviewFixture(t)
	sess := &auth.Session{UserID: author.ID, OrganizationID: org.ID, Username: author.Username, Role: db.RoleAnalyst}
	rec := httptest.NewRecorder()
	h.ConfirmFeedback(rec, reviewRequest(feedback.ID, sess))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
}

func TestFeedbackReviewOwnedMailboxForbidden(t *testing.T) {
	h, gdb, org, scan, feedback, _, reviewer := learningReviewFixture(t)
	mailbox := db.ManagedMailbox{OrganizationID: org.ID, ConnectorID: 1, ExternalID: "owner-box", Address: reviewer.Email, Enabled: true}
	if err := gdb.Create(&mailbox).Error; err != nil {
		t.Fatalf("mailbox: %v", err)
	}
	if err := gdb.Model(&scan).Update("mailbox_id", mailbox.ID).Error; err != nil {
		t.Fatalf("attach mailbox: %v", err)
	}
	sess := &auth.Session{UserID: reviewer.ID, OrganizationID: org.ID, Username: reviewer.Username, Role: db.RoleAnalyst}
	rec := httptest.NewRecorder()
	h.ConfirmFeedback(rec, reviewRequest(feedback.ID, sess))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
}

func TestFeedbackReviewSecondAnalystConfirms(t *testing.T) {
	h, gdb, org, _, feedback, _, reviewer := learningReviewFixture(t)
	sess := &auth.Session{UserID: reviewer.ID, OrganizationID: org.ID, Username: reviewer.Username, Role: db.RoleAnalyst}
	rec := httptest.NewRecorder()
	h.ConfirmFeedback(rec, reviewRequest(feedback.ID, sess))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["status"] != db.FeedbackStatusConfirmed {
		t.Fatalf("response = %v, want confirmed", body)
	}
	var got db.DetectionFeedback
	if err := gdb.First(&got, feedback.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.Status != db.FeedbackStatusConfirmed || got.ConfirmedBy != "user:"+reviewer.Username || got.ConfirmedAt == nil {
		t.Fatalf("feedback = %+v, want confirmed by %s", got, reviewer.Username)
	}
	var auditCount int64
	if err := gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ?", db.ActionFeedbackConfirmed).Count(&auditCount).Error; err != nil {
		t.Fatalf("audit count: %v", err)
	}
	if auditCount != 1 {
		t.Fatalf("audit entries = %d, want 1", auditCount)
	}

	// A second decision on the same row is a conflict, and the CAS keeps the
	// first decision.
	rec = httptest.NewRecorder()
	h.RejectFeedback(rec, reviewRequest(feedback.ID, sess))
	if rec.Code != http.StatusConflict {
		t.Fatalf("second review status = %d, want 409 (%s)", rec.Code, rec.Body.String())
	}
	if err := gdb.First(&got, feedback.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.Status != db.FeedbackStatusConfirmed {
		t.Fatalf("status = %s, want the first decision to stand", got.Status)
	}
}

func TestFeedbackReviewRejects(t *testing.T) {
	h, gdb, org, _, feedback, _, reviewer := learningReviewFixture(t)
	sess := &auth.Session{UserID: reviewer.ID, OrganizationID: org.ID, Username: reviewer.Username, Role: db.RoleAnalyst}
	rec := httptest.NewRecorder()
	h.RejectFeedback(rec, reviewRequest(feedback.ID, sess))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	var got db.DetectionFeedback
	if err := gdb.First(&got, feedback.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.Status != db.FeedbackStatusRejected {
		t.Fatalf("status = %s, want rejected", got.Status)
	}
	var auditCount int64
	gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ?", db.ActionFeedbackRejected).Count(&auditCount)
	if auditCount != 1 {
		t.Fatalf("reject audit entries = %d, want 1", auditCount)
	}
}

func TestFeedbackReviewRequiresSession(t *testing.T) {
	h, _, _, _, feedback, _, _ := learningReviewFixture(t)
	rec := httptest.NewRecorder()
	h.ConfirmFeedback(rec, reviewRequest(feedback.ID, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestFeedbackReviewRateLimited(t *testing.T) {
	h, _, org, _, feedback, _, reviewer := learningReviewFixture(t)
	sess := &auth.Session{UserID: reviewer.ID, OrganizationID: org.ID, Username: reviewer.Username, Role: db.RoleAnalyst}
	// The first review decides the row; the next calls still consume budget
	// and are answered with 409 until the window is exhausted.
	first := httptest.NewRecorder()
	h.ConfirmFeedback(first, reviewRequest(feedback.ID, sess))
	if first.Code != http.StatusOK {
		t.Fatalf("first review = %d (%s)", first.Code, first.Body.String())
	}
	var limited bool
	for i := 0; i < feedbackReviewPerWindow; i++ {
		rec := httptest.NewRecorder()
		h.ConfirmFeedback(rec, reviewRequest(feedback.ID, sess))
		if rec.Code == http.StatusTooManyRequests {
			limited = true
			if rec.Header().Get("Retry-After") == "" {
				t.Error("429 without Retry-After")
			}
			break
		}
	}
	if !limited {
		t.Fatalf("no 429 after %d reviews", feedbackReviewPerWindow)
	}
}

func TestFeedbackCreateDefaultsToPending(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	org := defaultTestOrg(t, gdb)
	user := db.User{OrganizationID: org.ID, Username: "analyst", PasswordHash: "x", Role: db.RoleAnalyst}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("user: %v", err)
	}
	scan := db.Scan{OrganizationID: org.ID, CreatedAt: time.Now()}
	if err := gdb.Create(&scan).Error; err != nil {
		t.Fatalf("scan: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/enterprise/feedback", nil)
	req = req.WithContext(auth.WithSession(req.Context(), &auth.Session{UserID: user.ID, OrganizationID: org.ID, Username: user.Username, Role: db.RoleAnalyst}))
	req.Form = map[string][]string{"scan_id": {strconv.FormatUint(uint64(scan.ID), 10)}, "disposition": {"true_positive"}}
	rec := httptest.NewRecorder()
	h.Feedback(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	var got db.DetectionFeedback
	if err := gdb.Order("id DESC").First(&got).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.Status != db.FeedbackStatusPending || got.Source != db.FeedbackSourceAnalyst || got.Weight != 1 {
		t.Fatalf("feedback = %+v, want pending analyst weight 1", got)
	}
}

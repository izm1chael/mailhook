package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/ato"
	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
)

func atoRequest(method, target string, orgID uint, role string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	return req.WithContext(auth.WithSession(req.Context(), &auth.Session{
		OrganizationID: orgID, UserID: 1, Username: "tester", Role: role,
	}))
}

func seedHandlerATOEvent(t *testing.T, gdb *db.DB, orgID uint, address, kind, severity, status string) db.ATOEvent {
	t.Helper()
	now := time.Now().UTC()
	event := db.ATOEvent{
		OrganizationID: orgID, ConnectorID: 1, MailboxID: 1, MailboxAddress: address,
		Provider: "microsoft365", Kind: kind, Severity: severity, RiskScore: 7.5,
		Fingerprint: address + ":" + kind,
		Details: db.JSONDetails(map[string]any{
			"reasons": []string{"inbox rule forwards mail", "detail:" + address + ":" + kind},
			"targets": []string{"attacker@evil.test"},
		}),
		FirstSeen: now.Add(-time.Hour), LastSeen: now, Status: status,
	}
	if err := gdb.Create(&event).Error; err != nil {
		t.Fatalf("create ATO event: %v", err)
	}
	return event
}

func TestATOHandlerPageAndAPI(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	org := defaultTestOrg(t, gdb)
	other, err := gdb.EnsureOrganization("other", "Other")
	if err != nil {
		t.Fatalf("other organization: %v", err)
	}
	seedHandlerATOEvent(t, gdb, org.ID, "alice@example.com", ato.KindInboxRuleForward, db.ATOSeverityHigh, db.ATOStatusOpen)
	seedHandlerATOEvent(t, gdb, org.ID, "bob@example.com", ato.KindFilterTrash, db.ATOSeverityCritical, db.ATOStatusAcknowledged)
	seedHandlerATOEvent(t, gdb, other.ID, "eve@example.com", ato.KindAutoForward, db.ATOSeverityCritical, db.ATOStatusOpen)

	handler := NewATOHandler(gdb, orgScopeTestLogger())

	rec := httptest.NewRecorder()
	handler.GetPage(rec, atoRequest(http.MethodGet, "/ato", org.ID, db.RoleAnalyst))
	if rec.Code != http.StatusOK {
		t.Fatalf("page status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "alice@example.com") || !strings.Contains(body, "bob@example.com") {
		t.Fatalf("page is missing organization mailboxes")
	}
	if strings.Contains(body, "eve@example.com") {
		t.Fatalf("page leaked another organization's mailbox")
	}

	rec = httptest.NewRecorder()
	handler.GetPage(rec, atoRequest(http.MethodGet, "/ato?kind=filter_trash", org.ID, db.RoleAnalyst))
	body = rec.Body.String()
	if !strings.Contains(body, "detail:bob@example.com:"+ato.KindFilterTrash) ||
		strings.Contains(body, "detail:alice@example.com:"+ato.KindInboxRuleForward) {
		t.Fatalf("kind filter did not narrow the event table")
	}

	rec = httptest.NewRecorder()
	handler.List(rec, atoRequest(http.MethodGet, "/api/ato?severity=critical", org.ID, db.RoleViewer))
	if rec.Code != http.StatusOK {
		t.Fatalf("api status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Total     int64                `json:"total"`
		Events    []db.ATOEvent        `json:"events"`
		Mailboxes []ato.MailboxSummary `json:"mailboxes"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatalf("decode api: %v", err)
	}
	if payload.Total != 1 || len(payload.Events) != 1 || payload.Events[0].MailboxAddress != "bob@example.com" {
		t.Fatalf("api payload = %+v, want only bob's critical event", payload)
	}
	if len(payload.Mailboxes) != 2 {
		t.Fatalf("mailbox summaries = %d, want 2", len(payload.Mailboxes))
	}
}

func TestATOHandlerActions(t *testing.T) {
	gdb := newTestDB(t)
	org := defaultTestOrg(t, gdb)
	other, err := gdb.EnsureOrganization("other", "Other")
	if err != nil {
		t.Fatalf("other organization: %v", err)
	}
	event := seedHandlerATOEvent(t, gdb, org.ID, "alice@example.com", ato.KindInboxRuleForward, db.ATOSeverityHigh, db.ATOStatusOpen)
	foreign := seedHandlerATOEvent(t, gdb, other.ID, "eve@example.com", ato.KindAutoForward, db.ATOSeverityHigh, db.ATOStatusOpen)
	handler := NewATOHandler(gdb, orgScopeTestLogger())

	action := func(id uint, name string, orgID uint, role string) *httptest.ResponseRecorder {
		req := atoRequest(http.MethodPost, fmt.Sprintf("/api/ato/%d/%s", id, name), orgID, role)
		req.SetPathValue("id", strconv.FormatUint(uint64(id), 10))
		req.SetPathValue("action", name)
		rec := httptest.NewRecorder()
		handler.PostAction(rec, req)
		return rec
	}

	if rec := action(event.ID, "acknowledge", org.ID, db.RoleAnalyst); rec.Code != http.StatusOK {
		t.Fatalf("acknowledge status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var reloaded db.ATOEvent
	if err := gdb.First(&reloaded, event.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Status != db.ATOStatusAcknowledged {
		t.Fatalf("status = %q, want acknowledged", reloaded.Status)
	}

	if rec := action(event.ID, "resolve", org.ID, db.RoleAdmin); rec.Code != http.StatusOK {
		t.Fatalf("resolve status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if err := gdb.First(&reloaded, event.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Status != db.ATOStatusResolved || reloaded.ResolvedAt == nil || reloaded.ResolvedBy == "" {
		t.Fatalf("resolved event = %+v", reloaded)
	}
	var audits int64
	if err := gdb.Model(&db.EnterpriseAuditLog{}).Where("action IN ?", []string{db.ActionATOAcknowledged, db.ActionATOResolved}).Count(&audits).Error; err != nil {
		t.Fatal(err)
	}
	if audits != 2 {
		t.Fatalf("audit rows = %d, want 2", audits)
	}

	if rec := action(event.ID, "resolve", org.ID, db.RoleAdmin); rec.Code != http.StatusConflict {
		t.Fatalf("second resolve status = %d, want 409", rec.Code)
	}
	if rec := action(foreign.ID, "resolve", org.ID, db.RoleAdmin); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-organization resolve status = %d, want 404", rec.Code)
	}
	if rec := action(event.ID, "bogus", org.ID, db.RoleAdmin); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid action status = %d, want 400", rec.Code)
	}
}

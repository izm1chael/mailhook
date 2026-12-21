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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
)

func orgScopeTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// requestForOrg builds a request carrying the session the middleware would
// normally attach, so handler-level scoping can be tested without an HTTP stack.
func requestForOrg(method, target string, orgID, userID uint) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	return req.WithContext(auth.WithSession(req.Context(), &auth.Session{
		OrganizationID: orgID, UserID: userID, Username: "tester", Role: db.RoleAdmin,
	}))
}

func twoTestOrgs(t *testing.T, gdb *db.DB) (db.Organization, db.Organization) {
	t.Helper()
	a, err := gdb.EnsureOrganization("org-a", "Org A")
	if err != nil {
		t.Fatalf("org A: %v", err)
	}
	b, err := gdb.EnsureOrganization("org-b", "Org B")
	if err != nil {
		t.Fatalf("org B: %v", err)
	}
	return *a, *b
}

func TestScanReadsAreOrganizationScoped(t *testing.T) {
	gdb := newTestDB(t)
	orgA, orgB := twoTestOrgs(t, gdb)
	scanA := createScan(t, gdb, &db.Scan{OrganizationID: orgA.ID, AccountName: "a@example.com", Subject: "own"})
	scanB := createScan(t, gdb, &db.Scan{OrganizationID: orgB.ID, AccountName: "b@example.com", Subject: "foreign"})

	h := NewEmailsHandler(gdb, nil)

	// Foreign scan detail, EML download and preview all look like 404.
	for _, tc := range []struct {
		name   string
		target string
		call   func(http.ResponseWriter, *http.Request)
	}{
		{"detail", fmt.Sprintf("/api/scans/%d", scanB.ID), h.GetScan},
		{"eml", fmt.Sprintf("/api/eml/%d", scanB.ID), h.DownloadEML},
		{"preview", fmt.Sprintf("/api/preview/%d", scanB.ID), h.PreviewHTML},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tc.call(rec, requestForOrg(http.MethodGet, tc.target, orgA.ID, 1))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("foreign %s status = %d, want 404", tc.name, rec.Code)
			}
		})
	}

	// Own scan detail still works.
	rec := httptest.NewRecorder()
	h.GetScan(rec, requestForOrg(http.MethodGet, fmt.Sprintf("/api/scans/%d", scanA.ID), orgA.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("own scan status = %d, want 200", rec.Code)
	}

	// List only contains the caller's scan.
	rec = httptest.NewRecorder()
	h.ListScans(rec, requestForOrg(http.MethodGet, "/api/scans", orgA.ID, 1))
	var list struct {
		Total int64     `json:"total"`
		Scans []db.Scan `json:"scans"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if list.Total != 1 || len(list.Scans) != 1 || list.Scans[0].ID != scanA.ID {
		t.Fatalf("list = %+v, want only scan %d", list, scanA.ID)
	}

	// CSV export is scoped the same way.
	rec = httptest.NewRecorder()
	h.Export(rec, requestForOrg(http.MethodGet, "/api/export", orgA.ID, 1))
	rows, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatalf("parse export: %v", err)
	}
	if len(rows) != 2 || rows[1][0] != fmt.Sprintf("%d", scanA.ID) {
		t.Fatalf("export rows = %v, want header + scan %d", rows, scanA.ID)
	}
}

func TestScanActionsAreOrganizationScoped(t *testing.T) {
	gdb := newTestDB(t)
	orgA, orgB := twoTestOrgs(t, gdb)
	foreign := createScan(t, gdb, &db.Scan{OrganizationID: orgB.ID, AccountName: "b@example.com"})

	h := NewActionsHandler(gdb, nil, NewAccountRegistry(), nil, orgScopeTestLogger())
	rec := httptest.NewRecorder()
	h.Release(rec, requestForOrg(http.MethodPost, fmt.Sprintf("/api/release/%d", foreign.ID), orgA.ID, 1))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign release status = %d, want 404", rec.Code)
	}

	// Bulk actions silently report the foreign id as not found.
	body := fmt.Sprintf(`{"action":"learn-spam","ids":[%d]}`, foreign.ID)
	req := requestForOrg(http.MethodPost, "/api/bulk-action", orgA.ID, 1)
	req.Body = io.NopCloser(strings.NewReader(body))
	rec = httptest.NewRecorder()
	h.BulkAction(rec, req)
	var bulk struct {
		Succeeded int `json:"succeeded"`
		Failed    int `json:"failed"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&bulk); err != nil {
		t.Fatalf("decode bulk: %v", err)
	}
	if bulk.Succeeded != 0 || bulk.Failed != 1 {
		t.Fatalf("bulk = %+v, want 0 succeeded / 1 failed", bulk)
	}
}

func TestUserAdministrationIsOrganizationScoped(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, gdb := newEnterpriseTestHandler(t)
	orgA, orgB := twoTestOrgs(t, gdb)
	userA := &db.User{OrganizationID: orgA.ID, Username: "alice", PasswordHash: "hash", Role: db.RoleViewer}
	userB := &db.User{OrganizationID: orgB.ID, Username: "bob", PasswordHash: "hash", Role: db.RoleViewer}
	for _, user := range []*db.User{userA, userB} {
		if err := gdb.SaveUser(user); err != nil {
			t.Fatalf("save %s: %v", user.Username, err)
		}
	}

	// A foreign user id cannot be read or mutated.
	form := url.Values{"role": {"admin"}}
	req := requestForOrg(http.MethodPost, fmt.Sprintf("/api/enterprise/users/%d", userB.ID), orgA.ID, 1)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Body = io.NopCloser(strings.NewReader(form.Encode()))
	rec := httptest.NewRecorder()
	h.UpdateUser(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign user update status = %d, want 404", rec.Code)
	}
	var reloaded db.User
	if err := gdb.First(&reloaded, userB.ID).Error; err != nil {
		t.Fatalf("reload foreign user: %v", err)
	}
	if reloaded.Role != db.RoleViewer {
		t.Fatalf("foreign user role = %q, want unchanged viewer", reloaded.Role)
	}

	// The users page only renders the caller's organization.
	rec = httptest.NewRecorder()
	h.GetUsers(rec, requestForOrg(http.MethodGet, "/enterprise/users", orgA.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("users page status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "alice") || strings.Contains(body, "bob") {
		t.Fatalf("users page leaked another organization: alice present=%v bob present=%v",
			strings.Contains(body, "alice"), strings.Contains(body, "bob"))
	}
}

func TestConnectorEventsAreOrganizationScoped(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	orgA, orgB := twoTestOrgs(t, gdb)
	connB := db.Connector{OrganizationID: orgB.ID, Provider: "imap", Name: "foreign", Enabled: true, Status: db.ConnectorStatusActive}
	if err := gdb.Create(&connB).Error; err != nil {
		t.Fatalf("connector: %v", err)
	}
	event := db.IngestionEvent{ConnectorID: connB.ID, Provider: "imap", ExternalEventID: "foreign-event", EventType: "message", Status: db.EventStatusFailed}
	if err := gdb.Create(&event).Error; err != nil {
		t.Fatalf("event: %v", err)
	}

	rec := httptest.NewRecorder()
	h.ReplayEvent(rec, requestForOrg(http.MethodPost, fmt.Sprintf("/api/enterprise/events/%d", event.ID), orgA.ID, 1))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign replay status = %d, want 404: %s", rec.Code, rec.Body.String())
	}
	var reloaded db.IngestionEvent
	if err := gdb.First(&reloaded, event.ID).Error; err != nil {
		t.Fatalf("reload event: %v", err)
	}
	if reloaded.Status != db.EventStatusFailed {
		t.Fatalf("foreign event status = %q, want unchanged failed", reloaded.Status)
	}

	// The operations page lists connectors, events, channels and audit rows
	// only for the caller's organization.
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	foreignChannel := db.NotificationChannel{OrganizationID: orgB.ID, Name: "foreign-channel", Kind: "webhook", Enabled: true}
	if err := gdb.Create(&foreignChannel).Error; err != nil {
		t.Fatalf("channel: %v", err)
	}
	rec = httptest.NewRecorder()
	h.GetOperations(rec, requestForOrg(http.MethodGet, "/enterprise", orgA.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("operations page status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, leaked := range []string{"foreign-event", "foreign-channel", ">foreign<"} {
		if strings.Contains(body, leaked) {
			t.Errorf("operations page leaked %q from another organization", leaked)
		}
	}
}

func TestAuditLogPageIsOrganizationScoped(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	gdb := newTestDB(t)
	orgA, orgB := twoTestOrgs(t, gdb)
	for _, entry := range []*db.AuditLog{
		{OrganizationID: orgA.ID, Action: "RELEASE", Actor: "user:a", Note: "org-a-note"},
		{OrganizationID: orgB.ID, Action: "RELEASE", Actor: "user:b", Note: "org-b-note"},
	} {
		if err := gdb.AppendAudit(entry); err != nil {
			t.Fatalf("append audit: %v", err)
		}
	}
	h := NewDashboardHandler(gdb, nil, t.TempDir(), orgScopeTestLogger())
	req := requestForOrg(http.MethodGet, "/audit", orgA.ID, 1)
	req.AddCookie(&http.Cookie{Name: "mailhook_csrf", Value: "nonce.signature"})
	rec := httptest.NewRecorder()
	h.GetAuditLog(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit page status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "org-a-note") || strings.Contains(body, "org-b-note") {
		t.Fatalf("audit page leaked another organization: a=%v b=%v",
			strings.Contains(body, "org-a-note"), strings.Contains(body, "org-b-note"))
	}
}

func TestAuditVerificationEndpoint(t *testing.T) {
	gdb := newTestDB(t)
	orgA, _ := twoTestOrgs(t, gdb)
	dir := t.TempDir()
	for _, action := range []string{"RELEASE", "DELETE"} {
		if err := gdb.AppendAudit(&db.AuditLog{OrganizationID: orgA.ID, Action: action, Actor: "user:a"}); err != nil {
			t.Fatalf("append audit: %v", err)
		}
	}
	if _, err := gdb.WriteAuditAnchors(dir); err != nil {
		t.Fatalf("write anchors: %v", err)
	}
	h := NewDashboardHandler(gdb, nil, dir, orgScopeTestLogger())
	verify := func() (ok bool, anchor string) {
		rec := httptest.NewRecorder()
		h.GetAuditVerification(rec, requestForOrg(http.MethodGet, "/api/audit/verify", orgA.ID, 1))
		if rec.Code != http.StatusOK {
			t.Fatalf("verify status = %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			OK           bool   `json:"ok"`
			AnchorStatus string `json:"anchor_status"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode verify: %v", err)
		}
		return resp.OK, resp.AnchorStatus
	}
	if ok, anchor := verify(); !ok || anchor != "match" {
		t.Fatalf("verify = ok:%v anchor:%q, want ok/match", ok, anchor)
	}

	// Tamper with the middle row after dropping the storage guard.
	dropGuard := "DROP TRIGGER IF EXISTS audit_logs_append_only_update"
	if gdb.Dialect().Name() == db.PostgresDriver {
		dropGuard += " ON audit_logs"
	}
	if err := gdb.Exec(dropGuard).Error; err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if err := gdb.Model(&db.AuditLog{}).Where("organization_id = ?", orgA.ID).Update("note", "rewritten").Error; err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if ok, _ := verify(); ok {
		t.Fatal("verification passed after tampering")
	}
}

// sseRecorder is a mutex-protected ResponseRecorder so the streaming handler
// goroutine and the test goroutine never race on the body buffer.
type sseRecorder struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	header  http.Header
	flushed chan struct{}
}

func newSSERecorder() *sseRecorder {
	return &sseRecorder{header: make(http.Header), flushed: make(chan struct{}, 8)}
}

func (w *sseRecorder) Header() http.Header { return w.header }
func (w *sseRecorder) WriteHeader(int)     {}
func (w *sseRecorder) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
func (w *sseRecorder) Flush() {
	select {
	case w.flushed <- struct{}{}:
	default:
	}
}
func (w *sseRecorder) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestSSEDeliversOnlyOwnOrganizationEvents(t *testing.T) {
	hub := web.NewSSEHub()
	h := NewSSEHandler(hub)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/api/events", nil).
		WithContext(auth.WithSession(ctx, &auth.Session{OrganizationID: 1, Username: "alice"}))
	rec := newSSERecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.GetEvents(rec, req)
	}()
	defer func() {
		cancel()
		<-done
	}()

	deadline := time.Now().Add(2 * time.Second)
	for hub.ConnectedClients() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("SSE handler never subscribed")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Foreign event first: once the own event is flushed, the foreign one has
	// already been consumed (the channel is FIFO).
	hub.Broadcast([]byte(`{"OrganizationID":2,"Subject":"foreign"}`))
	hub.Broadcast([]byte(`{"OrganizationID":1,"Subject":"own"}`))
	select {
	case <-rec.flushed:
	case <-time.After(2 * time.Second):
		t.Fatal("own-org event was not flushed")
	}

	body := rec.String()
	if !strings.Contains(body, "own") {
		t.Fatalf("own-org event missing: %q", body)
	}
	if strings.Contains(body, "foreign") {
		t.Fatalf("SSE stream leaked another organization's event: %q", body)
	}
}

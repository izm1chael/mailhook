package handlers

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	enterprisePolicy "github.com/izm1chael/mailhook/policy"
	"github.com/izm1chael/mailhook/web"
)

func newEnterpriseTestHandler(t *testing.T) (*EnterpriseAdminHandler, *db.DB) {
	t.Helper()
	gdb := newTestDB(t)
	store := auth.NewStore(time.Hour)
	middleware := auth.NewMiddleware(store, nil, []byte("0123456789abcdef0123456789abcdef"), false)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewEnterpriseAdminHandler(gdb, middleware, store, nil, nil, log), gdb
}

func defaultTestOrg(t *testing.T, gdb *db.DB) db.Organization {
	t.Helper()
	var org db.Organization
	if err := gdb.Order("id").First(&org).Error; err != nil {
		t.Fatalf("default organization: %v", err)
	}
	return org
}

func postEnterpriseForm(t *testing.T, handler http.HandlerFunc, path string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestIDParsingHelpers(t *testing.T) {
	for _, raw := range []string{"-1", "18446744073709551616"} { // negative, > MaxInt64
		if _, err := parseOptionalUint(raw); err == nil {
			t.Errorf("parseOptionalUint(%q) accepted", raw)
		}
		if got := parseUint(raw); got != 0 {
			t.Errorf("parseUint(%q) = %d, want 0", raw, got)
		}
	}
	if got, err := parseOptionalUint("7"); err != nil || got != 7 {
		t.Errorf("parseOptionalUint(7) = %d, %v", got, err)
	}
	if got, err := pathID("/api/connectors/9", "/api/connectors/"); err != nil || got != 9 {
		t.Errorf("pathID(9) = %d, %v", got, err)
	}
	if _, err := pathID("/api/connectors/-3", "/api/connectors/"); err == nil {
		t.Error("pathID(-3) accepted")
	}
}

func policyDocumentJSON(t *testing.T) string {
	t.Helper()
	doc, err := json.Marshal(enterprisePolicy.DefaultDocument())
	if err != nil {
		t.Fatalf("marshal default document: %v", err)
	}
	return string(doc)
}

func TestCreatePolicyValidatesAssignmentScope(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	org := defaultTestOrg(t, gdb)
	connector := db.Connector{OrganizationID: org.ID, Provider: "imap", Name: "primary", Enabled: true}
	if err := gdb.Create(&connector).Error; err != nil {
		t.Fatalf("connector: %v", err)
	}
	secondConnector := db.Connector{OrganizationID: org.ID, Provider: "imap", Name: "secondary", Enabled: true}
	if err := gdb.Create(&secondConnector).Error; err != nil {
		t.Fatalf("second connector: %v", err)
	}
	mailbox := db.ManagedMailbox{OrganizationID: org.ID, ConnectorID: connector.ID, ExternalID: "inbox", Address: "alice@example.com", Enabled: true}
	if err := gdb.Create(&mailbox).Error; err != nil {
		t.Fatalf("mailbox: %v", err)
	}
	otherOrg, err := gdb.EnsureOrganization("other", "Other")
	if err != nil {
		t.Fatalf("other organization: %v", err)
	}
	foreignConnector := db.Connector{OrganizationID: otherOrg.ID, Provider: "imap", Name: "foreign", Enabled: true}
	if err := gdb.Create(&foreignConnector).Error; err != nil {
		t.Fatalf("foreign connector: %v", err)
	}
	foreignMailbox := db.ManagedMailbox{OrganizationID: otherOrg.ID, ConnectorID: foreignConnector.ID, ExternalID: "inbox", Address: "bob@other.test", Enabled: true}
	if err := gdb.Create(&foreignMailbox).Error; err != nil {
		t.Fatalf("foreign mailbox: %v", err)
	}

	base := func() url.Values {
		return url.Values{"name": {"Scoped Policy"}, "mode": {"monitor"}, "document": {policyDocumentJSON(t)}}
	}
	cases := []struct {
		name       string
		connector  string
		mailbox    string
		wantStatus int
		wantError  string
	}{
		{"unknown connector", "99999", "", http.StatusBadRequest, "connector 99999"},
		{"malformed connector", "not-a-number", "", http.StatusBadRequest, "positive integer"},
		{"malformed mailbox", "", "1.5", http.StatusBadRequest, "positive integer"},
		{"foreign mailbox", "", strconv.FormatUint(uint64(foreignMailbox.ID), 10), http.StatusBadRequest, "mailbox"},
		{"mailbox under another connector", strconv.FormatUint(uint64(secondConnector.ID), 10), strconv.FormatUint(uint64(mailbox.ID), 10), http.StatusBadRequest, "does not belong to connector"},
		{"valid connector", strconv.FormatUint(uint64(connector.ID), 10), "", http.StatusCreated, ""},
		{"valid mailbox", "", strconv.FormatUint(uint64(mailbox.ID), 10), http.StatusCreated, ""},
		{"valid pair", strconv.FormatUint(uint64(connector.ID), 10), strconv.FormatUint(uint64(mailbox.ID), 10), http.StatusCreated, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := base()
			if tc.connector != "" {
				values.Set("connector_id", tc.connector)
			}
			if tc.mailbox != "" {
				values.Set("mailbox_id", tc.mailbox)
			}
			rec := postEnterpriseForm(t, h.CreatePolicy, "/api/enterprise/policies", values)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantError != "" && !strings.Contains(rec.Body.String(), tc.wantError) {
				t.Errorf("error = %s, want it to mention %q", rec.Body.String(), tc.wantError)
			}
			if tc.wantStatus == http.StatusCreated {
				var set db.PolicySet
				var payload struct {
					ID uint `json:"id"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if err := gdb.First(&set, payload.ID).Error; err != nil {
					t.Fatalf("policy not stored: %v", err)
				}
			}
		})
	}
}

func TestPoliciesPageListsAssignmentsAndFeedback(t *testing.T) {
	if err := web.InitTemplates(); err != nil {
		t.Fatalf("init templates: %v", err)
	}
	h, gdb := newEnterpriseTestHandler(t)
	org := defaultTestOrg(t, gdb)
	connector := db.Connector{OrganizationID: org.ID, Provider: "imap", Name: "primary", Enabled: true}
	if err := gdb.Create(&connector).Error; err != nil {
		t.Fatalf("connector: %v", err)
	}
	mailbox := db.ManagedMailbox{OrganizationID: org.ID, ConnectorID: connector.ID, ExternalID: "inbox", Address: "alice@example.com", Enabled: true}
	if err := gdb.Create(&mailbox).Error; err != nil {
		t.Fatalf("mailbox: %v", err)
	}
	rules, err := enterprisePolicy.MarshalDocument(enterprisePolicy.DefaultDocument())
	if err != nil {
		t.Fatalf("marshal document: %v", err)
	}
	set := db.PolicySet{OrganizationID: org.ID, Name: "Visible Policy", Mode: db.PolicyModeMonitor, Enabled: true, Priority: 100, Rules: rules}
	assignment := db.PolicyAssignment{OrganizationID: org.ID, Enabled: true, MailboxID: mailbox.ID}
	if err := gdb.CreatePolicyVersion(&set, &assignment); err != nil {
		t.Fatalf("create policy version: %v", err)
	}
	feedback := db.DetectionFeedback{OrganizationID: org.ID, ScanID: 42, Disposition: "true_positive", Note: "confirmed phish"}
	if err := gdb.Create(&feedback).Error; err != nil {
		t.Fatalf("create feedback: %v", err)
	}

	rec := httptest.NewRecorder()
	h.GetPolicies(rec, httptest.NewRequest(http.MethodGet, "/enterprise/policies", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	for _, want := range []string{"Visible Policy", "Mailbox", "alice@example.com", "true_positive", "confirmed phish"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("policies page is missing %q", want)
		}
	}
}

func TestDisablePolicyAssignment(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	org := defaultTestOrg(t, gdb)
	rules, err := enterprisePolicy.MarshalDocument(enterprisePolicy.DefaultDocument())
	if err != nil {
		t.Fatalf("marshal document: %v", err)
	}
	set := db.PolicySet{OrganizationID: org.ID, Name: "Assigned Policy", Mode: db.PolicyModeMonitor, Enabled: true, Priority: 100, Rules: rules}
	assignment := db.PolicyAssignment{OrganizationID: org.ID, Enabled: true}
	if err := gdb.CreatePolicyVersion(&set, &assignment); err != nil {
		t.Fatalf("create policy version: %v", err)
	}

	values := url.Values{"action": {"disable_assignment"}, "assignment_id": {strconv.FormatUint(uint64(assignment.ID), 10)}}
	rec := postEnterpriseForm(t, h.CreatePolicy, "/api/enterprise/policies", values)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable status = %d: %s", rec.Code, rec.Body.String())
	}
	var reloaded db.PolicyAssignment
	if err := gdb.First(&reloaded, assignment.ID).Error; err != nil {
		t.Fatalf("reload assignment: %v", err)
	}
	if reloaded.Enabled {
		t.Error("assignment is still enabled after disable")
	}

	// Another organization's assignment is not reachable.
	otherOrg, err := gdb.EnsureOrganization("other", "Other")
	if err != nil {
		t.Fatalf("other organization: %v", err)
	}
	foreignSet := db.PolicySet{OrganizationID: otherOrg.ID, Name: "Foreign Policy", Mode: db.PolicyModeMonitor, Enabled: true, Priority: 100, Rules: rules}
	foreignAssignment := db.PolicyAssignment{OrganizationID: otherOrg.ID, Enabled: true}
	if err := gdb.CreatePolicyVersion(&foreignSet, &foreignAssignment); err != nil {
		t.Fatalf("create foreign policy version: %v", err)
	}
	values.Set("assignment_id", strconv.FormatUint(uint64(foreignAssignment.ID), 10))
	rec = postEnterpriseForm(t, h.CreatePolicy, "/api/enterprise/policies", values)
	if rec.Code != http.StatusNotFound {
		t.Errorf("cross-org disable status = %d, want 404: %s", rec.Code, rec.Body.String())
	}

	// Missing or malformed IDs are rejected rather than silently ignored.
	for _, id := range []string{"", "abc", "0"} {
		values.Set("assignment_id", id)
		rec = postEnterpriseForm(t, h.CreatePolicy, "/api/enterprise/policies", values)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("assignment_id %q status = %d, want 400", id, rec.Code)
		}
	}
}

func TestAssignmentAndFeedbackJSONReadPaths(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	org := defaultTestOrg(t, gdb)
	assignment := db.PolicyAssignment{OrganizationID: org.ID, Enabled: true}
	if err := gdb.Create(&assignment).Error; err != nil {
		t.Fatalf("assignment: %v", err)
	}
	feedback := db.DetectionFeedback{OrganizationID: org.ID, ScanID: 7, Disposition: "false_positive", Note: "marketing mail"}
	if err := gdb.Create(&feedback).Error; err != nil {
		t.Fatalf("feedback: %v", err)
	}

	rec := httptest.NewRecorder()
	h.ListPolicyAssignments(rec, httptest.NewRequest(http.MethodGet, "/api/enterprise/policies/assignments", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("assignments status = %d: %s", rec.Code, rec.Body.String())
	}
	var assignments struct {
		Assignments []db.PolicyAssignment `json:"assignments"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &assignments); err != nil {
		t.Fatalf("decode assignments: %v", err)
	}
	if len(assignments.Assignments) != 1 || assignments.Assignments[0].ID != assignment.ID {
		t.Errorf("assignments = %+v, want assignment %d", assignments.Assignments, assignment.ID)
	}

	rec = httptest.NewRecorder()
	h.ListFeedback(rec, httptest.NewRequest(http.MethodGet, "/api/enterprise/feedback", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("feedback status = %d: %s", rec.Code, rec.Body.String())
	}
	var feedbackPayload struct {
		Feedback []db.DetectionFeedback `json:"feedback"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &feedbackPayload); err != nil {
		t.Fatalf("decode feedback: %v", err)
	}
	if len(feedbackPayload.Feedback) != 1 || feedbackPayload.Feedback[0].Disposition != "false_positive" {
		t.Errorf("feedback = %+v, want the recorded disposition", feedbackPayload.Feedback)
	}
}

func TestUpdateUserKeepsLastAdministrator(t *testing.T) {
	h, gdb := newEnterpriseTestHandler(t)
	org := defaultTestOrg(t, gdb)
	admin := db.User{OrganizationID: org.ID, Username: "solo-admin", PasswordHash: "hash", Role: db.RoleAdmin}
	if err := gdb.SaveUser(&admin); err != nil {
		t.Fatalf("save admin: %v", err)
	}
	path := "/api/enterprise/users/" + strconv.FormatUint(uint64(admin.ID), 10)

	rec := postEnterpriseForm(t, h.UpdateUser, path, url.Values{"role": {"viewer"}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("demote last admin status = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	second := db.User{OrganizationID: org.ID, Username: "second-admin", PasswordHash: "hash", Role: db.RoleAdmin}
	if err := gdb.SaveUser(&second); err != nil {
		t.Fatalf("save second admin: %v", err)
	}
	rec = postEnterpriseForm(t, h.UpdateUser, path, url.Values{"role": {"viewer"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("demote with another admin status = %d: %s", rec.Code, rec.Body.String())
	}

	rec = postEnterpriseForm(t, h.UpdateUser, path, url.Values{"password": {"short"}})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("short password status = %d, want 400", rec.Code)
	}
	rec = postEnterpriseForm(t, h.UpdateUser, path, url.Values{"password": {"long enough password"}})
	if rec.Code != http.StatusOK {
		t.Errorf("valid password status = %d: %s", rec.Code, rec.Body.String())
	}
}

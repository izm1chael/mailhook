package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	enterprisePolicy "github.com/izm1chael/mailhook/policy"
	"github.com/izm1chael/mailhook/web"
)

type EnterpriseAdminHandler struct {
	gdb         *db.DB
	middleware  *auth.Middleware
	sessions    *auth.Store
	wake        func()
	reconfigure func(uint)
	log         *slog.Logger
}

func NewEnterpriseAdminHandler(gdb *db.DB, m *auth.Middleware, sessions *auth.Store, wake func(), reconfigure func(uint), log *slog.Logger) *EnterpriseAdminHandler {
	return &EnterpriseAdminHandler{gdb: gdb, middleware: m, sessions: sessions, wake: wake, reconfigure: reconfigure, log: log}
}

// pendingMFASecret is the unconfirmed TOTP enrolment material shown once an
// administrator issues a secret for an operator.
type pendingMFASecret struct {
	Secret string
	URI    string
}

func (h *EnterpriseAdminHandler) GetUsers(w http.ResponseWriter, r *http.Request) {
	orgID := h.organizationID(r)
	var users []db.User
	h.gdb.Where("organization_id = ?", orgID).Order("username").Find(&users)
	var sessions []auth.Session
	sessionCounts := make(map[uint]int)
	for _, sess := range h.sessions.Snapshot() {
		if sess.OrganizationID != orgID {
			continue
		}
		sessions = append(sessions, sess)
		sessionCounts[sess.UserID]++
	}
	pendingMFA := make(map[uint]*pendingMFASecret)
	for _, user := range users {
		if secret := string(user.TOTPSecretPending); secret != "" {
			pendingMFA[user.ID] = &pendingMFASecret{Secret: secret, URI: auth.TOTPURI("MailHook", user.Username, secret)}
		}
	}
	web.Render(w, r, "users.html", map[string]interface{}{
		"CSRFToken": csrfFromRequest(h.middleware, w, r),
		"Users":     users, "Sessions": sessions, "SessionCounts": sessionCounts, "MFAPending": pendingMFA, "Nav": "enterprise",
	})
}
func (h *EnterpriseAdminHandler) GetPolicies(w http.ResponseWriter, r *http.Request) {
	orgID := h.organizationID(r)
	var sets []db.PolicySet
	h.gdb.Where("organization_id = ?", orgID).Order("name, version desc").Find(&sets)
	setByID := make(map[uint]db.PolicySet, len(sets))
	for _, set := range sets {
		setByID[set.ID] = set
	}
	var connectors []db.Connector
	h.gdb.Where("organization_id = ?", orgID).Find(&connectors)
	connectorNames := make(map[uint]string, len(connectors))
	for _, connector := range connectors {
		connectorNames[connector.ID] = connector.Name
	}
	var mailboxes []db.ManagedMailbox
	h.gdb.Where("organization_id = ?", orgID).Find(&mailboxes)
	mailboxNames := make(map[uint]string, len(mailboxes))
	for _, mailbox := range mailboxes {
		mailboxNames[mailbox.ID] = mailbox.Address
	}
	assignments, _ := h.gdb.ListPolicyAssignments(orgID)
	views := make([]policyAssignmentView, 0, len(assignments))
	for _, assignment := range assignments {
		view := policyAssignmentView{PolicyAssignment: assignment, Scope: "Organization", ScopeName: "All mail"}
		if set, ok := setByID[assignment.PolicySetID]; ok {
			view.PolicyName, view.PolicyVersion, view.PolicyEnabled = set.Name, set.Version, set.Enabled
		}
		if assignment.ConnectorID != 0 {
			view.Scope, view.ScopeName = "Connector", connectorNames[assignment.ConnectorID]
		}
		if assignment.MailboxID != 0 {
			view.Scope, view.ScopeName = "Mailbox", mailboxNames[assignment.MailboxID]
		}
		views = append(views, view)
	}
	feedback, _ := h.gdb.ListDetectionFeedback(orgID, 50)
	web.Render(w, r, "policies.html", map[string]interface{}{"CSRFToken": csrfFromRequest(h.middleware, w, r), "Policies": sets, "Assignments": views, "Feedback": feedback, "DefaultDocument": string(mustPolicyJSON()), "Nav": "enterprise"})
}

// policyAssignmentView decorates an assignment with the display names needed by
// policies.html. It is not a database model.
type policyAssignmentView struct {
	db.PolicyAssignment
	PolicyName    string
	PolicyVersion int
	PolicyEnabled bool
	Scope         string
	ScopeName     string
}

func (h *EnterpriseAdminHandler) GetOperations(w http.ResponseWriter, r *http.Request) {
	orgID := h.organizationID(r)
	connectorsInOrg := h.gdb.Model(&db.Connector{}).Select("id").Where("organization_id = ?", orgID)
	var conns []db.Connector
	h.gdb.Where("organization_id = ?", orgID).Order("provider,name").Find(&conns)
	var events []db.IngestionEvent
	h.gdb.Where("connector_id IN (?)", connectorsInOrg).Where("status IN ?", []string{db.EventStatusFailed, db.EventStatusDeadLetter, db.EventStatusPending}).Order("updated_at desc").Limit(200).Find(&events)
	var logs []db.EnterpriseAuditLog
	h.gdb.Where("organization_id = ?", orgID).Order("created_at desc").Limit(200).Find(&logs)
	var channels []db.NotificationChannel
	h.gdb.Where("organization_id = ?", orgID).Order("name").Find(&channels)
	web.Render(w, r, "enterprise.html", map[string]interface{}{"CSRFToken": csrfFromRequest(h.middleware, w, r), "Connectors": conns, "Events": events, "AuditLogs": logs, "Channels": channels, "Nav": "enterprise"})
}

func (h *EnterpriseAdminHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	role := strings.ToLower(strings.TrimSpace(r.FormValue("role")))
	if username == "" || len(password) < 12 || !db.ValidRole(role) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "username, a 12+ character password, and a valid role are required"})
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		respondJSON(w, 500, map[string]string{"error": "password hashing failed"})
		return
	}
	orgID := sess.OrganizationID
	if orgID == 0 {
		orgID = h.defaultOrgID()
	}
	user := db.User{OrganizationID: orgID, Username: username, DisplayName: strings.TrimSpace(r.FormValue("display_name")), PasswordHash: string(hash), Role: role}
	if err := h.gdb.SaveUser(&user); err != nil {
		respondJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	h.audit(r, "USER_CREATED", "user", strconv.FormatUint(uint64(user.ID), 10), map[string]any{"username": username, "role": role})
	respondJSON(w, http.StatusCreated, map[string]any{"id": user.ID, "username": user.Username, "role": user.Role})
}
func (h *EnterpriseAdminHandler) UpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r.URL.Path, "/api/enterprise/users/")
	if err != nil {
		respondJSON(w, 400, map[string]string{"error": "invalid user id"})
		return
	}
	var user db.User
	if err := h.gdb.Where("organization_id = ?", h.organizationID(r)).First(&user, id).Error; err != nil {
		respondJSON(w, 404, map[string]string{"error": "user not found"})
		return
	}
	role := strings.ToLower(strings.TrimSpace(r.FormValue("role")))
	if role != "" && !db.ValidRole(role) {
		respondJSON(w, 400, map[string]string{"error": "invalid role"})
		return
	}
	if role != "" {
		user.Role = role
	}
	if raw := r.FormValue("disabled"); raw != "" {
		user.Disabled = raw == "true" || raw == "1" || raw == "on"
	}
	if password := r.FormValue("password"); password != "" {
		if len(password) < 12 {
			respondJSON(w, 400, map[string]string{"error": "password must be at least 12 characters"})
			return
		}
		hash, err := auth.HashPassword(password)
		if err != nil {
			if h.log != nil {
				h.log.Error("password hashing failed", "err", err)
			}
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "password hashing failed"})
			return
		}
		user.PasswordHash = string(hash)
		now := time.Now().UTC()
		user.PasswordChangedAt = &now
	}
	// The last-administrator check and the write share one transaction so
	// concurrent demotions cannot both pass.
	if err := h.gdb.SaveUserGuarded(&user); err != nil {
		if errors.Is(err, db.ErrLastAdministrator) {
			respondJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respondJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	revoked := h.sessions.DeleteUser(user.ID)
	h.audit(r, "USER_UPDATED", "user", strconv.FormatUint(uint64(user.ID), 10), map[string]any{"role": user.Role, "disabled": user.Disabled, "sessions_revoked": revoked})
	respondJSON(w, 200, map[string]any{"ok": true})
}

// wantsHTML reports whether the request comes from a browser form submission
// (as opposed to a JSON API client), so MFA actions can redirect back to the
// users page instead of navigating the browser to a JSON response.
func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// respondMFAError writes an explicit error body: plain text for browser forms
// and JSON for API clients.
func respondMFAError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if wantsHTML(r) {
		http.Error(w, message, status)
		return
	}
	respondJSON(w, status, map[string]string{"error": message})
}

func redirectToUsers(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/enterprise/users", http.StatusSeeOther)
}

func (h *EnterpriseAdminHandler) SetupUserMFA(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(strings.TrimSuffix(r.URL.Path, "/mfa/setup"), "/api/enterprise/users/")
	if err != nil {
		respondMFAError(w, r, http.StatusBadRequest, "invalid user id")
		return
	}
	var user db.User
	if h.gdb.Where("organization_id = ?", h.organizationID(r)).First(&user, id).Error != nil {
		respondMFAError(w, r, http.StatusNotFound, "user not found")
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		respondMFAError(w, r, http.StatusInternalServerError, "MFA secret generation failed")
		return
	}
	// Store a pending seed until the operator proves possession. Existing MFA
	// remains active during re-enrolment so setup cannot silently weaken the account.
	user.TOTPSecretPending = db.EncryptedString(secret)
	if err := h.gdb.SaveUser(&user); err != nil {
		respondMFAError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	h.audit(r, "USER_MFA_SETUP", "user", strconv.FormatUint(uint64(user.ID), 10), nil)
	if wantsHTML(r) {
		// The users page renders the pending secret and otpauth URI from the DB.
		redirectToUsers(w, r)
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"secret": secret, "uri": auth.TOTPURI("MailHook", user.Username, secret)})
}

func (h *EnterpriseAdminHandler) EnableUserMFA(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(strings.TrimSuffix(r.URL.Path, "/mfa/enable"), "/api/enterprise/users/")
	if err != nil {
		respondMFAError(w, r, http.StatusBadRequest, "invalid user id")
		return
	}
	var user db.User
	if h.gdb.Where("organization_id = ?", h.organizationID(r)).First(&user, id).Error != nil {
		respondMFAError(w, r, http.StatusNotFound, "user not found")
		return
	}
	pending := string(user.TOTPSecretPending)
	if pending == "" {
		respondMFAError(w, r, http.StatusConflict, "no pending MFA secret for this user; issue an MFA secret first")
		return
	}
	if !auth.VerifyTOTP(pending, r.FormValue("code"), time.Now().UTC()) {
		respondMFAError(w, r, http.StatusBadRequest, "invalid authentication code")
		return
	}
	user.TOTPSecret = db.EncryptedString(pending)
	user.TOTPSecretPending = ""
	user.MFAEnabled = true
	if err := h.gdb.SaveUser(&user); err != nil {
		respondMFAError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	revoked := h.sessions.DeleteUser(user.ID)
	h.audit(r, "USER_MFA_ENABLED", "user", strconv.FormatUint(uint64(user.ID), 10), map[string]any{"sessions_revoked": revoked})
	if wantsHTML(r) {
		redirectToUsers(w, r)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "sessions_revoked": revoked})
}

func (h *EnterpriseAdminHandler) DisableUserMFA(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	if sess == nil {
		respondMFAError(w, r, http.StatusUnauthorized, "authenticated administrator session required")
		return
	}
	id, err := pathID(strings.TrimSuffix(r.URL.Path, "/mfa/disable"), "/api/enterprise/users/")
	if err != nil {
		respondMFAError(w, r, http.StatusBadRequest, "invalid user id")
		return
	}
	var user db.User
	if h.gdb.Where("organization_id = ?", h.organizationID(r)).First(&user, id).Error != nil {
		respondMFAError(w, r, http.StatusNotFound, "user not found")
		return
	}
	// Disabling MFA on another account is a sensitive action: require the
	// acting administrator to re-authenticate with their own password.
	if user.ID != sess.UserID {
		var admin db.User
		password := r.FormValue("password")
		if password == "" || h.gdb.First(&admin, sess.UserID).Error != nil ||
			!auth.VerifyPassword(password, admin.PasswordHash) {
			respondMFAError(w, r, http.StatusForbidden, "re-authentication failed: your administrator password is required to disable MFA for another user")
			return
		}
	}
	user.MFAEnabled = false
	user.TOTPSecret = ""
	user.TOTPSecretPending = ""
	if err := h.gdb.SaveUser(&user); err != nil {
		respondMFAError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	revoked := h.sessions.DeleteUser(user.ID)
	h.audit(r, "USER_MFA_DISABLED", "user", strconv.FormatUint(uint64(user.ID), 10), map[string]any{"sessions_revoked": revoked})
	if wantsHTML(r) {
		redirectToUsers(w, r)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "sessions_revoked": revoked})
}

func (h *EnterpriseAdminHandler) RevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(strings.TrimSuffix(r.URL.Path, "/sessions/revoke"), "/api/enterprise/users/")
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	var user db.User
	if h.gdb.Where("organization_id = ?", h.organizationID(r)).First(&user, id).Error != nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	revoked := h.sessions.DeleteUser(user.ID)
	h.audit(r, "USER_SESSIONS_REVOKED", "user", strconv.FormatUint(uint64(user.ID), 10), map[string]any{"sessions_revoked": revoked})
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "sessions_revoked": revoked})
}

func (h *EnterpriseAdminHandler) CreatePolicy(w http.ResponseWriter, r *http.Request) {
	switch action := strings.ToLower(strings.TrimSpace(r.FormValue("action"))); action {
	case "":
		// Default: create a new immutable policy version.
	case "disable_assignment":
		// The dedicated route lives in main.go; until it is registered the
		// policies page submits the action through this endpoint.
		h.DisablePolicyAssignment(w, r)
		return
	default:
		respondJSON(w, 400, map[string]string{"error": "unsupported policy action"})
		return
	}
	sess := auth.SessionFromContext(r)
	var doc enterprisePolicy.Document
	if err := json.Unmarshal([]byte(r.FormValue("document")), &doc); err != nil {
		respondJSON(w, 400, map[string]string{"error": "invalid policy JSON: " + err.Error()})
		return
	}
	rules, err := enterprisePolicy.MarshalDocument(doc)
	if err != nil {
		respondJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	mode := strings.ToLower(strings.TrimSpace(r.FormValue("mode")))
	if mode == "" {
		mode = db.PolicyModeMonitor
	}
	orgID := h.organizationID(r)
	connectorID, err := parseOptionalUint(r.FormValue("connector_id"))
	if err != nil {
		respondJSON(w, 400, map[string]string{"error": "connector_id must be a positive integer"})
		return
	}
	mailboxID, err := parseOptionalUint(r.FormValue("mailbox_id"))
	if err != nil {
		respondJSON(w, 400, map[string]string{"error": "mailbox_id must be a positive integer"})
		return
	}
	if connectorID != 0 || mailboxID != 0 {
		if err := h.gdb.ValidatePolicyScope(orgID, connectorID, mailboxID); err != nil {
			respondJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
	}
	set := db.PolicySet{OrganizationID: orgID, Name: strings.TrimSpace(r.FormValue("name")), Description: strings.TrimSpace(r.FormValue("description")), Priority: 100, Mode: mode, Enabled: true, Rules: rules, CreatedBy: "system"}
	if sess != nil {
		set.CreatedBy = "user:" + sess.Username
	}
	assignment := db.PolicyAssignment{OrganizationID: orgID, Enabled: true, ConnectorID: connectorID, MailboxID: mailboxID}
	if err := h.gdb.CreatePolicyVersion(&set, &assignment); err != nil {
		respondJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	h.audit(r, "POLICY_VERSION_CREATED", "policy", strconv.FormatUint(uint64(set.ID), 10), map[string]any{"name": set.Name, "version": set.Version, "mode": set.Mode, "connector_id": connectorID, "mailbox_id": mailboxID})
	respondJSON(w, 201, map[string]any{"id": set.ID, "version": set.Version, "sha256": set.DocumentSHA256})
}

// DisablePolicyAssignment disables one assignment so a stale, overly specific
// policy stops shadowing newer ones. It is also dispatched from CreatePolicy
// because POST /api/enterprise/policies is the only policy mutation route.
func (h *EnterpriseAdminHandler) DisablePolicyAssignment(w http.ResponseWriter, r *http.Request) {
	assignmentID, err := parseOptionalUint(r.FormValue("assignment_id"))
	if err != nil || assignmentID == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "assignment_id must be a positive integer"})
		return
	}
	if err := h.gdb.SetPolicyAssignmentEnabled(h.organizationID(r), assignmentID, false); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			respondJSON(w, http.StatusNotFound, map[string]string{"error": "policy assignment not found"})
			return
		}
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	h.audit(r, "POLICY_ASSIGNMENT_DISABLED", "policy_assignment", strconv.FormatUint(uint64(assignmentID), 10), nil)
	respondJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ListPolicyAssignments returns the organization's assignments as JSON,
// including disabled ones. It is registered as an API route in main.go.
func (h *EnterpriseAdminHandler) ListPolicyAssignments(w http.ResponseWriter, r *http.Request) {
	assignments, err := h.gdb.ListPolicyAssignments(h.organizationID(r))
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"assignments": assignments})
}

// ListFeedback returns recent analyst dispositions as JSON so feedback is no
// longer write-only. It is registered as an API route in main.go.
func (h *EnterpriseAdminHandler) ListFeedback(w http.ResponseWriter, r *http.Request) {
	entries, err := h.gdb.ListDetectionFeedback(h.organizationID(r), 100)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"feedback": entries})
}
func (h *EnterpriseAdminHandler) SimulatePolicy(w http.ResponseWriter, r *http.Request) {
	var doc enterprisePolicy.Document
	if err := json.Unmarshal([]byte(r.FormValue("document")), &doc); err != nil {
		respondJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	scanID := parseUint(r.FormValue("scan_id"))
	var scan db.Scan
	if scanID == 0 || h.gdb.Where("organization_id = ?", h.organizationID(r)).First(&scan, scanID).Error != nil {
		respondJSON(w, 404, map[string]string{"error": "scan not found"})
		return
	}
	input := policyInputFromScan(scan)
	eval, err := enterprisePolicy.EvaluateDocument(doc, strings.ToLower(strings.TrimSpace(r.FormValue("mode"))), input)
	if err != nil {
		respondJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	respondJSON(w, 200, eval)
}
func (h *EnterpriseAdminHandler) Feedback(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	scanID := parseUint(r.FormValue("scan_id"))
	disp := strings.ToLower(strings.TrimSpace(r.FormValue("disposition")))
	switch disp {
	case "true_positive", "false_positive", "false_negative", "benign":
	default:
		respondJSON(w, 400, map[string]string{"error": "invalid disposition"})
		return
	}
	if scanID == 0 || h.gdb.Where("organization_id = ?", h.organizationID(r)).First(&db.Scan{}, scanID).Error != nil {
		respondJSON(w, 404, map[string]string{"error": "scan not found"})
		return
	}
	// Per-user/day cap: a compromised or careless account cannot flood the
	// learning dataset with unconfirmed labels.
	if sess != nil && sess.UserID != 0 {
		count, err := h.gdb.CountFeedbackCreatedByUser(h.organizationID(r), sess.UserID, startOfDay(time.Now()))
		if err != nil {
			respondJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		if count >= int64(db.FeedbackCreateDailyCap) {
			respondJSON(w, 429, map[string]string{"error": "daily feedback limit reached"})
			return
		}
	}
	entry := db.DetectionFeedback{
		OrganizationID: h.organizationID(r), ScanID: scanID, Disposition: disp,
		Note: strings.TrimSpace(r.FormValue("note")), Source: db.FeedbackSourceAnalyst,
		Status: db.FeedbackStatusPending, Weight: 1,
	}
	if sess != nil {
		entry.UserID = sess.UserID
	}
	if err := h.gdb.Create(&entry).Error; err != nil {
		respondJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	h.audit(r, "DETECTION_FEEDBACK", "scan", strconv.FormatUint(uint64(scanID), 10), map[string]any{"disposition": disp})
	respondJSON(w, 201, map[string]any{"id": entry.ID, "status": entry.Status})
}

// Feedback review limits. The replica-safe rate limit stops a review flood
// across every instance; the daily cap bounds it further.
const (
	feedbackReviewPerWindow = 30
	feedbackReviewWindow    = time.Minute
	feedbackReviewLockout   = 5 * time.Minute
)

// ConfirmFeedback handles POST /api/enterprise/feedback/{id}/confirm.
func (h *EnterpriseAdminHandler) ConfirmFeedback(w http.ResponseWriter, r *http.Request) {
	h.decideFeedback(w, r, db.FeedbackStatusConfirmed)
}

// RejectFeedback handles POST /api/enterprise/feedback/{id}/reject.
func (h *EnterpriseAdminHandler) RejectFeedback(w http.ResponseWriter, r *http.Request) {
	h.decideFeedback(w, r, db.FeedbackStatusRejected)
}

// decideFeedback confirms or rejects one pending disposition. Only a reviewer
// who is not the author may decide it, and nobody may label a mailbox they
// own: both checks run before the compare-and-set so a rejected review leaves
// no trace in the row.
func (h *EnterpriseAdminHandler) decideFeedback(w http.ResponseWriter, r *http.Request, status string) {
	sess := auth.SessionFromContext(r)
	if sess == nil || sess.UserID == 0 {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	orgID := h.organizationID(r)
	id, err := strconv.Atoi(strings.TrimSpace(r.PathValue("id")))
	if err != nil || id <= 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid feedback id"})
		return
	}

	now := time.Now()
	allowed, retryAfter, err := h.gdb.ReserveRateLimit(
		fmt.Sprintf("learning-feedback:%d:%d", orgID, sess.UserID),
		feedbackReviewPerWindow, feedbackReviewWindow, feedbackReviewLockout, now)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "rate limit unavailable"})
		return
	}
	if !allowed {
		seconds := int(retryAfter.Seconds() + 0.999)
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		respondJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many feedback reviews"})
		return
	}
	reviewer := "user:" + sess.Username
	reviewed, err := h.gdb.CountFeedbackReviewedByUser(orgID, reviewer, startOfDay(now))
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if reviewed >= int64(db.FeedbackReviewDailyCap) {
		respondJSON(w, http.StatusTooManyRequests, map[string]string{"error": "daily review limit reached"})
		return
	}

	var entry db.DetectionFeedback
	if err := h.gdb.Where("id = ? AND organization_id = ?", id, orgID).First(&entry).Error; err != nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "feedback not found"})
		return
	}
	if entry.Status != db.FeedbackStatusPending {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "feedback was already decided"})
		return
	}
	if entry.UserID == sess.UserID {
		respondJSON(w, http.StatusForbidden, map[string]string{"error": "cannot review your own feedback"})
		return
	}
	var user db.User
	if err := h.gdb.First(&user, sess.UserID).Error; err == nil && user.Email != "" {
		var scan db.Scan
		if err := h.gdb.Where("organization_id = ?", orgID).First(&scan, entry.ScanID).Error; err == nil && scan.MailboxID != 0 {
			var mailbox db.ManagedMailbox
			if err := h.gdb.Where("id = ? AND organization_id = ?", scan.MailboxID, orgID).First(&mailbox).Error; err == nil &&
				strings.EqualFold(strings.TrimSpace(mailbox.Address), strings.TrimSpace(user.Email)) {
				respondJSON(w, http.StatusForbidden, map[string]string{"error": "cannot label a mailbox you own"})
				return
			}
		}
	}

	decided, err := h.gdb.DecideDetectionFeedback(orgID, uint(id), status, reviewer, now)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !decided {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "feedback was already decided"})
		return
	}
	action := db.ActionFeedbackConfirmed
	if status == db.FeedbackStatusRejected {
		action = db.ActionFeedbackRejected
	}
	h.audit(r, action, "feedback", strconv.Itoa(id), map[string]any{"scan_id": entry.ScanID, "status": status})
	respondJSON(w, http.StatusOK, map[string]any{"id": id, "status": status})
}
func (h *EnterpriseAdminHandler) ReplayEvent(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r.URL.Path, "/api/enterprise/events/")
	if err != nil {
		respondJSON(w, 400, map[string]string{"error": "invalid event id"})
		return
	}
	var event db.IngestionEvent
	if err := h.gdb.Where("id = ? AND connector_id IN (?)", id,
		h.gdb.Model(&db.Connector{}).Select("id").Where("organization_id = ?", h.organizationID(r))).
		First(&event).Error; err != nil {
		respondJSON(w, 404, map[string]string{"error": "event not found"})
		return
	}
	if err := h.gdb.ReplayIngestionEvent(event.ID); err != nil {
		respondJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}
	if h.wake != nil {
		h.wake()
	}
	h.audit(r, "INGESTION_REPLAY", "event", strconv.FormatUint(uint64(id), 10), nil)
	respondJSON(w, 200, map[string]any{"ok": true})
}

func (h *EnterpriseAdminHandler) CreateConnector(w http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(r.FormValue("provider")))
	if provider != connectors.ProviderMicrosoft365 && provider != connectors.ProviderGoogle {
		respondJSON(w, 400, map[string]string{"error": "provider must be microsoft365 or google"})
		return
	}
	orgID := h.organizationID(r)
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = provider
	}
	addresses, err := parseMailboxes(r.FormValue("mailboxes"))
	if err != nil || len(addresses) == 0 {
		respondJSON(w, 400, map[string]string{"error": "one or more valid mailboxes are required"})
		return
	}
	connector := db.Connector{OrganizationID: orgID, Provider: provider, Name: name, Mode: "application", Enabled: true, Status: db.ConnectorStatusPending}
	err = h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Where("organization_id = ? AND provider = ? AND name = ?", orgID, provider, name).FirstOrCreate(&connector).Error; err != nil {
			return err
		}
		connector.Enabled = true
		connector.Status = db.ConnectorStatusPending
		if err := tx.Save(&connector).Error; err != nil {
			return err
		}
		cred := db.OAuthCredential{ConnectorID: connector.ID}
		if provider == connectors.ProviderMicrosoft365 {
			cred.TenantID = strings.TrimSpace(r.FormValue("tenant_id"))
			cred.ClientID = strings.TrimSpace(r.FormValue("client_id"))
			cred.ClientSecret = db.EncryptedString(r.FormValue("client_secret"))
			if cred.TenantID == "" || cred.ClientID == "" || cred.ClientSecret == "" {
				return errors.New("tenant ID, client ID and client secret are required")
			}
		} else {
			var key struct {
				ClientEmail  string `json:"client_email"`
				PrivateKey   string `json:"private_key"`
				PrivateKeyID string `json:"private_key_id"`
			}
			raw := r.FormValue("service_account_json")
			if len(raw) > 1<<20 {
				return errors.New("service account JSON exceeds 1 MiB")
			}
			if err := json.Unmarshal([]byte(raw), &key); err != nil {
				return fmt.Errorf("parse service account JSON: %w", err)
			}
			if key.ClientEmail == "" || key.PrivateKey == "" {
				return errors.New("service account JSON requires client_email and private_key")
			}
			cred.ClientID = key.ClientEmail
			cred.ClientSecret = db.EncryptedString(key.PrivateKey)
			meta, _ := json.Marshal(map[string]string{"private_key_id": key.PrivateKeyID, "pubsub_topic": strings.TrimSpace(r.FormValue("pubsub_topic")), "verification_token": strings.TrimSpace(r.FormValue("verification_token")), "push_audience": strings.TrimSpace(r.FormValue("push_audience")), "push_service_account": strings.TrimSpace(r.FormValue("push_service_account"))})
			cred.Metadata = db.EncryptedString(meta)
		}
		if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "connector_id"}}, DoUpdates: clause.AssignmentColumns([]string{"tenant_id", "client_id", "client_secret", "metadata", "updated_at"})}).Create(&cred).Error; err != nil {
			return err
		}
		for _, address := range addresses {
			mailbox := db.ManagedMailbox{OrganizationID: orgID, ConnectorID: connector.ID, ExternalID: address, Address: address, InboxFolderID: "inbox", Enabled: true, SyncFrom: time.Now().UTC().Add(-15 * time.Minute)}
			if err := tx.Where("connector_id = ? AND external_id = ?", connector.ID, address).FirstOrCreate(&mailbox).Error; err != nil {
				return err
			}
			if err := tx.Model(&mailbox).Updates(map[string]any{"address": address, "enabled": true}).Error; err != nil {
				return err
			}
		}
		return tx.Model(&db.ManagedMailbox{}).Where("connector_id = ? AND address NOT IN ?", connector.ID, addresses).Update("enabled", false).Error
	})
	if err != nil {
		respondJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if h.reconfigure != nil {
		h.reconfigure(connector.ID)
	}
	h.audit(r, "CONNECTOR_CONFIGURED", "connector", strconv.FormatUint(uint64(connector.ID), 10), map[string]any{"provider": provider, "mailboxes": len(addresses)})
	respondJSON(w, 201, map[string]any{"id": connector.ID, "status": "pending"})
}
func (h *EnterpriseAdminHandler) CreateNotification(w http.ResponseWriter, r *http.Request) {
	endpoint := strings.TrimSpace(r.FormValue("endpoint"))
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "notification endpoint must be an absolute HTTPS URL without credentials or fragments"})
		return
	}
	orgID := h.organizationID(r)
	channel := db.NotificationChannel{OrganizationID: orgID, Name: strings.TrimSpace(r.FormValue("name")), Kind: strings.ToLower(strings.TrimSpace(r.FormValue("kind"))), Endpoint: db.EncryptedString(endpoint), Secret: db.EncryptedString(r.FormValue("secret")), Verdicts: strings.ToUpper(strings.TrimSpace(r.FormValue("verdicts"))), Enabled: true}
	switch channel.Kind {
	case "webhook", "slack", "teams", "ntfy":
	default:
		respondJSON(w, 400, map[string]string{"error": "invalid channel kind"})
		return
	}
	if err := h.gdb.UpsertNotificationChannel(&channel); err != nil {
		respondJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	h.audit(r, "NOTIFICATION_CHANNEL_SAVED", "notification", channel.Name, map[string]any{"kind": channel.Kind})
	respondJSON(w, 201, map[string]any{"ok": true})
}

func (h *EnterpriseAdminHandler) audit(r *http.Request, action, resource, id string, details any) {
	sess := auth.SessionFromContext(r)
	entry := &db.EnterpriseAuditLog{Actor: "system", Action: action, ResourceType: resource, ResourceID: id, IPAddress: h.middleware.ClientIP(r), UserAgent: r.UserAgent()}
	if sess != nil {
		entry.OrganizationID = sess.OrganizationID
		entry.UserID = sess.UserID
		entry.Actor = "user:" + sess.Username
	}
	if details != nil {
		entry.Details = db.AuditDetails(details)
	}
	_ = h.gdb.AuditEnterprise(entry)
}
func (h *EnterpriseAdminHandler) defaultOrgID() uint {
	var org db.Organization
	if h.gdb.Order("id").First(&org).Error == nil {
		return org.ID
	}
	return 0
}

// organizationID returns the caller's organization, falling back to the first
// organization for legacy single-org deployments and unauthenticated tests.
func (h *EnterpriseAdminHandler) organizationID(r *http.Request) uint {
	if sess := auth.SessionFromContext(r); sess != nil && sess.OrganizationID != 0 {
		return sess.OrganizationID
	}
	return h.defaultOrgID()
}
func pathID(path, prefix string) (uint, error) {
	raw := strings.Trim(strings.TrimPrefix(path, prefix), "/")
	if i := strings.Index(raw, "/"); i >= 0 {
		raw = raw[:i]
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, errors.New("must be a positive integer")
	}
	return uint(n), nil
}
func parseUint(raw string) uint {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0
	}
	return uint(n)
}

// parseOptionalUint rejects malformed or zero IDs instead of silently turning
// a typo into an unscoped (organization-wide) assignment.
func parseOptionalUint(raw string) (uint, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, errors.New("must be a positive integer")
	}
	return uint(n), nil
}
func parseMailboxes(raw string) ([]string, error) {
	raw = strings.ReplaceAll(raw, "\n", ",")
	seen := map[string]bool{}
	var out []string
	for _, v := range strings.Split(raw, ",") {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		a, err := mail.ParseAddress(v)
		if err != nil || !strings.EqualFold(a.Address, v) {
			return nil, fmt.Errorf("invalid mailbox %q", v)
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out, nil
}
func mustPolicyJSON() []byte {
	b, _ := json.MarshalIndent(enterprisePolicy.DefaultDocument(), "", "  ")
	return b
}
func policyInputFromScan(scan db.Scan) enterprisePolicy.Input {
	var findings []enterprisePolicy.Finding
	var signals []enterprisePolicy.DetectionSignal
	_ = json.Unmarshal(scan.DetectionSignals, &signals)
	for _, s := range signals {
		finding := enterprisePolicy.Finding{Scanner: s.Source, Verdict: mapSeverity(s.Severity), Score: s.Score, Detail: s.Detail}
		if strings.TrimSpace(s.Type) != "" {
			finding.SignalTypes = []string{s.Type}
		}
		findings = append(findings, finding)
	}
	return enterprisePolicy.Input{OrganizationID: scan.OrganizationID, ConnectorID: scan.ConnectorID, MailboxID: scan.MailboxID, Provider: scan.Provider, Sender: scan.From, SPF: scan.SPFResult, DKIM: scan.DKIMResult, DMARC: scan.DMARCResult, BaseAction: statusToAction(scan.Status), BaseVerdict: scan.Verdict, BaseReason: scan.VerdictReason, Findings: findings}
}
func mapSeverity(v string) string {
	switch v {
	case "critical":
		return "malicious"
	case "high", "medium":
		return "suspicious"
	}
	return "clean"
}
func statusToAction(v string) string {
	switch v {
	case db.StatusDeleted:
		return "delete"
	case db.StatusQuarantined:
		return "quarantine"
	}
	return "pass"
}

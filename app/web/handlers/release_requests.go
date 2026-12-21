package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
	"gorm.io/gorm"
)

// ReleaseRequestsHandler serves the analyst queue for end-user release
// requests: a page, a JSON list, and the approve/deny decisions. Every query
// and decision is organization-scoped from the session, so an id from another
// organization is indistinguishable from a missing one.
type ReleaseRequestsHandler struct {
	gdb     *db.DB
	actions *ActionsHandler
	cfg     *config.Config
	log     *slog.Logger
}

// NewReleaseRequestsHandler creates the queue handler. actions performs the
// actual provider release through the shared releaseScan helper.
func NewReleaseRequestsHandler(gdb *db.DB, actions *ActionsHandler, cfg *config.Config, log *slog.Logger) *ReleaseRequestsHandler {
	return &ReleaseRequestsHandler{gdb: gdb, actions: actions, cfg: cfg, log: log}
}

// releaseRequestRow is one queue row joined with the scan fields the table
// shows. The embedded model keeps the JSON shape stable for the API.
type releaseRequestRow struct {
	db.ReleaseRequest
	ScanSubject string `json:"scan_subject"`
	ScanFrom    string `json:"scan_from"`
	ScanVerdict string `json:"scan_verdict"`
	ScanStatus  string `json:"scan_status"`
}

// query applies the shared organization scope and optional status filter.
func (h *ReleaseRequestsHandler) query(r *http.Request) (q *gorm.DB, applied map[string]string) {
	applied = map[string]string{}
	q = h.gdb.Table("release_requests").
		Select("release_requests.*, scans.subject AS scan_subject, scans.\"from\" AS scan_from, "+
			"scans.verdict AS scan_verdict, scans.status AS scan_status").
		Joins("LEFT JOIN scans ON scans.id = release_requests.scan_id").
		Where("release_requests.organization_id = ?", requestOrgID(r))
	if v := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status"))); v != "" {
		q = q.Where("release_requests.status = ?", v)
		applied["status"] = v
	}
	return q, applied
}

// releaseRequestPageURL builds a page link preserving the current filters.
func releaseRequestPageURL(r *http.Request, page int) string {
	if page < 1 {
		return ""
	}
	v := r.URL.Query()
	v.Set("page", strconv.Itoa(page))
	return r.URL.Path + "?" + v.Encode()
}

// GetPage handles GET /release-requests.
func (h *ReleaseRequestsHandler) GetPage(w http.ResponseWriter, r *http.Request) {
	page, limit := paginationParams(r, 50)
	base, applied := h.query(r)
	var total int64
	if err := base.Count(&total).Error; err != nil {
		http.Error(w, "release request lookup failed", http.StatusInternalServerError)
		return
	}
	var rows []releaseRequestRow
	if err := base.Order("release_requests.created_at DESC, release_requests.id DESC").
		Limit(limit).Offset((page - 1) * limit).Scan(&rows).Error; err != nil {
		http.Error(w, "release request lookup failed", http.StatusInternalServerError)
		return
	}
	pages := totalPages(total, limit)
	data := map[string]interface{}{
		"CSRFToken":     csrfNonceFromCookie(r),
		"Requests":      rows,
		"Total":         total,
		"Page":          page,
		"Limit":         limit,
		"Pages":         pages,
		"PrevURL":       releaseRequestPageURL(r, page-1),
		"NextURL":       releaseRequestPageURL(r, page+1),
		"Nav":           "release-requests",
		"Filters":       applied,
		"StatusOptions": db.ReleaseRequestStatuses(),
	}
	if page >= pages {
		data["NextURL"] = ""
	}
	web.Render(w, r, "release_requests.html", data)
}

// List handles GET /api/release-requests.
func (h *ReleaseRequestsHandler) List(w http.ResponseWriter, r *http.Request) {
	page, limit := paginationParams(r, 50)
	q, _ := h.query(r)
	var total int64
	if err := q.Count(&total).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "release request lookup failed"})
		return
	}
	var rows []releaseRequestRow
	if err := q.Order("release_requests.created_at DESC, release_requests.id DESC").
		Limit(limit).Offset((page - 1) * limit).Scan(&rows).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "release request lookup failed"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"total": total, "page": page, "pages": totalPages(total, limit),
		"limit": limit, "release_requests": rows,
	})
}

// Approve handles POST /api/release-requests/{id}/approve.
func (h *ReleaseRequestsHandler) Approve(w http.ResponseWriter, r *http.Request) {
	h.decide(w, r, true)
}

// Deny handles POST /api/release-requests/{id}/deny.
func (h *ReleaseRequestsHandler) Deny(w http.ResponseWriter, r *http.Request) {
	h.decide(w, r, false)
}

// decide claims the request with a CAS on its pending status, then performs
// the release (approve) or just records the decision (deny). A failed provider
// action returns the request to pending so it stays actionable.
func (h *ReleaseRequestsHandler) decide(w http.ResponseWriter, r *http.Request, approve bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || id == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid release request id"})
		return
	}
	orgID := requestOrgID(r)
	var request db.ReleaseRequest
	if err := h.gdb.Where("organization_id = ?", orgID).First(&request, id).Error; err != nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "release request not found"})
		return
	}
	actor := actorFromRequest(r)
	now := time.Now()
	target := db.ReleaseRequestDenied
	if approve {
		target = db.ReleaseRequestApproved
	}
	decided, err := h.gdb.DecideReleaseRequest(orgID, request.ID, db.ReleaseRequestPending, target, actor, "", now)
	if err != nil {
		h.log.Error("release request decision failed", "release_request_id", request.ID, "err", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "decision failed"})
		return
	}
	if !decided {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "release request was already decided"})
		return
	}
	if !approve {
		auditReleaseRequest(h.gdb, h.log, &request, db.ActionReleaseDenied, actor,
			"release request denied by "+actor)
		respondJSON(w, http.StatusOK, map[string]any{"id": request.ID, "status": db.ReleaseRequestDenied})
		return
	}
	var scan db.Scan
	if err := h.gdb.Where("organization_id = ?", request.OrganizationID).First(&scan, request.ScanID).Error; err != nil {
		h.revert(&request, now)
		auditReleaseRequest(h.gdb, h.log, &request, db.ActionReleaseRequestFail, actor,
			"release request failed: message not found")
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	if scan.Status != db.StatusQuarantined {
		// The message was released, deleted or learned elsewhere after the
		// request was made: approving would act on a message that is no longer
		// quarantined, so the request is returned and the decision refused.
		h.revert(&request, now)
		auditReleaseRequest(h.gdb, h.log, &request, db.ActionReleaseRequestFail, actor,
			"release request failed: message is no longer quarantined")
		respondJSON(w, http.StatusConflict, map[string]string{"error": "message is no longer quarantined"})
		return
	}
	if err := h.actions.releaseScan(r.Context(), &scan, actor); err != nil {
		// A provider failure changed nothing, so the request goes back to the
		// queue. A post-move persist failure is left approved: releasing again
		// could move the wrong message.
		if !errors.Is(err, errReleasePersist) {
			h.revert(&request, now)
		}
		h.log.Error("release request approval failed", "release_request_id", request.ID, "scan_id", scan.ID, "err", err)
		auditReleaseRequest(h.gdb, h.log, &request, db.ActionReleaseRequestFail, actor,
			"release request failed: "+releaseFailureReason(err))
		respondJSON(w, http.StatusBadGateway, map[string]string{"error": "release failed"})
		return
	}
	auditReleaseRequest(h.gdb, h.log, &request, db.ActionReleaseApproved, actor,
		"release request approved by "+actor)
	respondJSON(w, http.StatusOK, map[string]any{"id": request.ID, "status": db.ReleaseRequestApproved, "scan_id": scan.ID})
}

// revert returns a claimed request to pending and logs a revert failure: the
// request would otherwise stay approved although nothing was released.
func (h *ReleaseRequestsHandler) revert(request *db.ReleaseRequest, now time.Time) {
	if err := h.gdb.RevertReleaseRequest(request.ID, now); err != nil {
		h.log.Error("release request revert failed", "release_request_id", request.ID, "err", err)
	}
}

// releaseFailureReason classifies a release error for the audit note without
// copying provider error text (which may echo message identifiers).
func releaseFailureReason(err error) string {
	switch {
	case errors.Is(err, errReleaseUnavailable):
		return "provider action handler unavailable"
	case errors.Is(err, errReleaseProvider):
		return "provider release failed"
	case errors.Is(err, errReleasePersist):
		return "release status persist failed"
	default:
		return "release failed"
	}
}

// auditReleaseRequest records one decision in both audit chains: the scan chain
// when the request names a scan, and the enterprise chain because an operator
// decided it. Details stay redacted (ids only, never addresses or content).
func auditReleaseRequest(gdb *db.DB, log *slog.Logger, request *db.ReleaseRequest, action, actor, note string) {
	now := time.Now()
	if err := gdb.AppendAudit(&db.AuditLog{
		OrganizationID: request.OrganizationID,
		ScanID:         request.ScanID,
		Action:         action,
		Actor:          actor,
		Note:           note,
		CreatedAt:      now,
	}); err != nil {
		log.Error("release request audit failed", "release_request_id", request.ID, "action", action, "err", err)
	}
	if err := gdb.AuditEnterprise(&db.EnterpriseAuditLog{
		OrganizationID: request.OrganizationID,
		Actor:          actor,
		Action:         action,
		ResourceType:   "release_request",
		ResourceID:     strconv.FormatUint(uint64(request.ID), 10),
		Details: db.AuditDetails(map[string]any{
			"release_request_id": request.ID,
			"scan_id":            request.ScanID,
		}),
		CreatedAt: now,
	}); err != nil {
		log.Error("release request enterprise audit failed", "release_request_id", request.ID, "action", action, "err", err)
	}
}

// autoApproveRelease applies the optional auto-approval policy to a freshly
// submitted request. It deliberately only covers low-risk verdicts: a
// PHISH/MALWARE quarantine is never released without an analyst, even when the
// sender is allowlisted. Returns true when the message was released.
func autoApproveRelease(ctx context.Context, gdb *db.DB, actions *ActionsHandler, cfg *config.Config, log *slog.Logger, request *db.ReleaseRequest, scan *db.Scan) bool {
	if gdb == nil || actions == nil || cfg == nil || request == nil || scan == nil || !cfg.SelfServiceAutoApprove {
		return false
	}
	switch scan.Verdict {
	case db.VerdictSpam, db.VerdictSuspicious:
	default:
		return false
	}
	if !senderAllowlisted(gdb, scan.OrganizationID, scan.From) {
		return false
	}
	limit := cfg.SelfServiceAutoApproveDailyCap
	if limit <= 0 {
		return false
	}
	count, err := gdb.CountApprovedReleaseRequests(scan.OrganizationID, request.RequestedBy, startOfDay(time.Now()))
	if err != nil {
		log.Warn("auto-approve daily count failed", "scan_id", scan.ID, "err", err)
		return false
	}
	if count >= int64(limit) {
		return false
	}
	now := time.Now()
	claimed, err := gdb.DecideReleaseRequest(scan.OrganizationID, request.ID, db.ReleaseRequestPending,
		db.ReleaseRequestApproved, "system:auto-approve", "auto-approved", now)
	if err != nil || !claimed {
		if err != nil {
			log.Warn("auto-approve claim failed", "release_request_id", request.ID, "err", err)
		}
		return false
	}
	if err := actions.releaseScan(ctx, scan, "system:auto-approve"); err != nil {
		if !errors.Is(err, errReleasePersist) {
			if revertErr := gdb.RevertReleaseRequest(request.ID, now); revertErr != nil {
				log.Error("auto-approve revert failed", "release_request_id", request.ID, "err", revertErr)
			}
		}
		log.Error("auto-approve release failed", "release_request_id", request.ID, "scan_id", scan.ID, "err", err)
		auditReleaseRequest(gdb, log, request, db.ActionReleaseRequestFail, "system:auto-approve",
			"auto-approve release failed: "+releaseFailureReason(err))
		return false
	}
	auditReleaseRequest(gdb, log, request, db.ActionReleaseAutoApproved, "system:auto-approve",
		"release auto-approved for allowlisted sender")
	return true
}

// senderAllowlisted reports whether the message sender (address or its
// domain) has an entry in the organization's allowlist.
func senderAllowlisted(gdb *db.DB, orgID uint, from string) bool {
	address := strings.ToLower(strings.TrimSpace(from))
	if parsed, err := mail.ParseAddress(from); err == nil {
		address = strings.ToLower(parsed.Address)
	}
	if address == "" {
		return false
	}
	entries := []string{address}
	if at := strings.LastIndex(address, "@"); at >= 0 {
		entries = append(entries, address[at:])
	}
	var count int64
	if err := gdb.Model(&db.Whitelist{}).
		Where("organization_id = ? AND entry IN ?", orgID, entries).
		Count(&count).Error; err != nil {
		return false
	}
	return count > 0
}

// startOfDay returns local midnight for the daily auto-approve cap.
func startOfDay(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
}

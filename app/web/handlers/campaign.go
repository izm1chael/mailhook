package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
	"gorm.io/gorm"
)

const (
	// campaignPurgeBatch bounds how many provider actions one purge request
	// may perform. The rest stay INBOX and are reported as remaining.
	campaignPurgeBatch = 200

	// campaignPurgeActionTimeout bounds one provider call so a hung connector
	// cannot stall the whole purge forever.
	campaignPurgeActionTimeout = 30 * time.Second
)

// CampaignHandler serves the campaign incident views and the campaign-level
// purge action.
type CampaignHandler struct {
	gdb      *db.DB
	registry *AccountRegistry
	actions  *ActionsHandler
	log      *slog.Logger
}

// NewCampaignHandler creates a CampaignHandler. The embedded ActionsHandler
// reuses the scan action helpers (provider ref resolution, status+audit writes)
// so campaign purges obey the same lifecycle rules as single-message actions.
func NewCampaignHandler(gdb *db.DB, registry *AccountRegistry, log *slog.Logger) *CampaignHandler {
	return &CampaignHandler{
		gdb:      gdb,
		registry: registry,
		actions:  NewActionsHandler(gdb, nil, registry, nil, log),
		log:      log,
	}
}

// applyCampaignFilters applies the shared campaign list filters. Organization
// scoping is not a filter the caller can clear.
func applyCampaignFilters(r *http.Request, q *gorm.DB) (*gorm.DB, map[string]string) {
	applied := map[string]string{}
	query := r.URL.Query()
	q = q.Where("organization_id = ?", requestOrgID(r))

	if v := query.Get("status"); v != "" {
		q = q.Where("status = ?", strings.ToLower(v))
		applied["status"] = strings.ToLower(v)
	}
	if v := query.Get("verdict"); v != "" {
		q = q.Where("verdict = ?", strings.ToUpper(v))
		applied["verdict"] = strings.ToUpper(v)
	}
	if v := query.Get("kind"); v != "" {
		q = q.Where("kind = ?", strings.ToLower(v))
		applied["kind"] = strings.ToLower(v)
	}
	if v := query.Get("q"); v != "" {
		q = q.Where(db.LikeClause(q, "key"), "%"+escapeLike(v)+"%")
		applied["q"] = v
	}
	if v := query.Get("from_date"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("last_seen >= ?", t)
			applied["from_date"] = v
		}
	}
	if v := query.Get("to_date"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("last_seen <= ?", t.Add(24*time.Hour-time.Second))
			applied["to_date"] = v
		}
	}
	return q, applied
}

// campaignIDFromPath extracts the campaign id from a path such as
// /campaigns/12 or /api/campaigns/12/purge.
func campaignIDFromPath(r *http.Request) (uint, bool) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if n, err := strconv.ParseUint(parts[i], 10, 64); err == nil && n > 0 {
			return uint(n), true
		}
	}
	return 0, false
}

// GetCampaigns handles GET /campaigns: the server-rendered campaign list.
func (h *CampaignHandler) GetCampaigns(w http.ResponseWriter, r *http.Request) {
	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit

	baseQ, applied := applyCampaignFilters(r, h.gdb.Model(&db.Campaign{}))
	var total int64
	baseQ.Count(&total)

	var campaigns []db.Campaign
	baseQ.Order("last_seen desc").Limit(limit).Offset(offset).Find(&campaigns)

	pages := totalPages(total, limit)
	data := map[string]interface{}{
		"CSRFToken": csrfNonceFromCookie(r),
		"Campaigns": campaigns,
		"Total":     total,
		"Page":      page,
		"Limit":     limit,
		"Pages":     pages,
		"PrevURL":   campaignPageURL(r, page-1, limit),
		"NextURL":   campaignPageURL(r, page+1, limit),
		"Nav":       "campaigns",
		"Filters":   applied,
		"VerdictOptions": []string{
			db.VerdictPhish, db.VerdictMalware, db.VerdictSpam, db.VerdictSuspicious,
		},
		"StatusOptions": []string{db.CampaignStatusOpen, db.CampaignStatusPurged},
		"KindOptions": []string{
			db.CampaignKindAttachment, db.CampaignKindURL, db.CampaignKindSenderSubject,
			db.CampaignKindURLHost, db.CampaignKindSender,
		},
	}
	if page >= pages {
		data["NextURL"] = ""
	}
	web.Render(w, r, "campaign.html", data)
}

// campaignPageURL keeps every active filter in a pagination link.
func campaignPageURL(r *http.Request, page, limit int) string {
	if page < 1 {
		return ""
	}
	v := r.URL.Query()
	v.Set("page", strconv.Itoa(page))
	v.Del("limit")
	v.Set("page_size", strconv.Itoa(limit))
	return r.URL.Path + "?" + v.Encode()
}

// campaignMemberRow is a membership joined with the scan fields the detail
// view links to.
type campaignMemberRow struct {
	db.CampaignMember
	Subject     string
	From        string
	ScanStatus  string
	ScanVerdict string
	ScanCreated time.Time
	MessageID   string
}

// campaignMembers loads the scans belonging to a campaign, oldest first.
func (h *CampaignHandler) campaignMembers(campaignID uint) ([]campaignMemberRow, error) {
	var rows []campaignMemberRow
	err := h.gdb.Table("campaign_members").
		Select("campaign_members.*, scans.subject AS subject, scans.\"from\" AS \"from\", "+
			"scans.status AS scan_status, scans.verdict AS scan_verdict, "+
			"scans.created_at AS scan_created, scans.message_id AS message_id").
		Joins("JOIN scans ON scans.id = campaign_members.scan_id").
		Where("campaign_members.campaign_id = ?", campaignID).
		Order("campaign_members.added_at ASC, campaign_members.id ASC").
		Scan(&rows).Error
	return rows, err
}

// GetCampaign handles GET /campaigns/{id}: the campaign detail view.
func (h *CampaignHandler) GetCampaign(w http.ResponseWriter, r *http.Request) {
	id, ok := campaignIDFromPath(r)
	if !ok {
		http.Error(w, "invalid campaign id", http.StatusBadRequest)
		return
	}
	campaign, err := db.FindCampaign(h.gdb.DB, requestOrgID(r), id)
	if err != nil {
		http.Error(w, "campaign lookup failed", http.StatusInternalServerError)
		return
	}
	if campaign == nil {
		http.NotFound(w, r)
		return
	}
	members, err := h.campaignMembers(campaign.ID)
	if err != nil {
		http.Error(w, "campaign members lookup failed", http.StatusInternalServerError)
		return
	}
	inbox := 0
	statusCounts := map[string]int{}
	for _, member := range members {
		statusCounts[member.ScanStatus]++
		if member.ScanStatus == db.StatusInbox {
			inbox++
		}
	}
	caseID := uint(0)
	if linked, err := db.FindCaseForLink(h.gdb.DB, requestOrgID(r), db.CaseLinkCampaign, campaign.ID); err != nil {
		h.log.Warn("campaign case lookup failed", "campaign_id", campaign.ID, "err", err)
	} else if linked != nil {
		caseID = linked.ID
	}
	web.Render(w, r, "campaign_detail.html", map[string]interface{}{
		"CSRFToken":    csrfNonceFromCookie(r),
		"Campaign":     campaign,
		"Members":      members,
		"InboxMembers": inbox,
		"StatusCounts": statusCounts,
		"CaseID":       caseID,
		"Nav":          "campaigns",
	})
}

// ListCampaigns handles GET /api/campaigns.
func (h *CampaignHandler) ListCampaigns(w http.ResponseWriter, r *http.Request) {
	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit

	q, _ := applyCampaignFilters(r, h.gdb.Model(&db.Campaign{}))
	var total int64
	q.Count(&total)

	var campaigns []db.Campaign
	q.Order("last_seen desc").Limit(limit).Offset(offset).Find(&campaigns)

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"total":     total,
		"page":      page,
		"pages":     totalPages(total, limit),
		"limit":     limit,
		"campaigns": campaigns,
	})
}

// GetCampaignAPI handles GET /api/campaigns/{id}.
func (h *CampaignHandler) GetCampaignAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := campaignIDFromPath(r)
	if !ok {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid campaign id"})
		return
	}
	campaign, err := db.FindCampaign(h.gdb.DB, requestOrgID(r), id)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "campaign lookup failed"})
		return
	}
	if campaign == nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "campaign not found"})
		return
	}
	members, err := h.campaignMembers(campaign.ID)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "campaign members lookup failed"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"campaign": campaign,
		"members":  members,
	})
}

// campaignPurgeResult is the per-message outcome returned to the caller.
type campaignPurgeResult struct {
	ScanID uint   `json:"scan_id"`
	Action string `json:"action"`
	Status string `json:"status"` // quarantined | deleted | skipped | failed
	Error  string `json:"error,omitempty"`
}

// campaignPurgeSummary is the aggregate response of one purge request.
type campaignPurgeSummary struct {
	Attempted   int                   `json:"attempted"`
	Quarantined int                   `json:"quarantined"`
	Deleted     int                   `json:"deleted"`
	Skipped     int                   `json:"skipped"`
	Failed      int                   `json:"failed"`
	Remaining   int                   `json:"remaining"`
	Errors      []string              `json:"errors,omitempty"`
	Results     []campaignPurgeResult `json:"results"`
}

// Purge handles POST /api/campaigns/{id}/purge. It applies quarantine or
// delete to every still-INBOX member of the campaign (bounded per request).
// Each message is claimed with a compare-and-set status update before any
// provider call, so two concurrent purges can never act on it twice.
func (h *CampaignHandler) Purge(w http.ResponseWriter, r *http.Request) {
	id, ok := campaignIDFromPath(r)
	if !ok {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid campaign id"})
		return
	}
	action := "quarantine"
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if v := strings.ToLower(strings.TrimSpace(req.Action)); v != "" {
		action = v
	}
	if action != "quarantine" && action != "delete" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be quarantine or delete"})
		return
	}

	orgID := requestOrgID(r)
	campaign, err := db.FindCampaign(h.gdb.DB, orgID, id)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "campaign lookup failed"})
		return
	}
	if campaign == nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "campaign not found"})
		return
	}

	var memberTotal, inboxTotal int64
	if err := h.gdb.Model(&db.CampaignMember{}).Where("campaign_id = ?", campaign.ID).
		Count(&memberTotal).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "campaign members lookup failed"})
		return
	}
	inboxQ := h.gdb.Table("campaign_members").
		Joins("JOIN scans ON scans.id = campaign_members.scan_id").
		Where("campaign_members.campaign_id = ? AND scans.organization_id = ? AND scans.status = ?",
			campaign.ID, orgID, db.StatusInbox)
	if err := inboxQ.Count(&inboxTotal).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "campaign members lookup failed"})
		return
	}

	var scans []db.Scan
	if err := h.gdb.Joins("JOIN campaign_members ON campaign_members.scan_id = scans.id").
		Where("campaign_members.campaign_id = ? AND scans.organization_id = ? AND scans.status = ?",
			campaign.ID, orgID, db.StatusInbox).
		Order("scans.id ASC").Limit(campaignPurgeBatch).Find(&scans).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "campaign scans lookup failed"})
		return
	}

	summary := campaignPurgeSummary{
		Skipped: int(memberTotal - inboxTotal),
		Results: []campaignPurgeResult{},
	}
	if inboxTotal > int64(len(scans)) {
		summary.Remaining = int(inboxTotal) - len(scans)
	}
	actor := actorFromRequest(r)
	for i := range scans {
		summary.Attempted++
		result := h.purgeOne(r.Context(), &scans[i], action, actor)
		switch result.Status {
		case "quarantined":
			summary.Quarantined++
		case "deleted":
			summary.Deleted++
		case "skipped":
			summary.Skipped++
		case "failed":
			summary.Failed++
		}
		if result.Error != "" {
			summary.Errors = append(summary.Errors, fmt.Sprintf("scan %d: %s", result.ScanID, result.Error))
		}
		summary.Results = append(summary.Results, result)
	}

	if summary.Attempted > 0 {
		if err := h.gdb.Write(func(tx *gorm.DB) error {
			return tx.Model(&db.Campaign{}).Where("id = ? AND organization_id = ?", campaign.ID, orgID).
				Update("status", db.CampaignStatusPurged).Error
		}); err != nil {
			h.log.Warn("campaign status update failed", "campaign_id", campaign.ID, "err", err)
		}
	}
	if err := h.gdb.AuditEnterprise(&db.EnterpriseAuditLog{
		OrganizationID: orgID,
		Actor:          actor,
		Action:         "CAMPAIGN_PURGE",
		ResourceType:   "campaign",
		ResourceID:     strconv.FormatUint(uint64(campaign.ID), 10),
		Details:        db.AuditDetails(summary),
	}); err != nil {
		h.log.Warn("campaign purge enterprise audit failed", "campaign_id", campaign.ID, "err", err)
	}
	respondJSON(w, http.StatusOK, summary)
}

// purgeOne claims, actions and finalizes one campaign member. The claim is a
// CAS update (status must still be INBOX), so a member already released,
// deleted or quarantined elsewhere is skipped instead of acted on twice.
func (h *CampaignHandler) purgeOne(ctx context.Context, scan *db.Scan, action, actor string) campaignPurgeResult {
	result := campaignPurgeResult{ScanID: scan.ID, Action: action}
	claimStatus := db.StatusQuarantined
	if action == "delete" {
		claimStatus = db.StatusDeleted
	}
	var claimed bool
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		now := time.Now()
		out := tx.Model(&db.Scan{}).Where("id = ? AND status = ?", scan.ID, db.StatusInbox).
			Updates(map[string]any{"status": claimStatus, "actioned_by": actor, "actioned_at": now})
		claimed = out.RowsAffected == 1
		return out.Error
	}); err != nil {
		result.Status = "failed"
		result.Error = err.Error()
		return result
	}
	if !claimed {
		result.Status = "skipped"
		return result
	}

	var current db.Scan
	if err := h.gdb.First(&current, scan.ID).Error; err != nil {
		h.revertPurgeClaim(scan.ID, claimStatus)
		result.Status = "failed"
		result.Error = err.Error()
		return result
	}
	ref, err := h.actions.refForScan(&current)
	if err != nil {
		h.revertPurgeClaim(scan.ID, claimStatus)
		result.Status = "failed"
		result.Error = err.Error()
		return result
	}
	act, ok := h.registry.GetActions(ref.RegistryKey())
	if !ok {
		h.revertPurgeClaim(scan.ID, claimStatus)
		result.Status = "failed"
		result.Error = "unknown connector"
		return result
	}

	actCtx, cancel := context.WithTimeout(ctx, campaignPurgeActionTimeout)
	defer cancel()
	var updated connectors.MessageRef
	if action == "delete" {
		err = act.DeleteMessage(actCtx, ref)
	} else {
		updated, err = act.MoveToQuarantine(actCtx, ref)
	}
	if err != nil {
		h.revertPurgeClaim(scan.ID, claimStatus)
		h.appendCampaignAudit(&current, AuditActionProviderFail, actor,
			fmt.Sprintf("campaign %s failed: %v", action, err))
		result.Status = "failed"
		result.Error = err.Error()
		return result
	}

	if action == "delete" {
		result.Status = "deleted"
		if err := h.actions.updateStatusWithRef(&current, db.StatusDeleted, actor, nil); err != nil {
			result.Error = "provider action succeeded but status persist failed: " + err.Error()
			h.appendCampaignAudit(&current, AuditActionQuarantineDesync, actor, result.Error)
		}
	} else {
		result.Status = "quarantined"
		if err := h.actions.updateStatusWithRef(&current, db.StatusQuarantined, actor, &updated); err != nil {
			result.Error = "provider action succeeded but status persist failed: " + err.Error()
			h.appendCampaignAudit(&current, AuditActionQuarantineDesync, actor, result.Error)
		}
	}
	return result
}

// revertPurgeClaim returns a failed claim to INBOX. The CAS on the claim
// status ensures a concurrent action's state is never clobbered.
func (h *CampaignHandler) revertPurgeClaim(scanID uint, claimStatus string) {
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&db.Scan{}).Where("id = ? AND status = ?", scanID, claimStatus).
			Updates(map[string]any{"status": db.StatusInbox, "actioned_by": "", "actioned_at": nil}).Error
	}); err != nil {
		h.log.Error("campaign purge claim revert failed", "scan_id", scanID, "err", err)
	}
}

// appendCampaignAudit records a campaign action outcome for one scan.
func (h *CampaignHandler) appendCampaignAudit(scan *db.Scan, action, actor, note string) {
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		return db.AppendAuditTx(tx, &db.AuditLog{
			OrganizationID: scan.OrganizationID,
			ScanID:         scan.ID,
			Action:         action,
			Actor:          actor,
			Note:           note,
			CreatedAt:      time.Now(),
		})
	}); err != nil {
		h.log.Error("campaign audit write failed", "scan_id", scan.ID, "err", err)
	}
}

package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/util"
	"github.com/izm1chael/mailhook/web"
)

// DashboardHandler serves the main overview page.
type DashboardHandler struct {
	gdb         *db.DB
	middleware  *auth.Middleware
	dataDir     string
	log         *slog.Logger
	bodyIndexer *pipeline.BodyIndexer
}

// NewDashboardHandler creates a DashboardHandler. dataDir locates the external
// audit-chain anchors written by daily maintenance.
func NewDashboardHandler(gdb *db.DB, middleware *auth.Middleware, dataDir string, log *slog.Logger) *DashboardHandler {
	return &DashboardHandler{gdb: gdb, middleware: middleware, dataDir: dataDir, log: log}
}

// SetBodyIndexer wires the body-index backfill worker used by the admin
// backfill/status endpoints. A nil worker disables them.
func (h *DashboardHandler) SetBodyIndexer(indexer *pipeline.BodyIndexer) { h.bodyIndexer = indexer }

// scanSearch describes how the free-text q filter ran: which index scope was
// searched and whether the ranked index path (rather than LIKE) was used.
type scanSearch struct {
	Scope   string
	Indexed bool
}

// bodySearchRequested reports whether the body checkbox is set. Body search is
// only meaningful together with q; applyScanFilters ignores it otherwise.
func bodySearchRequested(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true":
		return true
	}
	return false
}

// applyScanFilters applies the scan search filters shared by the JSON API, the
// CSV export and the server-rendered lists. All values are bound as query
// parameters; LIKE patterns are escaped so user input cannot inject wildcards.
// The free-text q filter searches message metadata by default and the extracted
// body text when body=1; scanSearch reports which scope ran and whether it used
// the ranked index (the query is then already ordered by rank).
func applyScanFilters(r *http.Request, q *gorm.DB) (*gorm.DB, map[string]string, scanSearch) {
	applied := map[string]string{}
	query := r.URL.Query()
	search := scanSearch{Scope: db.SearchScopeMetadata}

	// Tenant isolation is not a filter the caller can clear: every scan list,
	// export and dashboard query is scoped to the session's organization.
	// Columns are qualified because an FTS search joins scans_fts, which
	// indexes the same message-metadata column names.
	q = q.Where("scans.organization_id = ?", requestOrgID(r))

	if v := query.Get("status"); v != "" {
		q = q.Where("scans.status = ?", strings.ToUpper(v))
		applied["status"] = v
	}
	if v := query.Get("verdict"); v != "" {
		q = q.Where("scans.verdict = ?", strings.ToUpper(v))
		applied["verdict"] = v
	}
	if v := query.Get("source"); v != "" {
		q = q.Where("scans.source = ?", v)
		applied["source"] = v
	}
	for _, f := range []struct{ param, column string }{
		{"account", "scans.account_name"},
		{"from", `scans."from"`},
		{"to", `scans."to"`},
		{"subject", "scans.subject"},
		{"message_id", "scans.message_id"},
	} {
		if v := query.Get(f.param); v != "" {
			q = q.Where(db.LikeClause(q, f.column), "%"+escapeLike(v)+"%")
			applied[f.param] = v
		}
	}
	if v := query.Get("q"); v != "" {
		if bodySearchRequested(query.Get("body")) {
			search.Scope = db.SearchScopeBody
			q, search.Indexed = db.ApplyScanBodySearch(q, v)
			applied["body"] = "1"
		} else {
			q, search.Indexed = db.ApplyScanSearch(q, v)
		}
		applied["q"] = v
	}
	if v := query.Get("from_date"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("scans.created_at >= ?", t)
			applied["from_date"] = v
		}
	}
	if v := query.Get("to_date"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("scans.created_at <= ?", t.Add(24*time.Hour-time.Second))
			applied["to_date"] = v
		}
	}
	return q, applied, search
}

// buildScanFilters applies common query params to a GORM query and returns active filter values.
func buildScanFilters(r *http.Request, q *gorm.DB) (*gorm.DB, map[string]string, scanSearch) {
	return applyScanFilters(r, q)
}

// auditBodySearch records a body-content search. Only a digest of the terms is
// stored (never the raw query, which may contain PII), plus the term count, the
// match count, the non-q filters and whether the returned page was truncated.
// An audit failure never fails the read.
func auditBodySearch(r *http.Request, gdb *db.DB, applied map[string]string, search scanSearch, resultCount int64, returned int) {
	if gdb == nil || search.Scope != db.SearchScopeBody {
		return
	}
	terms := strings.TrimSpace(r.URL.Query().Get("q"))
	if terms == "" {
		return
	}
	sum := sha256.Sum256([]byte(terms))
	filters := make(map[string]string, len(applied))
	for key, value := range applied {
		if key != "q" {
			filters[key] = value
		}
	}
	entry := &db.EnterpriseAuditLog{
		OrganizationID: requestOrgID(r),
		Actor:          actorFromRequest(r),
		Action:         db.ActionEMLBodySearch,
		ResourceType:   "scan_search",
		Details: db.AuditDetails(map[string]any{
			"terms_sha256": hex.EncodeToString(sum[:]),
			"term_count":   len(strings.Fields(terms)),
			"result_count": resultCount,
			"filters":      filters,
			"truncated":    resultCount > int64(returned),
		}),
	}
	if sess := auth.SessionFromContext(r); sess != nil {
		entry.UserID = sess.UserID
		entry.IPAddress = sess.IPAddr
	}
	_ = gdb.AuditEnterprise(entry) //nolint:errcheck // audit is best-effort on reads
}

// savedSearchPageState loads the saved-search picker state shared by the
// dashboard, quarantine and All mail pages. Ownership is the session user;
// admins may also delete other users' searches from the picker.
func (h *DashboardHandler) savedSearchPageState(r *http.Request) (searches []db.SavedSearch, userID uint, isAdmin bool) {
	if sess := auth.SessionFromContext(r); sess != nil {
		userID = sess.UserID
		isAdmin = sess.Role == db.RoleAdmin
	}
	var err error
	searches, err = h.gdb.ListSavedSearchesForUser(requestOrgID(r), userID)
	if err != nil && h.log != nil {
		h.log.Warn("saved searches load failed", "err", err)
	}
	return
}

// GetDashboard renders the dashboard with recent scans and summary stats.
func (h *DashboardHandler) GetDashboard(w http.ResponseWriter, r *http.Request) {
	csrfToken := csrfFromRequest(h.middleware, w, r)
	savedSearches, currentUserID, isAdmin := h.savedSearchPageState(r)

	orgID := requestOrgID(r)
	baseQ, applied, search := buildScanFilters(r, h.gdb.Model(&db.Scan{}))
	var matched int64
	if search.Scope == db.SearchScopeBody && applied["q"] != "" {
		baseQ.Count(&matched)
	}
	var recentScans []db.ScanSearchHit
	listQ := baseQ.Order("created_at desc").Limit(100)
	if search.Indexed {
		listQ = db.WithSearchSnippetForScope(listQ, search.Scope)
	}
	listQ.Scan(&recentScans)
	auditBodySearch(r, h.gdb, applied, search, matched, 100)

	var total, quarantined, deleted int64
	h.gdb.Model(&db.Scan{}).Where("organization_id = ?", orgID).Count(&total)
	h.gdb.Model(&db.Scan{}).Where("organization_id = ? AND status = ?", orgID, db.StatusQuarantined).Count(&quarantined)
	h.gdb.Model(&db.Scan{}).Where("organization_id = ? AND status = ?", orgID, db.StatusDeleted).Count(&deleted)

	since24h := time.Now().Add(-24 * time.Hour)
	var last24h int64
	h.gdb.Model(&db.Scan{}).Where("organization_id = ? AND created_at > ?", orgID, since24h).Count(&last24h)

	web.Render(w, r, "dashboard.html", map[string]interface{}{
		"CSRFToken":      csrfToken,
		"Scans":          recentScans,
		"Total":          total,
		"Quarantined":    quarantined,
		"Deleted":        deleted,
		"Last24h":        last24h,
		"Page":           "dashboard",
		"Nav":            "dashboard",
		"Filters":        applied,
		"SearchScope":    search.Scope,
		"Highlight":      util.SafeHighlight,
		"VerdictOptions": []string{"CLEAN", "SPAM", "PHISH", "MALWARE", "SUSPICIOUS"},
		"SavedSearches":  savedSearches,
		"CurrentUserID":  currentUserID,
		"IsAdmin":        isAdmin,
	})
}

// GetQuarantine renders the quarantine view.
func (h *DashboardHandler) GetQuarantine(w http.ResponseWriter, r *http.Request) {
	csrfToken := csrfFromRequest(h.middleware, w, r)
	savedSearches, currentUserID, isAdmin := h.savedSearchPageState(r)

	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit

	baseQ := h.gdb.Model(&db.Scan{}).Where("status = ?", db.StatusQuarantined)
	baseQ, applied, search := buildScanFilters(r, baseQ)

	var total int64
	baseQ.Count(&total)

	var scans []db.ScanSearchHit
	listQ := baseQ.Order("created_at desc").Limit(limit).Offset(offset)
	if search.Indexed {
		listQ = db.WithSearchSnippetForScope(listQ, search.Scope)
	}
	listQ.Scan(&scans)
	auditBodySearch(r, h.gdb, applied, search, total, limit)

	web.Render(w, r, "quarantine.html", map[string]interface{}{
		"CSRFToken":      csrfToken,
		"Scans":          scans,
		"Total":          total,
		"Page":           page,
		"Limit":          limit,
		"Pages":          totalPages(total, limit),
		"Nav":            "quarantine",
		"Filters":        applied,
		"SearchScope":    search.Scope,
		"Highlight":      util.SafeHighlight,
		"VerdictOptions": []string{"CLEAN", "SPAM", "PHISH", "MALWARE", "SUSPICIOUS"},
		"SavedSearches":  savedSearches,
		"CurrentUserID":  currentUserID,
		"IsAdmin":        isAdmin,
	})
}

// GetBackfill renders the historical scan results view.
func (h *DashboardHandler) GetBackfill(w http.ResponseWriter, r *http.Request) {
	csrfToken := csrfFromRequest(h.middleware, w, r)

	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit

	baseQ := h.gdb.Model(&db.Scan{}).Where("source = ?", db.SourceBackfill)
	baseQ, applied, search := buildScanFilters(r, baseQ)
	var total int64
	baseQ.Count(&total)
	auditBodySearch(r, h.gdb, applied, search, total, limit)

	var scans []db.Scan
	baseQ.Order("created_at desc").Limit(limit).Offset(offset).Find(&scans)

	web.Render(w, r, "backfill.html", map[string]interface{}{
		"CSRFToken":      csrfToken,
		"Scans":          scans,
		"Total":          total,
		"Page":           page,
		"Limit":          limit,
		"Pages":          totalPages(total, limit),
		"Nav":            "backfill",
		"Filters":        applied,
		"VerdictOptions": []string{"CLEAN", "SPAM", "PHISH", "MALWARE", "SUSPICIOUS"},
	})
}

// GetMail renders the All mail view: every scan in the caller's organization,
// including released and deleted messages, with the shared filters and real
// pagination over the whole table (the dashboard only shows the latest 100).
func (h *DashboardHandler) GetMail(w http.ResponseWriter, r *http.Request) {
	csrfToken := csrfFromRequest(h.middleware, w, r)
	savedSearches, currentUserID, isAdmin := h.savedSearchPageState(r)

	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit

	baseQ, applied, search := buildScanFilters(r, h.gdb.Model(&db.Scan{}))
	var total int64
	baseQ.Count(&total)

	var scans []db.ScanSearchHit
	listQ := baseQ.Order("created_at desc").Limit(limit).Offset(offset)
	if search.Indexed {
		listQ = db.WithSearchSnippetForScope(listQ, search.Scope)
	}
	listQ.Scan(&scans)
	auditBodySearch(r, h.gdb, applied, search, total, limit)

	pages := totalPages(total, limit)
	data := map[string]interface{}{
		"CSRFToken":       csrfToken,
		"Scans":           scans,
		"Total":           total,
		"Page":            page,
		"Limit":           limit,
		"Pages":           pages,
		"PageSizeOptions": []int{25, 50, 100, maxPageSize},
		"PrevURL":         scanPageURL(r, page-1, limit),
		"NextURL":         scanPageURL(r, page+1, limit),
		"Nav":             "mail",
		"Filters":         applied,
		"SearchScope":     search.Scope,
		"Highlight":       util.SafeHighlight,
		"VerdictOptions":  []string{"CLEAN", "SPAM", "PHISH", "MALWARE", "SUSPICIOUS"},
		"StatusOptions":   []string{db.StatusInbox, db.StatusQuarantined, db.StatusReleased, db.StatusDeleted, db.StatusLearnedHam, db.StatusLearnedSpam},
		"SourceOptions":   []string{db.SourceBackfill},
		"SavedSearches":   savedSearches,
		"CurrentUserID":   currentUserID,
		"IsAdmin":         isAdmin,
	}
	if page >= pages {
		data["NextURL"] = ""
	}
	web.Render(w, r, "mail.html", data)
}

// GetAuditLog renders the audit log viewer.
func (h *DashboardHandler) GetAuditLog(w http.ResponseWriter, r *http.Request) {
	csrfToken := csrfFromRequest(h.middleware, w, r)
	page, limit := paginationParams(r, 100)
	offset := (page - 1) * limit

	type auditRow struct {
		db.AuditLog
		Subject   string
		From      string
		MessageID string
	}
	var rows []auditRow
	q := h.gdb.Table("audit_logs").
		Select("audit_logs.*, scans.subject, scans.\"from\", scans.message_id").
		Joins("LEFT JOIN scans ON scans.id = audit_logs.scan_id").
		Where("audit_logs.organization_id = ?", requestOrgID(r)).
		Order("audit_logs.created_at desc")

	if v := r.URL.Query().Get("action"); v != "" {
		q = q.Where("audit_logs.action = ?", strings.ToUpper(v))
	}
	if v := r.URL.Query().Get("actor"); v != "" {
		q = q.Where(db.LikeClause(q, "audit_logs.actor"), "%"+escapeLike(v)+"%")
	}
	if v := r.URL.Query().Get("from_date"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("audit_logs.created_at >= ?", t)
		}
	}
	if v := r.URL.Query().Get("to_date"); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("audit_logs.created_at <= ?", t.Add(24*time.Hour-time.Second))
		}
	}

	var total int64
	q.Count(&total)
	q.Limit(limit).Offset(offset).Scan(&rows)

	web.Render(w, r, "audit.html", map[string]interface{}{
		"CSRFToken":     csrfToken,
		"Rows":          rows,
		"Total":         total,
		"Page":          page,
		"Pages":         totalPages(total, limit),
		"ActionOptions": auditActionOptions(),
		"ActionBadges":  auditActionBadges,
		"Filters": map[string]string{
			"action":    r.URL.Query().Get("action"),
			"actor":     r.URL.Query().Get("actor"),
			"from_date": r.URL.Query().Get("from_date"),
			"to_date":   r.URL.Query().Get("to_date"),
		},
		"Nav": "audit",
	})
}

// GetAuditVerification handles GET /api/audit/verify. It recomputes both of the
// caller's audit hash chains (scan actions and enterprise/admin actions) and
// compares each live head with its last external anchor, so both in-place edits
// and truncation of the newest rows are visible. The top-level ok/entries/...
// fields describe the scan-action chain for backward compatibility; the nested
// audit and enterprise objects carry the full per-chain status.
func (h *DashboardHandler) GetAuditVerification(w http.ResponseWriter, r *http.Request) {
	orgID := requestOrgID(r)
	verification, err := h.gdb.VerifyAuditChains(orgID)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var sources []db.AnchorSource
	if strings.TrimSpace(h.dataDir) != "" {
		sources = append(sources, db.FileAnchorSink{DataDir: h.dataDir})
	}
	anchor, err := h.gdb.CompareAnchor(r.Context(), orgID, db.AuditChainActions, sources...)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	enterpriseAnchor, err := h.gdb.CompareAnchor(r.Context(), orgID, db.AuditChainEnterprise, sources...)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"organization_id":          orgID,
		"ok":                       verification.OK,
		"entries":                  verification.Audit.Entries,
		"head_hash":                verification.Audit.HeadHash,
		"broken_at":                verification.Audit.BrokenAt,
		"reason":                   verification.Audit.Reason,
		"anchor_status":            anchor.Status,
		"anchor":                   anchor.Anchor,
		"anchor_reason":            anchor.Reason,
		"audit":                    verification.Audit,
		"enterprise":               verification.Enterprise,
		"enterprise_anchor_status": enterpriseAnchor.Status,
		"enterprise_anchor":        enterpriseAnchor.Anchor,
		"enterprise_anchor_reason": enterpriseAnchor.Reason,
	})
}

// auditActionBadges maps the shared audit action vocabulary to the Tailwind
// classes used for the action pill in audit.html.
var auditActionBadges = map[string]string{
	AuditActionQuarantine:    "bg-orange-100 text-orange-800",
	AuditActionRelease:       "bg-blue-100 text-blue-800",
	AuditActionDelete:        "bg-red-100 text-red-800",
	AuditActionLearnHam:      "bg-teal-100 text-teal-800",
	AuditActionLearnSpam:     "bg-amber-100 text-amber-800",
	AuditActionRescan:        "bg-gray-100 text-gray-700",
	AuditActionEMLDownload:   "bg-gray-100 text-gray-700",
	AuditActionEMLPreview:    "bg-gray-100 text-gray-700",
	AuditActionSandboxReplay: "bg-gray-100 text-gray-700",
}

// GetStats renders the statistics page.
func (h *DashboardHandler) GetStats(w http.ResponseWriter, r *http.Request) {
	csrfToken := csrfFromRequest(h.middleware, w, r)

	since30d := time.Now().AddDate(0, 0, -30)
	orgID := requestOrgID(r)

	type verdictCount struct {
		Verdict string
		Count   int
	}
	var verdictCounts []verdictCount
	h.gdb.Model(&db.Scan{}).
		Select("verdict, count(*) as count").
		Where("organization_id = ? AND created_at > ?", orgID, since30d).
		Group("verdict").
		Scan(&verdictCounts)

	type senderCount struct {
		From  string
		Count int
	}
	var topSenders []senderCount
	h.gdb.Model(&db.Scan{}).
		Select(`"from", count(*) as count`).
		Where("organization_id = ? AND created_at > ?", orgID, since30d).
		Group(`"from"`).Order("count desc").Limit(10).
		Scan(&topSenders)

	var dailyStats []db.DailyStat
	h.gdb.Where("organization_id = ? AND date >= ?", orgID, since30d.Format("2006-01-02")).
		Order("date asc").
		Find(&dailyStats)

	// Flow data: per-verdict × per-status counts for the Sankey diagram.
	type flowStat struct {
		Verdict string
		Status  string
		Count   int
	}
	var flowData []flowStat
	h.gdb.Model(&db.Scan{}).
		Select("verdict, status, count(*) as count").
		Where("organization_id = ? AND created_at > ?", orgID, since30d).
		Group("verdict, status").
		Scan(&flowData)

	web.Render(w, r, "stats.html", map[string]interface{}{
		"CSRFToken":     csrfToken,
		"VerdictCounts": verdictCounts,
		"TopSenders":    topSenders,
		"DailyStats":    dailyStats,
		"FlowData":      flowData,
		"Nav":           "stats",
	})
}

// csrfFromRequest returns the nonce portion of the signed CSRF cookie to embed in the
// page. The cookie value is "nonce.HMAC" — only the nonce is submitted by the client
// as X-CSRF-Token. If no valid signed cookie exists, a new one is issued.
func csrfFromRequest(mw *auth.Middleware, w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie("mailhook_csrf"); err == nil && c.Value != "" {
		if parts := strings.SplitN(c.Value, ".", 2); len(parts) == 2 {
			return parts[0]
		}
	}
	return mw.SetCSRFCookie(w)
}

// maxPageSize bounds page_size/limit so a caller cannot ask SQLite for an
// unbounded result set.
const maxPageSize = 200

func paginationParams(r *http.Request, defaultLimit int) (page, limit int) {
	page = 1
	limit = defaultLimit
	if v := r.URL.Query().Get("page"); v != "" {
		if p, err := parsePositiveInt(v); err == nil && p <= 10000 {
			page = p
		}
	}
	// page_size is the page/API alias used by the All mail view; limit stays
	// supported for existing API callers. page_size wins when both are present.
	if v := r.URL.Query().Get("page_size"); v != "" {
		if l, err := parsePositiveInt(v); err == nil {
			limit = l
		}
	} else if v := r.URL.Query().Get("limit"); v != "" {
		if l, err := parsePositiveInt(v); err == nil {
			limit = l
		}
	}
	if limit > maxPageSize {
		limit = maxPageSize
	}
	return
}

// scanPageURL builds a pagination link that keeps every active filter.
func scanPageURL(r *http.Request, page, limit int) string {
	if page < 1 {
		return ""
	}
	v := r.URL.Query()
	v.Set("page", strconv.Itoa(page))
	v.Del("limit")
	v.Set("page_size", strconv.Itoa(limit))
	return r.URL.Path + "?" + v.Encode()
}

func totalPages(total int64, limit int) int {
	if limit <= 0 {
		return 1
	}
	pages := int(total) / limit
	if int(total)%limit > 0 {
		pages++
	}
	if pages == 0 {
		return 1
	}
	return pages
}

func parsePositiveInt(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, strconv.ErrSyntax
	}
	return n, nil
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// PostBodyIndexBackfill handles POST /api/settings/body-index/backfill. It
// starts the resumable body-index backfill in the background and returns the
// initial status. The request context is detached from cancellation so the
// worker survives the response; it is stopped by BodyIndexer.Stop at shutdown.
func (h *DashboardHandler) PostBodyIndexBackfill(w http.ResponseWriter, r *http.Request) {
	if h.bodyIndexer == nil {
		respondJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "body index backfill is not configured"})
		return
	}
	status, err := h.bodyIndexer.Start(context.WithoutCancel(r.Context()))
	switch {
	case err == nil:
		respondJSON(w, http.StatusAccepted, status)
	case errors.Is(err, pipeline.ErrBodyIndexRunning), errors.Is(err, pipeline.ErrBodyIndexLocked):
		respondJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	default:
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
}

// GetBodyIndexStatus handles GET /api/settings/body-index/status.
func (h *DashboardHandler) GetBodyIndexStatus(w http.ResponseWriter, r *http.Request) {
	if h.bodyIndexer == nil {
		respondJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "body index backfill is not configured"})
		return
	}
	respondJSON(w, http.StatusOK, h.bodyIndexer.Status())
}

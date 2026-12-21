package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/util"
	"github.com/izm1chael/mailhook/web"
	"gorm.io/gorm"
)

const (
	// reportMaxBodyBytes bounds JSON and multipart intake bodies. Raw EML is
	// the largest legitimate field, so the cap matches a generous message.
	reportMaxBodyBytes = 25 << 20
	// reportMaxNoteBytes bounds the free-text note stored with a report.
	reportMaxNoteBytes = 8 << 10
	// reportMaxIDBytes bounds externally supplied message identifiers.
	reportMaxIDBytes = 1 << 10
	// reportActionTimeout bounds one provider action triggered by a confirm.
	reportActionTimeout = 30 * time.Second
	// reportDefaultRateLimit is how many intake calls one credential may make
	// per reportRateWindow.
	reportDefaultRateLimit = 30
	reportRateWindow       = time.Minute
)

// errReportGone marks a report whose status changed under a CAS update.
var errReportGone = errors.New("report is no longer in an actionable state")

// ReportsHandler serves report intake, the triage page and triage actions.
// The embedded ActionsHandler reuses provider ref resolution and status+audit
// writes so a confirmed report follows exactly the same lifecycle rules as a
// manual quarantine/delete.
type ReportsHandler struct {
	gdb      *db.DB
	store    storage.EMLStore
	registry *AccountRegistry
	rspamd   RspamdLearner
	intake   *db.ReportIntake
	actions  *ActionsHandler
	limiter  *reportRateLimiter
	maxBody  int64
	log      *slog.Logger
}

// NewReportsHandler creates a ReportsHandler. intake must be the same instance
// used by the IMAP abuse mailbox so deduplication spans both entry points.
func NewReportsHandler(
	gdb *db.DB,
	store storage.EMLStore,
	registry *AccountRegistry,
	rspamd RspamdLearner,
	intake *db.ReportIntake,
	log *slog.Logger,
) *ReportsHandler {
	return &ReportsHandler{
		gdb:      gdb,
		store:    store,
		registry: registry,
		rspamd:   rspamd,
		intake:   intake,
		actions:  NewActionsHandler(gdb, store, registry, rspamd, log),
		limiter:  newReportRateLimiter(reportDefaultRateLimit),
		maxBody:  reportMaxBodyBytes,
		log:      log,
	}
}

// Intake exposes the shared intake so main can hand it to the IMAP watcher.
func (h *ReportsHandler) Intake() *db.ReportIntake { return h.intake }

// reportRateLimiter is a bounded fixed-window limiter keyed by credential. It
// is deliberately in-memory: the limit protects the intake from one noisy
// client, it is not a billing or abuse-forensics control.
type reportRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*reportRateBucket
	limit   int
	window  time.Duration
	now     func() time.Time
}

type reportRateBucket struct {
	count int
	start time.Time
}

func newReportRateLimiter(limit int) *reportRateLimiter {
	return &reportRateLimiter{buckets: make(map[string]*reportRateBucket), limit: limit, window: reportRateWindow}
}

func (l *reportRateLimiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// allow reserves one slot for key and returns the retry delay when exhausted.
func (l *reportRateLimiter) allow(key string) (bool, time.Duration) {
	if l == nil || l.limit <= 0 {
		return true, 0
	}
	if key == "" {
		key = "anonymous"
	}
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok || now.Sub(b.start) >= l.window {
		l.buckets[key] = &reportRateBucket{count: 1, start: now}
		l.sweepLocked(now)
		return true, 0
	}
	if b.count >= l.limit {
		return false, l.window - now.Sub(b.start)
	}
	b.count++
	return true, 0
}

// sweepLocked keeps the map bounded: an attacker rotating credentials cannot
// grow it without bound because expired buckets are dropped on every window.
func (l *reportRateLimiter) sweepLocked(now time.Time) {
	if len(l.buckets) < 1024 {
		return
	}
	for key, b := range l.buckets {
		if now.Sub(b.start) >= l.window {
			delete(l.buckets, key)
		}
	}
}

// reportCredentialKey identifies the caller for rate limiting: the presented
// token digest when there is one, otherwise the session, otherwise the peer.
func reportCredentialKey(r *http.Request) string {
	raw := ""
	if h := strings.TrimSpace(r.Header.Get("Authorization")); h != "" {
		if len(h) >= 7 && strings.EqualFold(h[:7], "Bearer ") {
			raw = strings.TrimSpace(h[7:])
		}
	}
	if raw == "" {
		raw = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if raw != "" {
		sum := sha256.Sum256([]byte(raw))
		return "token:" + hex.EncodeToString(sum[:8])
	}
	if sess := auth.SessionFromContext(r); sess != nil {
		return fmt.Sprintf("session:%d:%d", sess.OrganizationID, sess.UserID)
	}
	return "ip:" + r.RemoteAddr
}

// reportReporter accepts both {"email":..,"name":..} and a bare "user@x" string.
type reportReporter struct {
	Email string
	Name  string
}

func (r *reportReporter) UnmarshalJSON(data []byte) error {
	var plain string
	if err := json.Unmarshal(data, &plain); err == nil {
		r.Email = plain
		return nil
	}
	var obj struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	r.Email, r.Name = obj.Email, obj.Name
	return nil
}

type reportJSONRequest struct {
	ScanID            uint           `json:"scan_id"`
	MessageID         string         `json:"message_id"`
	ProviderMessageID string         `json:"provider_message_id"`
	Reporter          reportReporter `json:"reporter"`
	ReporterEmail     string         `json:"reporter_email"`
	ReporterName      string         `json:"reporter_name"`
	Source            string         `json:"source"`
	Note              string         `json:"note"`
	RawEML            string         `json:"raw_eml"`
}

// PostReport handles POST /api/report: JSON or multipart intake authenticated
// by API token (Bearer) or session+CSRF. The CSRF exemption for token requests
// comes from the auth middleware, so the same route serves both clients.
func (h *ReportsHandler) PostReport(w http.ResponseWriter, r *http.Request) {
	if allowed, retry := h.limiter.allow(reportCredentialKey(r)); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds()+0.5)))
		respondJSON(w, http.StatusTooManyRequests, map[string]string{"error": "report rate limit exceeded"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.maxBody)
	sub, err := parseReportSubmission(r)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			respondJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "report body too large"})
			return
		}
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sub.OrganizationID = requestOrgID(r)
	if sub.ReporterEmail == "" {
		if sess := auth.SessionFromContext(r); sess != nil {
			sub.ReporterEmail = strings.ToLower(sess.Username)
		}
	}
	report, created, err := h.intake.Intake(sub, actorFromRequest(r))
	if err != nil {
		if errors.Is(err, db.ErrReportNoIdentifier) {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		h.log.Error("report intake failed", "err", util.LogSafe(err.Error()))
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "report intake failed"})
		return
	}
	status := http.StatusCreated
	if !created {
		status = http.StatusOK
	}
	respondJSON(w, status, map[string]any{
		"id":        report.ID,
		"status":    report.Status,
		"scan_id":   report.ScanID,
		"duplicate": !created,
	})
}

// parseReportSubmission decodes either a JSON body or multipart form data.
func parseReportSubmission(r *http.Request) (db.ReportSubmission, error) {
	mediaType := ""
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		parsed, _, err := mime.ParseMediaType(ct)
		if err != nil {
			return db.ReportSubmission{}, errors.New("invalid content type")
		}
		mediaType = parsed
	}
	var sub db.ReportSubmission
	var err error
	if strings.HasPrefix(mediaType, "multipart/") {
		sub, err = parseMultipartReport(r)
	} else {
		sub, err = parseJSONReport(r)
	}
	if err != nil {
		return db.ReportSubmission{}, err
	}
	sub.Source = reportSourceForRequest(r, sub.Source)
	if err := validateReportSubmission(&sub); err != nil {
		return db.ReportSubmission{}, err
	}
	return sub, nil
}

func parseJSONReport(r *http.Request) (db.ReportSubmission, error) {
	var req reportJSONRequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return db.ReportSubmission{}, err
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return db.ReportSubmission{}, errors.New("invalid JSON body")
	}
	reporter := req.Reporter
	if req.ReporterEmail != "" {
		reporter.Email = req.ReporterEmail
	}
	if req.ReporterName != "" {
		reporter.Name = req.ReporterName
	}
	return db.ReportSubmission{
		ScanID:            req.ScanID,
		MessageID:         req.MessageID,
		ProviderMessageID: req.ProviderMessageID,
		ReporterEmail:     reporter.Email,
		ReporterName:      reporter.Name,
		Source:            req.Source,
		Note:              req.Note,
		RawEML:            []byte(req.RawEML),
	}, nil
}

func parseMultipartReport(r *http.Request) (db.ReportSubmission, error) {
	if err := r.ParseMultipartForm(8 << 20); err != nil { // #nosec G120 -- r.Body is capped by http.MaxBytesReader in HandleReport before parsing
		return db.ReportSubmission{}, err
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll() //nolint:errcheck
	}
	var sub db.ReportSubmission
	if v := strings.TrimSpace(r.PostFormValue("scan_id")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return db.ReportSubmission{}, errors.New("invalid scan_id")
		}
		sub.ScanID = uint(n)
	}
	sub.MessageID = r.PostFormValue("message_id")
	sub.ProviderMessageID = r.PostFormValue("provider_message_id")
	sub.Note = r.PostFormValue("note")
	sub.Source = r.PostFormValue("source")
	sub.ReporterEmail = r.PostFormValue("reporter_email")
	sub.ReporterName = r.PostFormValue("reporter_name")
	if v := strings.TrimSpace(r.PostFormValue("reporter")); v != "" {
		if addr, err := mail.ParseAddress(v); err == nil {
			sub.ReporterEmail, sub.ReporterName = addr.Address, addr.Name
		} else {
			sub.ReporterEmail = v
		}
	}
	if f, _, err := r.FormFile("raw_eml"); err == nil {
		defer f.Close()
		raw, readErr := io.ReadAll(io.LimitReader(f, reportMaxBodyBytes+1))
		if readErr != nil {
			return db.ReportSubmission{}, readErr
		}
		if len(raw) > reportMaxBodyBytes {
			return db.ReportSubmission{}, errors.New("raw_eml exceeds the size limit")
		}
		sub.RawEML = raw
	} else if !errors.Is(err, http.ErrMissingFile) {
		return db.ReportSubmission{}, err
	} else if v := r.PostFormValue("raw_eml"); v != "" {
		sub.RawEML = []byte(v)
	}
	return sub, nil
}

// reportSourceForRequest only allows the client-facing sources over HTTP. The
// abuse mailbox source is set by the IMAP watcher, never by a request.
func reportSourceForRequest(r *http.Request, requested string) string {
	source := strings.ToLower(strings.TrimSpace(requested))
	if source != db.ReportSourceAddin {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-MailHook-Client")), "outlook-addin") {
			source = db.ReportSourceAddin
		} else {
			source = db.ReportSourceAPI
		}
	}
	return source
}

func validateReportSubmission(sub *db.ReportSubmission) error {
	sub.MessageID = strings.TrimSpace(sub.MessageID)
	sub.ProviderMessageID = strings.TrimSpace(sub.ProviderMessageID)
	sub.ReporterEmail = strings.TrimSpace(sub.ReporterEmail)
	sub.ReporterName = strings.TrimSpace(sub.ReporterName)
	sub.Note = strings.TrimSpace(sub.Note)
	if sub.ScanID == 0 && sub.MessageID == "" && sub.ProviderMessageID == "" {
		return db.ErrReportNoIdentifier
	}
	if len(sub.MessageID) > reportMaxIDBytes || len(sub.ProviderMessageID) > reportMaxIDBytes {
		return errors.New("message identifier too long")
	}
	if len(sub.ReporterEmail) > 320 || len(sub.ReporterName) > 320 {
		return errors.New("reporter field too long")
	}
	if len(sub.Note) > reportMaxNoteBytes {
		return errors.New("note too long")
	}
	return nil
}

// reportRow is a report joined with the scan fields the list and drawer show.
type reportRow struct {
	db.UserReport
	ScanSubject string
	ScanFrom    string
	ScanVerdict string
	ScanStatus  string
}

// reportQuery applies the shared list filters. Organization scoping is not a
// filter the caller can clear.
func (h *ReportsHandler) reportQuery(r *http.Request) (*gorm.DB, map[string]string) {
	applied := map[string]string{}
	q := h.gdb.Table("user_reports").
		Select("user_reports.*, scans.subject AS scan_subject, scans.\"from\" AS scan_from, "+
			"scans.verdict AS scan_verdict, scans.status AS scan_status").
		Joins("LEFT JOIN scans ON scans.id = user_reports.scan_id").
		Where("user_reports.organization_id = ?", requestOrgID(r))
	query := r.URL.Query()
	if v := strings.ToLower(strings.TrimSpace(query.Get("status"))); v != "" {
		q = q.Where("user_reports.status = ?", v)
		applied["status"] = v
	}
	if v := strings.ToLower(strings.TrimSpace(query.Get("source"))); v != "" {
		q = q.Where("user_reports.source = ?", v)
		applied["source"] = v
	}
	if v := strings.TrimSpace(query.Get("q")); v != "" {
		like := "%" + escapeLike(v) + "%"
		q = q.Where("("+db.LikeClause(q, "user_reports.reporter_email")+" OR "+db.LikeClause(q, "user_reports.reporter_name")+
			" OR "+db.LikeClause(q, "user_reports.message_id")+" OR "+db.LikeClause(q, "user_reports.provider_message_id")+
			" OR "+db.LikeClause(q, "scans.subject")+")", like, like, like, like, like)
		applied["q"] = v
	}
	if v := strings.TrimSpace(query.Get("from_date")); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("user_reports.reported_at >= ?", t)
			applied["from_date"] = v
		}
	}
	if v := strings.TrimSpace(query.Get("to_date")); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("user_reports.reported_at <= ?", t.Add(24*time.Hour-time.Second))
			applied["to_date"] = v
		}
	}
	return q, applied
}

// GetReports handles GET /reports: the triage page.
func (h *ReportsHandler) GetReports(w http.ResponseWriter, r *http.Request) {
	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit
	base, applied := h.reportQuery(r)
	var total int64
	if err := base.Count(&total).Error; err != nil {
		http.Error(w, "report lookup failed", http.StatusInternalServerError)
		return
	}
	var rows []reportRow
	if err := base.Order("user_reports.reported_at DESC, user_reports.id DESC").
		Limit(limit).Offset(offset).Scan(&rows).Error; err != nil {
		http.Error(w, "report lookup failed", http.StatusInternalServerError)
		return
	}
	pages := totalPages(total, limit)
	data := map[string]interface{}{
		"CSRFToken":     csrfNonceFromCookie(r),
		"Reports":       rows,
		"Total":         total,
		"Page":          page,
		"Limit":         limit,
		"Pages":         pages,
		"PrevURL":       reportPageURL(r, page-1),
		"NextURL":       reportPageURL(r, page+1),
		"Nav":           "reports",
		"Filters":       applied,
		"StatusOptions": db.ReportStatuses(),
		"SourceOptions": db.ReportSources(),
	}
	if page >= pages {
		data["NextURL"] = ""
	}
	web.Render(w, r, "reports.html", data)
}

func reportPageURL(r *http.Request, page int) string {
	if page < 1 {
		return ""
	}
	v := r.URL.Query()
	v.Set("page", strconv.Itoa(page))
	return r.URL.Path + "?" + v.Encode()
}

// ListReports handles GET /api/reports.
func (h *ReportsHandler) ListReports(w http.ResponseWriter, r *http.Request) {
	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit
	q, _ := h.reportQuery(r)
	var total int64
	if err := q.Count(&total).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "report lookup failed"})
		return
	}
	var rows []reportRow
	if err := q.Order("user_reports.reported_at DESC, user_reports.id DESC").
		Limit(limit).Offset(offset).Scan(&rows).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "report lookup failed"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"total": total, "page": page, "pages": totalPages(total, limit),
		"limit": limit, "reports": rows,
	})
}

// reportScanSummary is the bounded scan view returned by the detail API.
type reportScanSummary struct {
	ID            uint      `json:"id"`
	Subject       string    `json:"subject"`
	From          string    `json:"from"`
	Verdict       string    `json:"verdict"`
	VerdictReason string    `json:"verdict_reason"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	HasEML        bool      `json:"has_eml"`
}

// GetReportAPI handles GET /api/reports/{id}: the drawer payload.
func (h *ReportsHandler) GetReportAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := reportIDFromPath(w, r)
	if !ok {
		return
	}
	var report db.UserReport
	if err := h.gdb.Where("organization_id = ?", requestOrgID(r)).First(&report, id).Error; err != nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "report not found"})
		return
	}
	var scan *reportScanSummary
	if report.ScanID != nil {
		var s db.Scan
		if err := h.gdb.Where("organization_id = ?", report.OrganizationID).First(&s, *report.ScanID).Error; err == nil {
			scan = &reportScanSummary{
				ID: s.ID, Subject: s.Subject, From: s.From, Verdict: s.Verdict,
				VerdictReason: s.VerdictReason, Status: s.Status, CreatedAt: s.CreatedAt,
				HasEML: s.EMLPath != "",
			}
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"report": report, "scan": scan})
}

// reportIDFromPath extracts the last numeric path segment, tolerating action
// suffixes such as /api/reports/12/action.
func reportIDFromPath(w http.ResponseWriter, r *http.Request) (uint, bool) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if n, err := strconv.Atoi(parts[i]); err == nil && n > 0 {
			return uint(n), true
		}
	}
	respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid report id"})
	return 0, false
}

// DownloadReportEML handles GET /api/reports/{id}/eml: raw content of a
// reported message, from the report store or the linked scan, always audited.
func (h *ReportsHandler) DownloadReportEML(w http.ResponseWriter, r *http.Request) {
	id, ok := reportIDFromPath(w, r)
	if !ok {
		return
	}
	var report db.UserReport
	if err := h.gdb.Where("organization_id = ?", requestOrgID(r)).First(&report, id).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	raw, err := h.rawEML(r.Context(), &report)
	if err != nil || len(raw) == 0 {
		if err != nil && errors.Is(err, storage.ErrUnavailable) {
			w.Header().Set("Retry-After", "30")
			http.Error(w, "EML storage temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "EML not stored", http.StatusNotFound)
		return
	}
	scanID := uint(0)
	if report.ScanID != nil {
		scanID = *report.ScanID
	}
	if err := h.gdb.AppendAudit(&db.AuditLog{
		OrganizationID: report.OrganizationID,
		ScanID:         scanID,
		Action:         db.ActionReportEMLDownload,
		Actor:          actorFromRequest(r),
		Note:           fmt.Sprintf("report %d", report.ID),
		CreatedAt:      time.Now(),
	}); err != nil {
		http.Error(w, "audit write failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"report-%d.eml\"", report.ID))
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	w.Write(raw) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
}

// rawEML returns the best available raw message: the stored report copy first,
// then the linked scan's EML.
func (h *ReportsHandler) rawEML(ctx context.Context, report *db.UserReport) ([]byte, error) {
	if report.RawEMLPath != "" {
		return h.intake.ReadRawEML(report.RawEMLPath)
	}
	if report.ScanID == nil || h.store == nil {
		return nil, db.ErrReportNoEML
	}
	var scan db.Scan
	if err := h.gdb.Where("organization_id = ?", report.OrganizationID).First(&scan, *report.ScanID).Error; err != nil {
		return nil, err
	}
	if scan.EMLPath == "" {
		return nil, db.ErrReportNoEML
	}
	return h.store.Read(ctx, scan.EMLPath)
}

// reportActionRequest is the triage action body.
type reportActionRequest struct {
	Action      string `json:"action"`
	Disposition string `json:"disposition"`
	Note        string `json:"note"`
}

// PostReportAction handles POST /api/reports/{id}/action with actions
// confirm, false_positive and note. Confirm claims the report (CAS on status)
// before touching the provider, so concurrent analysts cannot act twice.
func (h *ReportsHandler) PostReportAction(w http.ResponseWriter, r *http.Request) {
	id, ok := reportIDFromPath(w, r)
	if !ok {
		return
	}
	var req reportActionRequest
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	note := strings.TrimSpace(req.Note)
	if len(note) > reportMaxNoteBytes {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "note too long"})
		return
	}
	var report db.UserReport
	if err := h.gdb.Where("organization_id = ?", requestOrgID(r)).First(&report, id).Error; err != nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "report not found"})
		return
	}
	switch action {
	case "note":
		h.reportNote(w, r, &report, note)
	case "confirm":
		h.reportConfirm(w, r, &report, req.Disposition, note)
	case "false_positive":
		h.reportFalsePositive(w, r, &report, note)
	default:
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be confirm, false_positive or note"})
	}
}

// reportNote appends a triage note and promotes new -> triaged.
func (h *ReportsHandler) reportNote(w http.ResponseWriter, r *http.Request, report *db.UserReport, note string) {
	if note == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "note is required"})
		return
	}
	actor := actorFromRequest(r)
	entry := fmt.Sprintf("[%s] %s: %s", time.Now().UTC().Format(time.RFC3339), actor, note)
	var status string
	err := h.gdb.Write(func(tx *gorm.DB) error {
		now := time.Now()
		res := tx.Model(&db.UserReport{}).
			Where("id = ? AND organization_id = ?", report.ID, report.OrganizationID).
			Updates(map[string]any{
				"notes":      gorm.Expr("CASE WHEN COALESCE(notes,'') = '' THEN ? ELSE COALESCE(notes,'') || ? END", entry, "\n"+entry),
				"status":     gorm.Expr("CASE WHEN status = ? THEN ? ELSE status END", db.ReportStatusNew, db.ReportStatusTriaged),
				"updated_at": now,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return errReportGone
		}
		var row struct{ Status string }
		if err := tx.Model(&db.UserReport{}).Select("status").Where("id = ?", report.ID).Scan(&row).Error; err != nil {
			return err
		}
		status = row.Status
		return db.AppendAuditTx(tx, reportAudit(report, db.ActionReportTriaged, actor, note))
	})
	if errors.Is(err, errReportGone) {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "report not found"})
		return
	}
	if err != nil {
		h.log.Error("report note failed", "report_id", report.ID, "err", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "note failed"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"id": report.ID, "status": status, "action": "note"})
}

// reportConfirm claims the report, then quarantines or deletes the linked
// message through its live provider actioner. A provider failure reverts both
// claims so the report stays actionable.
func (h *ReportsHandler) reportConfirm(w http.ResponseWriter, r *http.Request, report *db.UserReport, disposition, note string) {
	disposition = strings.ToLower(strings.TrimSpace(disposition))
	if disposition == "" {
		disposition = "quarantine"
	}
	if disposition != "quarantine" && disposition != "delete" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "disposition must be quarantine or delete"})
		return
	}
	actor := actorFromRequest(r)
	previous := report.Status
	claimed, err := h.claimReport(report, db.ReportStatusConfirmed, actor, note)
	if err != nil {
		h.log.Error("report claim failed", "report_id", report.ID, "err", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "report claim failed"})
		return
	}
	if !claimed {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "report was already handled"})
		return
	}

	target := db.StatusQuarantined
	if disposition == "delete" {
		target = db.StatusDeleted
	}
	scanID := uint(0)
	if report.ScanID != nil {
		scanID = *report.ScanID
		var scan db.Scan
		if err := h.gdb.Where("organization_id = ?", report.OrganizationID).First(&scan, scanID).Error; err == nil {
			h.actionScan(w, r, report, &scan, target, disposition, actor)
			return
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			h.revertReportClaim(report.ID, previous)
			h.log.Error("linked scan lookup failed", "report_id", report.ID, "err", err)
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "linked scan lookup failed"})
			return
		}
	}
	h.finishReportConfirm(w, report, disposition, scanID, actor, note, "no linked message")
}

// actionScan performs the provider action for one linked scan. The scan status
// is claimed with a CAS first (like the sandbox followthrough), so a concurrent
// release/delete cannot be overwritten by a stale report action.
func (h *ReportsHandler) actionScan(w http.ResponseWriter, r *http.Request, report *db.UserReport, scan *db.Scan, target, disposition, actor string) {
	previousScan := scan.Status
	needsAction, err := h.claimScan(scan, target, actor)
	if err != nil {
		h.revertReportClaim(report.ID, report.Status)
		status := http.StatusInternalServerError
		if errors.Is(err, errReportGone) {
			status = http.StatusConflict
		}
		h.log.Error("scan claim failed", "report_id", report.ID, "scan_id", scan.ID, "err", err)
		respondJSON(w, status, map[string]string{"error": "scan claim failed"})
		return
	}
	if needsAction {
		ref, refErr := h.actions.refForScan(scan)
		if refErr != nil {
			h.revertScanClaim(scan.ID, target, previousScan)
			h.revertReportClaim(report.ID, report.Status)
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": refErr.Error()})
			return
		}
		act, ok := h.registry.GetActions(ref.RegistryKey())
		if !ok {
			h.revertScanClaim(scan.ID, target, previousScan)
			h.revertReportClaim(report.ID, report.Status)
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown connector"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), reportActionTimeout)
		defer cancel()
		var updated connectors.MessageRef
		if disposition == "delete" {
			err = act.DeleteMessage(ctx, ref)
		} else {
			updated, err = act.MoveToQuarantine(ctx, ref)
		}
		if err != nil {
			h.revertScanClaim(scan.ID, target, previousScan)
			h.revertReportClaim(report.ID, report.Status)
			h.appendScanAudit(scan, AuditActionProviderFail, actor,
				fmt.Sprintf("report %d confirm %s failed: %v", report.ID, disposition, err))
			h.log.Error("report provider action failed", "report_id", report.ID, "scan_id", scan.ID, "err", err)
			respondJSON(w, http.StatusBadGateway, map[string]string{"error": "provider action failed"})
			return
		}
		var persistErr error
		if disposition == "delete" {
			persistErr = h.actions.updateStatus(scan, target, actor)
		} else {
			persistErr = h.actions.updateStatusWithRef(scan, target, actor, &updated)
		}
		if persistErr != nil {
			h.appendScanAudit(scan, AuditActionQuarantineDesync, actor,
				"provider action succeeded but status persist failed: "+persistErr.Error())
			h.log.Error("report provider action persist failed", "report_id", report.ID, "scan_id", scan.ID, "err", persistErr)
		}
	}
	h.finishReportConfirm(w, report, disposition, scan.ID, actor, "", "")
}

// finishReportConfirm audits the confirmed report and responds.
func (h *ReportsHandler) finishReportConfirm(w http.ResponseWriter, report *db.UserReport, disposition string, scanID uint, actor, note, reason string) {
	detail := fmt.Sprintf("report %d confirmed (%s)", report.ID, disposition)
	if scanID != 0 {
		detail += fmt.Sprintf(" for scan %d", scanID)
	}
	if reason != "" {
		detail += ": " + reason
	}
	if note != "" {
		detail += " — " + note
	}
	h.appendReportAudit(report, db.ActionReportConfirmed, actor, detail)
	respondJSON(w, http.StatusOK, map[string]any{
		"id": report.ID, "status": db.ReportStatusConfirmed,
		"action": "confirm", "disposition": disposition, "scan_id": scanID,
	})
}

// reportFalsePositive claims the report and teaches the Bayes classifier that
// the message is ham when raw content is available.
func (h *ReportsHandler) reportFalsePositive(w http.ResponseWriter, r *http.Request, report *db.UserReport, note string) {
	actor := actorFromRequest(r)
	claimed, err := h.claimReport(report, db.ReportStatusFalsePositive, actor, note)
	if err != nil {
		h.log.Error("report claim failed", "report_id", report.ID, "err", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "report claim failed"})
		return
	}
	if !claimed {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "report was already handled"})
		return
	}
	learned := false
	if raw, readErr := h.rawEML(r.Context(), report); readErr == nil && len(raw) > 0 && h.rspamd != nil {
		if learnErr := h.rspamd.LearnHam(r.Context(), raw); learnErr != nil {
			h.log.Warn("report learn ham failed", "report_id", report.ID, "err", learnErr)
		} else {
			learned = true
		}
	}
	detail := fmt.Sprintf("report %d marked false positive", report.ID)
	if learned {
		detail += " and learned as ham"
	}
	if note != "" {
		detail += " — " + note
	}
	h.appendReportAudit(report, db.ActionReportFalsePositive, actor, detail)
	respondJSON(w, http.StatusOK, map[string]any{
		"id": report.ID, "status": db.ReportStatusFalsePositive,
		"action": "false_positive", "learned_ham": learned,
	})
}

// claimReport is the CAS that hands one report to one analyst. It succeeds only
// while the report is still new or triaged.
func (h *ReportsHandler) claimReport(report *db.UserReport, to, actor, note string) (bool, error) {
	claimed := false
	err := h.gdb.Write(func(tx *gorm.DB) error {
		now := time.Now()
		updates := map[string]any{
			"status": to, "handled_by": actor, "handled_at": now, "updated_at": now,
		}
		if note != "" {
			entry := fmt.Sprintf("[%s] %s: %s", now.UTC().Format(time.RFC3339), actor, note)
			updates["notes"] = gorm.Expr("CASE WHEN COALESCE(notes,'') = '' THEN ? ELSE COALESCE(notes,'') || ? END", entry, "\n"+entry)
		}
		res := tx.Model(&db.UserReport{}).
			Where("id = ? AND organization_id = ? AND status IN ?", report.ID, report.OrganizationID,
				[]string{db.ReportStatusNew, db.ReportStatusTriaged}).
			Updates(updates)
		claimed = res.RowsAffected == 1
		return res.Error
	})
	return claimed, err
}

// revertReportClaim returns a report to its pre-claim status after a provider
// failure. The CAS on the claimed status keeps a concurrent action intact.
func (h *ReportsHandler) revertReportClaim(id uint, previous string) {
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&db.UserReport{}).Where("id = ? AND status = ?", id, db.ReportStatusConfirmed).
			Updates(map[string]any{"status": previous, "handled_by": "", "handled_at": nil}).Error
	}); err != nil {
		h.log.Error("report claim revert failed", "report_id", id, "err", err)
	}
}

// claimScan claims a scan for a provider action. It returns false when the scan
// is already in the target state (nothing to do), and an error when a concurrent
// action changed it first.
func (h *ReportsHandler) claimScan(scan *db.Scan, target, actor string) (bool, error) {
	if scan.Status == target {
		return false, nil
	}
	claimed := false
	err := h.gdb.Write(func(tx *gorm.DB) error {
		res := tx.Model(&db.Scan{}).Where("id = ? AND status = ?", scan.ID, scan.Status).
			Updates(map[string]any{"status": target, "actioned_by": actor, "actioned_at": time.Now()})
		claimed = res.RowsAffected == 1
		return res.Error
	})
	if err != nil {
		return false, err
	}
	if !claimed {
		return false, errReportGone
	}
	return true, nil
}

func (h *ReportsHandler) revertScanClaim(scanID uint, target, previous string) {
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&db.Scan{}).Where("id = ? AND status = ?", scanID, target).
			Updates(map[string]any{"status": previous, "actioned_by": "", "actioned_at": nil}).Error
	}); err != nil {
		h.log.Error("scan claim revert failed", "scan_id", scanID, "err", err)
	}
}

// appendReportAudit writes one report lifecycle entry.
func (h *ReportsHandler) appendReportAudit(report *db.UserReport, action, actor, note string) {
	if err := h.gdb.AppendAudit(reportAudit(report, action, actor, note)); err != nil {
		h.log.Error("report audit write failed", "report_id", report.ID, "action", action, "err", err)
	}
}

// appendScanAudit records a provider outcome against the linked scan.
func (h *ReportsHandler) appendScanAudit(scan *db.Scan, action, actor, note string) {
	if err := h.gdb.AppendAudit(&db.AuditLog{
		OrganizationID: scan.OrganizationID,
		ScanID:         scan.ID,
		Action:         action,
		Actor:          actor,
		Note:           note,
		CreatedAt:      time.Now(),
	}); err != nil {
		h.log.Error("scan audit write failed", "scan_id", scan.ID, "action", action, "err", err)
	}
}

func reportAudit(report *db.UserReport, action, actor, note string) *db.AuditLog {
	scanID := uint(0)
	if report.ScanID != nil {
		scanID = *report.ScanID
	}
	return &db.AuditLog{
		OrganizationID: report.OrganizationID,
		ScanID:         scanID,
		Action:         action,
		Actor:          actor,
		Note:           note,
		CreatedAt:      time.Now(),
	}
}

package handlers

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/siem"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/util"
)

// EmailsHandler serves the email scan API endpoints.
type EmailsHandler struct {
	gdb   *db.DB
	store storage.EMLStore
	siem  *siem.Exporter
	// presignDownloads redirects EML downloads to a short-lived S3 URL when
	// the operator opts in (MAILHOOK_S3_PRESIGN_DOWNLOADS).
	presignDownloads bool
}

// NewEmailsHandler creates an EmailsHandler.
func NewEmailsHandler(gdb *db.DB, store storage.EMLStore) *EmailsHandler {
	return &EmailsHandler{gdb: gdb, store: store}
}

// SetPresignDownloads enables presigned EML download redirects.
func (h *EmailsHandler) SetPresignDownloads(enabled bool) { h.presignDownloads = enabled }

// SetSIEM wires the optional SIEM exporter. A nil exporter disables the hook.
func (h *EmailsHandler) SetSIEM(exporter *siem.Exporter) { h.siem = exporter }

// ListScans handles GET /api/scans
// Supports query params: status, verdict, account, from, to, subject,
// message_id, q, body, source, from_date, to_date, page, limit.
func (h *EmailsHandler) ListScans(w http.ResponseWriter, r *http.Request) {
	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit

	q, applied, search := applyScanFilters(r, h.gdb.Model(&db.Scan{}))
	// bm25/ts_rank_cd ranking is already applied for indexed matches;
	// created_at is only a stable tie-breaker (GORM appends order clauses).
	q = q.Order("created_at desc")

	var total int64
	q.Count(&total)

	scans := make([]db.ScanSearchHit, 0)
	if search.Indexed {
		q = db.WithSearchSnippetForScope(q, search.Scope)
	}
	// Scan (not Find) so the optional search_snippet projection maps onto the
	// hit wrapper without GORM adding it to every plain scans SELECT.
	q.Limit(limit).Offset(offset).Scan(&scans)
	auditBodySearch(r, h.gdb, applied, search, total, limit)

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"total":        total,
		"page":         page,
		"pages":        totalPages(total, limit),
		"limit":        limit,
		"search_scope": search.Scope,
		"scans":        scans,
	})
}

// ListMail handles GET /api/mail, the JSON mirror of the All mail page. All
// mail means every lifecycle status (released and deleted included), so it
// shares ListScans' filters and pagination instead of the quarantine subset.
// page_size is accepted as an alias for limit.
func (h *EmailsHandler) ListMail(w http.ResponseWriter, r *http.Request) {
	h.ListScans(w, r)
}

// GetScan handles GET /api/scans/{id}
func (h *EmailsHandler) GetScan(w http.ResponseWriter, r *http.Request) {
	id, ok := scanIDFromPath(w, r)
	if !ok {
		return
	}

	var scan db.Scan
	if err := h.gdb.Where("organization_id = ?", requestOrgID(r)).First(&scan, id).Error; err != nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "scan not found"})
		return
	}

	// Include the managed mailbox address (when known) so the detail drawer can
	// show a human-readable mailbox next to the durable MailboxID, plus the
	// bounded evidence DTO the drawer renders (skippable with ?evidence=0).
	resp := struct {
		db.Scan
		MailboxAddress string
		Evidence       *ScanEvidence `json:"Evidence,omitempty"`
	}{Scan: scan}
	if scan.MailboxID != 0 {
		var mailbox db.ManagedMailbox
		if err := h.gdb.First(&mailbox, scan.MailboxID).Error; err == nil {
			resp.MailboxAddress = mailbox.Address
			if resp.MailboxAddress == "" {
				resp.MailboxAddress = mailbox.ExternalID
			}
		}
	}
	if include := r.URL.Query().Get("evidence"); include != "0" && include != "false" {
		resp.Evidence = buildScanEvidence(&scan)
	}

	respondJSON(w, http.StatusOK, resp)
}

// Audit actions recorded whenever raw message content is accessed.
const (
	AuditActionEMLDownload = "EML_DOWNLOAD"
	AuditActionEMLPreview  = "EML_PREVIEW"
)

// auditEMLAccess records an audit entry for a raw-EML download or preview and
// mirrors it into the optional SIEM exporter.
func (h *EmailsHandler) auditEMLAccess(r *http.Request, scan *db.Scan, action string) error {
	actor := actorFromRequest(r)
	note := fmt.Sprintf("scan %d", scan.ID)
	if err := h.gdb.AppendAudit(&db.AuditLog{
		OrganizationID: scan.OrganizationID,
		ScanID:         scan.ID,
		Action:         action,
		Actor:          actor,
		Note:           note,
		CreatedAt:      time.Now(),
	}); err != nil {
		return err
	}
	h.siem.Emit(siem.Event{
		Kind:           siem.KindAudit,
		Action:         action,
		Actor:          actor,
		OrganizationID: scan.OrganizationID,
		ScanID:         scan.ID,
		Account:        scan.AccountName,
		From:           scan.From,
		Subject:        scan.Subject,
		MessageID:      scan.MessageID,
		Reason:         note,
	})
	return nil
}

// DownloadEML handles GET /api/eml/{id} — streams the raw EML file.
func (h *EmailsHandler) DownloadEML(w http.ResponseWriter, r *http.Request) {
	id, ok := scanIDFromPath(w, r)
	if !ok {
		return
	}

	var scan db.Scan
	if err := h.gdb.Where("organization_id = ?", requestOrgID(r)).First(&scan, id).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if scan.EMLPath == "" {
		http.Error(w, "EML not stored", http.StatusNotFound)
		return
	}

	ctx := r.Context()
	// Optional S3 presigned redirect: the audit entry is still written before
	// the client is sent to the bucket.
	if h.presignDownloads {
		if presigner, ok := h.store.(storage.Presigner); ok {
			if target, err := presigner.PresignGet(ctx, scan.EMLPath, 5*time.Minute); err == nil {
				if err := h.auditEMLAccess(r, &scan, AuditActionEMLDownload); err != nil {
					http.Error(w, "audit write failed", http.StatusInternalServerError)
					return
				}
				http.Redirect(w, r, target, http.StatusFound)
				return
			}
		}
	}

	// Stat first so Content-Length is known without buffering the message,
	// then stream it: a 100 MB EML never sits in memory.
	info, err := h.store.Stat(ctx, scan.EMLPath)
	if err != nil {
		h.emlError(w, err)
		return
	}
	rc, err := h.store.Open(ctx, scan.EMLPath)
	if err != nil {
		h.emlError(w, err)
		return
	}
	defer rc.Close() //nolint:errcheck
	if err := h.auditEMLAccess(r, &scan, AuditActionEMLDownload); err != nil {
		http.Error(w, "audit write failed", http.StatusInternalServerError)
		return
	}

	filename := util.SHA256Hex([]byte(scan.MessageID)) + ".eml"
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filename+"\"")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
	w.WriteHeader(http.StatusOK)
	io.Copy(w, rc) //nolint:errcheck // headers are already sent; nothing left to report
}

// emlError maps storage failures to HTTP: an unreachable backend is a
// retryable 503 (with Retry-After), never a 404 that would suggest the message
// is gone.
func (h *EmailsHandler) emlError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, storage.ErrUnavailable):
		w.Header().Set("Retry-After", "30")
		http.Error(w, "EML storage temporarily unavailable", http.StatusServiceUnavailable)
	case errors.Is(err, storage.ErrObjectNotFound):
		http.Error(w, "EML not found", http.StatusNotFound)
	default:
		http.Error(w, "EML read error", http.StatusInternalServerError)
	}
}

// previewTmpl wraps already-sanitized HTML in a minimal sandboxed page.
// Using template.HTML tells html/template the content is already safe.
var previewTmpl = template.Must(template.New("preview").Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'unsafe-inline'">
<style>body{font-family:sans-serif;font-size:14px;padding:8px;word-break:break-word}</style>
</head><body>{{.Body}}</body></html>`))

// maxPreviewBytes bounds the EML buffered for HTML extraction. Sanitising needs
// the whole message, but a hostile multi-hundred-MB file must not exhaust the
// gateway's memory.
const maxPreviewBytes = 32 << 20

// PreviewHTML handles GET /api/preview/{id} — returns sanitized HTML for iframe display.
func (h *EmailsHandler) PreviewHTML(w http.ResponseWriter, r *http.Request) {
	id, ok := scanIDFromPath(w, r)
	if !ok {
		return
	}

	var scan db.Scan
	if err := h.gdb.Where("organization_id = ?", requestOrgID(r)).First(&scan, id).Error; err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	var body template.HTML
	if scan.EMLPath != "" {
		ctx := r.Context()
		if _, err := h.store.Stat(ctx, scan.EMLPath); err != nil && errors.Is(err, storage.ErrUnavailable) {
			h.emlError(w, err)
			return
		}
		rc, err := h.store.Open(ctx, scan.EMLPath)
		if err == nil {
			raw, readErr := io.ReadAll(io.LimitReader(rc, maxPreviewBytes))
			rc.Close() //nolint:errcheck
			if readErr == nil {
				if err := h.auditEMLAccess(r, &scan, AuditActionEMLPreview); err != nil {
					http.Error(w, "audit write failed", http.StatusInternalServerError)
					return
				}
				// ExtractAndSanitizeHTML sanitizes with bluemonday UGCPolicy (allows common formatting tags; strips scripts, iframes, and event handlers).
				body = template.HTML(util.ExtractAndSanitizeHTML(raw)) // #nosec G203 -- input sanitized by bluemonday UGCPolicy (scripts/iframes/handlers stripped). nosemgrep: go.lang.security.audit.xss.template-html-does-not-escape.unsafe-template-type
			}
		} else if errors.Is(err, storage.ErrUnavailable) {
			h.emlError(w, err)
			return
		}
	}
	if body == "" {
		body = "<p><em>No content available.</em></p>"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	// Override the global nonce-based CSP: the preview document is self-contained
	// with no external resources; inline styles are required for email rendering.
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src 'none';")
	previewTmpl.Execute(w, map[string]interface{}{"Body": body}) //nolint:errcheck
}

// Export handles GET /api/export — streams matching scans as a CSV download.
func (h *EmailsHandler) Export(w http.ResponseWriter, r *http.Request) {
	q := h.gdb.Model(&db.Scan{})
	q, applied, search := applyScanFilters(r, q)

	// Default to last 90 days when no date window is specified to prevent OOM on large tables.
	if r.URL.Query().Get("from_date") == "" && r.URL.Query().Get("to_date") == "" {
		q = q.Where("created_at >= ?", time.Now().AddDate(0, 0, -90))
	}
	if search.Scope == db.SearchScopeBody && applied["q"] != "" {
		var matched int64
		q.Count(&matched)
		auditBodySearch(r, h.gdb, applied, search, matched, 5000)
	}

	fname := "mailhook-export-" + time.Now().Format("2006-01-02") + ".csv"
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)

	rows, err := q.Order("created_at desc").Limit(5000).Rows()
	if err != nil {
		http.Error(w, "export failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	cw := csv.NewWriter(w)
	cw.Write([]string{"ID", "Received", "From", "To", "Subject", "Verdict", "RspamdScore", "SPF", "DKIM", "DMARC", "ClamAV", "Status", "ActionedBy", "ActionedAt", "MessageID", "Account"}) //nolint:errcheck
	for rows.Next() {
		var s db.Scan
		if err := h.gdb.ScanRows(rows, &s); err != nil {
			continue
		}
		actionedAt := ""
		if s.ActionedAt != nil {
			actionedAt = s.ActionedAt.Format(time.RFC3339)
		}
		cw.Write([]string{ //nolint:errcheck
			fmt.Sprintf("%d", s.ID),
			s.CreatedAt.Format(time.RFC3339),
			sanitizeCSVField(s.From), sanitizeCSVField(s.To), sanitizeCSVField(s.Subject),
			s.Verdict,
			fmt.Sprintf("%.2f", s.RspamdScore),
			s.SPFResult, s.DKIMResult, s.DMARCResult,
			s.ClamAVStatus,
			s.Status, sanitizeCSVField(s.ActionedBy), actionedAt,
			sanitizeCSVField(s.MessageID), sanitizeCSVField(s.AccountName),
		})
	}
	cw.Flush()
}

// sanitizeCSVField prefixes cells that start with formula-trigger characters so
// spreadsheet apps don't evaluate them as formulas (CSV injection prevention).
func sanitizeCSVField(s string) string {
	if len(s) > 0 && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// DefangURL handles GET /api/defang?url=<raw>
// Returns a defanged representation safe for display in reports.
func DefangURL(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("url")
	if raw == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "url query param required"})
		return
	}
	out := util.DefangURL(raw)
	respondJSON(w, http.StatusOK, map[string]string{"defanged": out})
}

// respondJSON writes v as JSON with the given status code.
func respondJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// scanIDFromPath extracts the numeric ID from the last path segment.
func scanIDFromPath(w http.ResponseWriter, r *http.Request) (uint, bool) {
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	if len(parts) == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "missing id"})
		return 0, false
	}
	n, err := strconv.ParseUint(parts[len(parts)-1], 10, 64)
	if err != nil || n == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return 0, false
	}
	return uint(n), true
}

package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	// caseBodyMaxBytes bounds every case mutation body.
	caseBodyMaxBytes = 32 << 10
	// caseNoteMaxBytes bounds one note body (the body itself is never audited).
	caseNoteMaxBytes = 16 << 10
	// caseTagMaxBytes bounds one tag.
	caseTagMaxBytes = 64
	// caseAssigneeMax bounds the assignee username snapshot.
	caseAssigneeMax = 128
	// caseLinksPerType bounds the links returned for one evidence type.
	caseLinksPerType = 200
	// caseNotesPage bounds the notes returned on the detail view; the total is
	// returned alongside so the UI can say how much is hidden.
	caseNotesPage = 100
)

// errCaseTargetNotFound hides a cross-organization link target behind a 404.
var errCaseTargetNotFound = errors.New("case link target not found")

// CaseHandler serves the case list/detail pages and the case JSON API.
type CaseHandler struct {
	gdb *db.DB
	log *slog.Logger
}

// NewCaseHandler creates a CaseHandler.
func NewCaseHandler(gdb *db.DB, log *slog.Logger) *CaseHandler {
	return &CaseHandler{gdb: gdb, log: log}
}

// caseRow is a case with its projected tags and link count for list views.
type caseRow struct {
	db.Case
	Tags      []string `json:"tags"`
	LinkCount int64    `json:"link_count"`
}

// caseLinkRow is a stored link resolved to a display label and target URL.
type caseLinkRow struct {
	db.CaseLink
	Label   string `json:"label"`
	Href    string `json:"href"`
	AltHref string `json:"alt_href,omitempty"`
}

// caseLinkGroup is one evidence type with its bounded rows and total count.
type caseLinkGroup struct {
	Type  string        `json:"type"`
	Total int           `json:"total"`
	Links []caseLinkRow `json:"links"`
}

// caseDetail is the bounded detail payload shared by the page and the API.
type caseDetail struct {
	Case       db.Case         `json:"case"`
	Tags       []string        `json:"tags"`
	LinkGroups []caseLinkGroup `json:"link_groups"`
	Notes      []db.CaseNote   `json:"notes"`
	NoteTotal  int64           `json:"note_total"`
}

// caseID parses one path value as a positive id. It writes a JSON error and
// returns false when invalid.
func caseID(w http.ResponseWriter, r *http.Request, name string) (uint, bool) {
	n, err := strconv.ParseUint(r.PathValue(name), 10, 64)
	if err != nil || n == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid " + name})
		return 0, false
	}
	return uint(n), true
}

// decodeCaseJSON bounds a case mutation body to 32 KiB before decoding.
func decodeCaseJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, caseBodyMaxBytes)
	return decodeJSON(w, r, v)
}

func validateCaseTitle(raw string) (string, error) {
	title := strings.TrimSpace(raw)
	if title == "" {
		return "", errors.New("title is required")
	}
	if utf8.RuneCountInString(title) > db.CaseTitleMax {
		return "", fmt.Errorf("title must be at most %d characters", db.CaseTitleMax)
	}
	return title, nil
}

func validateCaseAssignee(raw string) (string, error) {
	assignee := strings.TrimSpace(raw)
	if utf8.RuneCountInString(assignee) > caseAssigneeMax {
		return "", fmt.Errorf("assignee must be at most %d characters", caseAssigneeMax)
	}
	return assignee, nil
}

func normalizeCaseStatus(raw string) (string, error) {
	status := strings.ToLower(strings.TrimSpace(raw))
	if status == "" {
		return db.CaseStatusOpen, nil
	}
	if !db.ValidCaseStatus(status) {
		return "", fmt.Errorf("invalid status %q", raw)
	}
	return status, nil
}

func normalizeCaseSeverity(raw string) (string, error) {
	severity := strings.ToLower(strings.TrimSpace(raw))
	if severity == "" {
		return db.CaseSeverityMedium, nil
	}
	if !db.ValidCaseSeverity(severity) {
		return "", fmt.Errorf("invalid severity %q", raw)
	}
	return severity, nil
}

// normalizeCaseTag lower-cases and bounds a tag. Lower-casing makes adding
// "Phish" and "phish" the same idempotent operation.
func normalizeCaseTag(raw string) (string, error) {
	tag := strings.ToLower(strings.TrimSpace(raw))
	if tag == "" {
		return "", errors.New("tag is required")
	}
	if len(tag) > caseTagMaxBytes {
		return "", fmt.Errorf("tag must be at most %d bytes", caseTagMaxBytes)
	}
	for _, r := range tag {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("tag contains control characters")
		}
	}
	return tag, nil
}

func validateCaseNote(raw string) (string, error) {
	body := strings.TrimSpace(raw)
	if body == "" {
		return "", errors.New("note body is required")
	}
	if len(body) > caseNoteMaxBytes {
		return "", fmt.Errorf("note must be at most %d bytes", caseNoteMaxBytes)
	}
	return body, nil
}

// caseAudit builds one case audit row. ResourceID is the case id.
func caseAudit(r *http.Request, orgID, caseID uint, action string, details map[string]any) *db.EnterpriseAuditLog {
	entry := &db.EnterpriseAuditLog{
		OrganizationID: orgID,
		Actor:          actorFromRequest(r),
		Action:         action,
		ResourceType:   "case",
		ResourceID:     strconv.FormatUint(uint64(caseID), 10),
		Details:        db.AuditDetails(details),
	}
	if sess := auth.SessionFromContext(r); sess != nil {
		entry.UserID = sess.UserID
		entry.IPAddress = sess.IPAddr
	}
	return entry
}

// caseQuery applies the list filters. Organization scoping is not a filter the
// caller can clear.
func (h *CaseHandler) caseQuery(r *http.Request) (*gorm.DB, map[string]string) {
	applied := map[string]string{}
	q := h.gdb.Model(&db.Case{}).Where("cases.organization_id = ?", requestOrgID(r))
	query := r.URL.Query()

	if v := strings.ToLower(strings.TrimSpace(query.Get("status"))); v != "" && db.ValidCaseStatus(v) {
		q = q.Where("cases.status = ?", v)
		applied["status"] = v
	}
	if v := strings.ToLower(strings.TrimSpace(query.Get("severity"))); v != "" && db.ValidCaseSeverity(v) {
		q = q.Where("cases.severity = ?", v)
		applied["severity"] = v
	}
	if v := strings.TrimSpace(query.Get("assignee")); v != "" {
		q = q.Where("cases.assignee = ?", v)
		applied["assignee"] = v
	}
	if v := strings.TrimSpace(query.Get("tag")); v != "" {
		if tag, err := normalizeCaseTag(v); err == nil {
			q = q.Joins("JOIN case_tags ON case_tags.case_id = cases.id AND case_tags.tag = ?", tag)
			applied["tag"] = tag
		}
	}
	if v := strings.TrimSpace(query.Get("q")); v != "" {
		q = q.Where(db.LikeClause(q, "cases.title"), "%"+escapeLike(v)+"%")
		applied["q"] = v
	}
	if v := strings.TrimSpace(query.Get("from_date")); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("cases.updated_at >= ?", t)
			applied["from_date"] = v
		}
	}
	if v := strings.TrimSpace(query.Get("to_date")); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			q = q.Where("cases.updated_at <= ?", t.Add(24*time.Hour-time.Second))
			applied["to_date"] = v
		}
	}
	return q, applied
}

// casePageURL keeps every active filter in a pagination link.
func casePageURL(r *http.Request, page, limit int) string {
	if page < 1 {
		return ""
	}
	v := r.URL.Query()
	v.Set("page", strconv.Itoa(page))
	v.Del("limit")
	v.Set("page_size", strconv.Itoa(limit))
	return r.URL.Path + "?" + v.Encode()
}

// caseRows projects tags and link counts for many cases with two bounded
// queries instead of one per row.
func (h *CaseHandler) caseRows(cases []db.Case) ([]caseRow, error) {
	ids := make([]uint, len(cases))
	for i := range cases {
		ids[i] = cases[i].ID
	}
	tags, err := db.LoadCaseTags(h.gdb.DB, ids)
	if err != nil {
		return nil, err
	}
	counts := map[uint]int64{}
	if len(ids) > 0 {
		var rows []struct {
			CaseID uint
			Count  int64
		}
		if err := h.gdb.Model(&db.CaseLink{}).
			Select("case_id, COUNT(*) AS count").
			Where("case_id IN ?", ids).Group("case_id").Scan(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			counts[row.CaseID] = row.Count
		}
	}
	rows := make([]caseRow, len(cases))
	for i := range cases {
		row := caseRow{Case: cases[i], Tags: tags[cases[i].ID], LinkCount: counts[cases[i].ID]}
		if row.Tags == nil {
			row.Tags = []string{}
		}
		rows[i] = row
	}
	return rows, nil
}

// GetCases handles GET /cases: the server-rendered case list.
func (h *CaseHandler) GetCases(w http.ResponseWriter, r *http.Request) {
	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit

	base, applied := h.caseQuery(r)
	var total int64
	if err := base.Count(&total).Error; err != nil {
		http.Error(w, "case lookup failed", http.StatusInternalServerError)
		return
	}
	var cases []db.Case
	if err := base.Order("cases.updated_at DESC, cases.id DESC").
		Limit(limit).Offset(offset).Find(&cases).Error; err != nil {
		http.Error(w, "case lookup failed", http.StatusInternalServerError)
		return
	}
	rows, err := h.caseRows(cases)
	if err != nil {
		http.Error(w, "case lookup failed", http.StatusInternalServerError)
		return
	}
	pages := totalPages(total, limit)
	data := map[string]interface{}{
		"CSRFToken":       csrfNonceFromCookie(r),
		"Cases":           rows,
		"Total":           total,
		"Page":            page,
		"Limit":           limit,
		"Pages":           pages,
		"PrevURL":         casePageURL(r, page-1, limit),
		"NextURL":         casePageURL(r, page+1, limit),
		"Filters":         applied,
		"StatusOptions":   db.CaseStatuses,
		"SeverityOptions": db.CaseSeverities,
		"Nav":             "cases",
	}
	if page >= pages {
		data["NextURL"] = ""
	}
	web.Render(w, r, "cases.html", data)
}

// GetCase handles GET /cases/{id}: the case detail page.
func (h *CaseHandler) GetCase(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || n == 0 {
		http.Error(w, "invalid case id", http.StatusBadRequest)
		return
	}
	c, err := db.FindCase(h.gdb.DB, requestOrgID(r), uint(n))
	if err != nil {
		http.Error(w, "case lookup failed", http.StatusInternalServerError)
		return
	}
	if c == nil {
		http.NotFound(w, r)
		return
	}
	detail, err := h.loadCaseDetail(c)
	if err != nil {
		http.Error(w, "case lookup failed", http.StatusInternalServerError)
		return
	}
	web.Render(w, r, "case_detail.html", map[string]interface{}{
		"CSRFToken":       csrfNonceFromCookie(r),
		"Case":            detail.Case,
		"Tags":            detail.Tags,
		"LinkGroups":      detail.LinkGroups,
		"Notes":           detail.Notes,
		"NoteTotal":       detail.NoteTotal,
		"StatusOptions":   db.CaseStatuses,
		"SeverityOptions": db.CaseSeverities,
		"LinkTypeOptions": db.CaseLinkTypes,
		"Nav":             "cases",
	})
}

// ListCases handles GET /api/cases.
func (h *CaseHandler) ListCases(w http.ResponseWriter, r *http.Request) {
	page, limit := paginationParams(r, 50)
	offset := (page - 1) * limit

	q, applied := h.caseQuery(r)
	var total int64
	if err := q.Count(&total).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case lookup failed"})
		return
	}
	var cases []db.Case
	if err := q.Order("cases.updated_at DESC, cases.id DESC").
		Limit(limit).Offset(offset).Find(&cases).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case lookup failed"})
		return
	}
	rows, err := h.caseRows(cases)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case lookup failed"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"total":   total,
		"page":    page,
		"pages":   totalPages(total, limit),
		"limit":   limit,
		"filters": applied,
		"cases":   rows,
	})
}

// CreateCase handles POST /api/cases.
func (h *CaseHandler) CreateCase(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title    string `json:"title"`
		Status   string `json:"status"`
		Severity string `json:"severity"`
		Assignee string `json:"assignee"`
	}
	if !decodeCaseJSON(w, r, &req) {
		return
	}
	title, err := validateCaseTitle(req.Title)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	status, err := normalizeCaseStatus(req.Status)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	severity, err := normalizeCaseSeverity(req.Severity)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	assignee, err := validateCaseAssignee(req.Assignee)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	orgID := requestOrgID(r)
	c := db.Case{
		OrganizationID: orgID,
		Title:          title,
		Status:         status,
		Severity:       severity,
		Assignee:       assignee,
		CreatedBy:      actorFromRequest(r),
	}
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Create(&c).Error; err != nil {
			return err
		}
		return tx.Create(caseAudit(r, orgID, c.ID, db.ActionCaseOpened, map[string]any{
			"title": title, "status": status, "severity": severity, "assignee": assignee,
		})).Error
	}); err != nil {
		h.logError("case create failed", c.ID, err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case create failed"})
		return
	}
	respondJSON(w, http.StatusCreated, c)
}

// GetCaseAPI handles GET /api/cases/{id}.
func (h *CaseHandler) GetCaseAPI(w http.ResponseWriter, r *http.Request) {
	id, ok := caseID(w, r, "id")
	if !ok {
		return
	}
	c, err := db.FindCase(h.gdb.DB, requestOrgID(r), id)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case lookup failed"})
		return
	}
	if c == nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
		return
	}
	detail, err := h.loadCaseDetail(c)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case lookup failed"})
		return
	}
	respondJSON(w, http.StatusOK, detail)
}

// UpdateCase handles PATCH /api/cases/{id}. Every changed field produces one
// CASE_UPDATED audit row carrying the old and new value.
func (h *CaseHandler) UpdateCase(w http.ResponseWriter, r *http.Request) {
	id, ok := caseID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Title    *string `json:"title"`
		Status   *string `json:"status"`
		Severity *string `json:"severity"`
		Assignee *string `json:"assignee"`
	}
	if !decodeCaseJSON(w, r, &req) {
		return
	}
	if req.Title == nil && req.Status == nil && req.Severity == nil && req.Assignee == nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "no fields to update"})
		return
	}
	type change struct{ field, old, new string }
	var changes []change
	if req.Title != nil {
		title, err := validateCaseTitle(*req.Title)
		if err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		req.Title = &title
	}
	if req.Status != nil {
		status, err := normalizeCaseStatus(*req.Status)
		if err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		req.Status = &status
	}
	if req.Severity != nil {
		severity, err := normalizeCaseSeverity(*req.Severity)
		if err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		req.Severity = &severity
	}
	if req.Assignee != nil {
		assignee, err := validateCaseAssignee(*req.Assignee)
		if err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		req.Assignee = &assignee
	}

	orgID := requestOrgID(r)
	now := time.Now().UTC()
	var updated db.Case
	err := h.gdb.Write(func(tx *gorm.DB) error {
		var c db.Case
		if err := tx.Where("id = ? AND organization_id = ?", id, orgID).First(&c).Error; err != nil {
			return err
		}
		updates := map[string]any{}
		compare := func(field, oldValue, newValue string) {
			if oldValue == newValue {
				return
			}
			updates[field] = newValue
			changes = append(changes, change{field: field, old: oldValue, new: newValue})
		}
		if req.Title != nil {
			compare("title", c.Title, *req.Title)
		}
		if req.Status != nil {
			compare("status", c.Status, *req.Status)
		}
		if req.Severity != nil {
			compare("severity", c.Severity, *req.Severity)
		}
		if req.Assignee != nil {
			compare("assignee", c.Assignee, *req.Assignee)
		}
		if len(updates) > 0 {
			updates["updated_at"] = now
			if err := tx.Model(&db.Case{}).Where("id = ? AND organization_id = ?", c.ID, orgID).
				Updates(updates).Error; err != nil {
				return err
			}
			for _, ch := range changes {
				if err := tx.Create(caseAudit(r, orgID, c.ID, db.ActionCaseUpdated, map[string]any{
					"field": ch.field, "old": ch.old, "new": ch.new,
				})).Error; err != nil {
					return err
				}
			}
		}
		return tx.First(&updated, c.ID).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
		return
	}
	if err != nil {
		h.logError("case update failed", id, err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case update failed"})
		return
	}
	tags, _ := db.LoadCaseTags(h.gdb.DB, []uint{updated.ID})
	row := caseRow{Case: updated, Tags: tags[updated.ID]}
	if row.Tags == nil {
		row.Tags = []string{}
	}
	respondJSON(w, http.StatusOK, row)
}

// AddNote handles POST /api/cases/{id}/notes. Notes are append-only.
func (h *CaseHandler) AddNote(w http.ResponseWriter, r *http.Request) {
	id, ok := caseID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if !decodeCaseJSON(w, r, &req) {
		return
	}
	body, err := validateCaseNote(req.Body)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	orgID := requestOrgID(r)
	now := time.Now().UTC()
	var note db.CaseNote
	err = h.gdb.Write(func(tx *gorm.DB) error {
		var c db.Case
		if err := tx.Where("id = ? AND organization_id = ?", id, orgID).First(&c).Error; err != nil {
			return err
		}
		note = db.CaseNote{CaseID: c.ID, Author: actorFromRequest(r), Body: body, CreatedAt: now}
		if err := tx.Create(&note).Error; err != nil {
			return err
		}
		if err := db.BumpCaseUpdated(tx, c.ID, now); err != nil {
			return err
		}
		// The audit payload records the note id and length, never the body.
		return tx.Create(caseAudit(r, orgID, c.ID, db.ActionCaseNoteAdded, map[string]any{
			"note_id": note.ID, "length": len(body),
		})).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
		return
	}
	if err != nil {
		h.logError("case note add failed", id, err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case note add failed"})
		return
	}
	respondJSON(w, http.StatusCreated, note)
}

// caseLinkTargetExists validates that the linked evidence belongs to the
// caller's organization, so a case can never reference another tenant's data.
func (h *CaseHandler) caseLinkTargetExists(orgID uint, linkType string, linkID uint) (bool, error) {
	var model any
	switch linkType {
	case db.CaseLinkScan:
		model = &db.Scan{}
	case db.CaseLinkCampaign:
		model = &db.Campaign{}
	case db.CaseLinkATOEvent:
		model = &db.ATOEvent{}
	case db.CaseLinkReport:
		model = &db.UserReport{}
	case db.CaseLinkAudit:
		model = &db.EnterpriseAuditLog{}
	default:
		return false, nil
	}
	var count int64
	if err := h.gdb.Model(model).Where("id = ? AND organization_id = ?", linkID, orgID).Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}

// AddLink handles POST /api/cases/{id}/links. Adding an already-linked target
// is idempotent for the same case and a conflict for a different one.
func (h *CaseHandler) AddLink(w http.ResponseWriter, r *http.Request) {
	id, ok := caseID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		LinkType string `json:"link_type"`
		LinkID   uint   `json:"link_id"`
	}
	if !decodeCaseJSON(w, r, &req) {
		return
	}
	linkType := strings.ToLower(strings.TrimSpace(req.LinkType))
	if !db.ValidCaseLinkType(linkType) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid link_type"})
		return
	}
	if req.LinkID == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "link_id is required"})
		return
	}
	orgID := requestOrgID(r)
	exists, err := h.caseLinkTargetExists(orgID, linkType, req.LinkID)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case link target lookup failed"})
		return
	}
	if !exists {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "case link target not found"})
		return
	}

	now := time.Now().UTC()
	var link db.CaseLink
	var created, conflict bool
	err = h.gdb.Write(func(tx *gorm.DB) error {
		var c db.Case
		if err := tx.Where("id = ? AND organization_id = ?", id, orgID).First(&c).Error; err != nil {
			return err
		}
		link = db.CaseLink{
			CaseID: c.ID, LinkType: linkType, LinkID: req.LinkID,
			AddedBy: actorFromRequest(r), CreatedAt: now,
		}
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&link)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			// Lost a race (or already linked): resolve the owner.
			if err := tx.Where("link_type = ? AND link_id = ?", linkType, req.LinkID).First(&link).Error; err != nil {
				return err
			}
			var owner db.Case
			if err := tx.First(&owner, link.CaseID).Error; err != nil {
				return err
			}
			if owner.OrganizationID != orgID {
				return errCaseTargetNotFound
			}
			if link.CaseID != c.ID {
				conflict = true
			}
			return nil
		}
		created = true
		if err := db.BumpCaseUpdated(tx, c.ID, now); err != nil {
			return err
		}
		return tx.Create(caseAudit(r, orgID, c.ID, db.ActionCaseLinkAdded, map[string]any{
			"link_type": linkType, "link_id": req.LinkID,
		})).Error
	})
	switch {
	case errors.Is(err, errCaseTargetNotFound):
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "case link target not found"})
	case errors.Is(err, gorm.ErrRecordNotFound):
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
	case err != nil:
		h.logError("case link add failed", id, err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case link add failed"})
	case conflict:
		respondJSON(w, http.StatusConflict, map[string]string{"error": "evidence is already linked to another case"})
	case created:
		respondJSON(w, http.StatusCreated, link)
	default:
		respondJSON(w, http.StatusOK, link)
	}
}

// RemoveLink handles DELETE /api/cases/{id}/links/{linkID} where linkID is the
// case_links row id.
func (h *CaseHandler) RemoveLink(w http.ResponseWriter, r *http.Request) {
	id, ok := caseID(w, r, "id")
	if !ok {
		return
	}
	linkID, ok := caseID(w, r, "linkID")
	if !ok {
		return
	}
	orgID := requestOrgID(r)
	now := time.Now().UTC()
	err := h.gdb.Write(func(tx *gorm.DB) error {
		var c db.Case
		if err := tx.Where("id = ? AND organization_id = ?", id, orgID).First(&c).Error; err != nil {
			return err
		}
		var link db.CaseLink
		if err := tx.Where("id = ? AND case_id = ?", linkID, c.ID).First(&link).Error; err != nil {
			return err
		}
		if err := tx.Delete(&link).Error; err != nil {
			return err
		}
		if err := db.BumpCaseUpdated(tx, c.ID, now); err != nil {
			return err
		}
		return tx.Create(caseAudit(r, orgID, c.ID, db.ActionCaseLinkRemoved, map[string]any{
			"link_type": link.LinkType, "link_id": link.LinkID,
		})).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "case link not found"})
		return
	}
	if err != nil {
		h.logError("case link remove failed", id, err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case link remove failed"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AddTag handles POST /api/cases/{id}/tags. Re-adding a tag is a no-op.
func (h *CaseHandler) AddTag(w http.ResponseWriter, r *http.Request) {
	id, ok := caseID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Tag string `json:"tag"`
	}
	if !decodeCaseJSON(w, r, &req) {
		return
	}
	tag, err := normalizeCaseTag(req.Tag)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	orgID := requestOrgID(r)
	now := time.Now().UTC()
	var added bool
	err = h.gdb.Write(func(tx *gorm.DB) error {
		var c db.Case
		if err := tx.Where("id = ? AND organization_id = ?", id, orgID).First(&c).Error; err != nil {
			return err
		}
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).
			Create(&db.CaseTag{CaseID: c.ID, Tag: tag})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return nil
		}
		added = true
		if err := db.BumpCaseUpdated(tx, c.ID, now); err != nil {
			return err
		}
		return tx.Create(caseAudit(r, orgID, c.ID, db.ActionCaseTagAdded, map[string]any{"tag": tag})).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "case not found"})
		return
	}
	if err != nil {
		h.logError("case tag add failed", id, err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case tag add failed"})
		return
	}
	status := http.StatusOK
	if added {
		status = http.StatusCreated
	}
	respondJSON(w, status, map[string]string{"tag": tag})
}

// RemoveTag handles DELETE /api/cases/{id}/tags/{tag}.
func (h *CaseHandler) RemoveTag(w http.ResponseWriter, r *http.Request) {
	id, ok := caseID(w, r, "id")
	if !ok {
		return
	}
	tag, err := normalizeCaseTag(r.PathValue("tag"))
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	orgID := requestOrgID(r)
	now := time.Now().UTC()
	err = h.gdb.Write(func(tx *gorm.DB) error {
		var c db.Case
		if err := tx.Where("id = ? AND organization_id = ?", id, orgID).First(&c).Error; err != nil {
			return err
		}
		res := tx.Where("case_id = ? AND tag = ?", c.ID, tag).Delete(&db.CaseTag{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}
		if err := db.BumpCaseUpdated(tx, c.ID, now); err != nil {
			return err
		}
		return tx.Create(caseAudit(r, orgID, c.ID, db.ActionCaseTagRemoved, map[string]any{"tag": tag})).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "case tag not found"})
		return
	}
	if err != nil {
		h.logError("case tag remove failed", id, err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "case tag remove failed"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// loadCaseDetail builds the bounded detail payload: tags, at most
// caseLinksPerType links per evidence type with their totals, and the last
// caseNotesPage notes with the total count.
func (h *CaseHandler) loadCaseDetail(c *db.Case) (*caseDetail, error) {
	tags, err := db.LoadCaseTags(h.gdb.DB, []uint{c.ID})
	if err != nil {
		return nil, err
	}
	detail := &caseDetail{Case: *c, Tags: tags[c.ID]}
	if detail.Tags == nil {
		detail.Tags = []string{}
	}
	for _, linkType := range db.CaseLinkTypes {
		group := caseLinkGroup{Type: linkType, Links: []caseLinkRow{}}
		var groupTotal int64
		if err := h.gdb.Model(&db.CaseLink{}).
			Where("case_id = ? AND link_type = ?", c.ID, linkType).
			Count(&groupTotal).Error; err != nil {
			return nil, err
		}
		group.Total = int(groupTotal)
		var links []db.CaseLink
		if err := h.gdb.Where("case_id = ? AND link_type = ?", c.ID, linkType).
			Order("id ASC").Limit(caseLinksPerType).Find(&links).Error; err != nil {
			return nil, err
		}
		if len(links) > 0 {
			rows, err := h.resolveCaseLinks(c.OrganizationID, linkType, links)
			if err != nil {
				return nil, err
			}
			group.Links = rows
		}
		detail.LinkGroups = append(detail.LinkGroups, group)
	}
	if err := h.gdb.Model(&db.CaseNote{}).Where("case_id = ?", c.ID).Count(&detail.NoteTotal).Error; err != nil {
		return nil, err
	}
	var notes []db.CaseNote
	if err := h.gdb.Where("case_id = ?", c.ID).Order("id DESC").Limit(caseNotesPage).
		Find(&notes).Error; err != nil {
		return nil, err
	}
	slices.Reverse(notes)
	detail.Notes = notes
	if detail.Notes == nil {
		detail.Notes = []db.CaseNote{}
	}
	return detail, nil
}

// resolveCaseLinks maps one page of links to display rows with one target
// query for the whole group (never one query per link).
func (h *CaseHandler) resolveCaseLinks(orgID uint, linkType string, links []db.CaseLink) ([]caseLinkRow, error) {
	ids := make([]uint, len(links))
	for i := range links {
		ids[i] = links[i].LinkID
	}
	type target struct {
		label   string
		href    string
		altHref string
	}
	targets := map[uint]target{}
	switch linkType {
	case db.CaseLinkScan:
		var rows []struct {
			ID      uint
			Subject string
			Sender  string `gorm:"column:sender"`
			Verdict string
		}
		if err := h.gdb.Model(&db.Scan{}).
			Select("id, subject, \"from\" AS sender, verdict").
			Where("id IN ? AND organization_id = ?", ids, orgID).Scan(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			label := row.Subject
			if label == "" {
				label = "(no subject)"
			}
			if row.Verdict != "" {
				label = row.Verdict + ": " + label
			}
			targets[row.ID] = target{
				label:   label,
				href:    fmt.Sprintf("/?scan=%d", row.ID),
				altHref: fmt.Sprintf("/api/eml/%d", row.ID),
			}
		}
	case db.CaseLinkCampaign:
		var rows []db.Campaign
		if err := h.gdb.Where("id IN ? AND organization_id = ?", ids, orgID).Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			label := row.Key
			if row.Verdict != "" {
				label = row.Verdict + " campaign: " + label
			}
			targets[row.ID] = target{label: label, href: fmt.Sprintf("/campaigns/%d", row.ID)}
		}
	case db.CaseLinkATOEvent:
		var rows []db.ATOEvent
		if err := h.gdb.Where("id IN ? AND organization_id = ?", ids, orgID).Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			targets[row.ID] = target{
				label: fmt.Sprintf("%s · %s (%s)", row.Kind, row.MailboxAddress, row.Severity),
				href:  "/ato?mailbox=" + url.QueryEscape(row.MailboxAddress),
			}
		}
	case db.CaseLinkReport:
		var rows []db.UserReport
		if err := h.gdb.Where("id IN ? AND organization_id = ?", ids, orgID).Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			label := row.MessageID
			if label == "" {
				label = row.ReporterEmail
			}
			if label == "" {
				label = fmt.Sprintf("report #%d", row.ID)
			}
			href := "/reports"
			if row.MessageID != "" {
				href += "?q=" + url.QueryEscape(row.MessageID)
			}
			targets[row.ID] = target{label: label, href: href}
		}
	case db.CaseLinkAudit:
		var rows []db.EnterpriseAuditLog
		if err := h.gdb.Where("id IN ? AND organization_id = ?", ids, orgID).Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			targets[row.ID] = target{
				label: fmt.Sprintf("%s by %s", row.Action, row.Actor),
				href:  "/audit",
			}
		}
	}
	out := make([]caseLinkRow, len(links))
	for i, link := range links {
		row := caseLinkRow{CaseLink: link}
		if t, ok := targets[link.LinkID]; ok {
			row.Label, row.Href, row.AltHref = t.label, t.href, t.altHref
		} else {
			row.Label = fmt.Sprintf("%s #%d (missing)", link.LinkType, link.LinkID)
		}
		out[i] = row
	}
	return out, nil
}

// caseIDsForLinks batch-maps evidence ids to case ids for one link type. It is
// used by the campaign and ATO pages to show case badges without N+1 queries.
func caseIDsForLinks(gdb *db.DB, orgID uint, linkType string, linkIDs []uint) (map[uint]uint, error) {
	out := map[uint]uint{}
	if len(linkIDs) == 0 {
		return out, nil
	}
	var rows []struct {
		LinkID uint
		CaseID uint
	}
	if err := gdb.Table("case_links").
		Select("case_links.link_id, case_links.case_id").
		Joins("JOIN cases ON cases.id = case_links.case_id").
		Where("case_links.link_type = ? AND case_links.link_id IN ? AND cases.organization_id = ?",
			linkType, linkIDs, orgID).
		Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.LinkID] = row.CaseID
	}
	return out, nil
}

func (h *CaseHandler) logError(msg string, id uint, err error) {
	if h.log != nil {
		h.log.Error(msg, "case_id", id, "err", err)
	}
}

package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
)

// SavedSearchHandler stores reusable scan filter sets per user and shares them
// within one organization. Every endpoint is organization-scoped; mutation is
// limited to the owner or an administrator.
type SavedSearchHandler struct {
	gdb        *db.DB
	middleware *auth.Middleware
	log        *slog.Logger
}

// NewSavedSearchHandler creates a SavedSearchHandler.
func NewSavedSearchHandler(gdb *db.DB, middleware *auth.Middleware, log *slog.Logger) *SavedSearchHandler {
	return &SavedSearchHandler{gdb: gdb, middleware: middleware, log: log}
}

// savedSearchCaller returns the session identity used for ownership and
// auditing. Missing sessions (direct handler tests) degrade to user 0, the
// legacy single-tenant owner, exactly like requestOrgID.
func savedSearchCaller(r *http.Request) (orgID, userID uint, username string, isAdmin bool) {
	orgID = requestOrgID(r)
	if sess := auth.SessionFromContext(r); sess != nil {
		userID = sess.UserID
		username = sess.Username
		isAdmin = sess.Role == db.RoleAdmin
	}
	return
}

// savedSearchID parses the {id} path value.
func savedSearchID(w http.ResponseWriter, r *http.Request) (uint, bool) {
	n, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || n == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return 0, false
	}
	return uint(n), true
}

// validateSavedSearchName trims and bounds a display name to 1-128 characters.
func validateSavedSearchName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 128 {
		return "", errors.New("name must be 1-128 characters")
	}
	return name, nil
}

// List handles GET /api/saved-searches: the caller's own searches plus the
// organization's shared ones.
func (h *SavedSearchHandler) List(w http.ResponseWriter, r *http.Request) {
	orgID, userID, _, _ := savedSearchCaller(r)
	rows, err := h.gdb.ListSavedSearchesForUser(orgID, userID)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list saved searches"})
		return
	}
	// Re-validate at apply time: a search saved by an older build may carry
	// filters this build no longer understands, and the picker applies the
	// returned query verbatim. Unknown keys are dropped, not fatal.
	for i := range rows {
		if query, err := db.RevalidateSavedSearchQuery(rows[i].Query); err == nil {
			rows[i].Query = query
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{"saved_searches": rows})
}

// Create handles POST /api/saved-searches for any authenticated role.
func (h *SavedSearchHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Query  string `json:"query"`
		Shared bool   `json:"shared"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	name, err := validateSavedSearchName(req.Name)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	query, err := db.CanonicalScanFilterQuery(req.Query)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	orgID, userID, username, _ := savedSearchCaller(r)
	search := db.SavedSearch{
		OrganizationID: orgID,
		OwnerID:        userID,
		Owner:          username,
		Name:           name,
		Query:          query,
		Shared:         req.Shared,
	}
	if err := h.gdb.CreateSavedSearch(&search); err != nil {
		if errors.Is(err, db.ErrDuplicateName) {
			respondJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save search"})
		return
	}
	h.audit(r, db.ActionSavedSearchCreated, &search)
	respondJSON(w, http.StatusCreated, search)
}

// Update handles PATCH /api/saved-searches/{id}. Only the owner or an
// organization administrator may change a search.
func (h *SavedSearchHandler) Update(w http.ResponseWriter, r *http.Request) {
	id, ok := savedSearchID(w, r)
	if !ok {
		return
	}
	orgID, userID, _, isAdmin := savedSearchCaller(r)
	search, err := h.gdb.GetSavedSearch(orgID, id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "saved search not found"})
		return
	}
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load saved search"})
		return
	}
	if search.OwnerID != userID && !isAdmin {
		respondJSON(w, http.StatusForbidden, map[string]string{"error": "only the owner or an administrator can change this search"})
		return
	}

	var req struct {
		Name   *string `json:"name"`
		Query  *string `json:"query"`
		Shared *bool   `json:"shared"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == nil && req.Query == nil && req.Shared == nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "no fields to update"})
		return
	}
	if req.Name != nil {
		name, err := validateSavedSearchName(*req.Name)
		if err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		search.Name = name
	}
	if req.Query != nil {
		query, err := db.CanonicalScanFilterQuery(*req.Query)
		if err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		search.Query = query
	}
	if req.Shared != nil {
		search.Shared = *req.Shared
	}
	if err := h.gdb.UpdateSavedSearch(orgID, search); err != nil {
		if errors.Is(err, db.ErrDuplicateName) || errors.Is(err, gorm.ErrDuplicatedKey) {
			respondJSON(w, http.StatusConflict, map[string]string{"error": db.ErrDuplicateName.Error()})
			return
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			respondJSON(w, http.StatusNotFound, map[string]string{"error": "saved search not found"})
			return
		}
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update saved search"})
		return
	}
	h.audit(r, db.ActionSavedSearchUpdated, search)
	respondJSON(w, http.StatusOK, search)
}

// Delete handles DELETE /api/saved-searches/{id}. Only the owner or an
// organization administrator may delete a search.
func (h *SavedSearchHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id, ok := savedSearchID(w, r)
	if !ok {
		return
	}
	orgID, userID, _, isAdmin := savedSearchCaller(r)
	search, err := h.gdb.GetSavedSearch(orgID, id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "saved search not found"})
		return
	}
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load saved search"})
		return
	}
	if search.OwnerID != userID && !isAdmin {
		respondJSON(w, http.StatusForbidden, map[string]string{"error": "only the owner or an administrator can delete this search"})
		return
	}
	if err := h.gdb.DeleteSavedSearch(orgID, id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			respondJSON(w, http.StatusNotFound, map[string]string{"error": "saved search not found"})
			return
		}
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete saved search"})
		return
	}
	h.audit(r, db.ActionSavedSearchDeleted, search)
	w.WriteHeader(http.StatusNoContent)
}

// audit appends one enterprise-audit row. The payload is redacted by
// SavedSearchAuditDetails: filter names and a query digest, never raw values.
func (h *SavedSearchHandler) audit(r *http.Request, action string, search *db.SavedSearch) {
	orgID, userID, username, _ := savedSearchCaller(r)
	actor := "user:" + username
	if username == "" {
		actor = "user:unknown"
	}
	ip := ""
	if h.middleware != nil {
		ip = h.middleware.ClientIP(r)
	}
	if err := h.gdb.AuditEnterprise(&db.EnterpriseAuditLog{
		OrganizationID: orgID,
		UserID:         userID,
		Actor:          actor,
		Action:         action,
		ResourceType:   "saved_search",
		ResourceID:     strconv.FormatUint(uint64(search.ID), 10),
		IPAddress:      ip,
		UserAgent:      r.UserAgent(),
		Details:        db.SavedSearchAuditDetails(search),
	}); err != nil && h.log != nil {
		h.log.Error("saved search audit write failed", "action", action, "id", search.ID, "err", err)
	}
}

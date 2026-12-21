package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/scim"
)

const (
	// scimMaxBodyBytes caps every SCIM request body. Provisioning payloads are
	// small; the cap bounds memory before any JSON decoding happens.
	scimMaxBodyBytes = 1 << 20
	// scimDefaultPageSize and scimMaxPageSize bound list responses.
	scimDefaultPageSize = 100
	scimMaxPageSize     = 500
)

// SCIMHandler serves the SCIM 2.0 provisioning API. It owns only users and
// groups inside the authenticated token's organization; every query is
// organization-scoped from the token principal, never from the request.
type SCIMHandler struct {
	gdb        *db.DB
	cfg        *config.Config
	sessions   *auth.Store
	middleware *auth.Middleware
	log        *slog.Logger
}

// NewSCIMHandler creates a SCIM protocol handler. sessions may be nil in tests;
// then role changes simply skip session revocation.
func NewSCIMHandler(gdb *db.DB, cfg *config.Config, sessions *auth.Store, middleware *auth.Middleware, log *slog.Logger) *SCIMHandler {
	return &SCIMHandler{gdb: gdb, cfg: cfg, sessions: sessions, middleware: middleware, log: log}
}

// Routes builds the SCIM endpoint tree. The caller mounts it under /scim with
// http.StripPrefix, so patterns here are relative ("/Users").
//
// When SCIM is disabled every path answers a SCIM 404: the feature is off, not
// merely unauthenticated, so the response must not hint that endpoints exist.
func (h *SCIMHandler) Routes(tokenAuth *auth.SCIMTokenAuth) http.Handler {
	if h.cfg == nil || !h.cfg.SCIMEnabled {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.writeError(w, http.StatusNotFound, "", "SCIM provisioning is not enabled")
		})
	}
	mux := http.NewServeMux()
	protect := func(scope string, next http.HandlerFunc) http.HandlerFunc {
		return tokenAuth.Require(h.middleware, func(w http.ResponseWriter, r *http.Request) {
			if scope != "" {
				principal := auth.SCIMPrincipalFromContext(r)
				if principal == nil || !principal.HasScope(scope) {
					h.writeError(w, http.StatusForbidden, "", "the SCIM token lacks the "+scope+" scope")
					return
				}
			}
			next(w, r)
		})
	}

	// Discovery (RFC 7644 §4).
	mux.HandleFunc("GET /ServiceProviderConfig", protect("", h.getServiceProviderConfig))
	mux.HandleFunc("GET /ResourceTypes", protect("", h.getResourceTypes))
	mux.HandleFunc("GET /ResourceTypes/{id}", protect("", h.getResourceType))
	mux.HandleFunc("GET /Schemas", protect("", h.getSchemas))
	mux.HandleFunc("GET /Schemas/{id}", protect("", h.getSchema))

	// Users.
	mux.HandleFunc("GET /Users", protect(auth.SCIMScopeUsersRead, h.listUsers))
	mux.HandleFunc("POST /Users", protect(auth.SCIMScopeUsersWrite, h.createUser))
	mux.HandleFunc("GET /Users/{id}", protect(auth.SCIMScopeUsersRead, h.getUser))
	mux.HandleFunc("PUT /Users/{id}", protect(auth.SCIMScopeUsersWrite, h.putUser))
	mux.HandleFunc("PATCH /Users/{id}", protect(auth.SCIMScopeUsersWrite, h.patchUser))
	mux.HandleFunc("DELETE /Users/{id}", protect(auth.SCIMScopeUsersWrite, h.deleteUser))

	// Groups.
	mux.HandleFunc("GET /Groups", protect(auth.SCIMScopeGroupsRead, h.listGroups))
	mux.HandleFunc("POST /Groups", protect(auth.SCIMScopeGroupsWrite, h.createGroup))
	mux.HandleFunc("GET /Groups/{id}", protect(auth.SCIMScopeGroupsRead, h.getGroup))
	mux.HandleFunc("PUT /Groups/{id}", protect(auth.SCIMScopeGroupsWrite, h.putGroup))
	mux.HandleFunc("PATCH /Groups/{id}", protect(auth.SCIMScopeGroupsWrite, h.patchGroup))
	mux.HandleFunc("DELETE /Groups/{id}", protect(auth.SCIMScopeGroupsWrite, h.deleteGroup))

	// ServeMux answers unknown paths and wrong methods with plain text; the
	// guard rewrites those into SCIM Error documents so IdPs always parse a
	// protocol response.
	return scimGuard(mux)
}

// scimError is a protocol-level failure returned from transaction closures and
// translated into one SCIM Error response by SCIMHandler.fail.
type scimError struct {
	status   int
	scimType string
	detail   string
}

func (e *scimError) Error() string { return e.detail }

func newSCIMError(status int, scimType, detail string) *scimError {
	return &scimError{status: status, scimType: scimType, detail: detail}
}

// fail writes err as a SCIM error. Unknown errors become a generic 500 so
// database or driver text never leaks to the IdP.
func (h *SCIMHandler) fail(w http.ResponseWriter, err error) {
	var se *scimError
	if errors.As(err, &se) {
		h.writeError(w, se.status, se.scimType, se.detail)
		return
	}
	if errors.Is(err, db.ErrLastAdministrator) {
		h.writeError(w, http.StatusConflict, "mutability", db.ErrLastAdministrator.Error())
		return
	}
	if h.log != nil {
		h.log.Error("SCIM request failed", "err", err)
	}
	h.writeError(w, http.StatusInternalServerError, "", "an internal error occurred")
}

// writeJSON writes a SCIM response document.
func (h *SCIMHandler) writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil && h.log != nil {
		h.log.Debug("SCIM response write failed", "err", err)
	}
}

// writeRaw writes an embedded discovery document unchanged.
func (h *SCIMHandler) writeRaw(w http.ResponseWriter, status int, payload []byte) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

// writeError writes one SCIM Error document.
func (h *SCIMHandler) writeError(w http.ResponseWriter, status int, scimType, detail string) {
	h.writeJSON(w, status, scim.NewError(status, scimType, detail))
}

// writeResource writes a resource response with its ETag (and Location when
// creating).
func (h *SCIMHandler) writeResource(w http.ResponseWriter, status int, payload any, etag, location string) {
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
	if location != "" {
		w.Header().Set("Location", location)
	}
	h.writeJSON(w, status, payload)
}

// decode reads at most 1 MiB and unmarshals it into target.
func (h *SCIMHandler) decode(w http.ResponseWriter, r *http.Request, target any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			h.writeError(w, http.StatusRequestEntityTooLarge, "tooMany", "request body exceeds 1 MiB")
			return false
		}
		h.writeError(w, http.StatusBadRequest, "invalidSyntax", "could not read request body")
		return false
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		h.writeError(w, http.StatusBadRequest, "invalidSyntax", "request body is required")
		return false
	}
	if err := json.Unmarshal(body, target); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalidSyntax", "malformed JSON body")
		return false
	}
	return true
}

// decodePatch reads and validates a PATCH envelope.
func (h *SCIMHandler) decodePatch(w http.ResponseWriter, r *http.Request) (*scim.PatchOp, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, scimMaxBodyBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			h.writeError(w, http.StatusRequestEntityTooLarge, "tooMany", "request body exceeds 1 MiB")
			return nil, false
		}
		h.writeError(w, http.StatusBadRequest, "invalidSyntax", "could not read request body")
		return nil, false
	}
	patch, err := scim.ParsePatch(body)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, "invalidSyntax", err.Error())
		return nil, false
	}
	return patch, true
}

// principal returns the authenticated SCIM token principal.
func (h *SCIMHandler) principal(r *http.Request) *auth.SCIMPrincipal {
	return auth.SCIMPrincipalFromContext(r)
}

// orgID returns the token's organization. Routes are only reachable through
// SCIMTokenAuth, so a missing principal is a wiring bug, never a request input.
func (h *SCIMHandler) orgID(r *http.Request) uint {
	if p := h.principal(r); p != nil {
		return p.OrganizationID
	}
	return 0
}

func (h *SCIMHandler) baseURL() string {
	if h.cfg == nil {
		return ""
	}
	return h.cfg.SCIMBaseURL
}

// clientIP is nil-safe so handlers stay usable in unit tests without a
// middleware.
func (h *SCIMHandler) clientIP(r *http.Request) string {
	if h.middleware == nil {
		return ""
	}
	return h.middleware.ClientIP(r)
}

// audit appends one enterprise audit row. It must only be called after the
// transaction it describes has committed: AuditEnterprise opens its own write,
// and nesting it inside gdb.Write deadlocks SQLite's non-reentrant write mutex.
// Details are redacted by construction: callers pass ids, roles and counts,
// never emails or raw tokens.
func (h *SCIMHandler) audit(r *http.Request, action, resourceType, resourceID string, details map[string]any) {
	principal := h.principal(r)
	if principal == nil || h.gdb == nil {
		return
	}
	entry := &db.EnterpriseAuditLog{
		OrganizationID: principal.OrganizationID,
		Actor:          "scim:" + principal.Name,
		Action:         action,
		ResourceType:   resourceType,
		ResourceID:     resourceID,
		IPAddress:      h.clientIP(r),
		UserAgent:      r.UserAgent(),
	}
	if details != nil {
		entry.Details = db.AuditDetails(details)
	}
	if err := h.gdb.AuditEnterprise(entry); err != nil && h.log != nil {
		h.log.Error("SCIM audit write failed", "action", action, "err", err)
	}
}

// pathID parses the {id} path segment.
func scimPathID(r *http.Request) (uint, bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint(n), true
}

// ifMatch reports whether the request's If-Match header accepts etag. A
// missing header (or "*") always matches; weak and strong forms of the same tag
// compare equal because MailHook only issues weak tags.
func ifMatch(r *http.Request, etag string) bool {
	header := strings.TrimSpace(r.Header.Get("If-Match"))
	if header == "" || header == "*" {
		return true
	}
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == etag ||
			strings.TrimPrefix(candidate, "W/") == strings.TrimPrefix(etag, "W/") {
			return true
		}
	}
	return false
}

// pageParams is the parsed startIndex/count pair.
type pageParams struct {
	startIndex int
	count      int
}

// parsePagination validates startIndex (1-based) and count (0..500; 0 returns
// no resources but keeps the totals).
func (h *SCIMHandler) parsePagination(w http.ResponseWriter, r *http.Request) (pageParams, bool) {
	params := pageParams{startIndex: 1, count: scimDefaultPageSize}
	query := r.URL.Query()
	if raw := strings.TrimSpace(query.Get("startIndex")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			h.writeError(w, http.StatusBadRequest, "invalidValue", "startIndex must be a positive integer")
			return params, false
		}
		params.startIndex = n
	}
	if raw := strings.TrimSpace(query.Get("count")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			h.writeError(w, http.StatusBadRequest, "invalidValue", "count must be a non-negative integer")
			return params, false
		}
		if n > scimMaxPageSize {
			n = scimMaxPageSize
		}
		params.count = n
	}
	return params, true
}

// parseSort validates sortBy against a whitelist and returns the SQL column
// and direction. An empty sortBy keeps the caller's default ordering.
func (h *SCIMHandler) parseSort(w http.ResponseWriter, r *http.Request, allowed map[string]string) (column, direction string, ok bool) {
	direction = "ASC"
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sortOrder"))) {
	case "", "ascending":
	case "descending":
		direction = "DESC"
	default:
		h.writeError(w, http.StatusBadRequest, "invalidValue", "sortOrder must be ascending or descending")
		return "", "", false
	}
	sortBy := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sortBy")))
	if sortBy == "" {
		return "", "", true
	}
	column, ok = allowed[sortBy]
	if !ok {
		h.writeError(w, http.StatusBadRequest, "invalidValue", fmt.Sprintf("sortBy %q is not supported", sortBy))
		return "", "", false
	}
	return column, direction, true
}

// highestRole returns the most privileged valid role in values.
func highestRole(values []string) string {
	best := ""
	for _, role := range values {
		role = strings.ToLower(strings.TrimSpace(role))
		if !db.ValidRole(role) {
			continue
		}
		if best == "" || auth.RoleRank(role) > auth.RoleRank(best) {
			best = role
		}
	}
	return best
}

// roleRankOf is the privilege ordering used when several mapped groups grant
// different roles: the highest wins.
func roleRankOf(role string) int { return auth.RoleRank(role) }

// Discovery handlers.

func (h *SCIMHandler) getServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	h.writeRaw(w, http.StatusOK, scim.ServiceProviderConfig())
}

func (h *SCIMHandler) getResourceTypes(w http.ResponseWriter, r *http.Request) {
	h.writeRaw(w, http.StatusOK, scim.ResourceTypes())
}

func (h *SCIMHandler) getResourceType(w http.ResponseWriter, r *http.Request) {
	payload, ok := scim.ResourceTypeByID(r.PathValue("id"))
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "resource type not found")
		return
	}
	h.writeRaw(w, http.StatusOK, payload)
}

func (h *SCIMHandler) getSchemas(w http.ResponseWriter, r *http.Request) {
	h.writeRaw(w, http.StatusOK, scim.Schemas())
}

func (h *SCIMHandler) getSchema(w http.ResponseWriter, r *http.Request) {
	payload, ok := scim.SchemaByID(r.PathValue("id"))
	if !ok {
		h.writeError(w, http.StatusNotFound, "", "schema not found")
		return
	}
	h.writeRaw(w, http.StatusOK, payload)
}

// scimGuard rewrites the ServeMux's plain-text 404/405 responses into SCIM
// Error documents while leaving handler-written responses untouched.
func scimGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&scimGuardWriter{ResponseWriter: w}, r)
	})
}

type scimGuardWriter struct {
	http.ResponseWriter
	swallowed bool
}

func (w *scimGuardWriter) WriteHeader(status int) {
	// Only the ServeMux's own plain-text 404/405 responses are rewritten.
	// Handler-written SCIM errors already set the SCIM content type and must
	// keep their specific detail document.
	if (status == http.StatusNotFound || status == http.StatusMethodNotAllowed) &&
		w.Header().Get("Content-Type") != scim.ContentType {
		w.swallowed = true
		w.Header().Set("Content-Type", scim.ContentType)
		w.ResponseWriter.WriteHeader(status)
		detail := "resource not found"
		if status == http.StatusMethodNotAllowed {
			detail = "method not allowed"
		}
		payload, _ := json.Marshal(scim.NewError(status, "", detail))
		_, _ = w.ResponseWriter.Write(payload)
		return
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *scimGuardWriter) Write(b []byte) (int, error) {
	if w.swallowed {
		return len(b), nil
	}
	// Every SCIM response is JSON: never let a write default to a sniffable
	// text/html content type, which would make echoed IdP values an XSS sink.
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", scim.ContentType)
	}
	return w.ResponseWriter.Write(b)
}

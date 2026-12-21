package handlers

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/ato"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
	"gorm.io/gorm"
)

// ATOHandler serves the account-takeover page, its JSON API and the
// acknowledge/resolve actions.
type ATOHandler struct {
	gdb *db.DB
	log *slog.Logger
}

// NewATOHandler creates an ATOHandler.
func NewATOHandler(gdb *db.DB, log *slog.Logger) *ATOHandler {
	return &ATOHandler{gdb: gdb, log: log}
}

// atoCorrelation is the decoded correlation block stored in event details.
type atoCorrelation struct {
	ScanID  uint   `json:"scan_id"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

// atoEventRow is an event with the human-readable parts of its JSON details
// decoded for the template.
type atoEventRow struct {
	db.ATOEvent
	Reasons     []string
	Targets     []string
	Correlation *atoCorrelation
	CaseID      uint
}

func atoRowFromEvent(event db.ATOEvent) atoEventRow {
	row := atoEventRow{ATOEvent: event}
	if len(event.Details) == 0 {
		return row
	}
	var details struct {
		Reasons     []string        `json:"reasons"`
		Targets     []string        `json:"targets"`
		Correlation *atoCorrelation `json:"correlation"`
	}
	if err := json.Unmarshal(event.Details, &details); err != nil {
		return row
	}
	row.Reasons = details.Reasons
	row.Targets = details.Targets
	row.Correlation = details.Correlation
	return row
}

// atoFilterFromRequest maps query parameters onto a bounded EventFilter.
func atoFilterFromRequest(r *http.Request) (ato.EventFilter, map[string]string) {
	page, limit := paginationParams(r, 50)
	query := r.URL.Query()
	filter := ato.EventFilter{
		OrganizationID: requestOrgID(r),
		Limit:          limit,
		Offset:         (page - 1) * limit,
	}
	applied := map[string]string{}
	if v := strings.ToLower(strings.TrimSpace(query.Get("status"))); v != "" {
		filter.Status = v
		applied["status"] = v
	}
	if v := strings.ToLower(strings.TrimSpace(query.Get("severity"))); v != "" {
		filter.Severity = v
		applied["severity"] = v
	}
	if v := strings.ToLower(strings.TrimSpace(query.Get("kind"))); v != "" {
		filter.Kind = v
		applied["kind"] = v
	}
	if v := strings.TrimSpace(query.Get("mailbox")); v != "" {
		filter.Mailbox = v
		applied["mailbox"] = v
	}
	if v := strings.TrimSpace(query.Get("from_date")); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			filter.From = &t
			applied["from_date"] = v
		}
	}
	if v := strings.TrimSpace(query.Get("to_date")); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			end := t.Add(24*time.Hour - time.Second)
			filter.To = &end
			applied["to_date"] = v
		}
	}
	return filter, applied
}

// GetPage handles GET /ato: the server-rendered ATO view.
func (h *ATOHandler) GetPage(w http.ResponseWriter, r *http.Request) {
	filter, applied := atoFilterFromRequest(r)
	events, total, err := ato.ListEvents(h.gdb, filter)
	if err != nil {
		http.Error(w, "ato event query failed", http.StatusInternalServerError)
		return
	}
	summaries, err := ato.SummarizeMailboxes(h.gdb, filter.OrganizationID)
	if err != nil {
		http.Error(w, "ato summary query failed", http.StatusInternalServerError)
		return
	}
	states, err := ato.ListPollStates(h.gdb, filter.OrganizationID, 100)
	if err != nil {
		http.Error(w, "ato health query failed", http.StatusInternalServerError)
		return
	}
	rows := make([]atoEventRow, 0, len(events))
	for _, event := range events {
		rows = append(rows, atoRowFromEvent(event))
	}
	// One batch query attaches case badges to the whole page (no N+1).
	eventIDs := make([]uint, len(rows))
	for i := range rows {
		eventIDs[i] = rows[i].ATOEvent.ID
	}
	caseIDs, err := caseIDsForLinks(h.gdb, filter.OrganizationID, db.CaseLinkATOEvent, eventIDs)
	if err != nil {
		http.Error(w, "ato case lookup failed", http.StatusInternalServerError)
		return
	}
	for i := range rows {
		rows[i].CaseID = caseIDs[rows[i].ATOEvent.ID]
	}
	page := filter.Offset/filter.Limit + 1
	pages := totalPages(total, filter.Limit)
	data := map[string]interface{}{
		"CSRFToken":       csrfNonceFromCookie(r),
		"Nav":             "ato",
		"Events":          rows,
		"Summaries":       summaries,
		"States":          states,
		"Total":           total,
		"Page":            page,
		"Limit":           filter.Limit,
		"Pages":           pages,
		"PrevURL":         atoPageURL(r, page-1),
		"NextURL":         atoPageURL(r, page+1),
		"Filters":         applied,
		"KindOptions":     ato.Kinds,
		"SeverityOptions": ato.Severities,
		"StatusOptions":   []string{db.ATOStatusOpen, db.ATOStatusAcknowledged, db.ATOStatusResolved},
	}
	if page >= pages {
		data["NextURL"] = ""
	}
	web.Render(w, r, "ato.html", data)
}

// atoPageURL keeps every active filter in a pagination link.
func atoPageURL(r *http.Request, page int) string {
	if page < 1 {
		return ""
	}
	v := r.URL.Query()
	v.Set("page", strconv.Itoa(page))
	return r.URL.Path + "?" + v.Encode()
}

// List handles GET /api/ato.
func (h *ATOHandler) List(w http.ResponseWriter, r *http.Request) {
	filter, _ := atoFilterFromRequest(r)
	events, total, err := ato.ListEvents(h.gdb, filter)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "ato event query failed"})
		return
	}
	summaries, err := ato.SummarizeMailboxes(h.gdb, filter.OrganizationID)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "ato summary query failed"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"total":     total,
		"limit":     filter.Limit,
		"offset":    filter.Offset,
		"events":    events,
		"mailboxes": summaries,
	})
}

// PostAction handles POST /api/ato/{id}/{action} with action acknowledge|resolve.
func (h *ATOHandler) PostAction(w http.ResponseWriter, r *http.Request) {
	rawID := r.PathValue("id")
	parsedID, err := strconv.Atoi(rawID)
	if err != nil || parsedID <= 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ato event id"})
		return
	}
	id := uint(parsedID)
	var status string
	switch strings.ToLower(strings.TrimSpace(r.PathValue("action"))) {
	case "acknowledge", "ack":
		status = db.ATOStatusAcknowledged
	case "resolve":
		status = db.ATOStatusResolved
	default:
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be acknowledge or resolve"})
		return
	}
	event, err := ato.SetEventStatus(h.gdb, requestOrgID(r), uint(id), status, actorFromRequest(r), time.Now().UTC())
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "ato event not found"})
	case errors.Is(err, ato.ErrInvalidStatus):
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, ato.ErrEventResolved):
		respondJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case err != nil:
		h.log.Warn("ato event status update failed", "event_id", id, "err", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "ato event update failed"})
	default:
		respondJSON(w, http.StatusOK, map[string]interface{}{"event": event})
	}
}

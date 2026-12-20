package handlers

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/dmarc"
)

// DMARCHandler serves DMARC aggregate-report analytics. Reports are ingested
// by the mail pipeline; this handler is read-only.
type DMARCHandler struct {
	gdb *db.DB
}

// NewDMARCHandler creates a DMARCHandler.
func NewDMARCHandler(gdb *db.DB) *DMARCHandler {
	return &DMARCHandler{gdb: gdb}
}

// GetSummary handles GET /api/dmarc/summary?domain=&from=&to=.
// from/to are inclusive dates (YYYY-MM-DD or RFC3339) and default to the last
// 30 days; domain filters one report domain.
func (h *DMARCHandler) GetSummary(w http.ResponseWriter, r *http.Request) {
	opts, err := parseDMARCSummaryOptions(r)
	if err != nil {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	summary, err := dmarc.Summarize(h.gdb, opts)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "dmarc summary query failed"})
		return
	}
	respondJSON(w, http.StatusOK, summary)
}

func parseDMARCSummaryOptions(r *http.Request) (dmarc.SummaryOptions, error) {
	opts := dmarc.SummaryOptions{OrganizationID: requestOrgID(r), TopIPs: 10}
	now := time.Now().UTC()
	opts.To = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	opts.From = opts.To.AddDate(0, 0, -30)

	query := r.URL.Query()
	if raw := strings.TrimSpace(query.Get("domain")); raw != "" {
		domain, err := dmarc.NormalizeDomain(raw)
		if err != nil {
			return opts, fmt.Errorf("invalid domain: %w", err)
		}
		opts.Domain = domain
	}
	if raw := strings.TrimSpace(query.Get("from")); raw != "" {
		parsed, err := parseDMARCDate(raw)
		if err != nil {
			return opts, fmt.Errorf("invalid from: %w", err)
		}
		opts.From = parsed
	}
	if raw := strings.TrimSpace(query.Get("to")); raw != "" {
		parsed, err := parseDMARCDate(raw)
		if err != nil {
			return opts, fmt.Errorf("invalid to: %w", err)
		}
		opts.To = parsed
	}
	if opts.From.After(opts.To) {
		return opts, fmt.Errorf("from must not be after to")
	}
	return opts, nil
}

// parseDMARCDate accepts a date (interpreted as UTC) or an RFC3339 timestamp.
func parseDMARCDate(value string) (time.Time, error) {
	if parsed, err := time.Parse("2006-01-02", value); err == nil {
		return parsed.UTC(), nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("want YYYY-MM-DD or RFC3339")
	}
	return parsed.UTC(), nil
}

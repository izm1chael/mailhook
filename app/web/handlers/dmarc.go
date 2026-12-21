package handlers

import (
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/dmarc"
	"github.com/izm1chael/mailhook/web"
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

// GetPage handles GET /dmarc: the server-rendered DMARC dashboard. It parses
// the same query options and calls the same dmarc.Summarize query as
// GetSummary, so the page and the JSON API always report identical numbers.
func (h *DMARCHandler) GetPage(w http.ResponseWriter, r *http.Request) {
	opts, filterErr := parseDMARCSummaryOptions(r)
	if filterErr != nil {
		// A page should still render with defaults instead of a bare 400.
		opts = dmarc.SummaryOptions{OrganizationID: requestOrgID(r), TopIPs: dmarcPageTopIPs}
	}
	summary, err := dmarc.Summarize(h.gdb, opts)
	if err != nil {
		http.Error(w, "dmarc summary query failed", http.StatusInternalServerError)
		return
	}
	from, _ := time.Parse("2006-01-02", summary.From)
	to, _ := time.Parse("2006-01-02", summary.To)

	reports, err := h.listReports(opts.OrganizationID, summary.Domain, from, to)
	if err != nil {
		http.Error(w, "dmarc report query failed", http.StatusInternalServerError)
		return
	}
	dispositions, err := h.dispositionBreakdown(opts.OrganizationID, summary.Domain, from, to, summary.TopFailingIPs)
	if err != nil {
		http.Error(w, "dmarc disposition query failed", http.StatusInternalServerError)
		return
	}
	topIPs := make([]dmarcPageIP, 0, len(summary.TopFailingIPs))
	for _, ip := range summary.TopFailingIPs {
		topIPs = append(topIPs, dmarcPageIP{FailingIP: ip, Dispositions: dispositions[ip.SourceIP]})
	}

	web.Render(w, r, "dmarc.html", map[string]interface{}{
		"CSRFToken":   csrfNonceFromCookie(r),
		"Nav":         "dmarc",
		"Summary":     summary,
		"Totals":      summary.Totals,
		"PassRate":    dmarcPassRate(summary.Totals),
		"Trend":       dmarcTrendRows(summary.Trend),
		"Domains":     dmarcDomainRows(summary.PerDomainDay),
		"TopIPs":      topIPs,
		"Reports":     reports,
		"ReportLimit": dmarcPageReportLimit,
		"Filters": map[string]string{
			"domain": summary.Domain,
			"from":   summary.From,
			"to":     summary.To,
		},
		"FilterError": filterErr,
		"HasData":     summary.Totals.Messages > 0,
	})
}

const (
	dmarcPageTopIPs      = 10
	dmarcPageReportLimit = 50
)

// dmarcPageReport is one stored aggregate report plus totals computed from its
// records.
type dmarcPageReport struct {
	Report      db.DMARCAggregateReport
	Messages    int64
	Pass        int64
	Fail        int64
	Quarantined int64
	Rejected    int64
}

// dmarcPageDomain is the per-domain total over the selected range.
type dmarcPageDomain struct {
	Domain string
	dmarc.Counts
	PassRate float64
}

// dmarcPageTrend is one day of the trend with bar widths scaled to the busiest
// day so the CSS bars are comparable across rows.
type dmarcPageTrend struct {
	dmarc.TrendPoint
	PassPct int
	FailPct int
}

// dmarcDispositionCounts is a deterministic disposition breakdown; ranging over
// a map in a template would render in random order.
type dmarcDispositionCounts struct {
	None       int64
	Quarantine int64
	Reject     int64
	Other      int64
}

// dmarcPageIP is a top failing source IP with its disposition breakdown.
type dmarcPageIP struct {
	dmarc.FailingIP
	Dispositions dmarcDispositionCounts
}

// listReports loads the newest aggregate reports for the same range and domain
// filter as the summary, with their records, and precomputes per-report totals.
func (h *DMARCHandler) listReports(orgID uint, domain string, from, to time.Time) ([]dmarcPageReport, error) {
	query := h.gdb.Preload("Records").
		Where("organization_id = ?", orgID).
		Where("date_begin >= ? AND date_begin < ?", from, to.AddDate(0, 0, 1))
	if domain != "" {
		query = query.Where("domain = ?", domain)
	}
	var reports []db.DMARCAggregateReport
	if err := query.Order("date_begin desc, id desc").Limit(dmarcPageReportLimit).Find(&reports).Error; err != nil {
		return nil, err
	}
	rows := make([]dmarcPageReport, 0, len(reports))
	for _, report := range reports {
		row := dmarcPageReport{Report: report}
		for _, record := range report.Records {
			dkim := strings.EqualFold(record.DKIMResult, "pass")
			spf := strings.EqualFold(record.SPFResult, "pass")
			row.Messages += record.Count
			if dkim || spf {
				row.Pass += record.Count
			} else {
				row.Fail += record.Count
			}
			switch strings.ToLower(strings.TrimSpace(record.Disposition)) {
			case "quarantine":
				row.Quarantined += record.Count
			case "reject":
				row.Rejected += record.Count
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// dispositionBreakdown sums records by source IP and disposition for the top
// failing IPs. The dmarc package has no query for this yet, so it is scoped here
// with the same organization/date/domain predicates as Summarize.
func (h *DMARCHandler) dispositionBreakdown(orgID uint, domain string, from, to time.Time, ips []dmarc.FailingIP) (map[string]dmarcDispositionCounts, error) {
	breakdown := make(map[string]dmarcDispositionCounts, len(ips))
	if len(ips) == 0 {
		return breakdown, nil
	}
	sourceIPs := make([]string, 0, len(ips))
	for _, ip := range ips {
		sourceIPs = append(sourceIPs, ip.SourceIP)
	}
	type dispositionRow struct {
		SourceIP    string
		Disposition string
		Count       int64
	}
	var rows []dispositionRow
	query := h.gdb.Model(&db.DMARCRecord{}).
		Select("dmarc_records.source_ip AS source_ip, dmarc_records.disposition AS disposition, SUM(dmarc_records.count) AS count").
		Joins("JOIN dmarc_aggregate_reports ON dmarc_aggregate_reports.id = dmarc_records.report_id").
		Where("dmarc_aggregate_reports.organization_id = ?", orgID).
		Where("dmarc_aggregate_reports.date_begin >= ? AND dmarc_aggregate_reports.date_begin < ?", from, to.AddDate(0, 0, 1)).
		Where("dmarc_records.source_ip IN ?", sourceIPs).
		Group("dmarc_records.source_ip, dmarc_records.disposition")
	if domain != "" {
		query = query.Where("dmarc_aggregate_reports.domain = ?", domain)
	}
	if err := query.Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		counts := breakdown[row.SourceIP]
		switch strings.ToLower(strings.TrimSpace(row.Disposition)) {
		case "", "none":
			counts.None += row.Count
		case "quarantine":
			counts.Quarantine += row.Count
		case "reject":
			counts.Reject += row.Count
		default:
			counts.Other += row.Count
		}
		breakdown[row.SourceIP] = counts
	}
	return breakdown, nil
}

// dmarcPassRate is the share of messages that passed DMARC (aligned DKIM or SPF).
func dmarcPassRate(counts dmarc.Counts) float64 {
	if counts.Messages == 0 {
		return 0
	}
	return float64(counts.DMARCPass) / float64(counts.Messages) * 100
}

// dmarcDomainRows folds per-domain-day buckets into one row per domain.
func dmarcDomainRows(points []dmarc.DomainDay) []dmarcPageDomain {
	totals := make(map[string]dmarc.Counts, len(points))
	for _, point := range points {
		counts := totals[point.Domain]
		counts.Messages += point.Messages
		counts.DMARCPass += point.DMARCPass
		counts.DMARCFail += point.DMARCFail
		counts.DKIMPass += point.DKIMPass
		counts.SPFPass += point.SPFPass
		counts.BothPass += point.BothPass
		counts.Quarantined += point.Quarantined
		counts.Rejected += point.Rejected
		totals[point.Domain] = counts
	}
	rows := make([]dmarcPageDomain, 0, len(totals))
	for domain, counts := range totals {
		rows = append(rows, dmarcPageDomain{Domain: domain, Counts: counts, PassRate: dmarcPassRate(counts)})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Messages != rows[j].Messages {
			return rows[i].Messages > rows[j].Messages
		}
		return rows[i].Domain < rows[j].Domain
	})
	return rows
}

// dmarcTrendRows adds stacked pass/fail bar widths to each trend point.
func dmarcTrendRows(points []dmarc.TrendPoint) []dmarcPageTrend {
	var maxMessages int64 = 1
	for _, point := range points {
		if point.Messages > maxMessages {
			maxMessages = point.Messages
		}
	}
	rows := make([]dmarcPageTrend, 0, len(points))
	for _, point := range points {
		total := int(math.Round(float64(point.Messages) / float64(maxMessages) * 100))
		pass := 0
		if point.Messages > 0 {
			pass = int(math.Round(float64(point.DMARCPass) / float64(point.Messages) * float64(total)))
		}
		rows = append(rows, dmarcPageTrend{TrendPoint: point, PassPct: pass, FailPct: total - pass})
	}
	return rows
}

// csrfNonceFromCookie returns the nonce half of the signed CSRF cookie. The
// DMARC page is read-only and has no middleware of its own; login already
// issued the cookie, and an absent cookie simply leaves the meta tag empty.
func csrfNonceFromCookie(r *http.Request) string {
	cookie, err := r.Cookie("mailhook_csrf")
	if err != nil {
		return ""
	}
	parts := strings.SplitN(cookie.Value, ".", 2)
	if len(parts) != 2 {
		return ""
	}
	return parts[0]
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

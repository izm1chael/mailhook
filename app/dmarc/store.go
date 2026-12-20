package dmarc

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// StoreReport persists one parsed report and its records. It is idempotent:
// a report with the same (organization, report_id, domain, date_begin) is
// stored once. The bool result reports whether this call inserted the report
// (false means it was a duplicate). A duplicate never inserts partial records.
func StoreReport(gdb *db.DB, organizationID uint, source string, report *Report) (bool, error) {
	if gdb == nil {
		return false, errors.New("dmarc: database is nil")
	}
	if report == nil {
		return false, errors.New("dmarc: report is nil")
	}
	if report.ReportID == "" || report.Policy.Domain == "" {
		return false, errors.New("dmarc: report_id and policy domain are required")
	}

	row := &db.DMARCAggregateReport{
		OrganizationID:  organizationID,
		ReportID:        report.ReportID,
		OrgName:         report.OrgName,
		Domain:          report.Policy.Domain,
		DateBegin:       report.DateBegin.UTC(),
		DateEnd:         report.DateEnd.UTC(),
		Policy:          report.Policy.P,
		SubdomainPolicy: report.Policy.SP,
		NP:              report.Policy.NP,
		ADKIM:           report.Policy.ADKIM,
		ASPF:            report.Policy.ASPF,
		FO:              report.Policy.FO,
		Pct:             report.Policy.Pct,
		Source:          source,
		ReporterEmail:   report.ReporterEmail,
	}
	for _, record := range report.Records {
		row.Records = append(row.Records, db.DMARCRecord{
			SourceIP:      record.SourceIP,
			Count:         record.Count,
			Disposition:   record.Disposition,
			DKIMResult:    record.DKIMResult,
			SPFResult:     record.SPFResult,
			HeaderFrom:    record.HeaderFrom,
			EnvelopeFrom:  record.EnvelopeFrom,
			ReasonType:    record.ReasonType,
			ReasonComment: record.ReasonComment,
		})
	}

	inserted := false
	err := gdb.Write(func(tx *gorm.DB) error {
		result := tx.Omit(clause.Associations).Clauses(clause.OnConflict{
			Columns: []clause.Column{
				{Name: "organization_id"}, {Name: "report_id"},
				{Name: "domain"}, {Name: "date_begin"},
			},
			DoNothing: true,
		}).Create(row)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return nil // duplicate: keep the existing report and its records
		}
		inserted = true
		if len(row.Records) == 0 {
			return nil
		}
		for i := range row.Records {
			row.Records[i].ReportID = row.ID
		}
		return tx.CreateInBatches(row.Records, 100).Error
	})
	if err != nil {
		return false, fmt.Errorf("dmarc: store report: %w", err)
	}
	return inserted, nil
}

// SummaryOptions scopes one summary query. From and To are inclusive days;
// zero values default to the last 30 days ending today (UTC).
type SummaryOptions struct {
	OrganizationID uint
	Domain         string
	From           time.Time
	To             time.Time
	TopIPs         int
}

// Counts is the pass/fail breakdown for a set of DMARC records. DMARCPass is
// the RFC 7489 aligned result: the record passed when either the aligned DKIM
// or the aligned SPF check passed (policy_evaluated dkim/spf).
type Counts struct {
	Messages    int64 `json:"messages"`
	DMARCPass   int64 `json:"dmarc_pass"`
	DMARCFail   int64 `json:"dmarc_fail"`
	DKIMPass    int64 `json:"dkim_pass"`
	SPFPass     int64 `json:"spf_pass"`
	BothPass    int64 `json:"both_pass"`
	Quarantined int64 `json:"quarantined"`
	Rejected    int64 `json:"rejected"`
}

// DomainDay is the per-domain, per-day aggregation bucket.
type DomainDay struct {
	Domain string `json:"domain"`
	Date   string `json:"date"` // YYYY-MM-DD
	Counts
}

// TrendPoint is the all-domains total for one day.
type TrendPoint struct {
	Date string `json:"date"` // YYYY-MM-DD
	Counts
}

// FailingIP aggregates records that failed DMARC for one source IP.
type FailingIP struct {
	SourceIP string `json:"source_ip"`
	Messages int64  `json:"messages"`
	Failures int64  `json:"failures"`
	DKIMPass int64  `json:"dkim_pass"`
	SPFPass  int64  `json:"spf_pass"`
}

// Summary is the JSON payload of GET /api/dmarc/summary.
type Summary struct {
	Domain        string       `json:"domain,omitempty"`
	From          string       `json:"from"`
	To            string       `json:"to"`
	Totals        Counts       `json:"totals"`
	PerDomainDay  []DomainDay  `json:"per_domain_day"`
	Trend         []TrendPoint `json:"trend"`
	TopFailingIPs []FailingIP  `json:"top_failing_ips"`
}

const (
	defaultTopIPs = 10
	maxTopIPs     = 100
)

// Summarize aggregates stored DMARC records for one organization over an
// inclusive date range. All aggregation happens after a single indexed join
// query, so the result is deterministic and portable across SQLite versions.
func Summarize(gdb *db.DB, opts SummaryOptions) (*Summary, error) {
	if gdb == nil {
		return nil, errors.New("dmarc: database is nil")
	}
	now := time.Now().UTC()
	to := dayStart(opts.To)
	if opts.To.IsZero() {
		to = dayStart(now)
	}
	from := dayStart(opts.From)
	if opts.From.IsZero() {
		from = to.AddDate(0, 0, -30)
	}
	if from.After(to) {
		return nil, errors.New("dmarc: from must not be after to")
	}
	topIPs := opts.TopIPs
	if topIPs <= 0 {
		topIPs = defaultTopIPs
	}
	if topIPs > maxTopIPs {
		topIPs = maxTopIPs
	}
	domain := opts.Domain
	if domain != "" {
		normalized, err := NormalizeDomain(domain)
		if err != nil {
			return nil, fmt.Errorf("dmarc: summary domain: %w", err)
		}
		domain = normalized
	}

	var rows []dmarcRecordRow
	query := gdb.Model(&db.DMARCRecord{}).
		Select("dmarc_aggregate_reports.domain AS domain, "+
			"dmarc_aggregate_reports.date_begin AS date_begin, "+
			"dmarc_records.source_ip AS source_ip, dmarc_records.count AS count, "+
			"dmarc_records.disposition AS disposition, dmarc_records.dkim_result AS dkim_result, "+
			"dmarc_records.spf_result AS spf_result").
		Joins("JOIN dmarc_aggregate_reports ON dmarc_aggregate_reports.id = dmarc_records.report_id").
		Where("dmarc_aggregate_reports.organization_id = ?", opts.OrganizationID).
		Where("dmarc_aggregate_reports.date_begin >= ? AND dmarc_aggregate_reports.date_begin < ?",
			from, to.AddDate(0, 0, 1))
	if domain != "" {
		query = query.Where("dmarc_aggregate_reports.domain = ?", domain)
	}
	if err := query.Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("dmarc: summary query: %w", err)
	}

	summary := &Summary{
		Domain:        domain,
		From:          from.Format("2006-01-02"),
		To:            to.Format("2006-01-02"),
		PerDomainDay:  []DomainDay{},
		Trend:         []TrendPoint{},
		TopFailingIPs: []FailingIP{},
	}
	domainDay := make(map[string]*DomainDay)
	trend := make(map[string]*TrendPoint)
	ips := make(map[string]*FailingIP)
	for _, row := range rows {
		date := row.DateBegin.UTC().Format("2006-01-02")
		dkim, spf := equalPass(row.DKIMResult), equalPass(row.SPFResult)
		key := row.Domain + "\x00" + date
		bucket, ok := domainDay[key]
		if !ok {
			bucket = &DomainDay{Domain: row.Domain, Date: date}
			domainDay[key] = bucket
		}
		bucket.add(row.Count, dkim, spf, row.Disposition)
		summary.Totals.add(row.Count, dkim, spf, row.Disposition)

		point, ok := trend[date]
		if !ok {
			point = &TrendPoint{Date: date}
			trend[date] = point
		}
		point.add(row.Count, dkim, spf, row.Disposition)

		ip, ok := ips[row.SourceIP]
		if !ok {
			ip = &FailingIP{SourceIP: row.SourceIP}
			ips[row.SourceIP] = ip
		}
		ip.Messages += row.Count
		if dkim {
			ip.DKIMPass += row.Count
		}
		if spf {
			ip.SPFPass += row.Count
		}
		if !dkim && !spf {
			ip.Failures += row.Count
		}
	}

	for _, bucket := range domainDay {
		summary.PerDomainDay = append(summary.PerDomainDay, *bucket)
	}
	sort.Slice(summary.PerDomainDay, func(i, j int) bool {
		if summary.PerDomainDay[i].Date != summary.PerDomainDay[j].Date {
			return summary.PerDomainDay[i].Date < summary.PerDomainDay[j].Date
		}
		return summary.PerDomainDay[i].Domain < summary.PerDomainDay[j].Domain
	})
	for _, point := range trend {
		summary.Trend = append(summary.Trend, *point)
	}
	sort.Slice(summary.Trend, func(i, j int) bool { return summary.Trend[i].Date < summary.Trend[j].Date })

	var failing []FailingIP
	for _, ip := range ips {
		if ip.Failures > 0 {
			failing = append(failing, *ip)
		}
	}
	sort.Slice(failing, func(i, j int) bool {
		if failing[i].Failures != failing[j].Failures {
			return failing[i].Failures > failing[j].Failures
		}
		if failing[i].Messages != failing[j].Messages {
			return failing[i].Messages > failing[j].Messages
		}
		return failing[i].SourceIP < failing[j].SourceIP
	})
	if len(failing) > topIPs {
		failing = failing[:topIPs]
	}
	if failing == nil {
		failing = []FailingIP{}
	}
	summary.TopFailingIPs = failing
	return summary, nil
}

func dayStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

func equalPass(result string) bool {
	return strings.EqualFold(strings.TrimSpace(result), "pass")
}

// dmarcRecordRow is the joined projection scanned by Summarize.
type dmarcRecordRow struct {
	Domain      string
	DateBegin   time.Time
	SourceIP    string
	Count       int64
	Disposition string
	DKIMResult  string
	SPFResult   string
}

func (c *Counts) add(count int64, dkimPass, spfPass bool, disposition string) {
	c.Messages += count
	if dkimPass {
		c.DKIMPass += count
	}
	if spfPass {
		c.SPFPass += count
	}
	if dkimPass && spfPass {
		c.BothPass += count
	}
	if dkimPass || spfPass {
		c.DMARCPass += count
	} else {
		c.DMARCFail += count
	}
	switch strings.ToLower(strings.TrimSpace(disposition)) {
	case "quarantine":
		c.Quarantined += count
	case "reject":
		c.Rejected += count
	}
}

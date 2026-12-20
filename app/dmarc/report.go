// Package dmarc parses DMARC aggregate (RUA) reports as defined by RFC 7489
// (updated by RFC 9990), decodes the XML/gzip/zip attachment forms reporters
// send, and persists queried summaries.
package dmarc

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"net"
	"strings"
	"time"
)

// DefaultMaxReportBytes caps a decompressed aggregate report. Reporters send
// small XML documents; anything larger is treated as a decompression bomb.
const DefaultMaxReportBytes int64 = 10 << 20

// Policy is the policy_published section: the domain's published DMARC policy.
type Policy struct {
	Domain string
	ADKIM  string // adkim: r (relaxed, default) or s (strict)
	ASPF   string // aspf: r or s
	P      string // p: none | quarantine | reject
	SP     string // sp: subdomain policy
	NP     string // np: non-existent subdomain policy (RFC 9990)
	FO     string // fo: failure reporting options
	Pct    int    // pct: percentage of messages the policy applies to (0 = absent)
}

// Record is one validated <record> row: one source IP's aggregate result.
type Record struct {
	SourceIP      string
	Count         int64
	Disposition   string // none | quarantine | reject
	DKIMResult    string // policy_evaluated/dkim: pass | fail | ...
	SPFResult     string // policy_evaluated/spf: pass | fail | ...
	HeaderFrom    string
	EnvelopeFrom  string
	ReasonType    string
	ReasonComment string
}

// RecordError describes one invalid <record> that was skipped. The remaining
// records of the same report are still returned.
type RecordError struct {
	Record int // zero-based position in the report
	Reason string
}

func (e RecordError) Error() string {
	return fmt.Sprintf("record %d: %s", e.Record, e.Reason)
}

// Report is a normalized aggregate report. Domains are lowercased with the
// trailing root dot removed and source IPs are canonicalized.
type Report struct {
	ReportID         string
	OrgName          string
	ReporterEmail    string
	ExtraContactInfo string
	DateBegin        time.Time
	DateEnd          time.Time
	Policy           Policy
	Records          []Record
	RecordErrors     []RecordError
	// Errors carries <error> diagnostics embedded by the reporter.
	Errors []string
}

// xmlFeedback mirrors the RFC 7489 Appendix C aggregate report schema.
type xmlFeedback struct {
	XMLName         xml.Name           `xml:"feedback"`
	ReportMetadata  xmlReportMetadata  `xml:"report_metadata"`
	PolicyPublished xmlPolicyPublished `xml:"policy_published"`
	Records         []xmlRecord        `xml:"record"`
}

type xmlReportMetadata struct {
	OrgName          string       `xml:"org_name"`
	Email            string       `xml:"email"`
	ExtraContactInfo string       `xml:"extra_contact_info"`
	ReportID         string       `xml:"report_id"`
	DateRange        xmlDateRange `xml:"date_range"`
	Errors           []string     `xml:"error"`
}

type xmlDateRange struct {
	Begin *int64 `xml:"begin"`
	End   *int64 `xml:"end"`
}

type xmlPolicyPublished struct {
	Domain string `xml:"domain"`
	ADKIM  string `xml:"adkim"`
	ASPF   string `xml:"aspf"`
	P      string `xml:"p"`
	SP     string `xml:"sp"`
	NP     string `xml:"np"`
	FO     string `xml:"fo"`
	Pct    *int   `xml:"pct"`
}

type xmlRecord struct {
	Row         xmlRow         `xml:"row"`
	Identifiers xmlIdentifiers `xml:"identifiers"`
}

type xmlRow struct {
	SourceIP        string             `xml:"source_ip"`
	Count           *int64             `xml:"count"`
	PolicyEvaluated xmlPolicyEvaluated `xml:"policy_evaluated"`
}

type xmlPolicyEvaluated struct {
	Disposition string      `xml:"disposition"`
	DKIM        string      `xml:"dkim"`
	SPF         string      `xml:"spf"`
	Reasons     []xmlReason `xml:"reason"`
}

type xmlReason struct {
	Type    string `xml:"type"`
	Comment string `xml:"comment"`
}

type xmlIdentifiers struct {
	HeaderFrom   string `xml:"header_from"`
	EnvelopeFrom string `xml:"envelope_from"`
	EnvelopeTo   string `xml:"envelope_to"`
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// ParseXML parses one aggregate report XML document. Report-level problems
// (missing metadata, malformed XML) are returned as an error; a bad <record>
// is collected in Report.RecordErrors so the other records survive.
func ParseXML(doc []byte) (*Report, error) {
	doc = bytes.TrimPrefix(doc, utf8BOM)
	var feedback xmlFeedback
	if err := xml.Unmarshal(doc, &feedback); err != nil {
		return nil, fmt.Errorf("dmarc: malformed XML: %w", err)
	}

	report := &Report{
		ReportID:         strings.TrimSpace(feedback.ReportMetadata.ReportID),
		OrgName:          strings.TrimSpace(feedback.ReportMetadata.OrgName),
		ReporterEmail:    strings.TrimSpace(feedback.ReportMetadata.Email),
		ExtraContactInfo: strings.TrimSpace(feedback.ReportMetadata.ExtraContactInfo),
		Errors:           feedback.ReportMetadata.Errors,
	}
	if report.OrgName == "" {
		return nil, fmt.Errorf("dmarc: report_metadata/org_name is required")
	}
	if report.ReportID == "" {
		return nil, fmt.Errorf("dmarc: report_metadata/report_id is required")
	}
	begin, end := feedback.ReportMetadata.DateRange.Begin, feedback.ReportMetadata.DateRange.End
	if begin == nil || *begin <= 0 {
		return nil, fmt.Errorf("dmarc: report_metadata/date_range/begin is required")
	}
	if end == nil || *end <= 0 {
		return nil, fmt.Errorf("dmarc: report_metadata/date_range/end is required")
	}
	if *end < *begin {
		return nil, fmt.Errorf("dmarc: report_metadata/date_range/end is before begin")
	}
	report.DateBegin = time.Unix(*begin, 0).UTC()
	report.DateEnd = time.Unix(*end, 0).UTC()

	domain, err := NormalizeDomain(feedback.PolicyPublished.Domain)
	if err != nil {
		return nil, fmt.Errorf("dmarc: policy_published/domain: %w", err)
	}
	report.Policy = Policy{
		Domain: domain,
		ADKIM:  strings.ToLower(strings.TrimSpace(feedback.PolicyPublished.ADKIM)),
		ASPF:   strings.ToLower(strings.TrimSpace(feedback.PolicyPublished.ASPF)),
		P:      strings.ToLower(strings.TrimSpace(feedback.PolicyPublished.P)),
		SP:     strings.ToLower(strings.TrimSpace(feedback.PolicyPublished.SP)),
		NP:     strings.ToLower(strings.TrimSpace(feedback.PolicyPublished.NP)),
		FO:     strings.TrimSpace(feedback.PolicyPublished.FO),
	}
	if feedback.PolicyPublished.Pct != nil {
		report.Policy.Pct = *feedback.PolicyPublished.Pct
	}

	for i, record := range feedback.Records {
		parsed, err := parseRecord(record)
		if err != nil {
			report.RecordErrors = append(report.RecordErrors, RecordError{Record: i, Reason: err.Error()})
			continue
		}
		report.Records = append(report.Records, parsed)
	}
	return report, nil
}

func parseRecord(record xmlRecord) (Record, error) {
	sourceIP, err := NormalizeIP(record.Row.SourceIP)
	if err != nil {
		return Record{}, err
	}
	if record.Row.Count == nil {
		return Record{}, fmt.Errorf("row/count is required")
	}
	if *record.Row.Count < 0 {
		return Record{}, fmt.Errorf("row/count must not be negative")
	}
	// A report is a summary of real mail; a count above 2^31-1 is hostile or
	// corrupt. Rejecting it keeps later aggregation from overflowing int64.
	const maxRecordCount = int64(1<<31 - 1)
	if *record.Row.Count > maxRecordCount {
		return Record{}, fmt.Errorf("row/count %d exceeds the maximum %d", *record.Row.Count, maxRecordCount)
	}
	dkim := normalizeResult(record.Row.PolicyEvaluated.DKIM)
	if dkim == "" {
		return Record{}, fmt.Errorf("row/policy_evaluated/dkim is required")
	}
	spf := normalizeResult(record.Row.PolicyEvaluated.SPF)
	if spf == "" {
		return Record{}, fmt.Errorf("row/policy_evaluated/spf is required")
	}
	headerFrom, err := NormalizeDomain(record.Identifiers.HeaderFrom)
	if err != nil {
		return Record{}, fmt.Errorf("identifiers/header_from: %w", err)
	}

	parsed := Record{
		SourceIP:     sourceIP,
		Count:        *record.Row.Count,
		Disposition:  strings.ToLower(strings.TrimSpace(record.Row.PolicyEvaluated.Disposition)),
		DKIMResult:   dkim,
		SPFResult:    spf,
		HeaderFrom:   headerFrom,
		EnvelopeFrom: normalizeEnvelopeFrom(record.Identifiers.EnvelopeFrom),
	}
	if len(record.Row.PolicyEvaluated.Reasons) > 0 {
		parsed.ReasonType = strings.ToLower(strings.TrimSpace(record.Row.PolicyEvaluated.Reasons[0].Type))
		parsed.ReasonComment = strings.TrimSpace(record.Row.PolicyEvaluated.Reasons[0].Comment)
	}
	return parsed, nil
}

// normalizeResult lowercases an authentication result token and collapses the
// empty value so callers can distinguish "absent" from a real result.
func normalizeResult(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

// NormalizeDomain lowercases a domain and strips the trailing root dot.
func NormalizeDomain(value string) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(value))
	domain = strings.TrimSuffix(domain, ".")
	switch {
	case domain == "":
		return "", fmt.Errorf("domain is empty")
	case len(domain) > 253:
		return "", fmt.Errorf("domain is too long")
	case strings.ContainsAny(domain, " \t\r\n@<>"):
		return "", fmt.Errorf("invalid domain %q", domain)
	}
	return domain, nil
}

// NormalizeIP canonicalizes an IPv4/IPv6 source address.
func NormalizeIP(value string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return "", fmt.Errorf("invalid source_ip %q", value)
	}
	return ip.String(), nil
}

// normalizeEnvelopeFrom lowercases an envelope sender, which may be a bare
// domain or a full address, and strips a trailing dot from its domain part.
func normalizeEnvelopeFrom(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if at := strings.LastIndexByte(value, '@'); at >= 0 {
		return value[:at+1] + strings.TrimSuffix(value[at+1:], ".")
	}
	return strings.TrimSuffix(value, ".")
}

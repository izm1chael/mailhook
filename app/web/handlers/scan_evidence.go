package handlers

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/policy"
	"gorm.io/datatypes"
)

// Bounds for the evidence payload returned by GetScan. A scan row can hold
// megabytes of scanner JSON, so the drawer gets a bounded, typed summary
// instead of the raw columns: every collection is capped and long strings are
// shortened.
const (
	evidenceMaxString        = 300
	evidenceMaxDetail        = 600
	evidenceMaxSignals       = 50
	evidenceMaxGroups        = 20
	evidenceMaxPolicyMatches = 20
	evidenceMaxURLHits       = 25
	evidenceMaxResolvedHits  = 25
	evidenceMaxNRDHits       = 25
	evidenceMaxScannedURLs   = 100
	evidenceMaxAttachments   = 25
	evidenceMaxYARA          = 25
	evidenceMaxVT            = 25
	evidenceMaxMB            = 25
	evidenceMaxSmuggling     = 10
	evidenceMaxHiddenText    = 10
	evidenceMaxOLE           = 25
	evidenceMaxPDF           = 25
	evidenceMaxPDFQR         = 25
	evidenceMaxSandbox       = 10
	evidenceMaxRspamd        = 50
)

// ScanEvidence is the typed display payload for the scan drawer's "Why was
// this flagged?" and "Scanner evidence" panels. Values are parsed from the
// scan's JSON columns server-side so the UI never has to JSON.parse raw blobs.
type ScanEvidence struct {
	Signals          []EvidenceSignalGroup   `json:"Signals"`
	SignalTotal      int                     `json:"SignalTotal"`
	SignalScore      float64                 `json:"SignalScore"`
	SeverityCounts   []EvidenceSeverityCount `json:"SeverityCounts"`
	SignalsTruncated bool                    `json:"SignalsTruncated"`

	PolicyMatches  []EvidencePolicyMatch `json:"PolicyMatches"`
	PolicyTotal    int                   `json:"PolicyTotal"`
	PolicyExpanded bool                  `json:"PolicyExpanded"`

	Auth          []EvidenceAuth         `json:"Auth"`
	RspamdSymbols []EvidenceRspamdSymbol `json:"RspamdSymbols"`

	URLHits             []EvidenceURLHit      `json:"URLHits"`
	ResolvedURLHits     []EvidenceResolvedURL `json:"ResolvedURLHits"`
	NRDHits             []EvidenceNRDHit      `json:"NRDHits"`
	ScannedURLs         []string              `json:"ScannedURLs"`
	ScannedURLsTotal    int                   `json:"ScannedURLsTotal"`
	ScannedURLsExpanded bool                  `json:"ScannedURLsExpanded"`

	Attachments          []EvidenceAttachment `json:"Attachments"`
	AttachmentsTruncated bool                 `json:"AttachmentsTruncated"`

	YARAMatches []string           `json:"YARAMatches"`
	VTResults   []EvidenceVTResult `json:"VTResults"`
	MBResults   []EvidenceMBResult `json:"MBResults"`

	HTMLSmuggling []EvidenceHTMLSmuggling `json:"HTMLSmuggling"`
	HiddenText    []EvidenceHiddenText    `json:"HiddenText"`
	IPReputation  *EvidenceIPReputation   `json:"IPReputation,omitempty"`

	OLEFindings    []EvidenceOLEFinding    `json:"OLEFindings"`
	PDFFindings    []EvidencePDFFinding    `json:"PDFFindings"`
	PDFQRHits      []EvidencePDFQRHit      `json:"PDFQRHits"`
	SandboxResults []EvidenceSandboxResult `json:"SandboxResults"`

	DMARCReportCount int `json:"DMARCReportCount"`
}

// EvidenceSeverityCount is one severity bucket total for the signal summary.
type EvidenceSeverityCount struct {
	Severity string `json:"Severity"`
	Count    int    `json:"Count"`
}

// EvidenceSignal is one detection signal, trimmed for display.
type EvidenceSignal struct {
	Type     string  `json:"Type"`
	Source   string  `json:"Source"`
	Severity string  `json:"Severity"`
	Score    float64 `json:"Score"`
	Detail   string  `json:"Detail"`
}

// EvidenceSignalGroup collects a source's signals. Expanded carries the
// Alpine collapse state so the partial needs no helpers from its parent page.
type EvidenceSignalGroup struct {
	Source    string           `json:"Source"`
	Count     int              `json:"Count"`
	Score     float64          `json:"Score"`
	Signals   []EvidenceSignal `json:"Signals"`
	Truncated bool             `json:"Truncated"`
	Expanded  bool             `json:"Expanded"`
}

// EvidencePolicyMatch is one enterprise policy rule that matched the scan.
type EvidencePolicyMatch struct {
	RuleID   string `json:"RuleID"`
	RuleName string `json:"RuleName"`
	Action   string `json:"Action"`
	Verdict  string `json:"Verdict"`
	Mode     string `json:"Mode"`
	Reason   string `json:"Reason"`
}

// EvidenceAuth is one stored SPF/DKIM/DMARC result. The pipeline's verified
// values are not persisted on the scan row, so only the stored result is shown.
type EvidenceAuth struct {
	Mechanism string `json:"Mechanism"`
	Result    string `json:"Result"`
	Severity  string `json:"Severity"`
}

// EvidenceRspamdSymbol is one Rspamd symbol with its contribution.
type EvidenceRspamdSymbol struct {
	Name        string  `json:"Name"`
	Score       float64 `json:"Score"`
	Description string  `json:"Description"`
}

// EvidenceURLHit is one threat-feed URL match.
type EvidenceURLHit struct {
	URL        string `json:"URL"`
	Domain     string `json:"Domain"`
	Feed       string `json:"Feed"`
	ThreatType string `json:"ThreatType"`
}

// EvidenceResolvedURL is one redirect-chain resolution.
type EvidenceResolvedURL struct {
	OriginalURL string `json:"OriginalURL"`
	ResolvedURL string `json:"ResolvedURL"`
	Hops        int    `json:"Hops"`
	Feed        string `json:"Feed"`
	ThreatType  string `json:"ThreatType"`
	Blocked     bool   `json:"Blocked"`
}

// EvidenceNRDHit is one newly registered domain finding.
type EvidenceNRDHit struct {
	Domain           string `json:"Domain"`
	RegistrationDate string `json:"RegistrationDate"`
	AgeDays          int    `json:"AgeDays"`
	Source           string `json:"Source"`
}

// EvidenceAttachment is one attachment's identity plus its static results.
type EvidenceAttachment struct {
	Filename    string `json:"Filename"`
	Extension   string `json:"Extension"`
	ContentType string `json:"ContentType"`
	SizeBytes   int64  `json:"SizeBytes"`
	SizeLabel   string `json:"SizeLabel"`
	SHA256      string `json:"SHA256"`
	Dangerous   bool   `json:"Dangerous"`
	ClamAV      string `json:"ClamAV"`
	YARA        string `json:"YARA"`
	VTPositives int    `json:"VTPositives"`
	VTTotal     int    `json:"VTTotal"`
	MB          string `json:"MB"`
	Truncated   bool   `json:"Truncated"`
}

// EvidenceVTResult is one VirusTotal hash lookup.
type EvidenceVTResult struct {
	SHA256Short string `json:"SHA256Short"`
	Filename    string `json:"Filename"`
	Positives   int    `json:"Positives"`
	Total       int    `json:"Total"`
	Permalink   string `json:"Permalink"`
	Source      string `json:"Source"`
}

// EvidenceMBResult is one MalwareBazaar match.
type EvidenceMBResult struct {
	SHA256Short string `json:"SHA256Short"`
	Filename    string `json:"Filename"`
	Signature   string `json:"Signature"`
	Source      string `json:"Source"`
}

// EvidenceHTMLSmuggling is one smuggling indicator source.
type EvidenceHTMLSmuggling struct {
	Source    string `json:"Source"`
	BlobAPIs  string `json:"BlobAPIs"`
	B64SizeKB int    `json:"B64SizeKB"`
}

// EvidenceHiddenText is one CSS hiding technique.
type EvidenceHiddenText struct {
	Technique string `json:"Technique"`
	Count     int    `json:"Count"`
	Sample    string `json:"Sample"`
}

// EvidenceIPReputation is the sender IP's reputation lookup.
type EvidenceIPReputation struct {
	IP           string `json:"IP"`
	AbuseScore   int    `json:"AbuseScore"`
	TotalReports int    `json:"TotalReports"`
	CountryCode  string `json:"CountryCode"`
	ISP          string `json:"ISP"`
	Source       string `json:"Source"`
}

// EvidenceOLEFinding is one OLE/OOXML static-analysis indicator.
type EvidenceOLEFinding struct {
	Filename string `json:"Filename"`
	Token    string `json:"Token"`
	Detail   string `json:"Detail"`
}

// EvidencePDFFinding is one PDF static-analysis indicator.
type EvidencePDFFinding struct {
	Filename string `json:"Filename"`
	Token    string `json:"Token"`
	Count    int    `json:"Count"`
	Detail   string `json:"Detail"`
}

// EvidencePDFQRHit is one URL recovered from a PDF QR code or QR-like text.
type EvidencePDFQRHit struct {
	URL    string `json:"URL"`
	Source string `json:"Source"`
}

// EvidenceSandboxResult is one sandbox detonation.
type EvidenceSandboxResult struct {
	Filename    string  `json:"Filename"`
	TaskID      string  `json:"TaskID"`
	Status      string  `json:"Status"`
	Verdict     string  `json:"Verdict"`
	Score       float64 `json:"Score"`
	ReportURL   string  `json:"ReportURL"`
	Signatures  string  `json:"Signatures"`
	Detail      string  `json:"Detail"`
	CompletedAt string  `json:"CompletedAt"`
}

// storedPolicyMatch mirrors policy.PolicyMatch plus an optional reason that
// older/newer writers may persist; unknown fields are ignored.
type storedPolicyMatch struct {
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Action   string `json:"action"`
	Verdict  string `json:"verdict"`
	Mode     string `json:"mode"`
	Reason   string `json:"reason"`
}

type storedOLEFinding struct {
	Filename string `json:"filename"`
	Token    string `json:"token"`
	Detail   string `json:"detail"`
}

type storedPDFFinding struct {
	Filename string `json:"filename"`
	Token    string `json:"token"`
	Count    int    `json:"count"`
	Detail   string `json:"detail"`
}

type storedPDFQRHit struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

// buildScanEvidence parses every evidence-bearing scan column into the display
// DTO. Malformed or absent JSON yields empty slices, never an error.
func buildScanEvidence(scan *db.Scan) *ScanEvidence {
	ev := &ScanEvidence{}
	ev.Signals, ev.SignalTotal, ev.SignalScore, ev.SeverityCounts, ev.SignalsTruncated = buildEvidenceSignals(scan.DetectionSignals)
	ev.PolicyMatches, ev.PolicyTotal = buildEvidencePolicyMatches(scan.PolicyMatches)
	ev.Auth = buildEvidenceAuth(scan)
	ev.RspamdSymbols = buildEvidenceRspamd(scan.RspamdSymbols)
	ev.URLHits = buildEvidenceURLHits(scan.URLHits)
	ev.ResolvedURLHits = buildEvidenceResolvedURLHits(scan.ResolvedURLHits)
	ev.NRDHits = buildEvidenceNRDHits(scan.NRDHits)
	ev.ScannedURLs, ev.ScannedURLsTotal = buildEvidenceScannedURLs(scan.ScannedURLs)
	ev.Attachments, ev.AttachmentsTruncated = buildEvidenceAttachments(scan.Attachments)
	ev.YARAMatches = buildEvidenceStrings(scan.YARAMatches, evidenceMaxYARA)
	ev.VTResults = buildEvidenceVT(scan.VTResults)
	ev.MBResults = buildEvidenceMB(scan.MBResults)
	ev.HTMLSmuggling = buildEvidenceHTMLSmuggling(scan.HTMLSmugglingHits)
	ev.HiddenText = buildEvidenceHiddenText(scan.HiddenTextHits)
	ev.IPReputation = buildEvidenceIPReputation(scan.IPReputation)
	ev.OLEFindings = buildEvidenceOLE(scan.AttachmentFindings)
	ev.PDFFindings = buildEvidencePDF(scan.PDFFindings)
	ev.PDFQRHits = buildEvidencePDFQR(scan.PDFQRHits)
	ev.SandboxResults = buildEvidenceSandbox(scan.SandboxResults)
	ev.DMARCReportCount = scan.DMARCReportCount
	return ev
}

// decodeEvidenceJSON unmarshals a JSON column, treating empty and literal
// null as absent.
func decodeEvidenceJSON(raw datatypes.JSON, dst any) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return false
	}
	return json.Unmarshal(raw, dst) == nil
}

// decodeEvidenceList always returns a non-nil slice so the DTO serialises as
// [] rather than null (the template iterates without null guards).
func decodeEvidenceList[T any](raw datatypes.JSON) []T {
	out := []T{}
	if len(raw) == 0 || string(raw) == "null" {
		return out
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return []T{}
	}
	return out
}

func decodeEvidenceStrings(raw datatypes.JSON) []string {
	return decodeEvidenceList[string](raw)
}

// truncateEvidence shortens s to max bytes on a rune boundary.
func truncateEvidence(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…", true
}

func severityRank(severity string) int {
	switch severity {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

func buildEvidenceSignals(raw datatypes.JSON) (groups []EvidenceSignalGroup, total int, score float64, counts []EvidenceSeverityCount, truncated bool) {
	groups = []EvidenceSignalGroup{}
	counts = []EvidenceSeverityCount{}
	var stored []policy.DetectionSignal
	if !decodeEvidenceJSON(raw, &stored) {
		return
	}
	type bucket struct {
		signals []EvidenceSignal
		score   float64
	}
	bySource := map[string]*bucket{}
	order := []string{}
	severityCount := map[string]int{}
	for _, s := range stored {
		total++
		score += s.Score
		severity := strings.ToLower(strings.TrimSpace(s.Severity))
		if severity == "" {
			severity = "info"
		}
		severityCount[severity]++
		source := strings.TrimSpace(s.Source)
		if source == "" {
			source = "other"
		}
		b, ok := bySource[source]
		if !ok {
			b = &bucket{}
			bySource[source] = b
			order = append(order, source)
		}
		kind, _ := truncateEvidence(s.Type, evidenceMaxString)
		detail, _ := truncateEvidence(s.Detail, evidenceMaxDetail)
		b.signals = append(b.signals, EvidenceSignal{
			Type: kind, Source: source, Severity: severity, Score: s.Score, Detail: detail,
		})
		b.score += s.Score
	}
	for _, source := range order {
		b := bySource[source]
		g := EvidenceSignalGroup{Source: source, Count: len(b.signals), Score: b.score, Signals: []EvidenceSignal{}}
		limit := len(b.signals)
		if limit > evidenceMaxSignals {
			limit = evidenceMaxSignals
			g.Truncated = true
			truncated = true
		}
		g.Signals = append(g.Signals, b.signals[:limit]...)
		if len(groups) >= evidenceMaxGroups {
			truncated = true
			break
		}
		groups = append(groups, g)
	}
	sort.SliceStable(groups, func(i, j int) bool {
		if groups[i].Score == groups[j].Score {
			return groups[i].Source < groups[j].Source
		}
		return groups[i].Score > groups[j].Score
	})
	for severity, n := range severityCount {
		counts = append(counts, EvidenceSeverityCount{Severity: severity, Count: n})
	}
	sort.Slice(counts, func(i, j int) bool {
		ri, rj := severityRank(counts[i].Severity), severityRank(counts[j].Severity)
		if ri == rj {
			return counts[i].Severity < counts[j].Severity
		}
		return ri < rj
	})
	return
}

func buildEvidencePolicyMatches(raw datatypes.JSON) ([]EvidencePolicyMatch, int) {
	out := []EvidencePolicyMatch{}
	var stored []storedPolicyMatch
	if !decodeEvidenceJSON(raw, &stored) {
		return out, 0
	}
	for i, m := range stored {
		if i >= evidenceMaxPolicyMatches {
			break
		}
		name, _ := truncateEvidence(m.RuleName, evidenceMaxString)
		reason, _ := truncateEvidence(m.Reason, evidenceMaxDetail)
		out = append(out, EvidencePolicyMatch{
			RuleID: m.RuleID, RuleName: name, Action: m.Action,
			Verdict: m.Verdict, Mode: m.Mode, Reason: reason,
		})
	}
	return out, len(stored)
}

func buildEvidenceAuth(scan *db.Scan) []EvidenceAuth {
	out := []EvidenceAuth{}
	for _, item := range []struct{ name, result string }{
		{"SPF", scan.SPFResult},
		{"DKIM", scan.DKIMResult},
		{"DMARC", scan.DMARCResult},
	} {
		result := strings.TrimSpace(item.result)
		if result == "" {
			continue
		}
		out = append(out, EvidenceAuth{Mechanism: item.name, Result: result, Severity: authEvidenceSeverity(result)})
	}
	return out
}

func authEvidenceSeverity(result string) string {
	switch strings.ToLower(result) {
	case "pass":
		return "pass"
	case "fail", "softfail", "permerror", "temperror":
		return "fail"
	default:
		return "neutral"
	}
}

func buildEvidenceRspamd(raw datatypes.JSON) []EvidenceRspamdSymbol {
	out := []EvidenceRspamdSymbol{}
	for i, sym := range decodeEvidenceList[db.RspamdSymbol](raw) {
		if i >= evidenceMaxRspamd {
			break
		}
		name, _ := truncateEvidence(sym.Name, evidenceMaxString)
		description, _ := truncateEvidence(sym.Description, evidenceMaxString)
		out = append(out, EvidenceRspamdSymbol{Name: name, Score: sym.Score, Description: description})
	}
	return out
}

func buildEvidenceURLHits(raw datatypes.JSON) []EvidenceURLHit {
	out := []EvidenceURLHit{}
	for i, hit := range decodeEvidenceList[db.URLHit](raw) {
		if i >= evidenceMaxURLHits {
			break
		}
		u, _ := truncateEvidence(hit.URL, evidenceMaxString)
		domain, _ := truncateEvidence(hit.Domain, evidenceMaxString)
		out = append(out, EvidenceURLHit{URL: u, Domain: domain, Feed: hit.Feed, ThreatType: hit.ThreatType})
	}
	return out
}

func buildEvidenceResolvedURLHits(raw datatypes.JSON) []EvidenceResolvedURL {
	out := []EvidenceResolvedURL{}
	for i, hit := range decodeEvidenceList[db.ResolvedURLHit](raw) {
		if i >= evidenceMaxResolvedHits {
			break
		}
		original, _ := truncateEvidence(hit.OriginalURL, evidenceMaxString)
		resolved, _ := truncateEvidence(hit.ResolvedURL, evidenceMaxString)
		out = append(out, EvidenceResolvedURL{
			OriginalURL: original, ResolvedURL: resolved, Hops: hit.Hops,
			Feed: hit.Feed, ThreatType: hit.ThreatType, Blocked: hit.Blocked,
		})
	}
	return out
}

func buildEvidenceNRDHits(raw datatypes.JSON) []EvidenceNRDHit {
	out := []EvidenceNRDHit{}
	for i, hit := range decodeEvidenceList[db.NRDHit](raw) {
		if i >= evidenceMaxNRDHits {
			break
		}
		domain, _ := truncateEvidence(hit.Domain, evidenceMaxString)
		out = append(out, EvidenceNRDHit{
			Domain: domain, RegistrationDate: hit.RegistrationDate,
			AgeDays: hit.AgeDays, Source: hit.Source,
		})
	}
	return out
}

func buildEvidenceScannedURLs(raw datatypes.JSON) ([]string, int) {
	items := decodeEvidenceStrings(raw)
	out := []string{}
	for i, u := range items {
		if i >= evidenceMaxScannedURLs {
			break
		}
		short, _ := truncateEvidence(u, evidenceMaxString)
		out = append(out, short)
	}
	return out, len(items)
}

func buildEvidenceAttachments(raw datatypes.JSON) ([]EvidenceAttachment, bool) {
	items := decodeEvidenceList[db.AttachmentInfo](raw)
	out := []EvidenceAttachment{}
	truncated := false
	for i, a := range items {
		if i >= evidenceMaxAttachments {
			truncated = true
			break
		}
		filename, cut := truncateEvidence(a.Filename, evidenceMaxString)
		truncated = truncated || cut
		yara := a.YARAMatches
		if len(yara) > 10 {
			yara = yara[:10]
			truncated = true
		}
		contentType, _ := truncateEvidence(a.ContentType, evidenceMaxString)
		clamav, _ := truncateEvidence(a.ClamAVResult, evidenceMaxString)
		out = append(out, EvidenceAttachment{
			Filename: filename, Extension: a.Extension, ContentType: contentType,
			SizeBytes: a.SizeBytes, SizeLabel: humanSize(a.SizeBytes), SHA256: a.SHA256,
			Dangerous: a.IsDangerous, ClamAV: clamav, YARA: strings.Join(yara, ", "),
			VTPositives: a.VTPositives, VTTotal: a.VTTotal, MB: a.MBSignature,
			Truncated: cut,
		})
	}
	return out, truncated
}

func buildEvidenceStrings(raw datatypes.JSON, max int) []string {
	out := []string{}
	for i, s := range decodeEvidenceStrings(raw) {
		if i >= max {
			break
		}
		short, _ := truncateEvidence(s, evidenceMaxString)
		out = append(out, short)
	}
	return out
}

func buildEvidenceVT(raw datatypes.JSON) []EvidenceVTResult {
	out := []EvidenceVTResult{}
	for i, r := range decodeEvidenceList[db.VTResult](raw) {
		if i >= evidenceMaxVT {
			break
		}
		filename, _ := truncateEvidence(r.Filename, evidenceMaxString)
		out = append(out, EvidenceVTResult{
			SHA256Short: shortHash(r.SHA256), Filename: filename,
			Positives: r.Positives, Total: r.Total, Permalink: r.Permalink, Source: r.Source,
		})
	}
	return out
}

func buildEvidenceMB(raw datatypes.JSON) []EvidenceMBResult {
	out := []EvidenceMBResult{}
	for i, r := range decodeEvidenceList[db.MBResult](raw) {
		if i >= evidenceMaxMB {
			break
		}
		filename, _ := truncateEvidence(r.Filename, evidenceMaxString)
		out = append(out, EvidenceMBResult{
			SHA256Short: shortHash(r.SHA256), Filename: filename,
			Signature: r.Signature, Source: r.Source,
		})
	}
	return out
}

func buildEvidenceHTMLSmuggling(raw datatypes.JSON) []EvidenceHTMLSmuggling {
	out := []EvidenceHTMLSmuggling{}
	for i, hit := range decodeEvidenceList[db.HTMLSmugglingHit](raw) {
		if i >= evidenceMaxSmuggling {
			break
		}
		source, _ := truncateEvidence(hit.Source, evidenceMaxString)
		out = append(out, EvidenceHTMLSmuggling{
			Source: source, BlobAPIs: strings.Join(hit.BlobAPIs, ", "), B64SizeKB: hit.B64SizeKB,
		})
	}
	return out
}

func buildEvidenceHiddenText(raw datatypes.JSON) []EvidenceHiddenText {
	out := []EvidenceHiddenText{}
	for i, hit := range decodeEvidenceList[db.HiddenTextHit](raw) {
		if i >= evidenceMaxHiddenText {
			break
		}
		sample, _ := truncateEvidence(hit.Sample, evidenceMaxString)
		out = append(out, EvidenceHiddenText{Technique: hit.Technique, Count: hit.Count, Sample: sample})
	}
	return out
}

func buildEvidenceIPReputation(raw datatypes.JSON) *EvidenceIPReputation {
	var r db.IPReputationResult
	if !decodeEvidenceJSON(raw, &r) {
		return nil
	}
	if r.IP == "" && r.Source == "" && r.AbuseScore == 0 && r.TotalReports == 0 {
		return nil
	}
	isp, _ := truncateEvidence(r.ISP, evidenceMaxString)
	return &EvidenceIPReputation{
		IP: r.IP, AbuseScore: r.AbuseScore, TotalReports: r.TotalReports,
		CountryCode: r.CountryCode, ISP: isp, Source: r.Source,
	}
}

func buildEvidenceOLE(raw datatypes.JSON) []EvidenceOLEFinding {
	out := []EvidenceOLEFinding{}
	for i, f := range decodeEvidenceList[storedOLEFinding](raw) {
		if i >= evidenceMaxOLE {
			break
		}
		filename, _ := truncateEvidence(f.Filename, evidenceMaxString)
		detail, _ := truncateEvidence(f.Detail, evidenceMaxDetail)
		out = append(out, EvidenceOLEFinding{Filename: filename, Token: f.Token, Detail: detail})
	}
	return out
}

func buildEvidencePDF(raw datatypes.JSON) []EvidencePDFFinding {
	out := []EvidencePDFFinding{}
	for i, f := range decodeEvidenceList[storedPDFFinding](raw) {
		if i >= evidenceMaxPDF {
			break
		}
		filename, _ := truncateEvidence(f.Filename, evidenceMaxString)
		detail, _ := truncateEvidence(f.Detail, evidenceMaxDetail)
		out = append(out, EvidencePDFFinding{Filename: filename, Token: f.Token, Count: f.Count, Detail: detail})
	}
	return out
}

func buildEvidencePDFQR(raw datatypes.JSON) []EvidencePDFQRHit {
	out := []EvidencePDFQRHit{}
	for i, hit := range decodeEvidenceList[storedPDFQRHit](raw) {
		if i >= evidenceMaxPDFQR {
			break
		}
		u, _ := truncateEvidence(hit.URL, evidenceMaxString)
		out = append(out, EvidencePDFQRHit{URL: u, Source: hit.Source})
	}
	return out
}

func buildEvidenceSandbox(raw datatypes.JSON) []EvidenceSandboxResult {
	out := []EvidenceSandboxResult{}
	for i, r := range decodeEvidenceList[db.SandboxResult](raw) {
		if i >= evidenceMaxSandbox {
			break
		}
		filename, _ := truncateEvidence(r.Filename, evidenceMaxString)
		detail, _ := truncateEvidence(r.Detail, evidenceMaxDetail)
		completed := ""
		if !r.CompletedAt.IsZero() {
			completed = r.CompletedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, EvidenceSandboxResult{
			Filename: filename, TaskID: r.TaskID, Status: r.Status, Verdict: r.Verdict,
			Score: r.Score, ReportURL: r.ReportURL, Signatures: strings.Join(r.Signatures, ", "),
			Detail: detail, CompletedAt: completed,
		})
	}
	return out
}

func shortHash(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

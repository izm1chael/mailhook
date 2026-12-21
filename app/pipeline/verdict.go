package pipeline

import (
	"encoding/json"
	"fmt"
	netmail "net/mail"
	"strings"

	enterprisePolicy "github.com/izm1chael/mailhook/policy"
	"golang.org/x/net/publicsuffix"
)

// ScanResult is returned by each scanner. Verdict values signal the pipeline
// what kind of threat (if any) was found.
//
// Score is scanner-specific and NOT a uniform unit:
//   - rspamd:           spam points (thresholds: config SpamScore/RejectScore)
//   - virustotal:       number of engines that flagged the sample
//   - ipreputation:     AbuseIPDB confidence, 0-100
//   - identityrisk:     risk points, 0-100
//   - authanalysis:     risk points, 0-100
//   - bec:              risk points, 0-100
//   - archiveinspect:   risk points, 0-100
//   - onnx:             model probability, 0.0-1.0
//   - htmlsmuggling:    heuristic weight, 0.0-1.0
//   - hiddentextdetect: heuristic weight, 0.0-1.0
//   - nrdcheck:         heuristic weight, 0.0-1.0
//   - urllexical:       risk points, 0-100
//   - headeranomaly:    risk points, 0-100
//   - malwarebazaar:    1.0 on a match
//
// The enterprise policy engine consumes Finding.Score as 0-100 risk, so
// pipeline normalises probabilities via findingRiskScore before converting.
type ScanResult struct {
	Scanner string
	Verdict string // clean | suspicious | malicious | error | skip
	Score   float64
	Detail  string
	Matches json.RawMessage // structured scanner payload (scanner-specific)
}

// VerdictDecision is the final action the pipeline should take.
type VerdictDecision struct {
	Decision      string // pass | quarantine | delete | flag
	Reason        string
	Verdict       string  // CLEAN | SPAM | PHISH | MALWARE | SUSPICIOUS
	Confidence    float64 // 0.0–1.0
	Results       []ScanResult
	RiskScore     float64
	PolicySetID   uint
	PolicyVersion int
	PolicyMode    string
	PolicySignals json.RawMessage
	PolicyMatches json.RawMessage
}

// Thresholds holds the configurable scoring thresholds used by Decide.
type Thresholds struct {
	SpamScore   float64
	RejectScore float64
}

// graymailMitigationThreshold is the minimum graymail score (0-100) needed to
// mitigate a spam-score-only verdict. The graymail scanner reports the same
// scale in ScanResult.Score.
const graymailMitigationThreshold = 50.0

// Decide applies verdict rules to the collected scan results and returns the
// final action for the pipeline to take. Rules are applied in priority order —
// the first matching rule wins.
func Decide(t Thresholds, email *Email, results []ScanResult) VerdictDecision {
	// Collect signals from results
	var (
		rspamdScore         float64
		clamHit             bool
		clamDetail          string
		yaraHit             bool
		yaraDetail          string
		urlHit              bool
		urlDetail           string
		vtPositives         int
		vtDetail            string
		mbHit               bool
		mbDetail            string
		ipSuspicious        bool
		ipMalicious         bool
		ipDetail            string
		nrdHit              bool
		nrdDetail           string
		htmlSmugglingHit    bool
		htmlSmugglingDetail string
		hiddenTextHit       bool
		hiddenTextDetail    string
		onnxMalicious       bool
		onnxSuspicious      bool
		onnxDetail          string
		identityRiskHit     bool
		identityRiskScore   float64
		identityRiskDetail  string
		becHit              bool
		becDetail           string
		becSignals          []string
		vendorFraudHit      bool
		vendorFraudDetail   string
		vendorFraudSignals  []string
		archiveRiskHit      bool
		archiveRiskDetail   string
		oleHit              bool
		oleVerdict          string
		oleDetail           string
		pdfHit              bool
		pdfVerdict          string
		pdfDetail           string
		pdfQRHit            bool
		pdfQRDetail         string
		barcodeHit          bool
		barcodeDetail       string
		domainRepHit        bool
		domainRepDetail     string
		safeBrowsingHit     bool
		safeBrowsingDetail  string
		headerAnomalyHit    bool
		headerAnomalyDetail string
		headerAnomalyTokens []string
		urlLexicalHit       bool
		urlLexicalDetail    string
		urlLexicalTokens    []string
		pageAnalysisHit     bool
		pageAnalysisDetail  string
		pageAnalysisTokens  []string
		headlessHit         bool
		headlessDetail      string
		headlessTokens      []string
		graymailScore       float64
		graymailTokens      []string
	)

	for _, r := range results {
		switch r.Scanner {
		case "rspamd":
			rspamdScore = r.Score
		case "clamav":
			if r.Verdict == "malicious" {
				clamHit = true
				clamDetail = r.Detail
			}
		case "yara":
			if r.Verdict == "malicious" {
				yaraHit = true
				yaraDetail = r.Detail
			}
		case "urlcheck":
			if r.Verdict == "malicious" || r.Verdict == "suspicious" {
				urlHit = true
				urlDetail = r.Detail
			}
		case "urlunshorten":
			if r.Verdict == "malicious" {
				urlHit = true
				urlDetail = r.Detail
			}
		case "nrdcheck":
			if r.Verdict == "suspicious" {
				nrdHit = true
				nrdDetail = r.Detail
			}
		case "htmlsmuggling":
			if r.Verdict == "suspicious" {
				htmlSmugglingHit = true
				htmlSmugglingDetail = r.Detail
			}
		case "hiddentextdetect":
			if r.Verdict == "suspicious" {
				hiddenTextHit = true
				hiddenTextDetail = r.Detail
			}
		case "virustotal":
			if r.Verdict == "malicious" || r.Verdict == "suspicious" {
				vtPositives = int(r.Score)
				vtDetail = r.Detail
			}
		case "malwarebazaar":
			if r.Verdict == "malicious" {
				mbHit = true
				mbDetail = r.Detail
			}
		case "ipreputation":
			if r.Verdict == "malicious" {
				ipMalicious = true
				ipDetail = r.Detail
			} else if r.Verdict == "suspicious" {
				ipSuspicious = true
				ipDetail = r.Detail
			}
		case "identityrisk":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				identityRiskHit = true
				identityRiskScore = r.Score
				identityRiskDetail = r.Detail
			}
		case "bec":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				becHit = true
				becDetail = r.Detail
				becSignals = enterprisePolicy.ParseSignalTypes(r.Matches)
			}
		case "vendorfraud":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				vendorFraudHit = true
				vendorFraudDetail = r.Detail
				vendorFraudSignals = enterprisePolicy.ParseSignalTypes(r.Matches)
			}
		case "archiveinspect":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				archiveRiskHit = true
				archiveRiskDetail = r.Detail
			}
		case "oleinspect":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				oleHit = true
				oleVerdict = r.Verdict
				oleDetail = r.Detail
			}
		case "pdfinspect":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				pdfHit = true
				pdfVerdict = r.Verdict
				pdfDetail = r.Detail
			}
		case "pdfqr":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				pdfQRHit = true
				pdfQRDetail = r.Detail
			}
		case "barcode":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				barcodeHit = true
				barcodeDetail = r.Detail
			}
		case "domainrep":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				domainRepHit = true
				domainRepDetail = r.Detail
			}
		case "safebrowsing":
			if r.Verdict == "malicious" {
				safeBrowsingHit = true
				safeBrowsingDetail = r.Detail
			}
		case "headeranomaly":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				headerAnomalyHit = true
				headerAnomalyDetail = r.Detail
				headerAnomalyTokens = enterprisePolicy.ParseSignalTypes(r.Matches)
			}
		case "urllexical":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				urlLexicalHit = true
				urlLexicalDetail = r.Detail
				urlLexicalTokens = enterprisePolicy.ParseSignalTypes(r.Matches)
			}
		case "pageanalysis":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				pageAnalysisHit = true
				pageAnalysisDetail = r.Detail
				pageAnalysisTokens = enterprisePolicy.ParseSignalTypes(r.Matches)
			}
		case "headlessrender":
			if r.Verdict == "suspicious" || r.Verdict == "malicious" {
				headlessHit = true
				headlessDetail = r.Detail
				headlessTokens = enterprisePolicy.ParseSignalTypes(r.Matches)
			}
		case "onnx":
			if r.Verdict == "malicious" {
				onnxMalicious = true
				onnxDetail = r.Detail
			} else if r.Verdict == "suspicious" {
				onnxSuspicious = true
				onnxDetail = r.Detail
			}
		case "graymail":
			// Graymail is mitigating evidence, never a suspicious reason: it is
			// captured here and deliberately not appended to suspiciousReasons.
			graymailScore = r.Score
			graymailTokens = enterprisePolicy.ParseSignalTypes(r.Matches)
		}
	}

	// ── Graymail mitigation eligibility ─────────────────────────────────────
	// Graymail is legitimate bulk mail, so it can only soften a verdict: a
	// spam score with nothing else behind it, or a single weak suspicious
	// reason. It never overrides malware, phishing, fail-closed scanner
	// errors, authentication failures, or an explicit DMARC failure. Any
	// strong threat signal keeps the original rules.
	strongThreat := clamHit || yaraHit || vtPositives >= 3 || mbHit || ipMalicious ||
		urlHit || safeBrowsingHit || onnxMalicious || (identityRiskHit && identityRiskScore >= 55) ||
		archiveRiskHit || oleHit || pdfHit || pdfQRHit || domainRepHit ||
		email.HasExecutable || htmlSmugglingHit || becHit || vendorFraudHit
	if _, ok := dmarcFailureStrongSignal(email); ok {
		strongThreat = true
	}
	for _, r := range results {
		if r.Verdict == "error" && (r.Scanner == "clamav" || r.Scanner == "yara" || r.Scanner == "rspamd") {
			strongThreat = true
		}
	}
	graymailMitigates := graymailMitigationEligible(email, graymailScore, graymailTokens) &&
		!strongThreat && !email.HadMIMEErrors && truncatedAttachmentCount(email.Attachments) == 0

	// ── Priority 1: Definite malware ──────────────────────────────────────────
	if clamHit {
		return decided("delete", "MALWARE", fmt.Sprintf("ClamAV: %s", clamDetail), 0.99, results)
	}
	if yaraHit {
		return decided("delete", "MALWARE", fmt.Sprintf("YARA match: %s", yaraDetail), 0.95, results)
	}
	if vtPositives >= 3 {
		return decided("delete", "MALWARE", vtDetail, 0.90, results)
	}
	if mbHit {
		return decided("delete", "MALWARE", mbDetail, 0.88, results)
	}
	if ipMalicious {
		return decided("delete", "MALWARE", fmt.Sprintf("IP reputation: %s", ipDetail), 0.85, results)
	}

	// ── Priority 2: Rspamd reject score ──────────────────────────────────────
	if rspamdScore >= t.RejectScore && !graymailMitigates {
		return decided("delete", "SPAM",
			fmt.Sprintf("Rspamd score %.1f ≥ reject threshold %.1f", rspamdScore, t.RejectScore),
			scaleConfidence(rspamdScore, t.SpamScore, t.RejectScore), results)
	}

	// ── Priority 3: Phishing URL (feed + AI) ─────────────────────────────────
	if urlHit {
		return decided("quarantine", "PHISH", fmt.Sprintf("URL threat feed match: %s", urlDetail), 0.97, results)
	}
	if safeBrowsingHit {
		return decided("quarantine", "PHISH", "Safe Browsing: "+safeBrowsingDetail, 0.95, results)
	}
	if onnxMalicious {
		return decided("quarantine", "PHISH", "AI phishing URL: "+onnxDetail, 0.87, results)
	}
	if identityRiskHit && identityRiskScore >= 55 {
		return decided("quarantine", "PHISH", "Identity impersonation: "+identityRiskDetail, 0.86, results)
	}

	// ── Priority 3.4: Malicious document attachments ────────────────────────
	if oleHit && oleVerdict == "malicious" {
		return decided("quarantine", "MALWARE", "OLE/OOXML inspection: "+oleDetail, 0.85, results)
	}
	if pdfHit && pdfVerdict == "malicious" {
		return decided("quarantine", "MALWARE", "PDF inspection: "+pdfDetail, 0.82, results)
	}

	// ── Priority 3.5: Risky archives and documents ─────────────────────────
	if archiveRiskHit {
		return decided("quarantine", "SUSPICIOUS", "Archive inspection: "+archiveRiskDetail, 0.78, results)
	}
	if oleHit || pdfHit {
		detail := oleDetail
		if detail == "" {
			detail = pdfDetail
		}
		return decided("quarantine", "SUSPICIOUS", "Attachment inspection: "+detail, 0.78, results)
	}

	// ── Priority 4: Rspamd spam threshold ────────────────────────────────────
	if rspamdScore >= t.SpamScore && !graymailMitigates {
		return decided("quarantine", "SPAM",
			fmt.Sprintf("Rspamd score %.1f ≥ spam threshold %.1f", rspamdScore, t.SpamScore),
			scaleConfidence(rspamdScore, t.SpamScore, t.RejectScore), results)
	}

	// ── Priority 4.5: DMARC failure for the visible From domain ─────────────
	// A published reject/quarantine policy combined with an explicit DMARC
	// failure means the domain owner asked receivers to distrust this mail:
	// that is a strong spoofing signal even without other scanners.
	if reason, ok := dmarcFailureStrongSignal(email); ok {
		return decided("quarantine", "PHISH", reason, 0.85, results)
	}

	// ── Priority 5: Executable attachment ────────────────────────────────────
	if email.HasExecutable {
		exts := executableExtensions(email.Attachments)
		return decided("quarantine", "SUSPICIOUS",
			fmt.Sprintf("dangerous attachment extension(s): %s", strings.Join(exts, ", ")),
			0.70, results)
	}

	// ── Priority 5.5: HTML smuggling detected ────────────────────────────────
	if htmlSmugglingHit {
		return decided("quarantine", "SUSPICIOUS", htmlSmugglingDetail, 0.80, results)
	}

	// ── Priority 5.7: ONNX DGA suspicious ───────────────────────────────────
	if onnxSuspicious {
		// Suspicious DGA alone is not enough to quarantine, but combined with
		// auth failure or a newly registered domain it tips the balance.
		authOK := alignedAuthPass(email)
		if !authOK || nrdHit {
			return decided("quarantine", "SUSPICIOUS", "AI DGA + auth/nrd: "+onnxDetail, 0.75, results)
		}
	}

	// ── Priority 6: Suspicious signals (require 2+) ──────────────────────────
	var suspiciousReasons []string
	authFailures := 0
	// A verified (or trusted) aligned SPF/DKIM/DMARC pass is mitigating: an
	// attacker cannot make an aligned pass for a domain they do not control.
	if !alignedAuthPass(email) {
		for _, result := range []string{
			effectiveAuthValue(email.VerifiedSPF, email.SPFResult),
			effectiveAuthValue(email.VerifiedDKIM, email.DKIMResult),
			effectiveAuthValue(email.VerifiedDMARC, email.DMARCResult),
		} {
			if explicitAuthFailure(result) {
				authFailures++
			}
		}
	}
	if authFailures > 0 {
		suspiciousReasons = append(suspiciousReasons, fmt.Sprintf("sender authentication failed (%d/3)", authFailures))
	}
	if becHit {
		suspiciousReasons = append(suspiciousReasons, "BEC: "+becDetail)
	}
	if domainRepHit {
		suspiciousReasons = append(suspiciousReasons, fmt.Sprintf("domain blocklist: %s", domainRepDetail))
	}
	if email.HadMIMEErrors {
		suspiciousReasons = append(suspiciousReasons, "MIME parse incomplete (some parts skipped)")
	}
	if n := truncatedAttachmentCount(email.Attachments); n > 0 {
		suspiciousReasons = append(suspiciousReasons, fmt.Sprintf("%d attachment(s) truncated at scan size cap", n))
	}
	if ipSuspicious {
		suspiciousReasons = append(suspiciousReasons, fmt.Sprintf("IP reputation: %s", ipDetail))
	}
	if vtPositives > 0 && vtPositives < 3 {
		suspiciousReasons = append(suspiciousReasons, fmt.Sprintf("VirusTotal: %d engine(s)", vtPositives))
	}
	if nrdHit {
		suspiciousReasons = append(suspiciousReasons, fmt.Sprintf("newly registered domain: %s", nrdDetail))
	}
	if hiddenTextHit {
		suspiciousReasons = append(suspiciousReasons, fmt.Sprintf("hidden text/zero-font: %s", hiddenTextDetail))
	}
	if headerAnomalyHit {
		suspiciousReasons = append(suspiciousReasons, "header anomaly: "+headerAnomalyDetail)
	}
	if urlLexicalHit {
		suspiciousReasons = append(suspiciousReasons, "URL heuristics: "+urlLexicalDetail)
	}
	if pageAnalysisHit {
		suspiciousReasons = append(suspiciousReasons, "page analysis: "+pageAnalysisDetail)
	}
	if headlessHit {
		suspiciousReasons = append(suspiciousReasons, "headless page analysis: "+headlessDetail)
	}
	if pdfQRHit {
		suspiciousReasons = append(suspiciousReasons, "QR code in PDF: "+pdfQRDetail)
	}
	if barcodeHit {
		suspiciousReasons = append(suspiciousReasons, "barcode in attachment: "+barcodeDetail)
	}
	if len(suspiciousReasons) >= 2 {
		return decided("quarantine", "SUSPICIOUS", strings.Join(suspiciousReasons, "; "), 0.60, results)
	}

	// A single header/URL anomaly is never decisive on its own: it stays a
	// flag below. Several independent anomalies from one heuristic scanner,
	// or one anomaly plus an authentication failure, quarantine instead.
	// Neither rule can ever delete.
	if headerAnomalyHit && (authFailures > 0 || len(headerAnomalyTokens) >= 2) {
		return decided("quarantine", "SUSPICIOUS", "header anomalies: "+headerAnomalyDetail, 0.62, results)
	}
	if urlLexicalHit && (authFailures > 0 || len(urlLexicalTokens) >= 2) {
		return decided("quarantine", "SUSPICIOUS", "URL heuristics: "+urlLexicalDetail, 0.60, results)
	}
	if pageAnalysisHit && (authFailures > 0 || len(pageAnalysisTokens) >= 2) {
		return decided("quarantine", "SUSPICIOUS", "page analysis: "+pageAnalysisDetail, 0.62, results)
	}
	// Headless evidence is corroborating enrichment: it can only raise a
	// message to quarantine, never to delete or to a malware verdict.
	if headlessHit && (authFailures > 0 || len(headlessTokens) >= 2 || pageAnalysisHit) {
		return decided("quarantine", "SUSPICIOUS", "headless page analysis: "+headlessDetail, 0.62, results)
	}

	// ── Fail-closed: critical scanner unavailable, errored, or timed out ────────
	// "skip" = scanner is deliberately disabled (no rules loaded). Not a failure.
	// "error" = scanner failed to run (unavailable daemon, timeout, decode error).
	// When a critical scanner returns "error", quarantine rather than pass or
	// flag — a missing clamd/rspamd is not the same as a clean scan.
	criticalScanners := map[string]bool{"clamav": true, "yara": true, "rspamd": true}
	for _, r := range results {
		if criticalScanners[r.Scanner] && r.Verdict == "error" {
			return decided("quarantine", "SUSPICIOUS",
				fmt.Sprintf("%s scan failed or timed out — manual review required", r.Scanner),
				0.5, results)
		}
	}

	// Vendor/supplier invoice fraud: a bank-detail change tied to a domain
	// mismatch or a spoofed vendor identity is a payment-diversion attempt and
	// quarantines as phishing. Any other vendor signal flags for review. These
	// signals never delete and are evaluated after the malware rules above.
	if vendorFraudHit {
		bankChange := containsSignal(vendorFraudSignals, "vendor_bank_change")
		domainMismatch := containsSignal(vendorFraudSignals, "vendor_domain_mismatch")
		displaySpoof := containsSignal(vendorFraudSignals, "vendor_display_name_spoof")
		firstContact := containsSignal(vendorFraudSignals, "vendor_first_contact_payment")
		switch {
		case bankChange && (domainMismatch || displaySpoof):
			return decided("quarantine", "PHISH", "Vendor invoice fraud: "+vendorFraudDetail, 0.78, results)
		case bankChange && firstContact:
			return decided("quarantine", "SUSPICIOUS", "Vendor invoice fraud: "+vendorFraudDetail, 0.68, results)
		case len(vendorFraudSignals) >= 2 || (authFailures > 0 && len(vendorFraudSignals) >= 1):
			return decided("quarantine", "SUSPICIOUS", "Vendor invoice fraud: "+vendorFraudDetail, 0.65, results)
		default:
			return decided("flag", "SUSPICIOUS", "Vendor invoice fraud: "+vendorFraudDetail, 0.45, results)
		}
	}

	// BEC: one weak indicator only flags the message. Two indicators, an
	// authentication failure, or a payment-change request raise it to
	// quarantine; a BEC signal alone never deletes.
	if becHit {
		if len(becSignals) >= 2 || authFailures > 0 || containsSignal(becSignals, "bec_payment_change") {
			return decided("quarantine", "SUSPICIOUS", "BEC: "+becDetail, 0.65, results)
		}
		return decided("flag", "SUSPICIOUS", "BEC: "+becDetail, 0.40, results)
	}

	if len(suspiciousReasons) == 1 {
		if graymailMitigates {
			return decided("pass", "CLEAN", graymailMitigationReason(graymailScore, graymailTokens), 0.75, results)
		}
		return decided("flag", "SUSPICIOUS", suspiciousReasons[0], 0.40, results)
	}

	// Graymail with aligned authentication softens a verdict that rested only
	// on the rspamd score. Every other rule above has already had its chance.
	if graymailMitigates && rspamdScore >= t.SpamScore {
		return decided("pass", "CLEAN", graymailMitigationReason(graymailScore, graymailTokens), 0.80, results)
	}

	// ── Clean ─────────────────────────────────────────────────────────────────
	return decided("pass", "CLEAN", "No threats detected", 1.0, results)
}

func decided(decision, verdict, reason string, confidence float64, results []ScanResult) VerdictDecision {
	return VerdictDecision{
		Decision:   decision,
		Verdict:    verdict,
		Reason:     reason,
		Confidence: confidence,
		Results:    results,
	}
}

// explicitAuthFailure reports whether an SPF/DKIM/DMARC result is an explicit
// failure. Absent results ("none" or "") are not failures: most legitimate
// mail carries no Authentication-Results header at all.
func explicitAuthFailure(result string) bool {
	switch result {
	case "fail", "softfail", "temperror", "permerror":
		return true
	default:
		return false
	}
}

// containsSignal reports whether a canonical signal token is present.
func containsSignal(signals []string, want string) bool {
	for _, signal := range signals {
		if signal == want {
			return true
		}
	}
	return false
}

// graymailMitigationEligible reports whether graymail evidence may soften a
// verdict: the score must clear the threshold and the sender must have an
// aligned authentication pass with no explicit failure. Ambiguous or failed
// authentication is never mitigated.
func graymailMitigationEligible(email *Email, score float64, tokens []string) bool {
	if score < graymailMitigationThreshold || len(tokens) == 0 {
		return false
	}
	if !alignedAuthPass(email) {
		return false
	}
	for _, result := range []string{
		effectiveAuthValue(email.VerifiedSPF, email.SPFResult),
		effectiveAuthValue(email.VerifiedDKIM, email.DKIMResult),
		effectiveAuthValue(email.VerifiedDMARC, email.DMARCResult),
	} {
		if explicitAuthFailure(result) {
			return false
		}
	}
	return true
}

// graymailMitigationReason is the distinct reason prefix for a mitigated
// verdict; the scanner tokens stay inspectable.
func graymailMitigationReason(score float64, tokens []string) string {
	reason := fmt.Sprintf("graymail: legitimate bulk mail with aligned authentication (score %.0f", score)
	if len(tokens) > 0 {
		reason += "; " + strings.Join(tokens, ", ")
	}
	return reason + ")"
}

// effectiveAuthValue prefers a native verification result over a header value.
// A "none" verification result means nothing could be established (no record,
// no sending IP, no policy), so a trusted Authentication-Results value is
// still used as fallback. Untrusted header values never reach SPFResult etc.
func effectiveAuthValue(verified, header string) string {
	if verified != "" && verified != "none" {
		return verified
	}
	if header != "" {
		return header
	}
	return "none"
}

// emailFromDomain returns the validated domain of the visible From address,
// or "" when From is missing or malformed.
func emailFromDomain(email *Email) string {
	addr := strings.TrimSpace(email.FromAddress)
	if addr == "" {
		addr = strings.TrimSpace(email.From)
	}
	if parsed, err := netmail.ParseAddress(addr); err == nil {
		addr = parsed.Address
	}
	at := strings.LastIndexByte(addr, '@')
	if at < 0 || at == len(addr)-1 {
		return ""
	}
	domain := strings.ToLower(strings.Trim(strings.TrimSpace(addr[at+1:]), "."))
	if !validDomainName(domain) {
		return ""
	}
	return domain
}

// validDomainName reports whether domain is a syntactically valid LDH name.
func validDomainName(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r != '-' && r != '_' && !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'z') {
				return false
			}
		}
	}
	return true
}

// alignedDomain reports whether candidate is aligned with from: identical,
// a subdomain of it, or sharing the same organizational domain (relaxed
// alignment, the DMARC default).
func alignedDomain(candidate, from string) bool {
	candidate = strings.ToLower(strings.TrimSpace(candidate))
	if candidate == "" || from == "" {
		return false
	}
	if candidate == from || strings.HasSuffix(candidate, "."+from) {
		return true
	}
	org := func(d string) string {
		if o, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
			return o
		}
		return d
	}
	return org(candidate) == org(from)
}

// alignedAuthPass reports whether the message has an aligned authentication
// pass: DMARC pass, or SPF/DKIM pass whose authenticated domain aligns with
// the visible From domain. With no usable From domain it falls back to the
// historical "any mechanism passed" behaviour.
func alignedAuthPass(email *Email) bool {
	from := emailFromDomain(email)
	spf := effectiveAuthValue(email.VerifiedSPF, email.SPFResult)
	dkim := effectiveAuthValue(email.VerifiedDKIM, email.DKIMResult)
	dmarc := effectiveAuthValue(email.VerifiedDMARC, email.DMARCResult)
	if from == "" {
		return spf == "pass" || dkim == "pass" || dmarc == "pass"
	}
	if dmarc == "pass" {
		return true
	}
	if spf == "pass" && alignedDomain(email.SPFDomain, from) {
		return true
	}
	return dkim == "pass" && alignedDomain(email.DKIMDomain, from)
}

// dmarcFailureStrongSignal reports an explicit DMARC failure for a valid From
// domain when the domain publishes a reject/quarantine policy. A p=none
// policy explicitly asks receivers not to act on failure, so it is left to
// the ordinary suspicious-signal aggregation.
func dmarcFailureStrongSignal(email *Email) (string, bool) {
	dmarc := effectiveAuthValue(email.VerifiedDMARC, email.DMARCResult)
	if !explicitAuthFailure(dmarc) {
		return "", false
	}
	from := emailFromDomain(email)
	if from == "" {
		return "", false
	}
	policy := strings.ToLower(strings.TrimSpace(email.DMARCPolicy))
	if policy != "reject" && policy != "quarantine" {
		return "", false
	}
	return fmt.Sprintf("DMARC %s for From domain %s (policy %s)", dmarc, from, policy), true
}

func scaleConfidence(score, low, high float64) float64 {
	if high <= low {
		return 0.70
	}
	ratio := (score - low) / (high - low)
	if ratio > 1 {
		return 0.99
	}
	return 0.70 + 0.29*ratio
}

// findingRiskScoreForResult returns the 0-100 risk contribution of one scanner
// result for the policy engine. Clean and skipped results carry no risk even
// when the scanner reports a raw score (e.g. ONNX emits its best probability
// for clean mail too).
func findingRiskScoreForResult(r ScanResult) float64 {
	if r.Scanner == "graymail" {
		// Graymail is mitigation evidence, not risk: its score must never feed
		// the policy engine's risk aggregation, whatever verdict it carries.
		return 0
	}
	if r.Verdict == "clean" || r.Verdict == "skip" {
		return 0
	}
	return findingRiskScore(r.Scanner, r.Score)
}

// findingRiskScore converts a scanner-specific Score onto the 0-100 risk scale
// consumed by the enterprise policy engine. Probability-like scores (0-1) are
// rescaled; values already on a risk scale pass through clamped. Counts and
// spam points cannot be converted without the scanner's own denominator and are
// clamped as-is (see the units documented on ScanResult.Score).
func findingRiskScore(scanner string, score float64) float64 {
	switch scanner {
	case "onnx", "htmlsmuggling", "hiddentextdetect", "nrdcheck", "malwarebazaar":
		if score > 0 && score <= 1 {
			return score * 100
		}
	}
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

// truncatedAttachmentCount reports how many attachments were cut off at the
// size cap and therefore were only partially scanned.
func truncatedAttachmentCount(atts []Attachment) int {
	n := 0
	for _, a := range atts {
		if a.Truncated {
			n++
		}
	}
	return n
}

func executableExtensions(atts []Attachment) []string {
	seen := make(map[string]bool)
	var exts []string
	for _, a := range atts {
		if a.IsDangerous && !seen[a.Extension] {
			seen[a.Extension] = true
			exts = append(exts, a.Extension)
		}
	}
	return exts
}

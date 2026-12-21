// Package learning builds the analyst-feedback dataset, extracts the hashed
// feature vocabulary, trains the deterministic logistic-regression model and
// serves it at runtime.
//
// Everything here is offline and deterministic: tokens are derived only from
// stored scan evidence (never from subject, sender or body), examples are
// ordered by immutable message identity, and map iteration never influences a
// float sum. That is what makes two runs over the same rows byte-identical.
package learning

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/policy"
	"gorm.io/datatypes"
)

// Token vocabulary bounds.
const (
	// MaxTokens caps one example's feature set. It keeps hashing and model
	// math bounded no matter how many rules a scanner reports.
	MaxTokens = 512
	// MaxComboTokens caps the deterministic pairwise combinations.
	MaxComboTokens = 32
	// perSourceCap bounds one evidence family so a single noisy scanner
	// cannot crowd the vocabulary.
	perSourceCap = 32
)

// Tokens returns the sorted, unique feature tokens for one scan. The vocabulary
// is namespaced (verdict:, risk:, auth:, rspamd:, clamav:, yara:, url:,
// attach:, vt:, mb:, nrd:, smuggle:, hidden:, sandbox:, sig:, policy:,
// graymail:, combo:) so a token's meaning never depends on position.
func Tokens(scan *db.Scan) []string {
	if scan == nil {
		return nil
	}
	set := make(map[string]struct{}, 128)
	add := func(token string) {
		if token == "" {
			return
		}
		if len(set) >= MaxTokens*2 {
			return // hard safety net; per-source caps normally bind first
		}
		set[token] = struct{}{}
	}
	addCapped := func(prefix string, values []string, cap int) {
		seen := make(map[string]struct{}, len(values))
		values = append([]string(nil), values...)
		sort.Strings(values)
		n := 0
		for _, v := range values {
			v = norm(v)
			if v == "" {
				continue
			}
			if _, dup := seen[v]; dup {
				continue
			}
			seen[v] = struct{}{}
			if n >= cap {
				break
			}
			add(prefix + v)
			n++
		}
	}

	// Verdict, risk and confidence.
	add("verdict:" + norm(scan.Verdict))
	if scan.VerdictReason != "" {
		add("verdict:reason:" + norm(scan.VerdictReason))
	}
	add("risk:" + bandName(scan.RiskScore, riskBands))
	add("conf:" + bandName(scan.Confidence*100, confidenceBands))

	// Authentication results.
	for _, a := range []struct{ name, value string }{
		{"spf", scan.SPFResult}, {"dkim", scan.DKIMResult}, {"dmarc", scan.DMARCResult},
	} {
		if v := norm(a.value); v != "" {
			add("auth:" + a.name + ":" + v)
		}
	}
	add("auth:fails:" + strconv.Itoa(authFailures(scan.SPFResult, scan.DKIMResult, scan.DMARCResult)))

	// Rspamd action, score band and symbols. The score band is only meaningful
	// when Rspamd actually produced evidence; a zero default is noise.
	var symbols []string
	for _, sym := range decodeJSON[db.RspamdSymbol](scan.RspamdSymbols) {
		symbols = append(symbols, sym.Name)
	}
	if v := norm(scan.RspamdAction); v != "" {
		add("rspamd:action:" + v)
	}
	if scan.RspamdScore != 0 || len(symbols) > 0 || scan.RspamdAction != "" {
		add("rspamd:score:" + bandName(scan.RspamdScore, rspamdBands))
	}
	addCapped("rspamd:sym:", symbols, perSourceCap)

	// ClamAV and YARA.
	s := strings.ToUpper(strings.TrimSpace(scan.ClamAVStatus))
	switch {
	case strings.HasPrefix(s, "VIRUS:"):
		add("clamav:hit")
	case s == "ERROR" || s == "TIMEOUT" || s == "UNAVAILABLE":
		add("clamav:status:" + strings.ToLower(s))
	case s == "CLEAN":
		add("clamav:clean")
	}
	var yaraRules []string
	for _, rule := range decodeJSON[string](scan.YARAMatches) {
		yaraRules = append(yaraRules, rule)
	}
	addCapped("yara:", yaraRules, perSourceCap)

	// URL reputation feeds and threat types (never the URL itself).
	var urlFeeds, urlThreats []string
	for _, hit := range decodeJSON[db.URLHit](scan.URLHits) {
		urlFeeds = append(urlFeeds, hit.Feed)
		urlThreats = append(urlThreats, hit.ThreatType)
	}
	for _, hit := range decodeJSON[db.ResolvedURLHit](scan.ResolvedURLHits) {
		urlFeeds = append(urlFeeds, hit.Feed)
		urlThreats = append(urlThreats, hit.ThreatType)
		if hit.Blocked {
			add("url:blocked")
		}
	}
	addCapped("url:feed:", urlFeeds, perSourceCap)
	addCapped("url:threat:", urlThreats, perSourceCap)

	// Attachments: count band, extensions, and evidence tokens. Filenames are
	// deliberately excluded: they can carry personal names.
	add("attach:count:" + countBand(len(decodeJSON[db.AttachmentInfo](scan.Attachments)), scan.AttachmentCount))
	var exts, attachmentTokens []string
	attachments := decodeJSON[db.AttachmentInfo](scan.Attachments)
	sort.SliceStable(attachments, func(i, j int) bool {
		if attachments[i].Extension != attachments[j].Extension {
			return attachments[i].Extension < attachments[j].Extension
		}
		return attachments[i].SHA256 < attachments[j].SHA256
	})
	for i, att := range attachments {
		if i >= 16 {
			break
		}
		if ext := norm(att.Extension); ext != "" {
			exts = append(exts, ext)
		}
		if att.IsDangerous {
			attachmentTokens = append(attachmentTokens, "dangerous")
		}
		if strings.HasPrefix(strings.ToUpper(att.ClamAVResult), "VIRUS") {
			attachmentTokens = append(attachmentTokens, "clamav")
		}
		if len(att.YARAMatches) > 0 {
			attachmentTokens = append(attachmentTokens, "yara")
		}
		if att.VTPositives > 0 {
			attachmentTokens = append(attachmentTokens, "vt")
		}
		if att.MBSignature != "" {
			attachmentTokens = append(attachmentTokens, "mb")
		}
	}
	addCapped("attach:ext:", exts, perSourceCap)
	addCapped("attach:token:", attachmentTokens, perSourceCap)

	// VirusTotal, MalwareBazaar and NRD bands.
	vtMax := 0
	for _, result := range decodeJSON[db.VTResult](scan.VTResults) {
		if result.Positives > vtMax {
			vtMax = result.Positives
		}
	}
	add("vt:band:" + vtBand(vtMax))
	mbResults := decodeJSON[db.MBResult](scan.MBResults)
	if len(mbResults) > 0 {
		add("mb:hit")
		add("mb:band:" + countTokenBand(len(mbResults)))
	}
	var nrdAges []string
	for _, hit := range decodeJSON[db.NRDHit](scan.NRDHits) {
		nrdAges = append(nrdAges, ageBand(hit.AgeDays))
		add("nrd:hit")
	}
	addCapped("nrd:age:", nrdAges, 8)

	// HTML smuggling and hidden text.
	var smuggleTokens, hiddenTokens []string
	for _, hit := range decodeJSON[db.HTMLSmugglingHit](scan.HTMLSmugglingHits) {
		smuggleTokens = append(smuggleTokens, "hit")
		for _, api := range hit.BlobAPIs {
			smuggleTokens = append(smuggleTokens, api)
		}
	}
	addCapped("smuggle:", smuggleTokens, perSourceCap)
	for _, hit := range decodeJSON[db.HiddenTextHit](scan.HiddenTextHits) {
		hiddenTokens = append(hiddenTokens, hit.Technique)
	}
	addCapped("hidden:", hiddenTokens, perSourceCap)

	// Sandbox verdicts.
	var sandboxVerdicts []string
	for _, result := range decodeJSON[db.SandboxResult](scan.SandboxResults) {
		if result.Verdict != "" {
			sandboxVerdicts = append(sandboxVerdicts, result.Verdict)
		}
	}
	addCapped("sandbox:", sandboxVerdicts, perSourceCap)

	// Policy signals: canonical types (shared with the policy rule matcher),
	// sources and severities.
	signals := decodeJSON[policy.DetectionSignal](scan.DetectionSignals)
	var types, sources, severities, graymailScores []string
	for _, signal := range signals {
		if kind := policy.CanonicalSignalType(signal.Type); kind != "" {
			types = append(types, kind)
		}
		if source := norm(signal.Source); source != "" {
			sources = append(sources, source)
		}
		if severity := norm(signal.Severity); severity != "" {
			severities = append(severities, severity)
		}
		lowerType, lowerSource := strings.ToLower(signal.Type), strings.ToLower(signal.Source)
		if strings.Contains(lowerType, "graymail") || strings.Contains(lowerSource, "graymail") {
			graymailScores = append(graymailScores, bandName(signal.Score, graymailBands))
		}
	}
	addCapped("sig:type:", types, perSourceCap*2)
	addCapped("sig:source:", sources, perSourceCap)
	addCapped("sig:sev:", severities, 8)
	addCapped("graymail:score:", graymailScores, 8)
	if len(graymailScores) > 0 {
		add("graymail:hit")
	}

	// Policy rule IDs from the enforced/monitored matches.
	var ruleIDs []string
	for _, match := range decodeJSON[policy.PolicyMatch](scan.PolicyMatches) {
		ruleIDs = append(ruleIDs, match.RuleID)
	}
	addCapped("policy:rule:", ruleIDs, perSourceCap)

	// Deterministic combinations of the highest-signal base tokens. Pairs are
	// taken from a fixed priority list in sorted order, so the same scan always
	// yields the same combos regardless of how the evidence was assembled.
	combos := comboPairs(set, MaxComboTokens)
	for _, combo := range combos {
		add(combo)
	}

	out := make([]string, 0, len(set))
	for token := range set {
		out = append(out, token)
	}
	sort.Strings(out)
	if len(out) > MaxTokens {
		out = out[:MaxTokens]
	}
	return out
}

// comboPriority lists the namespaces worth combining, most specific first.
var comboPriority = []string{
	"verdict:", "risk:", "auth:dmarc:", "auth:spf:", "clamav:", "yara:",
	"url:threat:", "sig:type:", "policy:rule:", "attach:ext:", "sandbox:", "vt:band:",
}

// comboPairs returns deterministic "combo:<a>+<b>" pairs over up to eight
// high-signal tokens, capped at limit.
func comboPairs(set map[string]struct{}, limit int) []string {
	base := make([]string, 0, len(comboPriority))
	for _, prefix := range comboPriority {
		matched := ""
		for token := range set {
			if strings.HasPrefix(token, prefix) && (matched == "" || token < matched) {
				matched = token
			}
		}
		if matched != "" {
			base = append(base, matched)
		}
		if len(base) >= 8 {
			break
		}
	}
	var out []string
	for i := 0; i < len(base); i++ {
		for j := i + 1; j < len(base); j++ {
			if len(out) >= limit {
				return out
			}
			out = append(out, "combo:"+base[i]+"+"+base[j])
		}
	}
	return out
}

// Band definitions: the upper bound is exclusive and the last bound is +Inf.
type band struct {
	max  float64
	name string
}

var riskBands = []band{{10, "0-9"}, {25, "10-24"}, {50, "25-49"}, {70, "50-69"}, {90, "70-89"}, {101, "90-100"}}
var confidenceBands = []band{{25, "0-24"}, {50, "25-49"}, {75, "50-74"}, {90, "75-89"}, {101, "90-100"}}
var rspamdBands = []band{{0, "negative"}, {5, "0-5"}, {10, "5-10"}, {15, "10-15"}, {20, "15-20"}, {1e9, "20+"}}
var graymailBands = []band{{25, "0-24"}, {50, "25-49"}, {75, "50-74"}, {101, "75-100"}}

func bandName(v float64, bands []band) string {
	for _, b := range bands {
		if v < b.max {
			return b.name
		}
	}
	return bands[len(bands)-1].name
}

// vtBand buckets the maximum engine positives of a VirusTotal result.
func vtBand(positives int) string {
	switch {
	case positives <= 0:
		return "none"
	case positives <= 2:
		return "low"
	case positives <= 9:
		return "mid"
	default:
		return "high"
	}
}

// ageBand buckets a domain age in days.
func ageBand(days int) string {
	switch {
	case days <= 1:
		return "0-1"
	case days <= 7:
		return "2-7"
	case days <= 30:
		return "8-30"
	case days <= 180:
		return "31-180"
	default:
		return "180+"
	}
}

// countTokenBand buckets small evidence counts.
func countTokenBand(n int) string {
	switch {
	case n <= 1:
		return "1"
	case n <= 3:
		return "2-3"
	default:
		return "4+"
	}
}

// countBand buckets an attachment count, trusting the stored list when the
// flat counter disagrees (older rows only had the counter).
func countBand(listed, counter int) string {
	n := listed
	if counter > n {
		n = counter
	}
	switch {
	case n <= 0:
		return "0"
	case n == 1:
		return "1"
	case n <= 3:
		return "2-3"
	default:
		return "4+"
	}
}

func authFailures(results ...string) int {
	fails := 0
	for _, result := range results {
		switch strings.ToLower(strings.TrimSpace(result)) {
		case "fail", "softfail", "temperror", "permerror":
			fails++
		}
	}
	return fails
}

// norm lower-cases, replaces whitespace and the token separators with '_' and
// truncates to a bounded length so one scanner string cannot bloat the model.
func norm(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(v))
	lastUnderscore := false
	for _, r := range v {
		switch {
		case r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '+' || r == ',' || r == '|':
			if !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		default:
			b.WriteRune(r)
			lastUnderscore = false
		}
	}
	out := strings.Trim(b.String(), "_")
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// decodeJSON parses a stored JSON column, returning nil for empty or malformed
// values: a corrupt column must degrade the features, never fail the scan.
func decodeJSON[T any](raw datatypes.JSON) []T {
	if len(raw) == 0 {
		return nil
	}
	var out []T
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

// BEC detects business email compromise in the message body and in the
// thread-relationship fields the pipeline derived from local history. It is a
// small, explainable weighted model (no external ML): concept phrase matching
// feeds context rules, and each rule emits a structured signal token.
type BEC struct {
	enabled atomic.Bool
	// threshold holds math.Float64bits so a hot reload can update it while
	// scans read it.
	threshold atomic.Uint64
}

// BECSignal is one structured indicator stored in ScanResult.Matches.
type BECSignal struct {
	Type   string `json:"type"`
	Detail string `json:"detail,omitempty"`
}

const (
	becDefaultThreshold = 20.0
	becMaxDetailRunes   = 160
	becMaxSpacedRun     = 64
)

// NewBEC creates the scanner. A nil config enables it with default settings.
func NewBEC(cfg *config.Config) *BEC {
	s := &BEC{}
	s.threshold.Store(math.Float64bits(becDefaultThreshold))
	if cfg == nil {
		s.enabled.Store(true)
		return s
	}
	hot := cfg.Hot()
	s.enabled.Store(hot.BECEnabled)
	if hot.BECScoreThreshold > 0 {
		s.threshold.Store(math.Float64bits(hot.BECScoreThreshold))
	}
	return s
}

func (s *BEC) Name() string      { return "bec" }
func (s *BEC) IsEnabled() bool   { return s.enabled.Load() }
func (s *BEC) SetEnabled(v bool) { s.enabled.Store(v) }

// SetThreshold updates the body/thread score at which the scanner reports
// suspicious. It is safe to call while scans are running.
func (s *BEC) SetThreshold(v float64) {
	if v > 0 {
		s.threshold.Store(math.Float64bits(v))
	}
}

func (s *BEC) Scan(_ context.Context, email *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	text := becBodyText(email)
	signals := becIndicators(email, becConcepts.match(text))
	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no business email compromise indicators"}
	}
	score := scoreBECSignals(signals)
	// One weak indicator stays clean. Two indicators surface the message once
	// their combined weight clears a low floor, so pressure+authority prose in
	// a newsletter (score 8) does not read like impersonation.
	if float64(score) < math.Float64frombits(s.threshold.Load()) && !(len(signals) >= 2 && score >= 15) {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "low-confidence BEC indicators"}
	}
	matches, _ := json.Marshal(signals)
	detail := truncateBEC(fmt.Sprintf("%d BEC indicator(s): %s", len(signals), signals[0].Detail), becMaxDetailRunes)
	return pipeline.ScanResult{Scanner: s.Name(), Verdict: "suspicious", Score: float64(score), Detail: detail, Matches: matches}
}

// ── Concept matching ────────────────────────────────────────────────────────
//
// The matcher is a phrase lookup over one tokenization pass: every token is
// checked against single-word concepts and against phrase rules that start
// with it. This keeps cost linear in the body size (unlike running dozens of
// regexes over the whole message) and makes each match explainable.

type becConceptDef struct {
	name    string
	phrases []string
}

var becConceptDefinitions = []becConceptDef{
	{name: "payment", phrases: []string{"payment", "wire", "invoice", "remittance", "funds", "transfer", "pay"}},
	{name: "bank", phrases: []string{"bank", "banking", "iban", "swift", "beneficiary", "routing", "sort code", "account number", "account details", "ach", "direct deposit"}},
	{name: "change", phrases: []string{"change", "changed", "update", "updated", "new", "revised", "corrected", "replace", "switch", "different"}},
	{name: "request", phrases: []string{"send", "provide", "confirm", "update", "reply", "contact", "call", "verify", "validate", "process", "pay", "transfer", "need", "require", "kindly", "please", "share", "click here"}},
	{name: "urgency", phrases: []string{"urgent", "urgently", "asap", "immediately", "right away", "time sensitive", "end of day", "eod", "today", "deadline", "hurry", "quickly", "priority", "soon"}},
	{name: "secrecy", phrases: []string{"confidential", "keep this", "between us", "do not tell", "don t tell", "dont tell", "do not discuss", "discreet", "quiet", "do not share", "private", "secret"}},
	{name: "credential", phrases: []string{"password", "login", "log in", "sign in", "credentials", "verify your account", "one time code", "otp", "mfa", "2fa", "username", "passcode"}},
	{name: "giftcard", phrases: []string{"gift card", "gift cards", "itunes card", "google play card", "steam card", "amazon card", "scratch card", "pin code"}},
	{name: "payroll", phrases: []string{"payroll", "direct deposit", "salary", "wage", "pay stub", "employee payment"}},
	{name: "authority", phrases: []string{"ceo", "cfo", "chief executive", "chief financial", "president", "owner", "director", "chairman", "executive"}},
}

type becPhraseRule struct {
	concept string
	words   []string
}

type becWordRule struct {
	concepts []string
	phrases  []becPhraseRule
}

// becMaxKeywordLen bounds the fixed lookup table: every concept phrase starts
// with a short ASCII word.
const becMaxKeywordLen = 32

type becWordEntry struct {
	word string
	rule *becWordRule
}

// becConceptMatcher indexes concept phrase starters by (length, first byte).
// A direct table lookup plus a tiny slice compare is faster than a Go map on
// every token of a 20 MB body, which is the hot path of the scan.
type becConceptMatcher struct {
	buckets [becMaxKeywordLen + 1][128][]becWordEntry
}

func newBECConceptMatcher(defs []becConceptDef) *becConceptMatcher {
	m := &becConceptMatcher{}
	for _, def := range defs {
		for _, phrase := range def.phrases {
			words := strings.Fields(phrase)
			if len(words) == 0 || len(words[0]) > becMaxKeywordLen || words[0][0] >= 128 {
				continue
			}
			first := words[0]
			bucket := &m.buckets[len(first)][first[0]]
			var rule *becWordRule
			for i := range *bucket {
				if (*bucket)[i].word == first {
					rule = (*bucket)[i].rule
					break
				}
			}
			if rule == nil {
				rule = &becWordRule{}
				*bucket = append(*bucket, becWordEntry{word: first, rule: rule})
			}
			if len(words) == 1 {
				rule.concepts = append(rule.concepts, def.name)
			} else {
				rule.phrases = append(rule.phrases, becPhraseRule{concept: def.name, words: words[1:]})
			}
		}
	}
	return m
}

var becConcepts = newBECConceptMatcher(becConceptDefinitions)

func (m *becConceptMatcher) match(text string) map[string]bool {
	matched := make(map[string]bool, 8)
	run := make([]byte, 0, becMaxSpacedRun)
	// flush folds a run of single-letter tokens ("w i r e") back into the
	// concepts they spell. Runs are bounded by becMaxSpacedRun.
	flush := func() {
		if len(run) >= 3 {
			joined := string(run)
			for _, keyword := range becCompactKeywords {
				if !matched[keyword.concept] && strings.Contains(joined, keyword.compact) {
					matched[keyword.concept] = true
				}
			}
		}
		run = run[:0]
	}
	pos := 0
	for pos < len(text) {
		for pos < len(text) && !becWordBytes[text[pos]] {
			pos++
		}
		start := pos
		for pos < len(text) && becWordBytes[text[pos]] {
			pos++
		}
		if start == pos {
			break
		}
		word := text[start:pos]
		for i := 0; i < len(word); i++ {
			if word[i] >= 0x80 {
				word = normalizeBECToken(word)
				break
			}
		}
		if len(word) == 1 {
			c := word[0]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c >= 'a' && c <= 'z' {
				run = append(run, c)
				if len(run) == becMaxSpacedRun {
					flush()
				}
			} else {
				flush()
			}
		} else {
			flush()
		}
		if len(word) > becMaxKeywordLen || word[0] >= 128 {
			continue
		}
		first := word[0]
		if first >= 'A' && first <= 'Z' {
			first += 'a' - 'A'
		}
		bucket := m.buckets[len(word)][first]
		if len(bucket) == 0 {
			continue
		}
		var rule *becWordRule
		for i := range bucket {
			if bucket[i].word == word {
				rule = bucket[i].rule
				break
			}
		}
		for i := range bucket {
			if rule != nil {
				break
			}
			if strings.EqualFold(bucket[i].word, word) {
				rule = bucket[i].rule
			}
		}
		if rule == nil {
			continue
		}
		for _, concept := range rule.concepts {
			if !matched[concept] {
				matched[concept] = true
			}
		}
		for _, phrase := range rule.phrases {
			if !matched[phrase.concept] && matchBECTokenSequence(text, pos, phrase.words) {
				matched[phrase.concept] = true
			}
		}
	}
	flush()
	return matched
}

// becWordBytes is the byte classifier for body tokens: ASCII letters/digits
// plus UTF-8 lead/continuation bytes (non-ASCII homoglyphs are normalized per
// token later). A table keeps the 20 MB hot loop branch-light.
var becWordBytes = func() [256]bool {
	var table [256]bool
	for b := 0; b < 256; b++ {
		table[b] = b >= 0x80 || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
	}
	return table
}()

func matchBECTokenSequence(s string, pos int, words []string) bool {
	for _, want := range words {
		for pos < len(s) && !becWordBytes[s[pos]] {
			pos++
		}
		start := pos
		for pos < len(s) && becWordBytes[s[pos]] {
			pos++
		}
		if start == pos || !strings.EqualFold(s[start:pos], want) {
			return false
		}
	}
	return true
}

// ── Normalisation / obfuscation ─────────────────────────────────────────────

var becHomoglyphs = map[rune]rune{
	// Cyrillic
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'ӏ': 'l', 'ј': 'j', 'ԛ': 'q', 'ԝ': 'w',
	// Greek
	'ο': 'o', 'α': 'a', 'ε': 'e', 'ι': 'i', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'ν': 'v', 'κ': 'k',
}

// normalizeBECToken lowercases one token, drops zero-width characters, maps
// full-width forms and applies the small homoglyph table. It runs per token,
// so the 20 MB body is never copied just to lowercase it.
func normalizeBECToken(token string) string {
	hasNonASCII := false
	for i := 0; i < len(token); i++ {
		if token[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return strings.ToLower(token)
	}
	var b strings.Builder
	b.Grow(len(token))
	for _, r := range strings.ToLower(token) {
		switch {
		case isBECZeroWidth(r):
			continue
		case r >= 0xFF01 && r <= 0xFF5E:
			r -= 0xFEE0
		default:
			if mapped, ok := becHomoglyphs[r]; ok {
				r = mapped
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isBECZeroWidth(r rune) bool {
	switch {
	case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF:
		return true
	case r >= 0x200E && r <= 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

type becCompactKeyword struct {
	compact string
	concept string
}

var becCompactKeywords = buildBECCompactKeywords()

func buildBECCompactKeywords() []becCompactKeyword {
	seen := map[string]bool{}
	var out []becCompactKeyword
	for _, def := range becConceptDefinitions {
		for _, phrase := range def.phrases {
			compact := strings.ReplaceAll(phrase, " ", "")
			if len(compact) < 4 || seen[compact] {
				continue
			}
			seen[compact] = true
			out = append(out, becCompactKeyword{compact: compact, concept: def.name})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].compact) != len(out[j].compact) {
			return len(out[i].compact) > len(out[j].compact)
		}
		return out[i].compact < out[j].compact
	})
	return out
}

// ── Body extraction ────────────────────────────────────────────────────────

func becBodyText(email *pipeline.Email) string {
	if email == nil {
		return ""
	}
	if email.HTMLBody == "" {
		return email.TextBody
	}
	htmlText := becHTMLToText(email.HTMLBody)
	if email.TextBody == "" {
		return htmlText
	}
	return email.TextBody + "\n" + htmlText
}

var becBlockRegex = regexp.MustCompile(`(?is)<(script|style)\b[^>]*>.*?</(script|style)\s*>`)

// becHTMLToText strips script/style blocks, comments and tags, then decodes
// entities. It is deliberately a small state machine instead of a DOM parse:
// BEC analysis only needs the visible words, and this stays linear on a 20 MB
// body.
func becHTMLToText(s string) string {
	if s == "" {
		return ""
	}
	s = becBlockRegex.ReplaceAllString(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	inTag, inComment := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inComment {
			if c == '-' && i+2 < len(s) && s[i+1] == '-' && s[i+2] == '>' {
				inComment = false
				i += 2
			}
			continue
		}
		if inTag {
			if c == '>' {
				inTag = false
			}
			continue
		}
		if c == '<' {
			if i+3 < len(s) && s[i:i+4] == "<!--" {
				inComment = true
				i += 3
				continue
			}
			inTag = true
			continue
		}
		b.WriteByte(c)
	}
	return html.UnescapeString(b.String())
}

// ── Indicators and scoring ─────────────────────────────────────────────────

func becIndicators(email *pipeline.Email, concepts map[string]bool) []BECSignal {
	var signals []BECSignal
	seen := map[string]bool{}
	add := func(kind, detail string) {
		if seen[kind] {
			return
		}
		seen[kind] = true
		signals = append(signals, BECSignal{Type: kind, Detail: truncateBEC(detail, becMaxDetailRunes)})
	}

	payment := concepts["payment"]
	bank := concepts["bank"]
	change := concepts["change"]
	request := concepts["request"]
	urgent := concepts["urgency"]

	if (payment && change && (bank || request || urgent)) || (payment && bank && request) || (payment && request && urgent) {
		add("bec_payment_change", becConceptDetail("payment/bank change request", concepts, "payment", "bank", "change", "request", "urgency"))
	}
	if bank && request {
		add("bec_bank_detail_request", becConceptDetail("bank detail request", concepts, "bank", "request"))
	}
	if concepts["credential"] && (request || urgent) {
		add("bec_credential_request", becConceptDetail("credential request", concepts, "credential", "request", "urgency"))
	}
	if concepts["giftcard"] {
		add("bec_gift_card", becConceptDetail("gift-card request", concepts, "giftcard", "urgency"))
	}
	if concepts["payroll"] && (change || bank || request) {
		add("bec_payroll_diversion", becConceptDetail("payroll diversion", concepts, "payroll", "bank", "change", "request"))
	}
	if urgent {
		add("bec_urgency", "urgency/pressure language")
	}
	if concepts["secrecy"] {
		add("bec_secrecy", "secrecy request")
	}
	if concepts["authority"] {
		add("bec_authority_claim", "CEO/CFO/executive authority claim")
	}
	if mismatch, detail := becDisplayNameMismatch(email); mismatch {
		add("bec_display_name_mismatch", detail)
	}
	if email != nil {
		if email.ThreadFirstContact {
			add("bec_thread_first_contact", "first contact from this sender/domain")
		}
		if email.ThreadReplyToMismatch {
			add("bec_thread_reply_to_mismatch", "Reply-To points outside the prior thread")
		}
		if email.ThreadSubjectMismatch {
			add("bec_thread_subject_mismatch", "reply in a thread the sender never participated in")
		}
		if email.ThreadFabricatedReferences {
			add("bec_thread_fabricated_reference", "referenced Message-ID not found in local history")
		}
	}
	return signals
}

func becConceptDetail(label string, concepts map[string]bool, names ...string) string {
	var parts []string
	for _, name := range names {
		if concepts[name] {
			parts = append(parts, name)
		}
	}
	if len(parts) == 0 {
		return label
	}
	return label + " (" + strings.Join(parts, "+") + ")"
}

var becSignalWeights = map[string]int{
	"bec_payment_change":              30,
	"bec_bank_detail_request":         20,
	"bec_credential_request":          30,
	"bec_gift_card":                   25,
	"bec_payroll_diversion":           25,
	"bec_urgency":                     10,
	"bec_secrecy":                     10,
	"bec_authority_claim":             15,
	"bec_display_name_mismatch":       20,
	"bec_thread_first_contact":        8,
	"bec_thread_reply_to_mismatch":    15,
	"bec_thread_subject_mismatch":     10,
	"bec_thread_fabricated_reference": 15,
}

func scoreBECSignals(signals []BECSignal) int {
	set := make(map[string]bool, len(signals))
	for _, signal := range signals {
		set[signal.Type] = true
	}
	request := set["bec_payment_change"] || set["bec_bank_detail_request"] ||
		set["bec_credential_request"] || set["bec_gift_card"] || set["bec_payroll_diversion"]
	score := 0
	for _, signal := range signals {
		weight := becSignalWeights[signal.Type]
		// Pressure and authority language are supporting signals: without a
		// concrete request they stay weak, which is what keeps newsletters
		// mentioning a CEO from scoring like an impersonation.
		if !request {
			switch signal.Type {
			case "bec_urgency", "bec_secrecy":
				weight = 3
			case "bec_authority_claim":
				weight = 5
			}
		}
		score += weight
	}
	for _, combo := range []struct {
		a, b  string
		bonus int
	}{
		{"bec_payment_change", "bec_urgency", 10},
		{"bec_payment_change", "bec_secrecy", 8},
		{"bec_payment_change", "bec_authority_claim", 10},
		{"bec_payment_change", "bec_thread_reply_to_mismatch", 8},
		{"bec_credential_request", "bec_urgency", 8},
		{"bec_gift_card", "bec_urgency", 8},
		{"bec_payroll_diversion", "bec_urgency", 8},
	} {
		if set[combo.a] && set[combo.b] {
			score += combo.bonus
		}
	}
	if score > 100 {
		score = 100
	}
	return score
}

// ── Display-name vs sender ─────────────────────────────────────────────────

var becEmailPattern = regexp.MustCompile(`[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)

var becFreemailDomains = map[string]bool{
	"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true,
	"live.com": true, "yahoo.com": true, "aol.com": true, "icloud.com": true,
	"proton.me": true, "protonmail.com": true, "gmx.com": true, "mail.com": true,
}

var becExecutiveTitles = []string{"ceo", "cfo", "chief executive", "chief financial", "president", "owner", "chairman", "founder"}

func becDisplayNameMismatch(email *pipeline.Email) (bool, string) {
	if email == nil {
		return false, ""
	}
	display := strings.ToLower(strings.TrimSpace(email.FromDisplayName))
	if display == "" {
		return false, ""
	}
	if claimed := becEmailPattern.FindString(display); claimed != "" && !strings.EqualFold(claimed, email.FromAddress) {
		return true, fmt.Sprintf("display name claims %s but sender is %s", truncateBEC(claimed, 60), truncateBEC(email.FromAddress, 60))
	}
	if becFreemailDomains[becAddressDomain(email.FromAddress)] && containsAnyBEC(display, becExecutiveTitles) {
		return true, "executive title in display name from a public mailbox domain"
	}
	return false, ""
}

func becAddressDomain(address string) string {
	address = strings.ToLower(strings.TrimSpace(address))
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return ""
	}
	return strings.Trim(address[at+1:], ">.")
}

func containsAnyBEC(value string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func truncateBEC(s string, max int) string {
	return truncateGraphemes(s, max)
}

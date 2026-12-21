package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	netmail "net/mail"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/izm1chael/mailhook/pipeline"
)

// Graymail recognises legitimate bulk mail (newsletters, notifications,
// marketing) so the verdict layer can reduce their noise. It is deliberately
// not a threat scanner: it reports a 0-100 graymail score plus explainable
// tokens and never accuses a message. The verdict layer decides whether the
// evidence is strong enough to mitigate a spam-score-only verdict.
//
// Classification is withheld whenever the message carries evidence of a real
// attack: an explicit authentication failure, a dangerous attachment, a
// high-risk URL, or BEC-style thread/reply-to signals. Only fields populated
// before the scanner fan-out are read; the Verified* authentication fields are
// written concurrently by authanalysis and are consumed by the verdict after
// the fan-out instead.
type Graymail struct {
	enabled atomic.Bool
}

// GraymailSignal is one structured indicator stored in ScanResult.Matches.
type GraymailSignal struct {
	Type   string `json:"type"`
	Detail string `json:"detail,omitempty"`
}

const (
	graymailMaxDetailRunes = 160
	// Body probes keep marketing-link checks bounded on a 20 MB body. The
	// footer that carries unsubscribe links is usually at the end, so the
	// tail is kept as well as the head.
	graymailBodyProbeBytes = 256 << 10
	graymailBodyTailBytes  = 64 << 10
	graymailMaxURLs        = 100
	graymailMaxURLLen      = 2048
)

// graymailWeights ranks the tokens on the 0-100 scale. Headers are stronger
// evidence than body wording: List-Unsubscribe and List-Id are emitted by
// mailing infrastructure, while a marketing subject line alone is weak.
var graymailWeights = map[string]float64{
	"graymail_unsubscribe":    25,
	"graymail_list_id":        20,
	"graymail_bulk_header":    15,
	"graymail_esp":            15,
	"graymail_marketing_body": 10,
	"graymail_authenticated":  15,
}

// graymailESPDomains are bulk-sending platforms. A sender domain (From,
// Return-Path, or a DKIM d=) under one of them is a bulk-mail signal. The
// suffix match therefore also covers their per-customer subdomains.
var graymailESPDomains = []string{
	"mailchimp.com", "list-manage.com", "mcsv.net", "mcdlv.net",
	"sendgrid.net", "constantcontact.com", "hubspotemail.net", "hs-senders.com",
	"salesforce.com", "exacttarget.com", "klaviyomail.com", "mailgun.org",
	"postmarkapp.com", "mtasv.net", "sparkpostmail.com", "createsend.com",
	"cmail19.com", "cmail20.com", "substack.com", "beehiiv.com",
	"convertkit.com", "activecampaign.com", "aweber.com", "sendinblue.com",
	"brevo.com", "customer.io", "iterable.com", "braze.com", "amazonses.com",
	"rs6.net", "campaign-archive.com",
}

// graymailSubjectPatterns are marketing/newsletter subject phrases.
var graymailSubjectPatterns = []string{
	"newsletter", "digest", "webinar", "% off", "special offer",
	"limited time", "product update", "what's new", "whats new", "issue #",
	"this week", "weekly update", "monthly update", "promotion", "roundup",
	"top stories",
}

// NewGraymail creates the scanner, enabled by default like the other
// heuristic scanners. Persisted settings are applied through SetEnabled.
func NewGraymail() *Graymail {
	s := &Graymail{}
	s.enabled.Store(true)
	return s
}

func (s *Graymail) Name() string      { return "graymail" }
func (s *Graymail) IsEnabled() bool   { return s.enabled.Load() }
func (s *Graymail) SetEnabled(v bool) { s.enabled.Store(v) }

// Scan collects graymail evidence. The returned Verdict is always "clean" (or
// "skip"): graymail is a mitigating signal, never a threat verdict, so it must
// not add risk to the enterprise policy engine. Score carries the 0-100
// graymail confidence and Matches carries the tokens.
func (s *Graymail) Scan(ctx context.Context, email *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if email == nil {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no message"}
	}
	if ctx.Err() != nil {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "context cancelled"}
	}

	if reason := graymailWithheld(email); reason != "" {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "graymail withheld: " + reason}
	}

	headers := graymailHeaders(email.Raw)
	signals := graymailSignals(email, headers)
	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no graymail indicators"}
	}
	matches, _ := json.Marshal(signals)
	score := graymailScore(signals)
	return pipeline.ScanResult{
		Scanner: s.Name(),
		Verdict: "clean",
		Score:   score,
		Detail:  truncateGraphemes(fmt.Sprintf("graymail indicators: %s (score %.0f)", graymailTokenList(signals), score), graymailMaxDetailRunes),
		Matches: matches,
	}
}

// graymailWithheld reports why a message must not be treated as graymail, or
// "" when nothing disqualifies it. Any of these can be a real attack hiding
// behind newsletter furniture, so graymail evidence is discarded entirely.
func graymailWithheld(email *pipeline.Email) string {
	for _, result := range []string{email.SPFResult, email.DKIMResult, email.DMARCResult} {
		if graymailAuthFailure(result) {
			return "authentication failed (" + strings.ToLower(result) + ")"
		}
	}
	if email.HasExecutable {
		return "dangerous attachment"
	}
	for _, attachment := range email.Attachments {
		if attachment.IsDangerous {
			return "dangerous attachment"
		}
	}
	if graymailBECContext(email) {
		return "BEC/vendor context"
	}
	if graymailHighRiskURL(email.URLs) {
		return "high-risk URL"
	}
	return ""
}

// graymailBECContext reuses the thread-relationship signals the pipeline
// derived and checks Reply-To alignment. A newsletter's Reply-To normally
// stays within the sender's organizational domain.
func graymailBECContext(email *pipeline.Email) bool {
	if email.ThreadReplyToMismatch || email.ThreadSubjectMismatch || email.ThreadFabricatedReferences {
		return true
	}
	from := strings.ToLower(strings.TrimSpace(email.FromDomain))
	if from == "" {
		from = addressDomain(email.FromAddress)
	}
	replyTo := addressDomain(email.ReplyTo)
	return replyTo != "" && from != "" && !domainAligned(replyTo, from)
}

// graymailHighRiskURL reports whether any extracted URL carries an authority
// trick, an IP-literal host, punycode, or mixed scripts. A URL that is merely
// unknown is not enough; feed-listed URLs are handled by the verdict layer,
// which keeps its PHISH rules ahead of any graymail mitigation.
func graymailHighRiskURL(urls []string) bool {
	for i, raw := range urls {
		if i >= graymailMaxURLs {
			break
		}
		if len(raw) > graymailMaxURLLen {
			raw = raw[:graymailMaxURLLen]
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == "" {
			continue
		}
		if u.User != nil || net.ParseIP(host) != nil {
			return true
		}
		analysis := analyzeDomain(host)
		if analysis.punycode || len(analysis.scripts) > 0 {
			return true
		}
	}
	return false
}

// graymailHeaders parses the raw header block once. net/mail stops at the
// header separator, so the body is never copied.
func graymailHeaders(raw []byte) netmail.Header {
	if len(raw) == 0 {
		return nil
	}
	msg, err := netmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	return msg.Header
}

func graymailHeader(h netmail.Header, name string) string {
	if h == nil {
		return ""
	}
	return strings.TrimSpace(h.Get(name))
}

// graymailHeaderValues returns every value of a header. net/mail.Header keys
// are canonicalised but not guaranteed to be, so matching is case-insensitive.
func graymailHeaderValues(h netmail.Header, name string) []string {
	for key, values := range h {
		if strings.EqualFold(key, name) {
			return values
		}
	}
	return nil
}

// graymailSignals builds the explainable token set.
func graymailSignals(email *pipeline.Email, h netmail.Header) []GraymailSignal {
	var signals []GraymailSignal
	seen := make(map[string]bool, len(graymailWeights))
	add := func(kind, detail string) {
		if seen[kind] {
			return
		}
		seen[kind] = true
		signals = append(signals, GraymailSignal{Type: kind, Detail: truncateGraphemes(detail, graymailMaxDetailRunes)})
	}

	if v := graymailHeader(h, "List-Unsubscribe"); v != "" {
		add("graymail_unsubscribe", "List-Unsubscribe: "+v)
	}
	if v := graymailHeader(h, "List-Id"); v != "" {
		add("graymail_list_id", "List-Id: "+v)
	}
	if precedence := strings.ToLower(graymailHeader(h, "Precedence")); precedence == "bulk" || precedence == "list" || precedence == "junk" {
		add("graymail_bulk_header", "Precedence: "+precedence)
	}
	if auto := strings.ToLower(graymailHeader(h, "Auto-Submitted")); auto != "" && auto != "no" {
		add("graymail_bulk_header", "Auto-Submitted: "+auto)
	}
	if h != nil && len(graymailHeaderValues(h, "Feedback-ID")) > 0 {
		add("graymail_esp", "Feedback-ID header")
	}
	if esp := graymailESPDomain(h, email); esp != "" {
		add("graymail_esp", "bulk sender domain "+esp)
	}
	if pattern := graymailMarketingSubject(email.Subject); pattern != "" {
		add("graymail_marketing_body", "marketing subject: "+pattern)
	}
	if graymailMultipartAlternative(h, email) {
		add("graymail_marketing_body", "multipart/alternative text+html")
	}
	if graymailBodyUnsubscribe(email.TextBody, email.HTMLBody) {
		add("graymail_unsubscribe", "unsubscribe link in body")
	}
	if graymailAuthenticated(email, h) {
		add("graymail_authenticated", "aligned authentication pass")
	}
	return signals
}

// graymailESPDomain returns the first sender-related domain that belongs to a
// known bulk-sending platform.
func graymailESPDomain(h netmail.Header, email *pipeline.Email) string {
	var domains []string
	addDomain := func(domain string) {
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain != "" {
			domains = append(domains, domain)
		}
	}
	addDomain(email.FromDomain)
	addDomain(addressDomain(email.FromAddress))
	addDomain(addressDomain(email.ReturnPath))
	if h != nil {
		for _, signature := range graymailHeaderValues(h, "DKIM-Signature") {
			addDomain(tagValue(signature, "d"))
		}
	}
	for _, domain := range domains {
		for _, esp := range graymailESPDomains {
			if domain == esp || strings.HasSuffix(domain, "."+esp) {
				return domain
			}
		}
	}
	return ""
}

func graymailMarketingSubject(subject string) string {
	lower := strings.ToLower(subject)
	for _, pattern := range graymailSubjectPatterns {
		if strings.Contains(lower, pattern) {
			return pattern
		}
	}
	return ""
}

func graymailMultipartAlternative(h netmail.Header, email *pipeline.Email) bool {
	if strings.Contains(strings.ToLower(graymailHeader(h, "Content-Type")), "multipart/alternative") {
		return true
	}
	return email.TextBody != "" && email.HTMLBody != ""
}

// graymailBodyUnsubscribe looks for an unsubscribe reference in the text or
// HTML body. Both are bounded before lowercasing so a huge body is not copied.
func graymailBodyUnsubscribe(text, htmlBody string) bool {
	for _, body := range []string{text, htmlBody} {
		if strings.Contains(strings.ToLower(graymailBodyProbe(body)), "unsubscribe") {
			return true
		}
	}
	return false
}

func graymailBodyProbe(body string) string {
	if len(body) <= graymailBodyProbeBytes {
		return body
	}
	return body[:graymailBodyProbeBytes] + "\n" + body[len(body)-graymailBodyTailBytes:]
}

// graymailAuthenticated reports an aligned authentication pass using only the
// trusted Authentication-Results values parsed before the fan-out (and header
// domains from the raw message). Native Verified* results are not readable
// here: authanalysis writes them concurrently.
func graymailAuthenticated(email *pipeline.Email, h netmail.Header) bool {
	from := strings.ToLower(strings.TrimSpace(email.FromDomain))
	if from == "" {
		from = addressDomain(email.FromAddress)
	}
	if strings.EqualFold(email.DMARCResult, "pass") {
		return true
	}
	if from == "" {
		return false
	}
	if strings.EqualFold(email.DKIMResult, "pass") && h != nil {
		for _, signature := range graymailHeaderValues(h, "DKIM-Signature") {
			if d := tagValue(signature, "d"); d != "" && domainAligned(d, from) {
				return true
			}
		}
	}
	if strings.EqualFold(email.SPFResult, "pass") {
		spfDomain := addressDomain(email.ReturnPath)
		if spfDomain == "" && h != nil {
			spfDomain = addressDomain(graymailHeader(h, "Return-Path"))
		}
		return spfDomain != "" && domainAligned(spfDomain, from)
	}
	return false
}

// graymailAuthFailure mirrors the pipeline's explicit-failure set. Absent
// results ("none") are not failures.
func graymailAuthFailure(result string) bool {
	switch strings.ToLower(strings.TrimSpace(result)) {
	case "fail", "softfail", "temperror", "permerror":
		return true
	default:
		return false
	}
}

func graymailScore(signals []GraymailSignal) float64 {
	score := 0.0
	for _, signal := range signals {
		weight := graymailWeights[signal.Type]
		if weight == 0 {
			weight = 5
		}
		score += weight
	}
	if score > 100 {
		score = 100
	}
	return score
}

func graymailTokenList(signals []GraymailSignal) string {
	tokens := make([]string, len(signals))
	for i, signal := range signals {
		tokens[i] = signal.Type
	}
	return strings.Join(tokens, ", ")
}

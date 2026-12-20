package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

// URLLexical scores explainable lexical features of every URL found in a
// message: authority tricks, IP-literal and homoglyph hosts, protected brands
// placed outside the registrable domain, open-redirect parameters and
// non-standard ports. It performs no network I/O, so it is cheap,
// deterministic and safe on hostile input.
type URLLexical struct {
	enabled          atomic.Bool
	protectedDomains []protectedDomain
}

// URLLexicalSignal is one structured indicator stored in ScanResult.Matches.
// Token is the machine-readable name consumed by the policy engine's
// ParseSignalTypes.
type URLLexicalSignal struct {
	Token  string `json:"token"`
	Detail string `json:"detail,omitempty"`
}

// Work bounds: the URL list is already capped by the parser, but the scanner
// enforces its own limits so it stays bounded when called directly.
const (
	urlLexicalMaxURLs     = 100
	urlLexicalMaxURLLen   = 2048
	urlLexicalMaxSignals  = 16
	urlLexicalMaxHrefHits = 10
	urlLexicalDetailRunes = 160
	urlLexicalMaxHostLen  = 100
	urlLexicalMaxDepth    = 3
)

// urlLexicalWeights ranks the tokens on the 0-100 risk scale. Each token is
// counted once per message even when several URLs trigger it.
var urlLexicalWeights = map[string]float64{
	"url_scheme_trick":      30,
	"url_userinfo":          25,
	"url_brand_lookalike":   30,
	"url_punycode_host":     25,
	"url_mixed_script_host": 25,
	"url_ip_literal":        15,
	"url_open_redirect":     25,
	"url_nonstandard_port":  10,
	"url_deep_subdomain":    10,
	"url_long_host":         10,
	"html_href_script":      25,
}

// NewURLLexical creates the scanner. Protected domains are precompiled exactly
// as identityrisk does, so brand matching reuses the same decoding/skeleton.
func NewURLLexical(cfg *config.Config) *URLLexical {
	s := &URLLexical{}
	if cfg == nil {
		s.enabled.Store(true)
		return s
	}
	s.enabled.Store(cfg.URLHeuristicsEnabled)
	for _, d := range cfg.ProtectedDomains {
		d = normalizeDomain(d)
		if d == "" {
			continue
		}
		a := analyzeDomain(d)
		s.protectedDomains = append(s.protectedDomains, protectedDomain{raw: d, decoded: a.decoded, skeleton: a.skeleton})
	}
	return s
}

func (s *URLLexical) Name() string      { return "urllexical" }
func (s *URLLexical) IsEnabled() bool   { return s.enabled.Load() }
func (s *URLLexical) SetEnabled(v bool) { s.enabled.Store(v) }

// Scan inspects the extracted URLs and, when present, HTML href attributes.
// It returns suspicious with structured tokens when any feature matches.
func (s *URLLexical) Scan(ctx context.Context, email *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if email == nil || (len(email.URLs) == 0 && email.HTMLBody == "") {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean"}
	}
	if ctx.Err() != nil {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "context cancelled"}
	}

	var signals []URLLexicalSignal
	seen := make(map[string]bool, len(urlLexicalWeights))
	add := func(token, detail string) {
		if seen[token] || len(signals) >= urlLexicalMaxSignals {
			return
		}
		seen[token] = true
		signals = append(signals, URLLexicalSignal{Token: token, Detail: truncateURLLexical(detail)})
	}

	for i, raw := range email.URLs {
		if i >= urlLexicalMaxURLs || len(signals) >= urlLexicalMaxSignals || ctx.Err() != nil {
			break
		}
		if len(raw) > urlLexicalMaxURLLen {
			raw = raw[:urlLexicalMaxURLLen]
		}
		s.analyzeURL(raw, add)
	}
	if email.HTMLBody != "" && len(signals) < urlLexicalMaxSignals && ctx.Err() == nil {
		s.analyzeHTMLHrefs(email.HTMLBody, add)
	}

	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no URL lexical anomalies"}
	}
	matches, _ := json.Marshal(signals)
	return pipeline.ScanResult{
		Scanner: s.Name(),
		Verdict: "suspicious",
		Score:   urlLexicalScore(signals),
		Detail:  signals[0].Detail,
		Matches: matches,
	}
}

// analyzeURL scores one URL. Every check is local to the URL text.
func (s *URLLexical) analyzeURL(raw string, add func(token, detail string)) {
	if authority, ok := urlAuthority(raw); ok {
		if authority == "" {
			add("url_scheme_trick", fmt.Sprintf("%s has an empty authority (scheme:///...)", safeURL(raw)))
		}
		if strings.Contains(authority, "@") {
			add("url_userinfo", fmt.Sprintf("%s carries userinfo (@) in its authority", safeURL(raw)))
		}
		if strings.Contains(authority, `\`) {
			add("url_scheme_trick", fmt.Sprintf("%s has a backslash in its authority", safeURL(raw)))
		}
	}

	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return
	}
	if ip := net.ParseIP(host); ip != nil {
		add("url_ip_literal", fmt.Sprintf("%s uses IP-literal host %s", safeURL(raw), host))
	} else {
		analysis := analyzeDomain(host)
		if analysis.punycode {
			add("url_punycode_host", fmt.Sprintf("%s host %s is punycode (%s)", safeURL(raw), host, analysis.decoded))
		}
		if len(analysis.scripts) > 0 {
			add("url_mixed_script_host", fmt.Sprintf("%s host %s mixes scripts %s", safeURL(raw), host, strings.Join(analysis.scripts, ", ")))
		}
		s.brandSignals(raw, host, u, add)
		if depth := subdomainDepth(host); depth > urlLexicalMaxDepth {
			add("url_deep_subdomain", fmt.Sprintf("%s host has %d labels below the registrable domain", safeURL(raw), depth))
		}
		if len(host) > urlLexicalMaxHostLen {
			add("url_long_host", fmt.Sprintf("%s host is %d characters long", safeURL(raw), len(host)))
		}
	}

	if port := u.Port(); port != "" {
		expected := "80"
		if strings.EqualFold(u.Scheme, "https") {
			expected = "443"
		}
		if port != expected {
			add("url_nonstandard_port", fmt.Sprintf("%s uses port %s on %s", safeURL(raw), port, u.Scheme))
		}
	}

	for key, values := range u.Query() {
		if !openRedirectParam(key) {
			continue
		}
		for _, value := range values {
			if targetHost := redirectTargetHost(value); targetHost != "" && targetHost != host {
				add("url_open_redirect", fmt.Sprintf("%s parameter %q redirects to %s", safeURL(raw), key, targetHost))
			}
		}
	}
}

// brandSignals flags a protected brand appearing in a subdomain label or path
// segment while the URL's registrable domain is not the brand's domain.
func (s *URLLexical) brandSignals(raw, host string, u *url.URL, add func(token, detail string)) {
	registrable := organizationalDomain(host)
	for _, p := range s.protectedDomains {
		if p.authorises(domainAnalysis{raw: host, decoded: host}) || domainMatches(registrable, p.raw) {
			continue
		}
		for _, brand := range protectedBrandLabels(p) {
			if label := brandSubdomainLabel(host, registrable, brand); label != "" {
				add("url_brand_lookalike", fmt.Sprintf("%s puts brand %q in subdomain %q while the registrable domain is %s", safeURL(raw), brand, label, registrable))
				continue
			}
			if segment := brandPathSegment(u.Path, brand); segment != "" {
				add("url_brand_lookalike", fmt.Sprintf("%s puts brand %q in path segment %q while the registrable domain is %s", safeURL(raw), brand, segment, registrable))
			}
		}
	}
}

// protectedBrandLabels returns the short, matchable labels of a protected
// domain (its first label in raw and decoded form).
func protectedBrandLabels(p protectedDomain) []string {
	var labels []string
	for _, domain := range []string{p.raw, p.decoded} {
		if i := strings.IndexByte(domain, '.'); i > 0 {
			domain = domain[:i]
		}
		domain = strings.ToLower(strings.TrimSpace(domain))
		if len([]rune(domain)) >= 3 {
			labels = appendUnique(labels, domain)
		}
	}
	return labels
}

// brandSubdomainLabel returns the subdomain label containing brand, if any.
func brandSubdomainLabel(host, registrable, brand string) string {
	hostLabels := strings.Split(host, ".")
	regLabels := strings.Split(registrable, ".")
	if len(hostLabels) <= len(regLabels) {
		return ""
	}
	for _, label := range hostLabels[:len(hostLabels)-len(regLabels)] {
		if labelMatchesBrand(label, brand) {
			return label
		}
	}
	return ""
}

// brandPathSegment returns the path segment containing brand, if any.
func brandPathSegment(path, brand string) string {
	for _, segment := range strings.Split(path, "/") {
		if labelMatchesBrand(segment, brand) {
			return segment
		}
	}
	return ""
}

// labelMatchesBrand compares a host/path label with a brand token. Short
// brands must match exactly; longer brands may appear inside a label
// ("apple-id" or "secure-apple"). Punycode labels are decoded first.
func labelMatchesBrand(label, brand string) bool {
	label = strings.ToLower(strings.TrimSpace(label))
	if brandTokenMatch(label, brand) {
		return true
	}
	if strings.Contains(label, "xn--") {
		decoded, _ := decodePunycode(label)
		return brandTokenMatch(strings.ToLower(decoded), brand) || brandTokenMatch(unicodeSkeleton(decoded), brand)
	}
	return false
}

func brandTokenMatch(label, brand string) bool {
	if label == "" || brand == "" {
		return false
	}
	if label == brand {
		return true
	}
	return len([]rune(brand)) >= 4 && strings.Contains(label, brand)
}

// urlAuthority returns the raw authority of an absolute URL (text between
// "://" and the first /, ? or #) and whether a scheme separator was present.
// It works on URLs that url.Parse rejects.
func urlAuthority(raw string) (string, bool) {
	i := strings.Index(raw, "://")
	if i < 0 {
		return "", false
	}
	rest := raw[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	return rest, true
}

// subdomainDepth counts the labels below the registrable domain.
func subdomainDepth(host string) int {
	registrable := organizationalDomain(host)
	if registrable == "" || registrable == host {
		return 0
	}
	labels := strings.Count(host, ".") + 1
	regLabels := strings.Count(registrable, ".") + 1
	if labels <= regLabels {
		return 0
	}
	return labels - regLabels
}

var openRedirectParams = map[string]bool{
	"url": true, "redirect": true, "next": true, "goto": true, "target": true,
}

func openRedirectParam(key string) bool {
	return openRedirectParams[strings.ToLower(strings.TrimSpace(key))]
}

// redirectTargetHost returns the host of an http(s) or scheme-relative value.
func redirectTargetHost(value string) string {
	value = strings.TrimSpace(value)
	lower := strings.ToLower(value)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(value, "//") {
		return ""
	}
	u, err := url.Parse(value)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// hrefScriptRe matches href values that execute script or embed a document.
var hrefScriptRe = regexp.MustCompile(`(?i)href\s*=\s*["']?\s*((?:javascript|data):[^"'\s>]{0,80})`)

// analyzeHTMLHrefs flags javascript:/data: hrefs. data:image references are
// skipped because they are a common, harmless way to inline icons.
func (s *URLLexical) analyzeHTMLHrefs(body string, add func(token, detail string)) {
	for _, match := range hrefScriptRe.FindAllStringSubmatch(body, urlLexicalMaxHrefHits) {
		if len(match) < 2 {
			continue
		}
		value := strings.TrimSpace(match[1])
		if strings.HasPrefix(strings.ToLower(value), "data:image/") {
			continue
		}
		add("html_href_script", fmt.Sprintf("HTML href uses %s", value))
	}
}

// safeURL removes credentials from a URL before it is written into a signal
// detail, then truncates it.
func safeURL(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		if u.User != nil {
			u.User = url.User("***")
		}
		raw = u.String()
	}
	return truncateURLLexical(raw)
}

func truncateURLLexical(value string) string {
	runes := []rune(value)
	if len(runes) <= urlLexicalDetailRunes {
		return value
	}
	return string(runes[:urlLexicalDetailRunes]) + "…"
}

func urlLexicalScore(signals []URLLexicalSignal) float64 {
	score := 0.0
	for _, signal := range signals {
		weight := urlLexicalWeights[signal.Token]
		if weight == 0 {
			weight = 10
		}
		score += weight
	}
	if score > 100 {
		score = 100
	}
	return score
}

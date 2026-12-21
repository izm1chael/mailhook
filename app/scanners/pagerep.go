package scanners

// URL page analysis: fetch the landing pages behind a bounded subset of the
// URLs in a message and inspect the returned HTML for credential-phishing
// structure (password forms, off-domain form actions, hidden embeds, brand
// impersonation, obfuscated script). Nothing is executed: only the static DOM
// is inspected with goquery.
//
// The scanner is opt-in (MAILHOOK_PAGE_ANALYSIS_ENABLED) because it performs
// outbound network requests, and every request goes through an SSRF-safe
// dialer that resolves a hostname once, validates the address and dials that
// exact IP. Redirects are followed manually, at most pageAnalysisMaxRedirects
// hops, and each hop is re-validated.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/util"
)

const (
	pageAnalysisUserAgent    = "MailHook-PageAnalysis/1.0"
	pageAnalysisMaxRedirects = 5
	pageAnalysisMaxURLLength = 2048
	pageAnalysisMaxSignals   = 16
	pageAnalysisDetailRunes  = 200
	pageAnalysisMaxScripts   = 50
	pageAnalysisScriptBytes  = 32 << 10
	pageAnalysisMaxHidden    = 50
	pageAnalysisMaxStyleScan = 2000
	pageAnalysisMaxTextBytes = 64 << 10
	pageAnalysisMaxAltBytes  = 8 << 10
	// pageAnalysisMaxTotalBytes bounds the aggregate download across all URLs
	// of one message, independently of how many URLs the operator allows.
	pageAnalysisMaxTotalBytes = 8 << 20
)

// pageSignalWeights ranks the landing-page tokens on the 0-100 risk scale.
var pageSignalWeights = map[string]float64{
	"page_password_form":            30,
	"page_cross_domain_form_action": 30,
	"page_hidden_iframe":            25,
	"page_meta_refresh":             10,
	"page_brand_impersonation":      35,
	"page_obfuscated_js":            20,
	"page_login_over_http":          25,
	"page_js_links":                 10,
	"page_hidden_form_fields":       10,
	"page_excessive_hidden":         10,

	// Headless-rendering signals (headless.go).
	"headless_js_redirect":              15,
	"headless_js_redirect_cross_domain": 30,
	"headless_dom_mutated":              5,
	"headless_visible_password":         30,
	"headless_favicon_brand_match":      35,
	"headless_title_brand_mismatch":     25,
	"headless_private_resource_blocked": 25,
	"headless_many_resource_domains":    15,
	"headless_login_form_http":          25,
	"headless_dialog_flood":             10,

	// OCR of the headless screenshot (headless.go). OCR is noisy, so the
	// tokens are corroborating; a failed OCR is informational only.
	"headless_ocr_url":              20,
	"headless_ocr_credential_terms": 15,
	"headless_ocr_brand_text":       20,
	"headless_ocr_failed":           1,
	// QR decoded from the rendered screenshot (headless.go).
	"headless_qr_code": 25,
}

// PageAnalysis fetches a bounded subset of message URLs and scores the landing
// HTML. It implements pipeline.Scanner.
type PageAnalysis struct {
	mu               sync.RWMutex
	enabled          bool
	maxURLs          int
	maxBytes         int64
	timeout          time.Duration
	client           *http.Client
	allowed          map[string]struct{} // hosts exempt from the SSRF guard
	protectedDomains []protectedDomain
	log              *slog.Logger
}

// PageSignal is one structured landing-page indicator stored in
// ScanResult.Matches. Token is the machine-readable name consumed by the
// policy engine's ParseSignalTypes.
type PageSignal struct {
	Token  string `json:"token"`
	Detail string `json:"detail,omitempty"`
}

// NewPageAnalysis creates the scanner. The HTTP client is SSRF-safe by
// construction; PageAnalysisAllowPrivateHosts only exempts explicit hosts.
func NewPageAnalysis(cfg *config.Config, log *slog.Logger) *PageAnalysis {
	s := &PageAnalysis{
		maxURLs:  3,
		maxBytes: 2 << 20,
		timeout:  5 * time.Second,
		allowed:  make(map[string]struct{}),
		log:      log,
	}
	if cfg != nil {
		s.enabled = cfg.PageAnalysisEnabled
		if cfg.PageAnalysisMaxURLs > 0 {
			s.maxURLs = cfg.PageAnalysisMaxURLs
		}
		if cfg.PageAnalysisMaxBytes > 0 {
			s.maxBytes = cfg.PageAnalysisMaxBytes
		}
		if cfg.PageAnalysisTimeout > 0 {
			s.timeout = cfg.PageAnalysisTimeout
		}
		for _, host := range cfg.PageAnalysisAllowPrivateHosts {
			if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
				s.allowed[host] = struct{}{}
			}
		}
		for _, d := range cfg.ProtectedDomains {
			d = normalizeDomain(d)
			if d == "" {
				continue
			}
			a := analyzeDomain(d)
			s.protectedDomains = append(s.protectedDomains, protectedDomain{raw: d, decoded: a.decoded, skeleton: a.skeleton})
		}
	}
	s.client = newPageAnalysisHTTPClient(s.timeout, s.allowed)
	return s
}

func (s *PageAnalysis) Name() string { return "pageanalysis" }

func (s *PageAnalysis) SetEnabled(v bool) {
	s.mu.Lock()
	s.enabled = v
	s.mu.Unlock()
}

func (s *PageAnalysis) IsEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.enabled
}

// SetHTTPClient replaces the HTTP client. Tests use it to count requests or to
// swap in a client with different transport behaviour.
func (s *PageAnalysis) SetHTTPClient(c *http.Client) {
	s.mu.Lock()
	s.client = c
	s.mu.Unlock()
}

func (s *PageAnalysis) debug(msg string, args ...any) {
	if s.log != nil {
		s.log.Debug(msg, args...)
	}
}

// Scan fetches up to maxURLs pages and returns suspicious/malicious only when
// the combination of signals warrants it; a single weak signal stays clean.
func (s *PageAnalysis) Scan(ctx context.Context, email *pipeline.Email) pipeline.ScanResult {
	s.mu.RLock()
	enabled, client, maxURLs, maxBytes, timeout := s.enabled, s.client, s.maxURLs, s.maxBytes, s.timeout
	s.mu.RUnlock()
	if !enabled {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if email == nil || len(email.URLs) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean"}
	}
	if ctx.Err() != nil {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "context cancelled"}
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	targets := selectPageURLs(email.URLs, maxURLs)
	if len(targets) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no fetchable URLs"}
	}

	budget := maxBytes * int64(len(targets))
	if budget > pageAnalysisMaxTotalBytes {
		budget = pageAnalysisMaxTotalBytes
	}

	var signals []PageSignal
	seen := make(map[string]bool, len(pageSignalWeights))
	add := func(token, detail string) {
		if token == "" || seen[token] || len(signals) >= pageAnalysisMaxSignals {
			return
		}
		seen[token] = true
		signals = append(signals, PageSignal{Token: token, Detail: truncateGraphemes(detail, pageAnalysisDetailRunes)})
	}

	fetched := 0
	for _, target := range targets {
		if ctx.Err() != nil || len(signals) >= pageAnalysisMaxSignals {
			break
		}
		pageURL, body, err := s.fetchPage(ctx, client, target, maxBytes, &budget)
		if err != nil {
			s.debug("pageanalysis: fetch failed", "url", target, "err", err)
			continue
		}
		fetched++
		s.analyzePage(pageURL, body, add)
	}

	if fetched == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "no pages fetched"}
	}
	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: fmt.Sprintf("%d page(s) analysed", fetched)}
	}

	verdict, score := classifyPageSignals(signals)
	matches, _ := json.Marshal(signals)
	detail := signals[0].Token
	if signals[0].Detail != "" {
		detail = signals[0].Detail
	}
	return pipeline.ScanResult{Scanner: s.Name(), Verdict: verdict, Score: score, Detail: detail, Matches: matches}
}

// fetchPage GETs rawURL, following at most pageAnalysisMaxRedirects redirects.
// Every hop, including the first, is validated before a request is made; the
// dialer validates again at connect time so a DNS rebind cannot swap in a
// private address between the check and the dial.
func (s *PageAnalysis) fetchPage(ctx context.Context, client *http.Client, rawURL string, maxBytes int64, budget *int64) (*url.URL, []byte, error) {
	current, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, err
	}
	for hop := 0; hop <= pageAnalysisMaxRedirects; hop++ {
		if err := s.checkPageHost(current.Hostname()); err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current.String(), http.NoBody)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", pageAnalysisUserAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml")

		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}

		if pageRedirect(resp.StatusCode) {
			location := strings.TrimSpace(resp.Header.Get("Location"))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			resp.Body.Close()
			if location == "" {
				return nil, nil, fmt.Errorf("redirect without Location")
			}
			next, err := url.Parse(location)
			if err != nil {
				return nil, nil, err
			}
			next = current.ResolveReference(next)
			if scheme := strings.ToLower(next.Scheme); scheme != "http" && scheme != "https" {
				return nil, nil, fmt.Errorf("redirect to unsupported scheme %q", next.Scheme)
			}
			current = next
			continue
		}

		defer resp.Body.Close() //nolint:errcheck
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if !pageContentTypeAllowed(resp.Header.Get("Content-Type")) {
			return nil, nil, fmt.Errorf("unsupported content type %q", resp.Header.Get("Content-Type"))
		}
		limit := maxBytes
		if budget != nil && *budget < limit {
			limit = *budget
		}
		if limit <= 0 {
			return nil, nil, fmt.Errorf("page byte budget exhausted")
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return nil, nil, err
		}
		if int64(len(body)) > limit {
			body = body[:limit]
		}
		if budget != nil {
			*budget -= int64(len(body))
		}
		return current, body, nil
	}
	return nil, nil, fmt.Errorf("more than %d redirects", pageAnalysisMaxRedirects)
}

// checkPageHost rejects hosts that resolve to non-public addresses unless the
// operator allowlisted the host (tests, self-hosted pages).
func (s *PageAnalysis) checkPageHost(host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return fmt.Errorf("missing host")
	}
	if _, ok := s.allowed[host]; ok {
		return nil
	}
	ips, err := net.LookupHost(host)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", host, err)
	}
	for _, candidate := range ips {
		ip := net.ParseIP(candidate)
		if ip == nil || !util.IsPublicIP(ip) {
			return fmt.Errorf("ssrf: %q resolves to non-public address %s", host, candidate)
		}
	}
	return nil
}

// newPageAnalysisHTTPClient returns a client whose DialContext resolves each
// hostname once, validates the IP (unless allowlisted) and dials that exact
// address. Redirects are never followed automatically; no cookie jar is set,
// so no state is carried between requests.
func newPageAnalysisHTTPClient(timeout time.Duration, allowed map[string]struct{}) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	allowHost := func(host string) bool {
		_, ok := allowed[strings.ToLower(host)]
		return ok
	}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: timeout,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, fmt.Errorf("pageanalysis ssrf: invalid addr %q: %w", addr, err)
				}
				ips, err := net.DefaultResolver.LookupHost(ctx, host)
				if err != nil || len(ips) == 0 {
					return nil, fmt.Errorf("pageanalysis ssrf: cannot resolve %q: %w", host, err)
				}
				allowPrivate := allowHost(host)
				chosen := ""
				for _, candidate := range ips {
					ip := net.ParseIP(candidate)
					if ip == nil {
						continue
					}
					if allowPrivate || allowHost(candidate) || util.IsPublicIP(ip) {
						chosen = candidate
						break
					}
				}
				if chosen == "" {
					return nil, fmt.Errorf("pageanalysis ssrf: %q resolves to non-public address %s", host, strings.Join(ips, ", "))
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(chosen, port))
			},
		},
	}
}

// analyzePage inspects one fetched HTML document and reports structured
// signals through add. It never executes scripts or submits forms.
func (s *PageAnalysis) analyzePage(pageURL *url.URL, body []byte, add func(token, detail string)) {
	if pageURL == nil || len(body) == 0 {
		return
	}
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
	if err != nil {
		return
	}
	analyzePageDOM(pageURL, doc, s.protectedDomains, add)
}

// analyzePageDOM reports static phishing signals from one parsed document.
// It is shared by the HTTP page-analysis scanner, which feeds it the raw
// response body, and the headless scanner, which feeds it the rendered DOM at
// the final URL. brands are the protected domains that may be impersonated.
func analyzePageDOM(pageURL *url.URL, doc *goquery.Document, brands []protectedDomain, add func(token, detail string)) {
	if pageURL == nil || doc == nil {
		return
	}
	host := strings.ToLower(pageURL.Hostname())
	registrable := organizationalDomain(host)

	// Password inputs and hidden form fields.
	passwordInputs := 0
	hiddenInputs := 0
	doc.Find("input").Each(func(_ int, input *goquery.Selection) {
		switch strings.ToLower(strings.TrimSpace(input.AttrOr("type", ""))) {
		case "password":
			passwordInputs++
		case "hidden":
			hiddenInputs++
		}
	})
	if passwordInputs > 0 {
		add("page_password_form", fmt.Sprintf("%d password input(s) on %s", passwordInputs, host))
	}
	if hiddenInputs > 0 {
		add("page_hidden_form_fields", fmt.Sprintf("%d hidden input(s)", hiddenInputs))
	}

	// Forms: off-domain (or IP-literal) action targets.
	doc.Find("form").Each(func(_ int, form *goquery.Selection) {
		action, _ := form.Attr("action")
		target := resolvePageReference(pageURL, action)
		if target == nil {
			return
		}
		targetHost := strings.ToLower(target.Hostname())
		if targetHost == "" || targetHost == host {
			return
		}
		if net.ParseIP(targetHost) != nil || organizationalDomain(targetHost) != registrable {
			add("page_cross_domain_form_action", fmt.Sprintf("form posts to %s from %s", safePageURL(target), host))
		}
	})

	// Off-domain iframes/objects/embeds.
	doc.Find("iframe, object, embed").Each(func(_ int, el *goquery.Selection) {
		ref := ""
		switch goquery.NodeName(el) {
		case "object":
			ref, _ = el.Attr("data")
		default:
			ref, _ = el.Attr("src")
		}
		target := resolvePageReference(pageURL, ref)
		if target == nil {
			return
		}
		targetHost := strings.ToLower(target.Hostname())
		if targetHost == "" || targetHost == host {
			return
		}
		if net.ParseIP(targetHost) != nil || organizationalDomain(targetHost) != registrable {
			add("page_hidden_iframe", fmt.Sprintf("%s points to %s", goquery.NodeName(el), safePageURL(target)))
		}
	})

	// Meta refresh redirects.
	doc.Find("meta").Each(func(_ int, meta *goquery.Selection) {
		if !strings.EqualFold(strings.TrimSpace(meta.AttrOr("http-equiv", "")), "refresh") {
			return
		}
		if target := metaRefreshTarget(meta.AttrOr("content", "")); target != "" {
			add("page_meta_refresh", fmt.Sprintf("meta refresh to %s", truncateGraphemes(target, 120)))
		}
	})

	// Active-content links: javascript:, vbscript: and any data: URI (the
	// media type is attacker-chosen, so data:text/html is not the only one
	// that can carry active content).
	jsLinks := 0
	doc.Find("a[href]").Each(func(_ int, link *goquery.Selection) {
		href := strings.ToLower(strings.TrimSpace(link.AttrOr("href", "")))
		switch {
		case strings.HasPrefix(href, "javascript:"),
			strings.HasPrefix(href, "vbscript:"),
			strings.HasPrefix(href, "data:"):
			jsLinks++
		}
	})
	if jsLinks > 0 {
		add("page_js_links", fmt.Sprintf("%d active-content link(s)", jsLinks))
	}

	// Obfuscated inline script (decode-then-execute chains).
	scripts := 0
	doc.Find("script").EachWithBreak(func(_ int, script *goquery.Selection) bool {
		if scripts >= pageAnalysisMaxScripts {
			return false
		}
		scripts++
		text := script.Text()
		if len(text) > pageAnalysisScriptBytes {
			text = text[:pageAnalysisScriptBytes]
		}
		if detail := obfuscatedJSDetail(text); detail != "" {
			add("page_obfuscated_js", detail)
			return false
		}
		return true
	})

	// Excessive hidden elements (display:none, visibility:hidden, hidden attr).
	hidden := doc.Find("[hidden]").Length() + hiddenInputs
	styled := 0
	doc.Find("[style]").EachWithBreak(func(_ int, el *goquery.Selection) bool {
		if hidden > pageAnalysisMaxHidden || styled >= pageAnalysisMaxStyleScan {
			return false
		}
		styled++
		style := strings.ToLower(strings.ReplaceAll(el.AttrOr("style", ""), " ", ""))
		if strings.Contains(style, "display:none") || strings.Contains(style, "visibility:hidden") || strings.Contains(style, "opacity:0") {
			hidden++
		}
		return true
	})
	if hidden > pageAnalysisMaxHidden {
		add("page_excessive_hidden", fmt.Sprintf("%d hidden elements", hidden))
	}

	// Brand impersonation: a protected brand is named by the page while the
	// page is not hosted on (a subdomain of) the brand's protected domain.
	text := pageDisplayText(doc)
	brandHit := false
	for _, p := range brands {
		if brandHit {
			break
		}
		if domainMatches(registrable, p.raw) || domainMatches(host, p.raw) {
			continue
		}
		for _, brand := range protectedBrandLabels(p) {
			if pageMentionsBrand(text, brand) {
				add("page_brand_impersonation", fmt.Sprintf("page mentions brand %q while hosted on %s", brand, host))
				brandHit = true
				break
			}
		}
	}

	// A login form served over plaintext HTTP exposes the credentials in transit.
	if passwordInputs > 0 && strings.EqualFold(pageURL.Scheme, "http") {
		add("page_login_over_http", fmt.Sprintf("password form served over http at %s", host))
	}
}

// classifyPageSignals combines tokens into a verdict. A single weak signal is
// never enough: two strong signals, a high combined score, or a credential
// form on an impersonated brand are required.
func classifyPageSignals(signals []PageSignal) (string, float64) {
	score := 0.0
	strong := 0
	set := make(map[string]bool, len(signals))
	for _, signal := range signals {
		if set[signal.Token] {
			continue
		}
		set[signal.Token] = true
		weight := pageSignalWeights[signal.Token]
		if weight == 0 {
			weight = 10
		}
		score += weight
		if weight >= 25 {
			strong++
		}
	}
	if score > 100 {
		score = 100
	}

	switch {
	case set["page_brand_impersonation"] && set["page_password_form"]:
		// A credential form on a page impersonating a protected brand is the
		// canonical phishing page: this is the only malicious combination.
		return "malicious", score
	case strong >= 2:
		return "suspicious", score
	case score >= 40 && len(set) >= 2:
		return "suspicious", score
	default:
		return "clean", score
	}
}

// resolvePageReference resolves ref against base and returns it only when it is
// an absolute http(s) reference.
func resolvePageReference(base *url.URL, ref string) *url.URL {
	ref = strings.TrimSpace(ref)
	if ref == "" || base == nil {
		return nil
	}
	target, err := url.Parse(ref)
	if err != nil {
		return nil
	}
	target = base.ResolveReference(target)
	if scheme := strings.ToLower(target.Scheme); scheme != "http" && scheme != "https" {
		return nil
	}
	target.User = nil
	return target
}

func safePageURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	clone := *u
	clone.RawQuery = ""
	clone.Fragment = ""
	if len(clone.String()) > 120 {
		return clone.Host + clone.Path
	}
	return clone.String()
}

func metaRefreshTarget(content string) string {
	lower := strings.ToLower(content)
	i := strings.Index(lower, "url")
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(content[i+3:])
	if !strings.HasPrefix(rest, "=") {
		return ""
	}
	rest = strings.TrimSpace(rest[1:])
	return strings.Trim(rest, `"' `)
}

// obfuscatedJSDetail recognises decode-then-execute chains. It deliberately
// needs two cooperating primitives: a lone eval or atob is ordinary code.
func obfuscatedJSDetail(script string) string {
	if script == "" {
		return ""
	}
	lower := strings.ToLower(script)
	has := func(token string) bool { return strings.Contains(lower, token) }
	switch {
	case has("eval(") && has("atob("):
		return "eval(atob(...)) decode chain"
	case has("eval(") && has("unescape("):
		return "eval(unescape(...)) decode chain"
	case has("document.write(") && (has("atob(") || has("unescape(")):
		return "document.write with encoded payload"
	case has("eval(") && has("fromcharcode("):
		return "eval(String.fromCharCode(...)) chain"
	}
	return ""
}

// pageDisplayText collects the text a human sees first: title, body text and
// image alt attributes. Every part is bounded.
func pageDisplayText(doc *goquery.Document) string {
	var b strings.Builder
	if title := strings.TrimSpace(doc.Find("title").First().Text()); title != "" {
		b.WriteString(title)
		b.WriteByte(' ')
	}
	body := doc.Find("body").Text()
	if len(body) > pageAnalysisMaxTextBytes {
		body = body[:pageAnalysisMaxTextBytes]
	}
	b.WriteString(body)
	alts := 0
	doc.Find("img[alt]").EachWithBreak(func(_ int, img *goquery.Selection) bool {
		if alts >= pageAnalysisMaxAltBytes {
			return false
		}
		alt := strings.TrimSpace(img.AttrOr("alt", ""))
		alts += len(alt) + 1
		b.WriteByte(' ')
		b.WriteString(alt)
		return true
	})
	return strings.ToLower(b.String())
}

// pageMentionsBrand reports whether text contains brand as a whole token, so
// "example" matches "Example Bank" but not "examples".
func pageMentionsBrand(text, brand string) bool {
	if text == "" || brand == "" {
		return false
	}
	for offset := 0; offset < len(text); {
		i := strings.Index(text[offset:], brand)
		if i < 0 {
			return false
		}
		i += offset
		beforeOK := i == 0 || !isBrandChar(text[i-1])
		after := i + len(brand)
		afterOK := after >= len(text) || !isBrandChar(text[after])
		if beforeOK && afterOK {
			return true
		}
		offset = i + len(brand)
	}
	return false
}

func isBrandChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func pageRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

func pageContentTypeAllowed(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.Split(value, ";")[0]))
	}
	return mediaType == "text/html" || mediaType == "application/xhtml+xml"
}

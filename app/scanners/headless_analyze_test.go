package scanners

// Hermetic tests for the headless analyzer: no browser is needed, the
// rendered-page summary is constructed directly and fed to the same analysis
// functions the scanner uses.

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
)

func testProtectedBrands() []protectedDomain {
	domain := normalizeDomain("example.com")
	analyzed := analyzeDomain(domain)
	return []protectedDomain{{raw: domain, decoded: analyzed.decoded, skeleton: analyzed.skeleton}}
}

func collectPageSignals() (func(token, detail string), map[string]string) {
	signals := map[string]string{}
	return func(token, detail string) { signals[token] = detail }, signals
}

func parsePageDoc(t *testing.T, html string) *goquery.Document {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}
	return doc
}

func mustPageURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse URL %q: %v", raw, err)
	}
	return parsed
}

func TestHeadlessExtras_JSRedirect(t *testing.T) {
	add, signals := collectPageSignals()
	pageURL := mustPageURL(t, "http://evil.test/login")
	analyzeHeadlessExtras(pageURL, HeadlessPageResult{
		URL:      "http://evil.test/",
		FinalURL: pageURL.String(),
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_js_redirect"]; !ok {
		t.Fatalf("missing headless_js_redirect: %v", signals)
	}
	if _, ok := signals["headless_js_redirect_cross_domain"]; ok {
		t.Fatalf("same-host redirect must not be cross-domain: %v", signals)
	}

	add, signals = collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://other.test/login"), HeadlessPageResult{
		URL:      "http://evil.test/",
		FinalURL: "http://other.test/login",
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_js_redirect_cross_domain"]; !ok {
		t.Fatalf("missing headless_js_redirect_cross_domain: %v", signals)
	}
}

func TestHeadlessExtras_HTTPRedirectIsNotJSRedirect(t *testing.T) {
	add, signals := collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://evil.test/final"), HeadlessPageResult{
		URL:                 "http://evil.test/start",
		FinalURL:            "http://evil.test/final",
		NavigationRedirects: 1,
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_js_redirect"]; ok {
		t.Fatalf("server redirect flagged as JS redirect: %v", signals)
	}
}

func TestHeadlessExtras_DOMMutated(t *testing.T) {
	add, signals := collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://evil.test/"), HeadlessPageResult{
		URL: "http://evil.test/", FinalURL: "http://evil.test/", Mutations: 12,
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_dom_mutated"]; !ok {
		t.Fatalf("missing headless_dom_mutated: %v", signals)
	}
}

func TestHeadlessExtras_VisiblePasswordAndHTTP(t *testing.T) {
	add, signals := collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://evil.test/login"), HeadlessPageResult{
		URL: "http://evil.test/login", FinalURL: "http://evil.test/login", VisiblePasswords: 2,
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_visible_password"]; !ok {
		t.Fatalf("missing headless_visible_password: %v", signals)
	}
	if _, ok := signals["headless_login_form_http"]; !ok {
		t.Fatalf("missing headless_login_form_http: %v", signals)
	}

	add, signals = collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "https://evil.test/login"), HeadlessPageResult{
		URL: "https://evil.test/login", FinalURL: "https://evil.test/login", VisiblePasswords: 2,
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_login_form_http"]; ok {
		t.Fatalf("https login flagged as http: %v", signals)
	}
}

func TestHeadlessExtras_FaviconBrandMatch(t *testing.T) {
	add, signals := collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://evil.test/"), HeadlessPageResult{
		URL: "http://evil.test/", FinalURL: "http://evil.test/",
		FaviconURL: "http://evil.test/icons/example.ico",
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_favicon_brand_match"]; !ok {
		t.Fatalf("missing headless_favicon_brand_match: %v", signals)
	}

	// On the brand's own site the favicon is not impersonation.
	add, signals = collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "https://www.example.com/"), HeadlessPageResult{
		URL: "https://www.example.com/", FinalURL: "https://www.example.com/",
		FaviconURL: "https://www.example.com/icons/example.ico",
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_favicon_brand_match"]; ok {
		t.Fatalf("favicon flagged on the brand's own domain: %v", signals)
	}

	// Configured brand-icon substrings are honoured too.
	add, signals = collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://evil.test/"), HeadlessPageResult{
		URL: "http://evil.test/", FinalURL: "http://evil.test/",
		FaviconURL: "https://cdn.attacker.test/acme-badge.png",
	}, testProtectedBrands(), []string{"acme-badge"}, add)
	if _, ok := signals["headless_favicon_brand_match"]; !ok {
		t.Fatalf("configured brand icon not matched: %v", signals)
	}
}

func TestHeadlessExtras_TitleBrandMismatch(t *testing.T) {
	add, signals := collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://evil.test/"), HeadlessPageResult{
		URL: "http://evil.test/", FinalURL: "http://evil.test/", Title: "Example Bank online banking",
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_title_brand_mismatch"]; !ok {
		t.Fatalf("missing headless_title_brand_mismatch: %v", signals)
	}

	add, signals = collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "https://example.com/"), HeadlessPageResult{
		URL: "https://example.com/", FinalURL: "https://example.com/", Title: "Example Bank online banking",
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_title_brand_mismatch"]; ok {
		t.Fatalf("title flagged on the brand's own domain: %v", signals)
	}
}

func TestHeadlessExtras_BlockedPrivateResource(t *testing.T) {
	add, signals := collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://evil.test/"), HeadlessPageResult{
		URL: "http://evil.test/", FinalURL: "http://evil.test/",
		BlockedHosts: []string{"127.0.0.2", "169.254.169.254"},
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_private_resource_blocked"]; !ok {
		t.Fatalf("missing headless_private_resource_blocked: %v", signals)
	}
}

func TestHeadlessExtras_ManyResourceDomains(t *testing.T) {
	domains := make([]string, headlessManyDomains)
	for i := range domains {
		domains[i] = strings.Repeat("a", i+1) + ".test"
	}
	add, signals := collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://evil.test/"), HeadlessPageResult{
		URL: "http://evil.test/", FinalURL: "http://evil.test/", ResourceDomains: domains,
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_many_resource_domains"]; !ok {
		t.Fatalf("missing headless_many_resource_domains: %v", signals)
	}
}

func TestHeadlessExtras_DialogFlood(t *testing.T) {
	add, signals := collectPageSignals()
	analyzeHeadlessExtras(mustPageURL(t, "http://evil.test/"), HeadlessPageResult{
		URL: "http://evil.test/", FinalURL: "http://evil.test/", DialogsDismissed: headlessMaxDialogs,
	}, testProtectedBrands(), nil, add)
	if _, ok := signals["headless_dialog_flood"]; !ok {
		t.Fatalf("missing headless_dialog_flood: %v", signals)
	}
}

func TestHeadlessClassification_BrandPlusPasswordIsTheOnlyMalicious(t *testing.T) {
	doc := parsePageDoc(t, `<html><head><title>Example Bank sign in</title></head><body>
<form action="/login"><input type="password" name="pass"></form></body></html>`)
	add, signals := collectPageSignals()
	pageURL := mustPageURL(t, "http://evil.test/login")
	analyzePageDOM(pageURL, doc, testProtectedBrands(), add)
	analyzeHeadlessExtras(pageURL, HeadlessPageResult{
		URL: "http://evil.test/", FinalURL: pageURL.String(), VisiblePasswords: 1,
	}, testProtectedBrands(), nil, add)

	var list []PageSignal
	for token, detail := range signals {
		list = append(list, PageSignal{Token: token, Detail: detail})
	}
	verdict, _ := classifyPageSignals(list)
	if verdict != "malicious" {
		t.Fatalf("verdict = %q, want malicious for brand + password (signals %v)", verdict, signals)
	}
}

func TestHeadlessClassification_StrongSignalsWithoutImpersonationStaySuspicious(t *testing.T) {
	// Visible password + favicon brand + title mismatch but no brand/password
	// combination through the impersonation rule: the headless scanner must
	// never reach "malicious" on its own.
	signals := []PageSignal{
		{Token: "headless_visible_password"},
		{Token: "headless_favicon_brand_match"},
		{Token: "headless_private_resource_blocked"},
	}
	verdict, score := classifyPageSignals(signals)
	if verdict == "malicious" {
		t.Fatalf("headless signals alone produced malicious (score %.0f)", score)
	}
	if verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious", verdict)
	}
}

func TestHeadlessPayload_TokenEntriesOnly(t *testing.T) {
	pages := []HeadlessPageResult{{URL: "http://a.test/", FinalURL: "http://a.test/"}}
	signals := []PageSignal{{Token: "headless_js_redirect", Detail: "x"}}
	raw, err := json.Marshal(headlessPayload(pages, signals))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var entries []struct {
		Token string              `json:"token"`
		Page  *HeadlessPageResult `json:"page"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	if entries[0].Token != "" || entries[0].Page == nil {
		t.Fatalf("page entry malformed: %+v", entries[0])
	}
	if entries[1].Token != "headless_js_redirect" || entries[1].Page != nil {
		t.Fatalf("signal entry malformed: %+v", entries[1])
	}
}

func TestStoreHeadlessScreenshot(t *testing.T) {
	base := t.TempDir()
	rel, err := storeHeadlessScreenshot(base, []byte("not really a png"))
	if err != nil {
		t.Fatalf("storeHeadlessScreenshot: %v", err)
	}
	full := filepath.Join(base, rel)
	info, err := os.Stat(full)
	if err != nil {
		t.Fatalf("stat screenshot: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("screenshot perm = %o, want 600", perm)
	}
	dirInfo, err := os.Stat(filepath.Dir(full))
	if err != nil {
		t.Fatalf("stat screenshot dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("screenshot dir perm = %o, want 700", perm)
	}
	if _, err := storeHeadlessScreenshot("", []byte("x")); err == nil {
		t.Fatal("empty base must be rejected")
	}
}

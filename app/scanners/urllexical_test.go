package scanners

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

func newURLScanner(protected ...string) *URLLexical {
	return NewURLLexical(&config.Config{URLHeuristicsEnabled: true, ProtectedDomains: protected})
}

func urlLexicalSignals(t *testing.T, r pipeline.ScanResult) map[string]string {
	t.Helper()
	signals := make(map[string]string)
	if len(r.Matches) == 0 {
		return signals
	}
	var parsed []URLLexicalSignal
	if err := json.Unmarshal(r.Matches, &parsed); err != nil {
		t.Fatalf("matches are not []URLLexicalSignal: %v (%s)", err, r.Matches)
	}
	for _, signal := range parsed {
		if signal.Token == "" {
			t.Fatalf("signal has empty token: %+v", signal)
		}
		signals[signal.Token] = signal.Detail
	}
	return signals
}

func scanURLLexical(t *testing.T, s *URLLexical, email *pipeline.Email) pipeline.ScanResult {
	t.Helper()
	r := s.Scan(context.Background(), email)
	if r.Scanner != "urllexical" {
		t.Fatalf("Scanner = %q, want urllexical", r.Scanner)
	}
	return r
}

func TestURLLexicalCases(t *testing.T) {
	s := newURLScanner("apple.com", "example.com")
	tests := []struct {
		name    string
		urls    []string
		want    string // token expected present, "" for clean
		notWant string // token expected absent
	}{
		{name: "userinfo at trick", urls: []string{"http://user:pass@evil.test/login"}, want: "url_userinfo"},
		{name: "authority at trick", urls: []string{"http://example.com@evil.test/"}, want: "url_userinfo"},
		{name: "empty authority", urls: []string{"http:///evil.test/"}, want: "url_scheme_trick"},
		{name: "backslash authority", urls: []string{`http://example.com\@evil.test/`}, want: "url_scheme_trick"},
		{name: "ipv4 literal", urls: []string{"http://127.0.0.1/admin"}, want: "url_ip_literal"},
		{name: "ipv6 literal", urls: []string{"http://[::1]/"}, want: "url_ip_literal"},
		{name: "punycode host", urls: []string{"http://xn--80ak6aa92e.com/"}, want: "url_punycode_host"},
		{name: "mixed script host", urls: []string{"http://\u0430pple.test/"}, want: "url_mixed_script_host"},
		{name: "brand in subdomain", urls: []string{"http://apple.com.evil.test/login"}, want: "url_brand_lookalike"},
		{name: "brand in path", urls: []string{"http://evil.test/apple/login"}, want: "url_brand_lookalike"},
		{name: "deep subdomain", urls: []string{"http://a.b.c.d.evil.test/"}, want: "url_deep_subdomain"},
		{name: "long host", urls: []string{"http://" + strings.Repeat("a.", 49) + "evil.test/"}, want: "url_long_host"},
		{name: "open redirect", urls: []string{"https://evil.test/?next=https%3A%2F%2Fgood.test%2F"}, want: "url_open_redirect"},
		{name: "nonstandard port", urls: []string{"http://evil.test:8080/"}, want: "url_nonstandard_port"},

		{name: "plain https", urls: []string{"https://www.example.com/path?q=1"}},
		{name: "protected subdomain is authorised", urls: []string{"https://mail.apple.com/inbox"}},
		{name: "clean idn", urls: []string{"https://\u65E5\u672C\u8A9E.jp/"}},
		{name: "default http port", urls: []string{"http://example.com:80/"}},
		{name: "default https port", urls: []string{"https://example.com:443/"}},
		{name: "open redirect same host", urls: []string{"https://good.test/?next=https%3A%2F%2Fgood.test%2Fother"}},
		{name: "relative redirect value", urls: []string{"https://example.com/?url=/local/path"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := scanURLLexical(t, s, &pipeline.Email{URLs: tc.urls})
			signals := urlLexicalSignals(t, r)
			if tc.want == "" {
				if r.Verdict != "clean" || len(signals) != 0 {
					t.Fatalf("expected clean, got %q with signals %v", r.Verdict, signals)
				}
				return
			}
			if r.Verdict != "suspicious" {
				t.Fatalf("verdict = %q, want suspicious", r.Verdict)
			}
			if _, ok := signals[tc.want]; !ok {
				t.Fatalf("signals = %v, missing %q", signals, tc.want)
			}
			if tc.notWant != "" {
				if _, ok := signals[tc.notWant]; ok {
					t.Fatalf("signals = %v, unexpected %q", signals, tc.notWant)
				}
			}
			if r.Score <= 0 || r.Score > 100 {
				t.Fatalf("score = %v, want (0,100]", r.Score)
			}
		})
	}
}

func TestURLLexicalHTMLHrefs(t *testing.T) {
	s := newURLScanner()
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"javascript href", `<a href="javascript:alert(1)">click</a>`, true},
		{"data text href", `<a href="data:text/html;base64,PHNjcmlwdD4=">click</a>`, true},
		{"data image href is benign", `<img href="data:image/png;base64,AAAA">`, false},
		{"ordinary href", `<a href="https://example.com/">click</a>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signals := urlLexicalSignals(t, scanURLLexical(t, s, &pipeline.Email{HTMLBody: tc.body}))
			_, got := signals["html_href_script"]
			if got != tc.want {
				t.Fatalf("html_href_script present = %v, want %v (%v)", got, tc.want, signals)
			}
		})
	}
}

func TestURLLexicalDisabledAndEmpty(t *testing.T) {
	s := newURLScanner()
	if r := scanURLLexical(t, s, &pipeline.Email{}); r.Verdict != "clean" {
		t.Fatalf("empty email verdict = %q, want clean", r.Verdict)
	}
	s.SetEnabled(false)
	if s.IsEnabled() {
		t.Fatal("IsEnabled = true after SetEnabled(false)")
	}
	if r := scanURLLexical(t, s, &pipeline.Email{URLs: []string{"http://127.0.0.1/"}}); r.Verdict != "skip" {
		t.Fatalf("disabled verdict = %q, want skip", r.Verdict)
	}
}

func TestURLLexicalRespectsConfig(t *testing.T) {
	if NewURLLexical(&config.Config{URLHeuristicsEnabled: false}).IsEnabled() {
		t.Error("scanner is enabled although URLHeuristicsEnabled is false")
	}
	if !NewURLLexical(&config.Config{URLHeuristicsEnabled: true}).IsEnabled() {
		t.Error("scanner is disabled although URLHeuristicsEnabled is true")
	}
}

func TestURLLexicalHonoursCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := newURLScanner().Scan(ctx, &pipeline.Email{URLs: []string{"http://127.0.0.1/"}})
	if r.Verdict != "skip" || r.Detail != "context cancelled" {
		t.Fatalf("cancelled context result = %+v, want skip/context cancelled", r)
	}
}

func TestURLLexicalBoundsLongInput(t *testing.T) {
	s := newURLScanner()
	huge := "http://evil.test/" + strings.Repeat("a", 100_000)
	r := scanURLLexical(t, s, &pipeline.Email{URLs: []string{huge, huge, huge}})
	if r.Verdict != "clean" && r.Verdict != "suspicious" {
		t.Fatalf("unexpected verdict %q", r.Verdict)
	}
}

func FuzzURLLexicalScan(f *testing.F) {
	f.Add("https://user@evil.test:8080/apple/x?next=https%3A%2F%2Fgood.test")
	f.Add("http:///")
	f.Add("http://[::1]/")
	f.Add("http://xn--80ak6aa92e.com/")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		s := newURLScanner("apple.com")
		r := s.Scan(context.Background(), &pipeline.Email{URLs: []string{raw}})
		if r.Score < 0 || r.Score > 100 {
			t.Fatalf("score out of range: %v", r.Score)
		}
	})
}

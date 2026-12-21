//go:build ai

package scanners

import (
	"context"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

func makeONNXTestEmail(body string, urls []string) *pipeline.Email {
	return &pipeline.Email{
		IMAPUID:     1,
		AccountName: "test",
		TextBody:    body,
		URLs:        urls,
		Date:        time.Now(),
		SenderIPs:   []net.IP{},
	}
}

func TestExtractDomains(t *testing.T) {
	urls := []string{
		"https://evil.example.com/path?q=1",
		"http://good.com:8080/",
		"https://evil.example.com/other",
		"ftp://files.test.net/file.zip",
		"not-a-url",
	}
	got := extractDomains(urls)
	want := map[string]bool{
		"evil.example.com": true,
		"good.com":         true,
		"files.test.net":   true,
	}
	if len(got) != len(want) {
		t.Errorf("extractDomains: got %d domains, want %d: %v", len(got), len(want), got)
	}
	for _, d := range got {
		if !want[d] {
			t.Errorf("extractDomains: unexpected domain %q", d)
		}
	}
}

func TestEncodeDomainChars(t *testing.T) {
	enc := encodeDomainChars("ab0-.", 10)
	want := []int64{1, 2, 27, 37, 38, 0, 0, 0, 0, 0}
	for i, v := range want {
		if enc[i] != v {
			t.Errorf("encodeDomainChars[%d]: got %d, want %d", i, enc[i], v)
		}
	}
}

func TestSoftmax2(t *testing.T) {
	p := softmax2(0, 0)
	if p < 0.49 || p > 0.51 {
		t.Errorf("softmax2(0,0) = %f, want ~0.5", p)
	}
	p2 := softmax2(-100, 100)
	if p2 < 0.999 {
		t.Errorf("softmax2(-100,100) = %f, want ~1.0", p2)
	}
}

func TestSoftmax2_NoOverflow(t *testing.T) {
	// exp(1000) overflows float32 to +Inf, making the naive ratio NaN. NaN
	// comparisons are false, so a NaN score would silently count as clean.
	if p := softmax2(0, 1000); math.IsNaN(float64(p)) || p < 0.999 {
		t.Errorf("softmax2(0,1000) = %v, want ~1.0 (no NaN)", p)
	}
	if p := softmax2(1000, 0); math.IsNaN(float64(p)) || p > 0.001 {
		t.Errorf("softmax2(1000,0) = %v, want ~0.0 (no NaN)", p)
	}
}

func TestExtractDomains_UserinfoBypass(t *testing.T) {
	// A manual host split reads http://google.com:80@evil.com/ as google.com,
	// which would greylist the real attacker host against Tranco.
	const u = "http://google.com:80@evil.com/payload"
	if got := extractDomain(u); got != "evil.com" {
		t.Errorf("extractDomain(%q) = %q, want evil.com", u, got)
	}
	got := extractDomains([]string{u})
	if len(got) != 1 || got[0] != "evil.com" {
		t.Errorf("extractDomains = %v, want [evil.com]", got)
	}
}

func TestEncodeDomainChars_Multibyte(t *testing.T) {
	// 'é' is 2 bytes: a byte index would place 'a' at position 2 instead of 1.
	enc := encodeDomainChars("éab", 5)
	want := []int64{0, 1, 2, 0, 0}
	for i, v := range want {
		if enc[i] != v {
			t.Errorf("encodeDomainChars[%d] = %d, want %d", i, enc[i], v)
		}
	}
}

func TestPadOrTruncateInt_KeepsTrailingToken(t *testing.T) {
	in := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 102} // 102 = [SEP]
	got := padOrTruncateInt(in, 5, 0)
	want := []int{1, 2, 3, 4, 102}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("padOrTruncateInt[%d] = %d, want %d", i, got[i], want[i])
		}
	}

	padded := padOrTruncateInt([]int{1, 2}, 4, 0)
	if len(padded) != 4 || padded[0] != 1 || padded[1] != 2 || padded[2] != 0 || padded[3] != 0 {
		t.Errorf("padOrTruncateInt padding = %v, want [1 2 0 0]", padded)
	}
}

func TestONNXScannerNoModelsDir(t *testing.T) {
	s, err := NewONNXScanner(&config.Config{}, slog.Default())
	if err != nil {
		t.Skipf("onnxruntime unavailable: %v", err)
	}
	defer s.Close()
	result := s.Scan(context.Background(), makeONNXTestEmail("hello", nil))
	if result.Verdict != "skip" {
		t.Errorf("expected skip, got %q", result.Verdict)
	}
}

func TestONNXScannerThresholds(t *testing.T) {
	s := &ONNXScanner{}
	if bert, dga := s.Thresholds(); bert != 0 || dga != 0 {
		t.Fatalf("zero-value thresholds = %v, %v; want 0, 0", bert, dga)
	}
	if err := s.SetThresholds(0.55, 0.65); err != nil {
		t.Fatalf("SetThresholds(0.55, 0.65): %v", err)
	}
	wantBert, wantDGA := float64(float32(0.55)), float64(float32(0.65))
	if bert, dga := s.Thresholds(); bert != wantBert || dga != wantDGA {
		t.Errorf("thresholds = %v, %v; want %v, %v", bert, dga, wantBert, wantDGA)
	}
	// Out-of-range values are rejected and leave both thresholds unchanged.
	for _, tc := range []struct {
		name      string
		bert, dga float64
	}{
		{"zero", 0, 0.5},
		{"one", 0.5, 1},
		{"negative", -0.5, 0.5},
		{"above one", 0.5, 2},
		{"nan", math.NaN(), 0.5},
		{"inf", math.Inf(1), 0.5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.SetThresholds(tc.bert, tc.dga); err == nil {
				t.Fatalf("SetThresholds(%v, %v) = nil error, want rejection", tc.bert, tc.dga)
			}
			if bert, dga := s.Thresholds(); bert != wantBert || dga != wantDGA {
				t.Errorf("thresholds after invalid set = %v, %v; want unchanged", bert, dga)
			}
		})
	}
}

func TestONNXScannerCalibration(t *testing.T) {
	s := &ONNXScanner{}
	if !s.Calibration().IsIdentity() {
		t.Errorf("zero-value calibration = %+v, want identity", s.Calibration())
	}
	s.SetCalibration(PlattCalibration{A: 2, B: -1})
	if got := s.Calibration(); got.A != 2 || got.B != -1 {
		t.Errorf("calibration = %+v, want A=2 B=-1", got)
	}
	// An invalid calibration is ignored rather than inverting the ranking.
	s.SetCalibration(PlattCalibration{A: -1, B: 0})
	if got := s.Calibration(); got.A != 2 || got.B != -1 {
		t.Errorf("calibration after invalid set = %+v, want unchanged", got)
	}
}

func TestONNXScannerPerScannerCalibration(t *testing.T) {
	s := &ONNXScanner{}
	urlCal := PlattCalibration{A: 2, B: -0.5}
	dgaCal := PlattCalibration{A: 0.75, B: 0.25}
	if err := s.SetCalibrationFor("url", urlCal); err != nil {
		t.Fatalf("SetCalibrationFor(url): %v", err)
	}
	if err := s.SetCalibrationFor("domain", dgaCal); err != nil {
		t.Fatalf("SetCalibrationFor(domain): %v", err)
	}
	if got, err := s.CalibrationFor("bert"); err != nil || got != urlCal {
		t.Errorf("url calibration = %+v, %v; want %+v", got, err, urlCal)
	}
	if got, err := s.CalibrationFor("dga"); err != nil || got != dgaCal {
		t.Errorf("dga calibration = %+v, %v; want %+v", got, err, dgaCal)
	}
	// Calibration() is the legacy URL accessor.
	if got := s.Calibration(); got != urlCal {
		t.Errorf("Calibration() = %+v, want url %+v", got, urlCal)
	}

	// Invalid calibrations are rejected and do not overwrite the current one.
	for _, bad := range []PlattCalibration{
		{A: -1},
		{A: 0, B: 2},
		{A: math.NaN()},
		{A: 1, B: math.Inf(1)},
	} {
		if err := s.SetCalibrationFor("url", bad); err == nil {
			t.Errorf("SetCalibrationFor(url, %+v) = nil, want rejection", bad)
		}
		if err := s.SetCalibrationFor("dga", bad); err == nil {
			t.Errorf("SetCalibrationFor(dga, %+v) = nil, want rejection", bad)
		}
	}
	if got, _ := s.CalibrationFor("url"); got != urlCal {
		t.Errorf("url calibration after invalid sets = %+v, want %+v", got, urlCal)
	}
	if got, _ := s.CalibrationFor("dga"); got != dgaCal {
		t.Errorf("dga calibration after invalid sets = %+v, want %+v", got, dgaCal)
	}
	if err := s.SetCalibrationFor("bogus", IdentityCalibration); err == nil {
		t.Errorf("SetCalibrationFor(bogus) = nil, want unknown-scanner error")
	}

	// SetCalibration remains the both-scanners default.
	both := PlattCalibration{A: 1.25, B: -0.1}
	s.SetCalibration(both)
	for _, name := range []string{"url", "dga"} {
		if got, _ := s.CalibrationFor(name); got != both {
			t.Errorf("%s calibration after SetCalibration = %+v, want %+v", name, got, both)
		}
	}
}

func TestONNXScannerRequireModels(t *testing.T) {
	s := &ONNXScanner{}
	if s.RequireModels() {
		t.Errorf("zero-value RequireModels = true, want false")
	}
	s.SetRequireModels(true)
	if !s.RequireModels() {
		t.Errorf("RequireModels after set = false, want true")
	}
	// The option is applied by the constructor variant.
	var opts onnxOptions
	WithRequireModels(true)(&opts)
	if !opts.requireModels {
		t.Errorf("WithRequireModels(true) did not set the option")
	}
	var captured ONNXOption = WithRequireModels(false)
	captured(&opts)
	if opts.requireModels {
		t.Errorf("WithRequireModels(false) did not clear the option")
	}
}

func TestONNXScannerWithRequireModels(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{ONNXModelsDir: t.TempDir()} // empty: no models
	s, err := NewONNXScannerWithOptions(cfg, log, WithRequireModels(true))
	if err == nil {
		s.Close()
		t.Skip("models are embedded in this build; the missing-model path is not reachable")
	}
	if !strings.Contains(err.Error(), "required ONNX models unavailable") &&
		!strings.Contains(err.Error(), "onnx runtime init") {
		t.Fatalf("unexpected error: %v", err)
	}
	// Without the option the same configuration yields a degraded scanner.
	plain, err := NewONNXScanner(cfg, log)
	if err != nil {
		t.Skipf("onnx runtime unavailable: %v", err)
	}
	defer plain.Close()
	if plain.RequireModels() {
		t.Errorf("RequireModels = true without the option")
	}
	if res := plain.Scan(context.Background(), makeONNXTestEmail("hi", nil)); res.Verdict != "skip" {
		t.Errorf("verdict = %q, want skip without models", res.Verdict)
	}
}

func TestONNXScannerScoreWithoutModels(t *testing.T) {
	s := &ONNXScanner{}
	if s.HasURLModel() || s.HasDGAModel() {
		t.Fatalf("empty scanner reports loaded models")
	}
	if _, err := s.ScoreURL("https://example.com/login"); err == nil {
		t.Errorf("ScoreURL without a model should fail")
	}
	if _, err := s.ScoreDomain("example.com"); err == nil {
		t.Errorf("ScoreDomain without a model should fail")
	}
}

func TestBertSequenceLength(t *testing.T) {
	cases := []struct {
		name   string
		counts []int
		want   int
	}{
		{"empty", nil, 1},
		{"zero", []int{0}, 1},
		{"single", []int{7}, 7},
		{"batch max", []int{3, 9, 4}, 9},
		{"capped", []int{600}, bertMaxTokens},
		{"cap at max", []int{512, 700}, bertMaxTokens},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := bertSequenceLength(tc.counts...); got != tc.want {
				t.Errorf("bertSequenceLength(%v) = %d, want %d", tc.counts, got, tc.want)
			}
		})
	}
}

func TestBertInputs_DynamicLength(t *testing.T) {
	ids, mask := bertInputs([]int{1, 2, 3}, []int{1, 1, 1})
	if len(ids) != 3 || len(mask) != 3 {
		t.Fatalf("dynamic length = %d/%d, want 3/3 (never padded to 512)", len(ids), len(mask))
	}
	if ids[0] != 1 || ids[2] != 3 || mask[0] != 1 || mask[2] != 1 {
		t.Errorf("ids=%v mask=%v", ids, mask)
	}

	// A shorter mask than ids means padding: padded positions must have mask 0.
	_, mask = bertInputs([]int{5, 6, 7}, []int{1, 1})
	want := []int64{1, 1, 0}
	for i := range want {
		if mask[i] != want[i] {
			t.Errorf("padded mask[%d] = %d, want %d", i, mask[i], want[i])
		}
	}

	// Long inputs are truncated to the model maximum, keeping the final token.
	longIDs := make([]int, 600)
	longMask := make([]int, 600)
	for i := range longIDs {
		longIDs[i] = i
		longMask[i] = 1
	}
	ids, mask = bertInputs(longIDs, longMask)
	if len(ids) != bertMaxTokens || len(mask) != bertMaxTokens {
		t.Fatalf("truncated length = %d/%d, want %d", len(ids), len(mask), bertMaxTokens)
	}
	if ids[bertMaxTokens-1] != 599 {
		t.Errorf("last token = %d, want [SEP]-like final token 599", ids[bertMaxTokens-1])
	}

	emptyIDs, emptyMask := bertInputs(nil, nil)
	if len(emptyIDs) != 1 || len(emptyMask) != 1 || emptyMask[0] != 0 {
		t.Errorf("empty input = %v/%v, want one masked-out position", emptyIDs, emptyMask)
	}
}

func TestRegistrableDomain(t *testing.T) {
	cases := map[string]string{
		"a.b.example.co.uk":   "example.co.uk",
		"foo.github.io":       "foo.github.io",
		"accounts.google.com": "google.com",
		"GOOGLE.COM.":         "google.com",
		"192.0.2.1":           "192.0.2.1",
		"localhost":           "localhost",
		"":                    "",
	}
	for in, want := range cases {
		if got := RegistrableDomain(in); got != want {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsTrancoGreylisted_RegistrableDomain(t *testing.T) {
	o := &ONNXScanner{tranco: map[string]struct{}{
		"google.com":    {},
		"example.co.uk": {},
		"github.io":     {},
	}}
	cases := map[string]bool{
		"accounts.google.com": true,  // parent eTLD+1 is listed
		"GOOGLE.COM.":         true,  // normalised
		"sub.example.co.uk":   true,  // co.uk is a public suffix, eTLD+1 matches
		"foo.github.io":       false, // github.io is a public suffix: each tenant is its own eTLD+1
		"github.io":           true,  // exact entry
		"192.0.2.1":           false, // IP address: no registrable domain
		"unknown.example":     false,
		"":                    false,
	}
	for in, want := range cases {
		if got := o.isTrancoGreylisted(in); got != want {
			t.Errorf("isTrancoGreylisted(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestExtractDGADomains(t *testing.T) {
	urls := []string{
		"https://a.example.com/x",
		"https://b.example.com/y", // same registrable domain: deduplicated
		"http://sub.example.co.uk/",
		"http://xkcd.com/",
		"not-a-url",
	}
	got := extractDGADomains(urls)
	want := []string{"example.com", "example.co.uk", "xkcd.com"}
	if len(got) != len(want) {
		t.Fatalf("extractDGADomains = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("extractDGADomains[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// ── Preprocessing parity vectors ─────────────────────────────────────────────
// These pin the pure preprocessing helpers that both the scanner and the
// evaluation harness rely on. No ONNX models are needed.

func TestPreprocessURLParity(t *testing.T) {
	cases := []struct{ url, host, registrable string }{
		{"https://example.com/path?q=1", "example.com", "example.com"},
		{"http://example.com:8080/", "example.com", "example.com"},
		{"http://user:pass@example.com/", "example.com", "example.com"},
		{"http://google.com:80@evil.com/payload", "evil.com", "evil.com"},
		{"https://a.b.example.co.uk/x", "a.b.example.co.uk", "example.co.uk"},
		{"https://foo.github.io/x", "foo.github.io", "foo.github.io"},
		{"https://accounts.google.com/", "accounts.google.com", "google.com"},
		{"https://xn--pypal-4ve.com/login", "xn--pypal-4ve.com", "xn--pypal-4ve.com"},
		{"https://xn--wgv71a.jp/", "xn--wgv71a.jp", "xn--wgv71a.jp"},
		{"https://example.com./", "example.com.", "example.com"},
		{"HTTPS://EXAMPLE.COM/Path", "example.com", "example.com"},
		{"https://sub.example.com:443/a", "sub.example.com", "example.com"},
		{"http://192.0.2.1/admin", "192.0.2.1", "192.0.2.1"},
		{"http://[2001:db8::1]/x", "2001:db8::1", "2001:db8::1"},
		{"http://localhost:3000/", "localhost", "localhost"},
		{"https://example.com/trailing%20space", "example.com", "example.com"},
		{"https://example.com#frag", "example.com", "example.com"},
		{"https://example.com?x=@evil.com", "example.com", "example.com"},
		{"mailto:user@example.com", "", ""},
		{"not-a-url", "", ""},
		{"https://a_b.example.com/", "a_b.example.com", "example.com"},
		{"https://www.bbc.co.uk/news", "www.bbc.co.uk", "bbc.co.uk"},
		{"https://shop.example.com.au/", "shop.example.com.au", "example.com.au"},
		{"https://user@example.com/", "example.com", "example.com"},
		{"https://user:pass@sub.example.co.uk:8443/x", "sub.example.co.uk", "example.co.uk"},
		{"ftp://files.test.net/file.zip", "files.test.net", "test.net"},
		{"//example.com/protocol-relative", "example.com", "example.com"},
		{"https://EXAMPLE.CO.UK./", "example.co.uk.", "example.co.uk"},
		{"https://a.b.c.d.example.com/", "a.b.c.d.example.com", "example.com"},
		{"https://x.y.z.github.io/", "x.y.z.github.io", "z.github.io"},
		{"https://minio.internal:9000/bucket", "minio.internal", "minio.internal"},
		{"https://example.com:80@evil.example.com/", "evil.example.com", "example.com"},
		{"https://xn--80ak6aa92e.com/", "xn--80ak6aa92e.com", "xn--80ak6aa92e.com"},
		{"https://foo.xn--80ak6aa92e.com/", "foo.xn--80ak6aa92e.com", "xn--80ak6aa92e.com"},
		{"https://example.co.jp/", "example.co.jp", "example.co.jp"},
		{"https://example.ne.jp/", "example.ne.jp", "example.ne.jp"},
		{"https://example.com:badport/", "", ""},
		{"https://example.com/%zz", "", ""},
		{"https://", "", ""},
		{"://missing-scheme", "", ""},
		{"http://example.com\\path", "", ""},
		{"https://example.com/..", "example.com", "example.com"},
		{"https://ü.example.com/", "ü.example.com", "example.com"},
		{"https://xn--tda.example.com/", "xn--tda.example.com", "example.com"},
		{"https://foo.bar.ck/", "foo.bar.ck", "foo.bar.ck"},
		{"https://example.s3.amazonaws.com/", "example.s3.amazonaws.com", "example.s3.amazonaws.com"},
		{"https://例え.テスト/", "例え.テスト", "例え.テスト"},
		{"https://a.b.example.com:65535/", "a.b.example.com", "example.com"},
		{"https://example.com..", "example.com..", "example.com."}, // normalizeHost strips one root dot
		{"http://user:p%40ss@example.com/", "example.com", "example.com"},
	}
	if len(cases) < 50 {
		t.Fatalf("parity table has %d URLs, want at least 50", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			host := extractDomain(tc.url)
			if host != tc.host {
				t.Errorf("extractDomain(%q) = %q, want %q", tc.url, host, tc.host)
			}
			if got := RegistrableDomain(host); got != tc.registrable {
				t.Errorf("RegistrableDomain(%q) = %q, want %q", host, got, tc.registrable)
			}
		})
	}
}

func TestEncodeDomainCharsParity(t *testing.T) {
	cases := []struct {
		domain string
		maxLen int
		want   []int64
	}{
		{"example.com", 12, []int64{5, 24, 1, 13, 16, 12, 5, 38, 3, 15, 13, 0}},
		{"ab0-.", 10, []int64{1, 2, 27, 37, 38, 0, 0, 0, 0, 0}},
		{"xn--pypal-4ve.com", 5, []int64{24, 14, 37, 37, 16}}, // truncated to maxLen
		{"A_B.C", 8, []int64{1, 39, 2, 38, 3, 0, 0, 0}},       // lowercase, '_' = 39
		{"éab", 5, []int64{0, 1, 2, 0, 0}},                    // unknown rune = 0, rune-indexed
		{"", 3, []int64{0, 0, 0}},
	}
	for _, tc := range cases {
		got := encodeDomainChars(tc.domain, tc.maxLen)
		if len(got) != len(tc.want) {
			t.Errorf("encodeDomainChars(%q, %d) length = %d, want %d", tc.domain, tc.maxLen, len(got), len(tc.want))
			continue
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Errorf("encodeDomainChars(%q, %d)[%d] = %d, want %d", tc.domain, tc.maxLen, i, got[i], tc.want[i])
			}
		}
	}
}

func TestPadOrTruncateIntParity(t *testing.T) {
	cases := []struct {
		name   string
		in     []int
		target int
		pad    int
		want   []int
	}{
		{"empty", nil, 3, 0, []int{0, 0, 0}},
		{"zero target", []int{1, 2}, 0, 0, []int{}},
		{"pad", []int{1, 2}, 4, 0, []int{1, 2, 0, 0}},
		{"exact", []int{1, 2, 3}, 3, 9, []int{1, 2, 3}},
		{"truncate keeps final", []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 102}, 5, 0, []int{1, 2, 3, 4, 102}},
		{"truncate target one", []int{1, 2, 3}, 1, 0, []int{3}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := padOrTruncateInt(tc.in, tc.target, tc.pad)
			if len(got) != len(tc.want) {
				t.Fatalf("padOrTruncateInt(%v, %d) = %v, want %v", tc.in, tc.target, got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("padOrTruncateInt(%v, %d)[%d] = %d, want %d", tc.in, tc.target, i, got[i], tc.want[i])
				}
			}
		})
	}
}

// >512-token input: the sequence is capped at bertMaxTokens and the final
// [SEP]-like token survives truncation.
func TestLongURLTruncation(t *testing.T) {
	ids := make([]int, 700)
	mask := make([]int, 700)
	for i := range ids {
		ids[i] = i + 1
		mask[i] = 1
	}
	ids[699] = 102 // [SEP]
	gotIDs, gotMask := bertInputs(ids, mask)
	if len(gotIDs) != bertMaxTokens || len(gotMask) != bertMaxTokens {
		t.Fatalf("long input length = %d, want %d", len(gotIDs), bertMaxTokens)
	}
	if gotIDs[bertMaxTokens-1] != 102 {
		t.Errorf("final token = %d, want [SEP] 102", gotIDs[bertMaxTokens-1])
	}
	for i, m := range gotMask {
		if m != 1 {
			t.Errorf("mask[%d] = %d, want 1 (no padding in a truncated sequence)", i, m)
			break
		}
	}
	if got := bertSequenceLength(len(ids)); got != bertMaxTokens {
		t.Errorf("bertSequenceLength(%d) = %d, want %d", len(ids), got, bertMaxTokens)
	}
}

func TestIsIDNURL(t *testing.T) {
	cases := map[string]bool{
		"https://xn--pypal-4ve.com/login": true,  // punycode label
		"https://日本語.jp/path":             true,  // unicode host
		"https://ü.example.com/":          true,  // unicode label
		"https://example.com/":            false, // plain
		"https://sub.example.co.uk/":      false,
		"http://192.0.2.1/":               false,
		"not-a-url":                       false,
		"":                                false,
	}
	for in, want := range cases {
		if got := isIDNURL(in); got != want {
			t.Errorf("isIDNURL(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestONNXScannerStats(t *testing.T) {
	s := &ONNXScanner{}
	if got := s.Stats(); got != (ONNXStats{}) {
		t.Errorf("zero-value stats = %+v, want zero", got)
	}
	s.countIDN("https://xn--pypal-4ve.com/")
	s.countIDN("https://日本語.jp/")
	s.countIDN("https://example.com/") // not IDN: not counted
	s.countGreylisted()
	s.countGreylisted()
	s.countInferenceError("url")
	s.countTruncatedURL()
	got := s.Stats()
	want := ONNXStats{TruncatedURLs: 1, IDNURLs: 2, Greylisted: 2, InferenceErrors: 1}
	if got != want {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
}

// ── Benchmarks ────────────────────────────────────────────────────────────────
// These require real model files. Set MAILHOOK_ONNX_MODELS_DIR to enable.

func loadBenchScanner(b *testing.B) *ONNXScanner {
	b.Helper()
	dir := os.Getenv("MAILHOOK_ONNX_MODELS_DIR")
	if dir == "" {
		b.Skip("MAILHOOK_ONNX_MODELS_DIR not set — skipping ONNX benchmarks")
	}
	cfg := &config.Config{
		ONNXModelsDir:     dir,
		ONNXBERTThreshold: 0.85,
		ONNXDGAThreshold:  0.80,
	}
	s, err := NewONNXScanner(cfg, slog.Default())
	if err != nil {
		b.Fatalf("NewONNXScanner: %v", err)
	}
	b.Cleanup(s.Close)
	return s
}

var phishingBody = `Dear customer, your account has been suspended due to unusual
activity. Please verify your identity immediately to restore access.
Click here: http://secure-login-verify.xyz/account/restore`

func BenchmarkONNXScannerBERT(b *testing.B) {
	s := loadBenchScanner(b)
	email := makeONNXTestEmail(phishingBody, nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Scan(context.Background(), email)
	}
}

func BenchmarkONNXScannerDGA(b *testing.B) {
	s := loadBenchScanner(b)
	email := makeONNXTestEmail("", []string{
		"http://xkcd2019.com/path",
		"https://zzq8fk3m.ru/login",
	})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Scan(context.Background(), email)
	}
}

func BenchmarkONNXScannerClean(b *testing.B) {
	s := loadBenchScanner(b)
	email := makeONNXTestEmail("Hi Bob, see you tomorrow.", []string{"https://google.com/"})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Scan(context.Background(), email)
	}
}

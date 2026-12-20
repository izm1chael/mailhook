//go:build ai

package scanners

import (
	"context"
	"log/slog"
	"math"
	"net"
	"os"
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
	s.SetThresholds(0.55, 0.65)
	wantBert, wantDGA := float64(float32(0.55)), float64(float32(0.65))
	if bert, dga := s.Thresholds(); bert != wantBert || dga != wantDGA {
		t.Errorf("thresholds = %v, %v; want %v, %v", bert, dga, wantBert, wantDGA)
	}
	// Out-of-range values are ignored rather than disabling a detector.
	s.SetThresholds(0, 2)
	if bert, dga := s.Thresholds(); bert != wantBert || dga != wantDGA {
		t.Errorf("thresholds after invalid set = %v, %v; want unchanged", bert, dga)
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

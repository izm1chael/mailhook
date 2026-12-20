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
		t.Fatalf("NewONNXScanner: %v", err)
	}
	result := s.Scan(context.Background(), makeONNXTestEmail("hello", nil))
	if result.Verdict != "skip" {
		t.Errorf("expected skip, got %q", result.Verdict)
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

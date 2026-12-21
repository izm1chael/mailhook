package scanners

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/pipeline"
)

func newTestYARA(t *testing.T, ruleContent string) *YARA {
	t.Helper()
	dir := t.TempDir()
	if ruleContent != "" {
		if err := os.WriteFile(filepath.Join(dir, "test.yar"), []byte(ruleContent), 0600); err != nil {
			t.Fatalf("write rule file: %v", err)
		}
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	y, err := NewYARA(dir, log)
	if err != nil {
		t.Fatalf("NewYARA: %v", err)
	}
	return y
}

func TestYARA_Clean(t *testing.T) {
	rule := `rule AlwaysMatch { strings: $a = "MALWARE_TRIGGER" condition: $a }`
	y := newTestYARA(t, rule)

	email := &pipeline.Email{Raw: []byte("Hello, this is a clean message.")}
	result := y.Scan(context.Background(), email)
	if result.Verdict != "clean" {
		t.Errorf("Verdict = %q, want \"clean\"", result.Verdict)
	}
}

func TestYARA_Malicious(t *testing.T) {
	rule := `rule DetectTrigger { strings: $a = "MALWARE_TRIGGER" condition: $a }`
	y := newTestYARA(t, rule)

	email := &pipeline.Email{Raw: []byte("Body contains MALWARE_TRIGGER here.")}
	result := y.Scan(context.Background(), email)
	if result.Verdict != "malicious" {
		t.Errorf("Verdict = %q, want \"malicious\"", result.Verdict)
	}
	if result.Detail == "" {
		t.Error("Detail should contain matched rule name")
	}
	if len(result.Matches) == 0 {
		t.Error("Matches should be populated with rule names JSON")
	}
}

func TestYARA_NoRules(t *testing.T) {
	y := newTestYARA(t, "")
	email := &pipeline.Email{Raw: []byte("anything")}
	result := y.Scan(context.Background(), email)
	// Empty rules dir = intentionally unconfigured, not a failure. "skip" keeps
	// the fail-closed logic (triggered only by "error") from quarantining mail,
	// while remaining distinguishable from a real clean scan.
	if result.Verdict != "skip" {
		t.Errorf("Verdict = %q, want \"skip\" when no rules configured", result.Verdict)
	}
}

func TestYARA_NonexistentRulesDir(t *testing.T) {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	if _, err := NewYARA(filepath.Join(t.TempDir(), "missing"), log); err == nil {
		t.Fatal("NewYARA should fail for a nonexistent rules dir")
	}
}

func TestYARA_AllRulesFailToCompile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yar"), []byte("this is not valid yara"), 0600); err != nil {
		t.Fatalf("write rule file: %v", err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	if _, err := NewYARA(dir, log); err == nil {
		t.Fatal("NewYARA should fail when every rule file fails to compile")
	}
}

func TestYARA_FailedReloadSurfacesError(t *testing.T) {
	y := newTestYARA(t, "")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yar"), []byte("this is not valid yara"), 0600); err != nil {
		t.Fatalf("write rule file: %v", err)
	}
	if err := y.SetRulesDir(dir); err == nil {
		t.Fatal("SetRulesDir should fail when every rule file fails to compile")
	}
	res := y.Scan(context.Background(), &pipeline.Email{Raw: []byte("anything")})
	if res.Verdict != "error" {
		t.Errorf("Verdict = %q, want \"error\" after a failed rule load", res.Verdict)
	}
}

func TestYARA_ConcurrentScanAndReload(t *testing.T) {
	rule := `rule DetectTrigger { strings: $a = "MALWARE_TRIGGER" condition: $a }`
	y := newTestYARA(t, rule)

	email := &pipeline.Email{
		Raw: []byte("MALWARE_TRIGGER"),
		Attachments: []pipeline.Attachment{
			{Filename: "a.txt", Raw: []byte("MALWARE_TRIGGER")},
			{Filename: "b.txt", Raw: []byte("MALWARE_TRIGGER")},
		},
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if res := y.Scan(context.Background(), email); res.Verdict != "malicious" {
						t.Errorf("concurrent scan verdict = %q, want malicious", res.Verdict)
					}
				}
			}
		}()
	}

	for i := 0; i < 50; i++ {
		if err := y.ReloadRules(); err != nil {
			t.Fatalf("ReloadRules: %v", err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestYARA_ScanLimit(t *testing.T) {
	rule := `rule AlwaysMatch { strings: $a = "MALWARE_TRIGGER" condition: $a }`
	y := newTestYARA(t, rule)

	atts := make([]pipeline.Attachment, yaraMaxScans+10)
	for i := range atts {
		atts[i] = pipeline.Attachment{Filename: "a.txt", Raw: []byte("benign")}
	}
	res := y.Scan(context.Background(), &pipeline.Email{Raw: []byte("clean"), Attachments: atts})
	if res.Verdict != "error" {
		t.Errorf("Verdict = %q, want \"error\" when the per-message scan cap is hit with no matches", res.Verdict)
	}
}

func TestYARA_ScanLimitKeepsEarlierMatch(t *testing.T) {
	rule := `rule AlwaysMatch { strings: $a = "MALWARE_TRIGGER" condition: $a }`
	y := newTestYARA(t, rule)

	atts := make([]pipeline.Attachment, yaraMaxScans+10)
	for i := range atts {
		atts[i] = pipeline.Attachment{Filename: "a.txt", Raw: []byte("MALWARE_TRIGGER")}
	}
	res := y.Scan(context.Background(), &pipeline.Email{Raw: []byte("clean"), Attachments: atts})
	if res.Verdict != "malicious" {
		t.Errorf("Verdict = %q, want \"malicious\" (matches before the cap must be kept)", res.Verdict)
	}
}

func TestYARA_CancelledContext(t *testing.T) {
	rule := `rule AlwaysMatch { strings: $a = "MALWARE_TRIGGER" condition: $a }`
	y := newTestYARA(t, rule)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := y.Scan(ctx, &pipeline.Email{Raw: []byte("MALWARE_TRIGGER")})
	if res.Verdict != "error" {
		t.Errorf("Verdict = %q, want \"error\" for a cancelled context", res.Verdict)
	}
}

func TestYARA_Disabled(t *testing.T) {
	y := newTestYARA(t, "")
	y.SetEnabled(false)
	email := &pipeline.Email{Raw: []byte("anything")}
	result := y.Scan(context.Background(), email)
	if result.Verdict != "skip" {
		t.Errorf("Verdict = %q, want \"skip\" when disabled", result.Verdict)
	}
}

func TestYARA_ContextDeadlinePropagated(t *testing.T) {
	// Verify a scan of a tiny message completes cleanly well inside the context
	// deadline, rather than hitting the 8-second default budget.
	rule := `rule DetectTrigger { strings: $a = "MALWARE_TRIGGER" condition: $a }`
	y := newTestYARA(t, rule)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	email := &pipeline.Email{Raw: []byte("clean message")}
	result := y.Scan(ctx, email)
	if result.Verdict != "clean" {
		t.Errorf("Verdict = %q, want \"clean\"", result.Verdict)
	}
}

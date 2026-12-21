package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func publishedHot(t *testing.T, h *Hot) *Config {
	t.Helper()
	cfg := &Config{}
	cfg.Publish(h.Clone())
	return cfg
}

func staticLoad(t *testing.T, h *Hot) func() (*Config, error) {
	t.Helper()
	return func() (*Config, error) { return publishedHot(t, h), nil }
}

// TestDiffHotClassification changes exactly one field per key and asserts the
// diff reports only that key.
func TestDiffHotClassification(t *testing.T) {
	cases := []struct {
		key    string
		mutate func(*Hot)
	}{
		{"spam_score", func(h *Hot) { h.SpamScore = 9 }},
		{"reject_score", func(h *Hot) { h.RejectScore = 19 }},
		{"accounts", func(h *Hot) { h.Accounts = []AccountConfig{{Name: "a", Host: "h", User: "u"}} }},
		{"rspamd_url", func(h *Hot) { h.RspamdURL = "http://rspamd:11333" }},
		{"clamav_addr", func(h *Hot) { h.ClamAVAddr = "clamav:3310" }},
		{"yara_rules_dir", func(h *Hot) { h.YARARulesDir = "/rules" }},
		{"vt_api_key", func(h *Hot) { h.VTAPIKey = "vt" }},
		{"abuseipdb_key", func(h *Hot) { h.AbuseIPDBKey = "abuse" }},
		{"phishtank_key", func(h *Hot) { h.PhishTankKey = "pt" }},
		{"misp_feeds", func(h *Hot) { h.MISPFeeds = "name|https://misp.example/feed" }},
		{"misp_api_key", func(h *Hot) { h.MISPAPIKey = "misp" }},
		{"ntfy_url", func(h *Hot) { h.NtfyURL = "https://ntfy.example" }},
		{"ntfy_topic", func(h *Hot) { h.NtfyTopic = "topic" }},
		{"ntfy_token", func(h *Hot) { h.NtfyToken = "token" }},
		{"ntfy_allowed_private_hosts", func(h *Hot) { h.NtfyAllowedPrivateHosts = []string{"ntfy.internal"} }},
		{"max_concurrent_notifications", func(h *Hot) { h.MaxConcurrentNotifications = 4 }},
		{"feed_refresh_interval", func(h *Hot) { h.FeedRefreshInterval = time.Hour }},
		{"feed_max_staleness", func(h *Hot) { h.FeedMaxStaleness = time.Hour }},
		{"retention_days", func(h *Hot) { h.RetentionDays = 7 }},
		{"eml_clean_retain", func(h *Hot) { h.EMLCleanRetain = true }},
		{"eml_quarantine_retention_days", func(h *Hot) { h.EMLQuarantineRetentionDays = 30 }},
		{"body_index_enabled", func(h *Hot) { h.BodyIndexEnabled = true }},
		{"body_index_max_bytes", func(h *Hot) { h.BodyIndexMaxBytes = 4096 }},
		{"bec_enabled", func(h *Hot) { h.BECEnabled = true }},
		{"bec_thread_lookup", func(h *Hot) { h.BECThreadLookup = true }},
		{"bec_score_threshold", func(h *Hot) { h.BECScoreThreshold = 42 }},
	}
	if len(cases) != len(HotFieldKeys()) {
		t.Fatalf("classification table has %d cases, hotFields has %d", len(cases), len(HotFieldKeys()))
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			base := &Hot{}
			next := base.Clone()
			tc.mutate(next)
			if got := DiffHot(base, next); !reflect.DeepEqual(got, []string{tc.key}) {
				t.Errorf("DiffHot = %v, want [%s]", got, tc.key)
			}
		})
	}
}

// TestHotRestartSplit verifies the two key sets are disjoint and contain the
// documented members.
func TestHotRestartSplit(t *testing.T) {
	hot := make(map[string]bool)
	for _, key := range HotFieldKeys() {
		hot[key] = true
	}
	restart := make(map[string]bool)
	for _, key := range RestartOnlyKeys() {
		restart[key] = true
		if hot[key] {
			t.Errorf("key %q is both hot and restart-only", key)
		}
	}
	for _, key := range []string{"spam_score", "accounts", "ntfy_url", "retention_days", "bec_score_threshold"} {
		if !hot[key] {
			t.Errorf("expected %q to be hot", key)
		}
	}
	for _, key := range []string{"listen_addr", "data_dir", "db_path", "csrf_secret", "max_concurrent_scans"} {
		if !restart[key] {
			t.Errorf("expected %q to be restart-only", key)
		}
	}
}

// TestDiffRestartOnly verifies a process-lifetime change is classified as
// restart-only.
func TestDiffRestartOnly(t *testing.T) {
	old := publishedHot(t, &Hot{})
	next := &Config{ListenAddr: "127.0.0.1:9090", DataDir: "/other"}
	if got := DiffRestartOnly(old, next); !reflect.DeepEqual(got, []string{"listen_addr", "data_dir"}) {
		t.Errorf("DiffRestartOnly = %v, want [listen_addr data_dir]", got)
	}
}

// TestHotCloneIsDeep verifies slices are copied, so a published snapshot can
// never be mutated through a clone (or vice versa).
func TestHotCloneIsDeep(t *testing.T) {
	original := &Hot{
		Accounts:                []AccountConfig{{Name: "a", Pass: "secret"}},
		NtfyAllowedPrivateHosts: []string{"ntfy.internal"},
	}
	clone := original.Clone()
	clone.Accounts[0].Name = "changed"
	clone.NtfyAllowedPrivateHosts[0] = "changed"
	if original.Accounts[0].Name != "a" {
		t.Error("Accounts backing array was shared with the clone")
	}
	if original.NtfyAllowedPrivateHosts[0] != "ntfy.internal" {
		t.Error("NtfyAllowedPrivateHosts backing array was shared with the clone")
	}
	var nilHot *Hot
	if got := nilHot.Clone(); got == nil {
		t.Error("nil Clone should return an empty snapshot")
	}
}

// TestHotAccessorRace publishes snapshots while readers capture them; run with
// -race this proves access is race-free and each read sees one generation.
func TestHotAccessorRace(t *testing.T) {
	cfg := publishedHot(t, &Hot{SpamScore: 5, Accounts: []AccountConfig{{Name: "a"}}})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			next := cfg.Hot().Clone()
			next.SpamScore = float64(i)
			next.Accounts[0].Name = "account"
			cfg.Publish(next)
		}
		close(stop)
	}()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				h := cfg.Hot()
				_ = h.SpamScore
				for range h.Accounts {
				}
				_ = cfg.Generation()
			}
		}()
	}
	wg.Wait()
	if cfg.Generation() < 500 {
		t.Errorf("generation = %d, want at least 500", cfg.Generation())
	}
}

// TestReloaderAppliesAndRollsBack verifies appliers run in order and a failure
// rolls the successful ones back with the previous snapshot.
func TestReloaderAppliesAndRollsBack(t *testing.T) {
	old := &Hot{SpamScore: 5}
	cfg := publishedHot(t, old)
	next := &Hot{SpamScore: 9}
	var order []string
	var rolledBack []float64
	failing := errors.New("boom")
	reloader := NewReloader(cfg, ReloaderOptions{
		Load: staticLoad(t, next),
		Appliers: []Applier{
			{Name: "first", Apply: func(h *Hot) error {
				order = append(order, "first")
				return nil
			}, Rollback: func(h *Hot) error {
				rolledBack = append(rolledBack, h.SpamScore)
				return nil
			}},
			{Name: "second", Apply: func(h *Hot) error {
				order = append(order, "second")
				return failing
			}},
		},
	})
	_, err := reloader.Reload("test")
	if !errors.Is(err, failing) {
		t.Fatalf("Reload error = %v, want %v", err, failing)
	}
	if !reflect.DeepEqual(order, []string{"first", "second"}) {
		t.Errorf("apply order = %v", order)
	}
	if len(rolledBack) != 1 || rolledBack[0] != 5 {
		t.Errorf("rollback = %v, want the previous snapshot", rolledBack)
	}
	if got := cfg.Hot().SpamScore; got != 5 {
		t.Errorf("published SpamScore = %v, want the old 5", got)
	}
	if got := cfg.Generation(); got != 1 {
		t.Errorf("generation = %d, want unchanged 1", got)
	}
}

// TestReloaderSkipsUnchangedAppliers verifies an applier with keys runs only
// when one of its keys changed, while an unkeyed applier always runs.
func TestReloaderSkipsUnchangedAppliers(t *testing.T) {
	cfg := publishedHot(t, &Hot{SpamScore: 5, NtfyToken: "t"})
	var keyed, unkeyed int
	reloader := NewReloader(cfg, ReloaderOptions{
		Load: staticLoad(t, &Hot{SpamScore: 6, NtfyToken: "t"}),
		Appliers: []Applier{
			{Name: "keyed", Keys: []string{"ntfy_url"}, Apply: func(*Hot) error { keyed++; return nil }},
			{Name: "unkeyed", Apply: func(*Hot) error { unkeyed++; return nil }},
		},
	})
	if _, err := reloader.Reload("test"); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if keyed != 0 {
		t.Errorf("keyed applier ran %d times for an unchanged key", keyed)
	}
	if unkeyed != 1 {
		t.Errorf("unkeyed applier ran %d times, want 1", unkeyed)
	}
}

// TestReloaderValidationFailureKeepsGeneration verifies a load error leaves
// the live snapshot and generation untouched.
func TestReloaderValidationFailureKeepsGeneration(t *testing.T) {
	cfg := publishedHot(t, &Hot{SpamScore: 5})
	var audited error
	reloader := NewReloader(cfg, ReloaderOptions{
		Load: func() (*Config, error) { return nil, errors.New("invalid") },
		Audit: func(action string, keys []string, err error) {
			if action != ActionConfigReloadFailed {
				t.Errorf("audit action = %q, want %q", action, ActionConfigReloadFailed)
			}
			audited = err
		},
	})
	if _, err := reloader.Reload("test"); err == nil {
		t.Fatal("expected the load error")
	}
	if cfg.Generation() != 1 || audited == nil {
		t.Errorf("generation = %d, audited = %v", cfg.Generation(), audited)
	}
	if cfg.Hot().SpamScore != 5 {
		t.Errorf("snapshot changed after a failed reload: %v", cfg.Hot().SpamScore)
	}
}

// TestReloaderDBPrecedence verifies persisted database values are re-applied
// on top of the freshly loaded configuration.
func TestReloaderDBPrecedence(t *testing.T) {
	cfg := publishedHot(t, &Hot{SpamScore: 5})
	reloader := NewReloader(cfg, ReloaderOptions{
		Load: staticLoad(t, &Hot{SpamScore: 5, NtfyTopic: "from-env"}),
		ApplyPersisted: func(h *Hot) error {
			h.SpamScore = 8
			h.NtfyTopic = "from-db"
			return nil
		},
	})
	result, err := reloader.Reload("test")
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !reflect.DeepEqual(result.Applied, []string{"spam_score", "ntfy_topic"}) {
		t.Errorf("applied = %v", result.Applied)
	}
	if h := cfg.Hot(); h.SpamScore != 8 || h.NtfyTopic != "from-db" {
		t.Errorf("published hot = %+v", h)
	}
}

// TestReloaderRestartOnlyReportedNotApplied verifies restart-only changes are
// reported but never published.
func TestReloaderRestartOnlyReportedNotApplied(t *testing.T) {
	cfg := publishedHot(t, &Hot{SpamScore: 5})
	applied := 0
	reloader := NewReloader(cfg, ReloaderOptions{
		Load: func() (*Config, error) {
			c := publishedHot(t, &Hot{SpamScore: 5})
			c.ListenAddr = "127.0.0.1:9999"
			return c, nil
		},
		Appliers: []Applier{{Name: "always", Apply: func(*Hot) error { applied++; return nil }}},
	})
	result, err := reloader.Reload("test")
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !reflect.DeepEqual(result.RestartRequired, []string{"listen_addr"}) {
		t.Errorf("restart_required = %v", result.RestartRequired)
	}
	if len(result.Applied) != 0 {
		t.Errorf("applied = %v, want none", result.Applied)
	}
	if cfg.Generation() != 1 {
		t.Errorf("generation = %d, want unchanged 1", cfg.Generation())
	}
	if cfg.ListenAddr == "127.0.0.1:9999" {
		t.Error("restart-only field was applied in place")
	}
}

// TestReloaderAuditRedaction verifies the audit trail records key names only,
// never a secret value.
func TestReloaderAuditRedaction(t *testing.T) {
	const secret = "super-secret-ntfy-token"
	cfg := publishedHot(t, &Hot{})
	var audited []string
	reloader := NewReloader(cfg, ReloaderOptions{
		Load: staticLoad(t, &Hot{NtfyToken: secret, SpamScore: 7}),
		Audit: func(action string, keys []string, err error) {
			audited = append(audited, action)
			audited = append(audited, keys...)
		},
	})
	if _, err := reloader.Reload("test"); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	joined := ""
	for _, value := range audited {
		joined += value + "\n"
	}
	if !reflect.DeepEqual(audited, []string{ActionConfigReloaded, "spam_score", "ntfy_token"}) {
		t.Errorf("audit = %v", audited)
	}
	if strings.Contains(joined, secret) {
		t.Errorf("audit leaked a secret value: %q", joined)
	}
}

// TestWatcherFileEvents drives the fsnotify watcher through a write, an
// identical rewrite (hash dedupe), a burst (debounce) and a rename swap.
func TestWatcherFileEvents(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte("accounts: []\n"), 0o600); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	reloads := make(chan struct{}, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watcher := NewWatcher(dir, file, 100*time.Millisecond, func() { reloads <- struct{}{} }, nil)
	done := make(chan error, 1)
	go func() { done <- watcher.Run(ctx) }()
	time.Sleep(100 * time.Millisecond) // let fsnotify register the watch

	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	waitReload := func(label string) {
		t.Helper()
		select {
		case <-reloads:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no reload", label)
		}
	}
	expectNoReload := func(label string, wait time.Duration) {
		t.Helper()
		select {
		case <-reloads:
			t.Fatalf("%s: unexpected reload", label)
		case <-time.After(wait):
		}
	}

	write("accounts:\n  - name: one\n")
	waitReload("write")

	// Same content: content-hash dedupe must swallow the event.
	write("accounts:\n  - name: one\n")
	expectNoReload("no-op rewrite", 400*time.Millisecond)

	// A burst of writes debounces into one reload.
	write("accounts:\n  - name: two\n")
	time.Sleep(20 * time.Millisecond)
	write("accounts:\n  - name: three\n")
	waitReload("debounced burst")
	expectNoReload("debounced burst trailing event", 400*time.Millisecond)

	// Atomic replace through rename, like editors and ConfigMap updates.
	tmp := filepath.Join(dir, ".config.yaml.tmp")
	if err := os.WriteFile(tmp, []byte("accounts:\n  - name: four\n"), 0o600); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	if err := os.Rename(tmp, file); err != nil {
		t.Fatalf("rename: %v", err)
	}
	waitReload("rename")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("watcher Run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not stop")
	}
}

// TestRunSignalLoop verifies an injected signal channel triggers reload until
// the context ends.
func TestRunSignalLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	var reloads atomic.Int32
	done := make(chan struct{})
	go func() {
		RunSignalLoop(ctx, ch, func() { reloads.Add(1) })
		close(done)
	}()
	ch <- syscall.SIGHUP
	ch <- syscall.SIGHUP
	deadline := time.Now().Add(2 * time.Second)
	for reloads.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := reloads.Load(); got != 2 {
		t.Errorf("reloads = %d, want 2", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("signal loop did not stop on context cancellation")
	}
}

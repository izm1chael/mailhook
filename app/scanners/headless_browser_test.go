package scanners

// Browser integration tests for the headless scanner. They need a Chromium
// executable and are skipped otherwise:
//
//	MAILHOOK_TEST_CHROMIUM=/usr/bin/chromium-browser \
//	MAILHOOK_HEADLESS_NO_SANDBOX=true go test ./scanners/ -run Headless -race
//
// The profile root deliberately lives under the real user cache directory
// ($HOME/.cache), never t.TempDir(): the Chromium snap has a private /tmp it
// cannot read our profile from.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

func chromiumForTest(t *testing.T) string {
	t.Helper()
	path := os.Getenv("MAILHOOK_TEST_CHROMIUM")
	if path == "" {
		t.Skip("MAILHOOK_TEST_CHROMIUM is not set; skipping browser integration test")
	}
	if _, err := os.Stat(path); err != nil {
		t.Skipf("chromium %q is not available: %v", path, err)
	}
	return path
}

func headlessTestProfileRoot(t *testing.T) string {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatalf("user cache dir: %v", err)
	}
	root := filepath.Join(cache, "mailhook-headless-tests")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatalf("profile root: %v", err)
	}
	dir, err := os.MkdirTemp(root, "root-")
	if err != nil {
		t.Fatalf("profile root temp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newHeadlessTestScanner(t *testing.T, mutate func(*config.Config)) *Headless {
	t.Helper()
	cfg := &config.Config{
		DataDir:                    t.TempDir(),
		HeadlessEnabled:            true,
		HeadlessTimeout:            10 * time.Second,
		HeadlessMaxURLs:            3,
		HeadlessBrowserPath:        chromiumForTest(t),
		HeadlessAllowPrivateHosts:  []string{"127.0.0.1"},
		HeadlessMaxTabs:            2,
		HeadlessMemoryMB:           256,
		HeadlessNoSandbox:          os.Getenv("MAILHOOK_HEADLESS_NO_SANDBOX") == "true",
		HeadlessProfileRoot:        headlessTestProfileRoot(t),
		HeadlessMaxScreenshotBytes: 2 << 20,
		ProtectedDomains:           []string{"example.com"},
	}
	if mutate != nil {
		mutate(cfg)
	}
	scanner := NewHeadless(cfg, newTestLogger())
	t.Cleanup(func() { _ = scanner.Close() })
	return scanner
}

func headlessTestServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func headlessMatches(t *testing.T, result pipeline.ScanResult) (map[string]string, []HeadlessPageResult) {
	t.Helper()
	signals := map[string]string{}
	var pages []HeadlessPageResult
	if len(result.Matches) == 0 {
		return signals, pages
	}
	var entries []headlessMatch
	if err := json.Unmarshal(result.Matches, &entries); err != nil {
		t.Fatalf("matches are not []headlessMatch: %v (%s)", err, result.Matches)
	}
	for _, entry := range entries {
		if entry.Token != "" {
			signals[entry.Token] = entry.Detail
		}
		if entry.Page != nil {
			pages = append(pages, *entry.Page)
		}
	}
	return signals, pages
}

func scanOneURL(t *testing.T, scanner *Headless, rawURL string) pipeline.ScanResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return scanner.Scan(ctx, &pipeline.Email{URLs: []string{rawURL}})
}

func TestHeadlessBrowser_JSRedirectAndMutation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><head><title>Loading</title></head><body>
<div id="x">before</div>
<script>
setTimeout(function () {
  document.getElementById('x').textContent = 'after';
  document.body.setAttribute('data-mutated', '1');
  location.href = '/next';
}, 100);
</script></body></html>`)
	})
	mux.HandleFunc("/next", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><head><title>Next</title></head><body>next page</body></html>`)
	})
	srv := headlessTestServer(t, mux)

	scanner := newHeadlessTestScanner(t, nil)
	result := scanOneURL(t, scanner, srv.URL+"/")
	if result.Verdict == "error" {
		t.Fatalf("headless scan returned error: %s", result.Detail)
	}
	signals, pages := headlessMatches(t, result)
	if _, ok := signals["headless_js_redirect"]; !ok {
		t.Fatalf("missing headless_js_redirect: %v (verdict %s: %s)", signals, result.Verdict, result.Detail)
	}
	if _, ok := signals["headless_dom_mutated"]; !ok {
		t.Fatalf("missing headless_dom_mutated: %v", signals)
	}
	if len(pages) != 1 {
		t.Fatalf("pages = %d, want 1", len(pages))
	}
	if !strings.HasSuffix(pages[0].FinalURL, "/next") {
		t.Fatalf("final URL = %q, want /next", pages[0].FinalURL)
	}
	if pages[0].Mutations == 0 {
		t.Fatalf("mutations = 0, want the JS mutation to be counted")
	}
}

func TestHeadlessBrowser_FaviconBrandMatch(t *testing.T) {
	srv := headlessTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><head><title>Sign in</title>
<link rel="icon" href="/icons/example-badge.png"></head><body>hello</body></html>`)
	}))

	scanner := newHeadlessTestScanner(t, nil)
	result := scanOneURL(t, scanner, srv.URL+"/")
	signals, _ := headlessMatches(t, result)
	if _, ok := signals["headless_favicon_brand_match"]; !ok {
		t.Fatalf("missing headless_favicon_brand_match: %v (verdict %s: %s)", signals, result.Verdict, result.Detail)
	}
}

func TestHeadlessBrowser_BlockedPrivateSubresource(t *testing.T) {
	// The second server binds to another loopback address that is NOT in the
	// allowlist. It must see zero requests.
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.2: %v", err)
	}
	var hits atomic.Int32
	private := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("should never be fetched"))
	})}
	go func() { _ = private.Serve(ln) }()
	t.Cleanup(func() { _ = private.Close() })

	srv := headlessTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><html><body><img src="http://%s/secret.png"><iframe src="http://%s/frame"></iframe></body></html>`, ln.Addr(), ln.Addr())
	}))

	scanner := newHeadlessTestScanner(t, nil)
	result := scanOneURL(t, scanner, srv.URL+"/")
	if result.Verdict == "error" {
		t.Fatalf("headless scan returned error: %s", result.Detail)
	}
	_, pages := headlessMatches(t, result)
	if len(pages) != 1 {
		t.Fatalf("pages = %d, want 1 (verdict %s: %s)", len(pages), result.Verdict, result.Detail)
	}
	if len(pages[0].BlockedHosts) == 0 {
		t.Fatalf("no blocked hosts recorded: %+v", pages[0])
	}
	found := false
	for _, host := range pages[0].BlockedHosts {
		if host == "127.0.0.2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("127.0.0.2 not in blocked hosts %v", pages[0].BlockedHosts)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("private server got %d request(s), want 0", got)
	}
}

func TestHeadlessBrowser_TimeoutIsSkipNotError(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv := headlessTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))

	scanner := newHeadlessTestScanner(t, func(cfg *config.Config) {
		cfg.HeadlessTimeout = time.Second
	})
	start := time.Now()
	result := scanOneURL(t, scanner, srv.URL+"/slow")
	elapsed := time.Since(start)
	if result.Verdict != "skip" {
		t.Fatalf("verdict = %q, want skip on timeout (%s)", result.Verdict, result.Detail)
	}
	if !strings.Contains(result.Detail, "timeout") {
		t.Fatalf("detail = %q, want a timeout explanation", result.Detail)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("scan took %v, want the 1s page timeout to bound it", elapsed)
	}
}

func TestHeadlessBrowser_DialogFlood(t *testing.T) {
	srv := headlessTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><body><script>
let i = 0;
function spam() { alert('dialog ' + i++); if (i < 10) spam(); }
spam();
</script></body></html>`)
	}))

	scanner := newHeadlessTestScanner(t, nil)
	start := time.Now()
	result := scanOneURL(t, scanner, srv.URL+"/")
	elapsed := time.Since(start)
	if result.Verdict == "error" {
		t.Fatalf("headless scan returned error: %s", result.Detail)
	}
	signals, _ := headlessMatches(t, result)
	if _, ok := signals["headless_dialog_flood"]; !ok {
		t.Fatalf("missing headless_dialog_flood: %v (verdict %s: %s)", signals, result.Verdict, result.Detail)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("scan took %v, want the dialog flood to stop the page early", elapsed)
	}
}

func TestHeadlessBrowser_MissingBrowserIsSkip(t *testing.T) {
	scanner := newHeadlessTestScanner(t, func(cfg *config.Config) {
		cfg.HeadlessBrowserPath = "/nonexistent/chromium-for-mailhook-test"
	})
	result := scanOneURL(t, scanner, "http://127.0.0.1:1/")
	if result.Verdict != "skip" {
		t.Fatalf("verdict = %q, want skip when the browser is missing (%s)", result.Verdict, result.Detail)
	}
	if !strings.Contains(result.Detail, "headless unavailable") || !strings.Contains(result.Detail, "not found") {
		t.Fatalf("detail = %q, want a clear browser-missing explanation", result.Detail)
	}
}

func TestHeadlessBrowser_ConcurrentTabs(t *testing.T) {
	srv := headlessTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><html><body><h1>%s</h1></body></html>`, r.URL.Path)
	}))
	scanner := newHeadlessTestScanner(t, func(cfg *config.Config) {
		cfg.HeadlessMaxTabs = 2
	})

	const workers = 4
	var wg sync.WaitGroup
	results := make([]pipeline.ScanResult, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			results[index] = scanner.Scan(ctx, &pipeline.Email{URLs: []string{fmt.Sprintf("%s/page%d", srv.URL, index)}})
		}(i)
	}
	wg.Wait()
	for i, result := range results {
		if result.Verdict == "error" {
			t.Fatalf("worker %d returned error: %s", i, result.Detail)
		}
		if result.Verdict == "skip" {
			t.Fatalf("worker %d skipped: %s", i, result.Detail)
		}
	}
}

func TestHeadlessBrowser_CleanupOnClose(t *testing.T) {
	scanner := newHeadlessTestScanner(t, nil)
	srv := headlessTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><body>cleanup</body></html>`)
	}))
	if result := scanOneURL(t, scanner, srv.URL+"/"); result.Verdict == "error" {
		t.Fatalf("scan failed: %s", result.Detail)
	}

	root := scanner.opts.profileRoot
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read profile root: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("no profile directory created under the profile root")
	}
	profileDir := filepath.Join(root, entries[0].Name())

	if err := scanner.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(profileDir); !os.IsNotExist(err) {
		t.Fatalf("profile dir %q still exists after Close (err=%v)", profileDir, err)
	}
	// No Chromium process may still reference the profile path.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if !processReferencesPath(profileDir) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a child process still references %q after Close", profileDir)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// processReferencesPath scans /proc for the profile path (Linux only).
func processReferencesPath(path string) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		if strings.Contains(strings.ReplaceAll(string(cmdline), "\x00", " "), path) {
			return true
		}
	}
	return false
}

func TestHeadlessBrowser_RestartBudgetExhausted(t *testing.T) {
	browser := newHeadlessBrowser(headlessOptions{log: newTestLogger(), maxTabs: 1})
	defer browser.Close()

	deadCtx, cancel := context.WithCancel(context.Background())
	cancel()
	now := time.Now()
	browser.mu.Lock()
	browser.started = true
	browser.browserCtx = deadCtx
	browser.restarts = []time.Time{now, now, now}
	browser.mu.Unlock()

	err := browser.ensureBrowser(context.Background())
	if !errors.Is(err, errHeadlessUnhealthy) {
		t.Fatalf("ensureBrowser err = %v, want errHeadlessUnhealthy after 3 restarts", err)
	}
	if status, _ := browser.Health(); status != "unhealthy" {
		t.Fatalf("health = %q, want unhealthy", status)
	}
}

func TestHeadlessBrowser_NoTabDegrades(t *testing.T) {
	browser := newHeadlessBrowser(headlessOptions{log: newTestLogger(), maxTabs: 1})
	defer browser.Close()
	browser.tabs <- struct{}{} // occupy the only slot

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := browser.newTab(ctx); err == nil || !strings.Contains(err.Error(), "no tab available") {
		t.Fatalf("newTab err = %v, want a no-tab degradation", err)
	}
}

func TestDefaultHeadlessProfileRootUsesCacheDir(t *testing.T) {
	// The Chromium snap has a private /tmp: the default profile root must be
	// the user cache directory, never a temp directory.
	t.Setenv("XDG_CACHE_HOME", "/home/tester/.cache")
	if got, want := defaultHeadlessProfileRoot(), "/home/tester/.cache/mailhook/headless"; got != want {
		t.Fatalf("defaultHeadlessProfileRoot() = %q, want %q", got, want)
	}
}

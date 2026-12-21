package scanners

// Chromium supervisor for the headless page-analysis scanner.
//
// Exactly one Chromium runs per MailHook process. The supervisor owns its
// lifecycle: it launches the browser with an ephemeral profile, hands out
// bounded tab slots, restarts a crashed browser with exponential backoff
// (at most 3 restarts per 10 minutes, after which it reports unhealthy),
// closes an idle browser after 5 minutes and kills everything when its
// context is cancelled.
//
// The profile must live under MAILHOOK_HEADLESS_PROFILE_ROOT (default
// $HOME/.cache/mailhook/headless) and not in /tmp: the Chromium snap has a
// private /tmp it cannot read our files from, while it can use the real home
// directory. Every Chromium process is confined to a loopback SSRF proxy, so
// even a compromised renderer cannot reach the network directly.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

const (
	headlessViewportWidth  = 1280
	headlessViewportHeight = 720

	headlessIdleClose      = 5 * time.Minute
	headlessIdleTick       = 15 * time.Second
	headlessMaxRestarts    = 3
	headlessRestartWindow  = 10 * time.Minute
	headlessRestartBackoff = time.Second
	headlessShutdownWait   = 10 * time.Second
)

var (
	errHeadlessBrowserMissing = errors.New("headless browser not found")
	errHeadlessClosed         = errors.New("headless browser supervisor closed")
	errHeadlessUnhealthy      = errors.New("headless browser unhealthy")
)

// headlessOptions is the immutable setting snapshot the supervisor and the
// scanner share.
type headlessOptions struct {
	browserPath        string
	noSandbox          bool
	maxTabs            int
	memoryMB           int
	profileRoot        string
	allowPrivateHosts  map[string]struct{}
	screenshotDir      string
	maxScreenshotBytes int64
	timeout            time.Duration
	maxURLs            int
	brandIcons         []string
	ocr                OCRClient // nil disables OCR of captured screenshots
	log                *slog.Logger
}

// headlessBrowser is the per-process Chromium supervisor.
type headlessBrowser struct {
	opts headlessOptions

	lifeCtx    context.Context
	lifeCancel context.CancelFunc

	// startMu serialises start/restart so two scans cannot launch two
	// browsers. mu only guards the state fields.
	startMu sync.Mutex

	mu            sync.Mutex
	allocCtx      context.Context
	allocCancel   context.CancelFunc
	browserCtx    context.Context
	browserCancel context.CancelFunc
	baseProxy     *headlessProxy
	profileDir    string
	started       bool
	restarts      []time.Time
	unhealthy     bool
	lastUsed      time.Time
	closed        bool
	healthErr     error

	tabs chan struct{}
	wg   sync.WaitGroup
}

// newHeadlessBrowser creates the supervisor. The browser itself starts on
// first use.
func newHeadlessBrowser(opts headlessOptions) *headlessBrowser {
	if opts.maxTabs < 1 {
		opts.maxTabs = 1
	}
	if opts.memoryMB < 64 {
		opts.memoryMB = 512
	}
	b := &headlessBrowser{
		opts: opts,
		tabs: make(chan struct{}, opts.maxTabs),
	}
	b.lifeCtx, b.lifeCancel = context.WithCancel(context.Background())
	b.wg.Add(1)
	go b.idleWatcher()
	return b
}

// defaultHeadlessProfileRoot is $HOME/.cache/mailhook/headless unless the
// operator configured another root.
func defaultHeadlessProfileRoot() string {
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "mailhook", "headless")
	}
	return filepath.Join(os.TempDir(), "mailhook-headless")
}

// headlessBrowserCandidates are the executables probed when
// MAILHOOK_HEADLESS_BROWSER_PATH is empty. The snap wrapper comes first: it is
// the packaged Chromium on Ubuntu.
var headlessBrowserCandidates = []string{
	"/usr/bin/chromium-browser",
	"/usr/bin/chromium",
	"/usr/bin/google-chrome",
	"/usr/bin/google-chrome-stable",
	"/snap/bin/chromium",
	"chromium-browser",
	"chromium",
	"google-chrome",
}

// detectHeadlessBrowser returns the first usable Chromium executable.
func detectHeadlessBrowser() string {
	for _, candidate := range headlessBrowserCandidates {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	return ""
}

func (b *headlessBrowser) browserExecutable() string {
	if b.opts.browserPath != "" {
		return b.opts.browserPath
	}
	return detectHeadlessBrowser()
}

// ensureBrowser starts or restarts Chromium under the restart budget.
func (b *headlessBrowser) ensureBrowser(ctx context.Context) error {
	b.startMu.Lock()
	defer b.startMu.Unlock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errHeadlessClosed
	}
	if b.browserCtx != nil && b.browserCtx.Err() == nil {
		b.lastUsed = time.Now()
		b.mu.Unlock()
		return nil
	}
	if !b.started {
		err := b.startLocked()
		b.mu.Unlock()
		return err
	}

	// The browser died (crash, OOM kill). Enforce the restart budget.
	now := time.Now()
	kept := b.restarts[:0]
	for _, at := range b.restarts {
		if now.Sub(at) < headlessRestartWindow {
			kept = append(kept, at)
		}
	}
	b.restarts = kept
	if len(b.restarts) >= headlessMaxRestarts {
		b.unhealthy = true
		b.healthErr = fmt.Errorf("%w: %d restarts in %s", errHeadlessUnhealthy, len(b.restarts), headlessRestartWindow)
		err := b.healthErr
		b.mu.Unlock()
		return err
	}
	backoff := headlessRestartBackoff << len(b.restarts)
	b.restarts = append(b.restarts, now)
	b.unhealthy = false
	dir := b.stopBrowserLocked()
	b.mu.Unlock()

	removeHeadlessProfile(dir, b.opts.log)
	select {
	case <-time.After(backoff):
	case <-ctx.Done():
		return ctx.Err()
	case <-b.lifeCtx.Done():
		return errHeadlessClosed
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errHeadlessClosed
	}
	return b.startLocked()
}

// startLocked launches Chromium. b.mu must be held.
func (b *headlessBrowser) startLocked() error {
	executable := b.browserExecutable()
	if executable == "" {
		b.healthErr = errHeadlessBrowserMissing
		return fmt.Errorf("%w: install Chromium or set MAILHOOK_HEADLESS_BROWSER_PATH", errHeadlessBrowserMissing)
	}
	if info, err := os.Stat(executable); err != nil || info.IsDir() {
		b.healthErr = fmt.Errorf("%w: %s", errHeadlessBrowserMissing, executable)
		return b.healthErr
	}

	profileRoot := b.opts.profileRoot
	if profileRoot == "" {
		profileRoot = defaultHeadlessProfileRoot()
	}
	if err := os.MkdirAll(profileRoot, 0o700); err != nil {
		b.healthErr = fmt.Errorf("headless profile root: %w", err)
		return b.healthErr
	}
	profileDir, err := os.MkdirTemp(profileRoot, "profile-")
	if err != nil {
		b.healthErr = fmt.Errorf("headless profile: %w", err)
		return b.healthErr
	}
	_ = os.Chmod(profileDir, 0o700) // #nosec G302 -- profileDir is a directory; 0700 is owner-only and needs the execute bit for traversal

	if b.baseProxy == nil {
		b.baseProxy, err = newHeadlessProxy(headlessProxySettings{
			AllowedHosts: b.opts.allowPrivateHosts,
			Log:          b.opts.log,
		})
		if err != nil {
			removeHeadlessProfile(profileDir, b.opts.log)
			b.healthErr = err
			return err
		}
	}
	b.baseProxy.refillPageBudget(headlessProxyPageBudget)

	opts := b.allocatorOptions(executable, profileDir)
	b.allocCtx, b.allocCancel = chromedp.NewExecAllocator(b.lifeCtx, opts...)
	b.browserCtx, b.browserCancel = chromedp.NewContext(b.allocCtx, chromedp.WithErrorf(func(format string, args ...any) {
		if b.opts.log != nil {
			b.opts.log.Debug("headless browser: "+format, args...)
		}
	}))
	if err := chromedp.Do(b.browserCtx); err != nil {
		cancel, allocCancel := b.browserCancel, b.allocCancel
		b.browserCtx, b.browserCancel, b.allocCtx, b.allocCancel = nil, nil, nil, nil
		if cancel != nil {
			cancel()
		}
		if allocCancel != nil {
			allocCancel()
		}
		removeHeadlessProfile(profileDir, b.opts.log)
		b.healthErr = fmt.Errorf("start headless browser: %w", err)
		return b.healthErr
	}
	b.profileDir = profileDir
	b.started = true
	b.lastUsed = time.Now()
	b.healthErr = nil
	return nil
}

// allocatorOptions builds the Chromium command line. Every network path is
// forced through the loopback proxy; nothing is left for Chrome's own resolver.
func (b *headlessBrowser) allocatorOptions(executable, profileDir string) []chromedp.ExecAllocatorOption {
	proxyAddr := "http://" + b.baseProxy.Addr()
	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	opts = append(opts,
		chromedp.ExecPath(executable),
		chromedp.UserDataDir(profileDir),
		chromedp.Flag("headless", "new"),
		// Always set the flag explicitly: with the key absent chromedp adds
		// --no-sandbox automatically when running as root.
		chromedp.Flag("no-sandbox", b.opts.noSandbox),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-quic", true),
		chromedp.Flag("dns-prefetch-disable", true),
		chromedp.Flag("proxy-server", proxyAddr),
		// <-loopback> subtracts Chrome's implicit localhost bypass, so even
		// loopback requests go through our SSRF proxy.
		chromedp.Flag("proxy-bypass-list", "<-loopback>"),
		// EXCLUDE the proxy itself: resolver rules also apply to the
		// proxy host, so a bare MAP * ~NOTFOUND would make Chrome unable to
		// connect to our own loopback proxy.
		chromedp.Flag("host-resolver-rules", "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"),
		chromedp.Flag("force-webrtc-ip-handling-policy", "disable_non_proxied_udp"),
		chromedp.Flag("deny-permission-prompts", true),
		chromedp.Flag("password-store", "basic"),
		chromedp.Flag("block-new-web-contents", true),
		chromedp.Flag("js-flags", fmt.Sprintf("--max-old-space-size=%d", b.opts.memoryMB)),
		chromedp.Flag("renderer-process-limit", "2"),
		chromedp.Flag("window-size", fmt.Sprintf("%d,%d", headlessViewportWidth, headlessViewportHeight)),

		// Defence in depth: no updater, crash reporter, sync, translation,
		// extension or background networking beyond the proxied page load.
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("disable-component-update", true),
		chromedp.Flag("disable-domain-reliability", true),
		chromedp.Flag("disable-crash-reporter", true),
		chromedp.Flag("disable-breakpad", true),
		chromedp.Flag("disable-client-side-phishing-detection", true),
		chromedp.Flag("disable-default-apps", true),
		chromedp.Flag("disable-extensions", true),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("disable-translate", true),
		chromedp.Flag("disable-features", "Translate,BackForwardCache,AcceptCHFrame,MediaRouter,OptimizationHints,AutofillServerCommunication,NetworkTimeServiceQuerying,InterestFeedContentSuggestions"),
		chromedp.Flag("metrics-recording-only", true),
		chromedp.Flag("mute-audio", true),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("no-default-browser-check", true),
		chromedp.Flag("safebrowsing-disable-auto-update", true),
		chromedp.Flag("disable-hang-monitor", true),
		chromedp.Flag("disable-ipc-flooding-protection", true),
		chromedp.Flag("disable-popup-blocking", true),
		chromedp.Flag("disable-prompt-on-repost", true),
		chromedp.Flag("disable-renderer-backgrounding", true),
		chromedp.Flag("disable-background-timer-throttling", true),
		chromedp.Flag("disable-backgrounding-occluded-windows", true),
		chromedp.Flag("hide-scrollbars", true),
		chromedp.Flag("use-mock-keychain", true),
	)
	return opts
}

// headlessTab is one incognito browser context with its own SSRF proxy. Close
// it when the page is done.
type headlessTab struct {
	ctx     context.Context
	cancel  context.CancelFunc
	proxy   *headlessProxy
	release func()
	once    sync.Once
}

func (t *headlessTab) Close() {
	if t == nil {
		return
	}
	t.once.Do(func() {
		if t.cancel != nil {
			t.cancel()
		}
		if t.proxy != nil {
			_ = t.proxy.Close()
		}
		if t.release != nil {
			t.release()
		}
	})
}

// newTab acquires a tab slot and creates an incognito browser context whose
// proxy is private to this page (exact per-page budgets and blocked-host log).
func (b *headlessBrowser) newTab(ctx context.Context) (*headlessTab, error) {
	// Take the slot before starting the browser: a held slot keeps the idle
	// watcher from closing a browser that is about to be used.
	select {
	case b.tabs <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("no tab available: %w", ctx.Err())
	case <-b.lifeCtx.Done():
		return nil, errHeadlessClosed
	}
	if err := b.ensureBrowser(ctx); err != nil {
		<-b.tabs
		return nil, err
	}

	proxy, err := newHeadlessProxy(headlessProxySettings{
		AllowedHosts: b.opts.allowPrivateHosts,
		Log:          b.opts.log,
	})
	if err != nil {
		<-b.tabs
		return nil, err
	}

	b.mu.Lock()
	browserCtx := b.browserCtx
	b.lastUsed = time.Now()
	b.mu.Unlock()
	if browserCtx == nil || browserCtx.Err() != nil {
		_ = proxy.Close()
		<-b.tabs
		return nil, errHeadlessUnhealthy
	}

	tabCtx, tabCancel := chromedp.NewContext(browserCtx, chromedp.WithNewBrowserContext(func(params *target.CreateBrowserContextParams) {
		params.ProxyServer = "http://" + proxy.Addr()
		params.ProxyBypassList = "<-loopback>"
	}))
	return &headlessTab{
		ctx:    tabCtx,
		cancel: tabCancel,
		proxy:  proxy,
		release: func() {
			<-b.tabs
		},
	}, nil
}

// idleWatcher closes the browser after five minutes without work.
func (b *headlessBrowser) idleWatcher() {
	defer b.wg.Done()
	ticker := time.NewTicker(headlessIdleTick)
	defer ticker.Stop()
	for {
		select {
		case <-b.lifeCtx.Done():
			return
		case <-ticker.C:
			b.mu.Lock()
			idle := b.browserCtx != nil && b.browserCtx.Err() == nil &&
				time.Since(b.lastUsed) > headlessIdleClose && len(b.tabs) == 0
			var dir string
			if idle {
				dir = b.stopBrowserLocked()
				b.started = false
			}
			b.mu.Unlock()
			if idle {
				removeHeadlessProfile(dir, b.opts.log)
			}
		}
	}
}

// stopBrowserLocked cancels the current browser and returns its profile dir.
// b.mu must be held; cleanup of the returned dir happens outside the lock.
func (b *headlessBrowser) stopBrowserLocked() string {
	cancel, allocCancel, dir := b.browserCancel, b.allocCancel, b.profileDir
	b.browserCtx, b.browserCancel, b.allocCtx, b.allocCancel, b.profileDir = nil, nil, nil, nil, ""
	if cancel != nil {
		cancel()
	}
	if allocCancel != nil {
		allocCancel()
	}
	return dir
}

// Health is advisory: it never fails mail processing. It reports the browser
// state for the /health component and is never wired into the 503 decision.
func (b *headlessBrowser) Health() (status string, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.closed:
		return "unavailable", nil
	case b.unhealthy:
		if b.healthErr != nil {
			return "unhealthy", b.healthErr
		}
		return "unhealthy", errHeadlessUnhealthy
	case b.browserExecutable() == "":
		return "unavailable", errHeadlessBrowserMissing
	case b.browserCtx != nil && b.browserCtx.Err() != nil:
		return "degraded", errors.New("browser process exited; will restart on next scan")
	default:
		return "healthy", nil
	}
}

// Close shuts everything down and removes the profile directory.
func (b *headlessBrowser) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	dir := b.stopBrowserLocked()
	proxy := b.baseProxy
	b.baseProxy = nil
	b.mu.Unlock()

	b.lifeCancel()
	b.wg.Wait()
	if proxy != nil {
		_ = proxy.Close()
	}
	removeHeadlessProfile(dir, b.opts.log)
	return nil
}

// removeHeadlessProfile deletes an ephemeral profile directory. Failure is
// logged at debug: a locked file must never fail a scan or shutdown.
func removeHeadlessProfile(dir string, log *slog.Logger) {
	if dir == "" {
		return
	}
	deadline := time.Now().Add(headlessShutdownWait)
	for {
		err := os.RemoveAll(dir)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			if log != nil {
				log.Debug("headless profile cleanup failed", "dir", dir, "err", err)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

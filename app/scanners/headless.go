package scanners

// Headless page analysis: render a bounded subset of a message's URLs in a
// confined Chromium, then inspect the post-JavaScript DOM, the final URL, the
// redirect chain and the resources the page tried to load.
//
// Every byte the browser fetches goes through a per-page SSRF proxy
// (headless_proxy.go) and the browser is supervised with restart, tab and
// idle limits (headless_browser.go). The static analyser shared with the
// HTTP page-analysis scanner (analyzePageDOM) runs on the rendered DOM; a
// second pass adds headless-only signals such as JS redirects, visible
// password fields and blocked private subresources.
//
// Degradation is deliberate: a missing browser, a failed start, a timeout or
// a dead tab yields a "skip" result with a clear detail, never an "error".
// The pipeline treats scanner errors as engine failures, and a browser is
// optional enrichment, not a reason to quarantine.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

const (
	headlessMaxRenderedDOM         = 2 << 20
	headlessMaxRedirects           = 10
	headlessMaxResourceDomains     = 32
	headlessManyDomains            = 12
	headlessMaxDialogs             = 5
	headlessSettleDelay            = 500 * time.Millisecond
	headlessSettleMax              = time.Second
	headlessURLStability           = 300 * time.Millisecond
	headlessMaxDetailRunes         = 200
	headlessDefaultTimeout         = 10 * time.Second
	headlessDefaultMaxURLs         = 3
	headlessDefaultMaxTabs         = 4
	headlessDefaultMemoryMB        = 512
	headlessDefaultScreenshotBytes = 2 << 20
	// OCR text analysis bounds: the client already caps text at 64 KiB, and
	// these cap how much of it is parsed for URLs.
	headlessOCRMaxURLs   = 8
	headlessOCRDetailMax = 120
)

// headlessMutationScript installs a MutationObserver before any page script
// runs, so DOM mutation after load can be measured without trusting the page.
const headlessMutationScript = `(() => {
  // sessionStorage carries the counter across the navigations of this tab, so
  // a mutate-then-redirect page is still reported on the final document.
  try { window.__mhMutations = Number(sessionStorage.getItem('__mhMutations') || 0); } catch (e) { window.__mhMutations = 0; }
  const bump = (n) => {
    window.__mhMutations += n;
    try { sessionStorage.setItem('__mhMutations', String(window.__mhMutations)); } catch (e) {}
  };
  const start = () => {
    try {
      const observer = new MutationObserver((records) => bump(records.length));
      observer.observe(document, {subtree: true, childList: true, attributes: true, characterData: true});
    } catch (e) {}
  };
  // Count only post-load mutations: parser mutations during load would fire
  // the signal for every page.
  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start, {once: true});
})();`

// headlessAnnotationScript annotates forms and iframes with their resolved
// targets, then returns one bounded snapshot of the rendered page. It runs
// after the page settles; it never navigates, submits or executes page code.
const headlessAnnotationScript = `(() => {
  const abs = (v) => { try { return new URL(v || '', document.baseURI).href } catch (e) { return '' } };
  const mutations = (typeof window.__mhMutations === 'number') ? window.__mhMutations : 0;
  const formActions = [];
  document.querySelectorAll('form').forEach((form) => {
    const action = abs(form.getAttribute('action') || document.location.href);
    form.setAttribute('data-mh-action', action);
    if (action && formActions.length < 32) formActions.push(action);
  });
  const iframes = [];
  document.querySelectorAll('iframe').forEach((frame) => {
    const src = abs(frame.getAttribute('src') || '');
    frame.setAttribute('data-mh-src', src);
    if (src && iframes.length < 32) iframes.push(src);
  });
  let visiblePasswords = 0;
  document.querySelectorAll('input[type=password]').forEach((el) => {
    const style = getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    if (style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0) visiblePasswords++;
  });
  const icon = document.querySelector('link[rel~="icon"]');
  const html = document.documentElement ? document.documentElement.outerHTML : '';
  let navRedirects = 0;
  try { const nav = performance.getEntriesByType('navigation')[0]; if (nav) navRedirects = nav.redirectCount || 0; } catch (e) {}
  return {
    url: document.location.href,
    title: document.title || '',
    favicon: icon ? abs(icon.getAttribute('href')) : '',
    html: html,
    mutations: mutations,
    navRedirects: navRedirects,
    visiblePasswords: visiblePasswords,
    formActions: formActions,
    iframes: iframes
  };
})()`

// Headless redirect chain entries keep only status, scheme and host: query
// strings and paths frequently carry tracking identifiers or credentials.
type HeadlessRedirect struct {
	Status int    `json:"status"`
	Scheme string `json:"scheme,omitempty"`
	Host   string `json:"host,omitempty"`
}

// HeadlessPageResult is one rendered page. RenderedDOM is analysis-only and
// deliberately not persisted: the DB column stores the bounded summary.
type HeadlessPageResult struct {
	URL                 string             `json:"url"`
	FinalURL            string             `json:"final_url,omitempty"`
	Title               string             `json:"title,omitempty"`
	FaviconURL          string             `json:"favicon_url,omitempty"`
	Redirects           []HeadlessRedirect `json:"redirects,omitempty"`
	ResourceDomains     []string           `json:"resource_domains,omitempty"`
	BlockedHosts        []string           `json:"blocked_hosts,omitempty"`
	VisiblePasswords    int                `json:"visible_password_inputs,omitempty"`
	FormActions         []string           `json:"form_actions,omitempty"`
	IFrameSources       []string           `json:"iframe_sources,omitempty"`
	DialogsDismissed    int                `json:"dialogs_dismissed,omitempty"`
	Mutations           int                `json:"dom_mutations,omitempty"`
	NavigationRedirects int                `json:"navigation_redirects,omitempty"`
	Screenshot          string             `json:"screenshot,omitempty"`
	RenderedDOMBytes    int                `json:"rendered_dom_bytes,omitempty"`
	RenderMillis        int64              `json:"render_ms,omitempty"`
	Error               string             `json:"error,omitempty"`
	OCRFailed           bool               `json:"ocr_failed,omitempty"`
	OCRBytes            int                `json:"ocr_bytes,omitempty"`
	QRURLs              []string           `json:"qr_urls,omitempty"`

	// RenderedDOM and OCRText are analysis-only and deliberately not
	// persisted: the DB column stores the bounded summary.
	RenderedDOM string `json:"-"`
	OCRText     string `json:"-"`
}

// headlessMatch is one element of the scanner payload: a signal entry has a
// token, a page entry carries the rendered summary. Keeping both in one
// top-level JSON array lets policy.ParseSignalTypes read the tokens while the
// DB column keeps the page evidence.
type headlessMatch struct {
	Token  string              `json:"token,omitempty"`
	Detail string              `json:"detail,omitempty"`
	Page   *HeadlessPageResult `json:"page,omitempty"`
}

// headlessDOMInfo is what the annotation script returns.
type headlessDOMInfo struct {
	URL              string   `json:"url"`
	Title            string   `json:"title"`
	Favicon          string   `json:"favicon"`
	HTML             string   `json:"html"`
	Mutations        int      `json:"mutations"`
	NavRedirects     int      `json:"navRedirects"`
	VisiblePasswords int      `json:"visiblePasswords"`
	FormActions      []string `json:"formActions"`
	IFrames          []string `json:"iframes"`
}

// Headless renders message URLs in Chromium and analyses the result. It
// implements pipeline.Scanner.
type Headless struct {
	mu               sync.RWMutex
	enabled          bool
	opts             headlessOptions
	browser          *headlessBrowser
	protectedDomains []protectedDomain
	log              *slog.Logger
}

// NewHeadless creates the scanner and its single-process Chromium supervisor.
// The browser starts lazily on the first scan; Close must be called at
// shutdown.
func NewHeadless(cfg *config.Config, log *slog.Logger) *Headless {
	opts := headlessOptionsFromConfig(cfg)
	h := &Headless{
		opts: opts,
		log:  log,
	}
	if cfg != nil {
		h.enabled = cfg.HeadlessEnabled
		for _, domain := range cfg.ProtectedDomains {
			domain = normalizeDomain(domain)
			if domain == "" {
				continue
			}
			analyzed := analyzeDomain(domain)
			h.protectedDomains = append(h.protectedDomains, protectedDomain{raw: domain, decoded: analyzed.decoded, skeleton: analyzed.skeleton})
		}
	}
	h.browser = newHeadlessBrowser(opts)
	return h
}

// headlessOptionsFromConfig copies the process-lifetime headless settings.
func headlessOptionsFromConfig(cfg *config.Config) headlessOptions {
	opts := headlessOptions{
		maxTabs:            headlessDefaultMaxTabs,
		memoryMB:           headlessDefaultMemoryMB,
		timeout:            headlessDefaultTimeout,
		maxURLs:            headlessDefaultMaxURLs,
		maxScreenshotBytes: headlessDefaultScreenshotBytes,
		allowPrivateHosts:  map[string]struct{}{},
	}
	if cfg == nil {
		return opts
	}
	opts.browserPath = cfg.HeadlessBrowserPath
	opts.noSandbox = cfg.HeadlessNoSandbox
	opts.profileRoot = cfg.HeadlessProfileRoot
	opts.screenshotDir = cfg.HeadlessScreenshotDir
	if opts.screenshotDir == "" && cfg.DataDir != "" {
		opts.screenshotDir = filepath.Join(cfg.DataDir, "headless")
	}
	if cfg.OCREnabled {
		opts.ocr = NewHTTPOCRClient(OCRConfig{
			Endpoint:  cfg.OCREndpoint,
			Timeout:   cfg.OCRTimeout,
			MaxBytes:  cfg.OCRMaxBytes,
			Languages: cfg.OCRLanguages,
		})
	}
	if cfg.HeadlessMaxTabs > 0 {
		opts.maxTabs = cfg.HeadlessMaxTabs
	}
	if cfg.HeadlessMemoryMB > 0 {
		opts.memoryMB = cfg.HeadlessMemoryMB
	}
	if cfg.HeadlessTimeout > 0 {
		opts.timeout = cfg.HeadlessTimeout
	}
	if cfg.HeadlessMaxURLs > 0 {
		opts.maxURLs = cfg.HeadlessMaxURLs
	}
	if cfg.HeadlessMaxScreenshotBytes > 0 {
		opts.maxScreenshotBytes = cfg.HeadlessMaxScreenshotBytes
	}
	for _, host := range cfg.HeadlessAllowPrivateHosts {
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			opts.allowPrivateHosts[host] = struct{}{}
		}
	}
	for _, icon := range strings.Split(cfg.HeadlessBrandIcons, ",") {
		if icon = strings.ToLower(strings.TrimSpace(icon)); icon != "" {
			opts.brandIcons = append(opts.brandIcons, icon)
		}
	}
	return opts
}

func (h *Headless) Name() string { return "headlessrender" }

// SetEnabled toggles the scanner at runtime (settings UI).
func (h *Headless) SetEnabled(value bool) {
	h.mu.Lock()
	h.enabled = value
	h.mu.Unlock()
}

// IsEnabled reports the current toggle.
func (h *Headless) IsEnabled() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.enabled
}

// Health reports the supervisor state for the advisory /health component. It
// never flips the overall health to unhealthy.
func (h *Headless) Health() (string, error) {
	if h == nil || h.browser == nil {
		return "unavailable", nil
	}
	return h.browser.Health()
}

// Close shuts down Chromium and removes its profile.
func (h *Headless) Close() error {
	if h == nil || h.browser == nil {
		return nil
	}
	return h.browser.Close()
}

func (h *Headless) debug(msg string, args ...any) {
	if h.log != nil {
		h.log.Debug(msg, args...)
	}
}

// Scan renders up to maxURLs pages. Every failure path is a skip, never an
// error: see the package comment.
func (h *Headless) Scan(ctx context.Context, email *pipeline.Email) pipeline.ScanResult {
	h.mu.RLock()
	enabled := h.enabled
	h.mu.RUnlock()
	if !enabled {
		return pipeline.ScanResult{Scanner: h.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if email == nil || len(email.URLs) == 0 {
		return pipeline.ScanResult{Scanner: h.Name(), Verdict: "skip", Detail: "no URLs"}
	}
	if ctx.Err() != nil {
		return pipeline.ScanResult{Scanner: h.Name(), Verdict: "skip", Detail: "context cancelled"}
	}

	targets := selectPageURLs(email.URLs, h.opts.maxURLs)
	if len(targets) == 0 {
		return pipeline.ScanResult{Scanner: h.Name(), Verdict: "skip", Detail: "no fetchable URLs"}
	}

	var (
		pages    []HeadlessPageResult
		signals  []PageSignal
		seen     = make(map[string]bool, len(pageSignalWeights))
		rendered int
		assessed int
		firstErr string
		infraErr string
	)
	add := func(token, detail string) {
		if token == "" || seen[token] || len(signals) >= pageAnalysisMaxSignals {
			return
		}
		seen[token] = true
		signals = append(signals, PageSignal{Token: token, Detail: truncateGraphemes(detail, pageAnalysisDetailRunes)})
	}

	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		page, err := h.capture(ctx, target)
		if err != nil {
			if errors.Is(err, errHeadlessBrowserMissing) || errors.Is(err, errHeadlessUnhealthy) ||
				errors.Is(err, errHeadlessClosed) {
				infraErr = err.Error()
				break
			}
			if firstErr == "" {
				firstErr = err.Error()
			}
			continue
		}
		if page == nil {
			continue
		}
		pages = append(pages, *page)
		if page.Error != "" {
			// A page that flooded dialogs is still evidence: the flood is a
			// signal even though no DOM could be snapshotted.
			if page.DialogsDismissed >= headlessMaxDialogs {
				assessed++
				add("headless_dialog_flood", fmt.Sprintf("%d dialog(s) dismissed on %s", page.DialogsDismissed, page.URL))
			}
			if firstErr == "" {
				firstErr = page.Error
			}
			continue
		}
		rendered++
		assessed++
		doc, docErr := goquery.NewDocumentFromReader(strings.NewReader(page.RenderedDOM))
		if docErr != nil {
			h.debug("headless: rendered DOM parse failed", "url", target, "err", docErr)
			doc = nil
		}
		h.analyzePage(*page, doc, add)
		for _, u := range page.QRURLs {
			add("headless_qr_code", u)
		}
	}

	if assessed == 0 {
		detail := "no pages rendered"
		switch {
		case infraErr != "":
			detail = "headless unavailable: " + infraErr
		case firstErr != "":
			detail += ": " + firstErr
		case ctx.Err() != nil:
			detail = "context cancelled"
		}
		return pipeline.ScanResult{Scanner: h.Name(), Verdict: "skip", Detail: truncateGraphemes(detail, pageAnalysisDetailRunes)}
	}

	matches, _ := json.Marshal(headlessPayload(pages, signals))
	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: h.Name(), Verdict: "clean",
			Detail: fmt.Sprintf("%d page(s) rendered", rendered), Matches: matches}
	}
	verdict, score := classifyPageSignals(signals)
	detail := signals[0].Token
	if signals[0].Detail != "" {
		detail = signals[0].Detail
	}
	return pipeline.ScanResult{Scanner: h.Name(), Verdict: verdict, Score: score, Detail: detail, Matches: matches}
}

// headlessPayload flattens page evidence and signal tokens into one array that
// both ParseSignalTypes and the DB column understand.
func headlessPayload(pages []HeadlessPageResult, signals []PageSignal) []headlessMatch {
	out := make([]headlessMatch, 0, len(pages)+len(signals))
	for i := range pages {
		out = append(out, headlessMatch{Page: &pages[i]})
	}
	for _, signal := range signals {
		out = append(out, headlessMatch{Token: signal.Token, Detail: signal.Detail})
	}
	return out
}

// capture renders one URL in a fresh incognito context with its own SSRF
// proxy. Infrastructure failures are returned as errors; page failures are
// recorded in HeadlessPageResult.Error so one bad page cannot fail the scan.
func (h *Headless) capture(ctx context.Context, rawURL string) (*HeadlessPageResult, error) {
	started := time.Now()
	tab, err := h.browser.newTab(ctx)
	if err != nil {
		return nil, err
	}
	defer tab.Close()

	// The page deadline is derived from the tab context (not the pipeline
	// context) so cancelling it closes this tab without touching the shared
	// browser, and so the deadline reaches every chromedp action.
	pageCtx, cancel := context.WithTimeout(tab.ctx, h.opts.timeout)
	defer cancel()

	result := &HeadlessPageResult{URL: rawURL}

	var (
		mu        sync.Mutex
		redirects []HeadlessRedirect
		domains   = map[string]struct{}{}
		dialogs   int
		flood     bool
	)
	dialogCh := make(chan struct{}, headlessMaxDialogs+1)
	if err := chromedp.Listen(pageCtx, func(event any) {
		switch e := event.(type) {
		case *network.EventRequestWillBeSent:
			if e.RedirectResponse != nil {
				mu.Lock()
				appendHeadlessRedirect(&redirects, e.RedirectResponse)
				mu.Unlock()
			}
			if e.Request != nil {
				recordHeadlessDomain(&mu, domains, e.Request.URL)
			}
		case *network.EventResponseReceived:
			if e.Type == network.ResourceTypeDocument && e.Response != nil {
				mu.Lock()
				appendHeadlessRedirect(&redirects, e.Response)
				mu.Unlock()
			}
		case *page.EventJavascriptDialogOpening:
			mu.Lock()
			dialogs++
			count := dialogs
			mu.Unlock()
			switch {
			case count <= headlessMaxDialogs:
				select {
				case dialogCh <- struct{}{}:
				default:
				}
			case count == headlessMaxDialogs+1:
				// A page that will not stop opening dialogs is a hostile
				// page: stop the render instead of feeding it forever.
				mu.Lock()
				flood = true
				mu.Unlock()
				cancel()
			}
		}
	}); err != nil {
		return nil, err
	}

	dialogCtx, dialogCancel := context.WithCancel(tab.ctx)
	defer dialogCancel()
	go func() {
		for {
			select {
			case <-dialogCtx.Done():
				return
			case <-dialogCh:
				_ = chromedp.Do(dialogCtx, headlessDo(page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: false}))
			}
		}
	}()

	if err := chromedp.Do(pageCtx,
		headlessDo(network.Enable, network.EnableParams{}),
		headlessDo(network.SetCacheDisabled, network.SetCacheDisabledParams{CacheDisabled: true}),
		headlessDo(network.SetBlockedURLs, network.SetBlockedURLsParams{URLPatterns: []*network.BlockPattern{
			{URLPattern: "ws://*/*", Block: true},
			{URLPattern: "wss://*/*", Block: true},
			{URLPattern: "file://*/*", Block: true},
			{URLPattern: "ftp://*/*", Block: true},
		}}),
		headlessDo(page.Enable, page.EnableParams{}),
		headlessDo(page.SetInterceptFileChooserDialog, page.SetInterceptFileChooserDialogParams{Enabled: true, Mode: page.SetInterceptFileChooserDialogModeCancel}),
		// Downloads are denied for this incognito browser context, not just
		// the default one.
		chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			browserContextID := chromedp.FromContext(ctx).BrowserContextID
			_, err := cdp.Call(ctx, target, browser.SetDownloadBehavior, browser.SetDownloadBehaviorParams{
				Behavior:         browser.SetDownloadBehaviorBehaviorDeny,
				BrowserContextID: browserContextID,
			})
			return err
		}),
		headlessDo(emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{
			Width: headlessViewportWidth, Height: headlessViewportHeight, DeviceScaleFactor: 1, Mobile: false,
		}),
		headlessDo(page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: headlessMutationScript}),
	); err != nil {
		result.Error = truncateGraphemes("browser setup failed: "+err.Error(), 300)
		return result, nil
	}

	if err := chromedp.Do(pageCtx, chromedp.Navigate(rawURL)); err != nil {
		mu.Lock()
		wasFlood := flood
		dismissed := dialogs
		mu.Unlock()
		result.DialogsDismissed = dismissed
		switch {
		case wasFlood:
			result.Error = "dialog flood"
		case pageCtx.Err() != nil:
			result.Error = "timeout"
		default:
			result.Error = truncateGraphemes("navigation failed: "+err.Error(), 300)
		}
		return result, nil
	}

	h.settle(pageCtx)

	mu.Lock()
	flooded, dismissed := flood, dialogs
	mu.Unlock()
	if flooded {
		result.Error = "dialog flood"
		result.DialogsDismissed = dismissed
		return result, nil
	}

	info, err := chromedp.Run(pageCtx, chromedp.Evaluate[headlessDOMInfo](headlessAnnotationScript))
	if err != nil {
		mu.Lock()
		flooded, dismissed = flood, dialogs
		mu.Unlock()
		if flooded {
			// A page that kept opening dialogs after load is stopped here;
			// the flood itself is the evidence.
			result.Error = "dialog flood"
			result.DialogsDismissed = dismissed
			return result, nil
		}
		result.Error = truncateGraphemes("snapshot failed: "+err.Error(), 300)
		result.DialogsDismissed = dismissed
		return result, nil
	}

	result.FinalURL = truncateGraphemes(info.URL, 2048)
	if result.FinalURL == "" {
		result.FinalURL = rawURL
	}
	result.Title = truncateGraphemes(info.Title, 300)
	result.FaviconURL = truncateGraphemes(info.Favicon, 2048)
	result.VisiblePasswords = info.VisiblePasswords
	result.FormActions = capHeadlessStrings(info.FormActions, 32, 512)
	result.IFrameSources = capHeadlessStrings(info.IFrames, 32, 512)
	result.Mutations = info.Mutations
	result.NavigationRedirects = info.NavRedirects
	result.RenderedDOMBytes = len(info.HTML)
	result.RenderedDOM = info.HTML
	if len(result.RenderedDOM) > headlessMaxRenderedDOM {
		result.RenderedDOM = result.RenderedDOM[:headlessMaxRenderedDOM]
	}

	mu.Lock()
	result.Redirects = append([]HeadlessRedirect(nil), redirects...)
	result.DialogsDismissed = dialogs
	for domain := range domains {
		result.ResourceDomains = append(result.ResourceDomains, domain)
	}
	mu.Unlock()
	sort.Strings(result.ResourceDomains)
	if len(result.ResourceDomains) > headlessMaxResourceDomains {
		result.ResourceDomains = result.ResourceDomains[:headlessMaxResourceDomains]
	}
	result.BlockedHosts = tab.proxy.BlockedHosts()

	h.captureScreenshot(pageCtx, result)
	result.RenderMillis = time.Since(started).Milliseconds()
	return result, nil
}

// settle waits for the page to quiesce: a fixed short delay, then URL
// stability (unchanged for 300 ms) bounded to one second total.
func (h *Headless) settle(ctx context.Context) {
	select {
	case <-time.After(headlessSettleDelay):
	case <-ctx.Done():
		return
	}
	last := ""
	stableAt := time.Now()
	deadline := time.Now().Add(headlessSettleMax)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		current, err := chromedp.Run(ctx, chromedp.Location())
		if err != nil {
			return
		}
		if current != last {
			last = current
			stableAt = time.Now()
		} else if time.Since(stableAt) >= headlessURLStability {
			return
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			return
		}
	}
}

// captureScreenshot stores a PNG under the screenshot directory. Any failure
// is logged and ignored: a screenshot is evidence, not a scan result.
func (h *Headless) captureScreenshot(ctx context.Context, result *HeadlessPageResult) {
	if h.opts.maxScreenshotBytes <= 0 {
		return
	}
	shot, err := chromedp.Run(ctx, headlessAction(page.CaptureScreenshot, page.CaptureScreenshotParams{Format: page.CaptureScreenshotFormatPng}))
	if err != nil {
		h.debug("headless: screenshot failed", "url", result.URL, "err", err)
		return
	}
	if int64(len(shot.Data)) > h.opts.maxScreenshotBytes {
		h.debug("headless: screenshot over cap", "url", result.URL, "bytes", len(shot.Data))
		return
	}
	// OCR runs on the captured bytes even when storing the PNG fails: the
	// text is derived evidence, the file is only a convenience.
	h.ocrScreenshot(ctx, result, shot.Data)
	result.QRURLs = append(result.QRURLs, QRURLsFromImageBytes(shot.Data)...)
	rel, err := storeHeadlessScreenshot(h.opts.screenshotDir, shot.Data)
	if err != nil {
		h.debug("headless: screenshot not stored", "url", result.URL, "err", err)
		return
	}
	result.Screenshot = rel
}

// ocrScreenshot extracts text from a captured PNG. The call is bounded by the
// OCR client's own timeout (nested in the page deadline) and a failure is
// recorded on the page, never returned: OCR is optional enrichment.
func (h *Headless) ocrScreenshot(ctx context.Context, result *HeadlessPageResult, image []byte) {
	if h == nil || h.opts.ocr == nil || result == nil || len(image) == 0 {
		return
	}
	text, err := h.opts.ocr.ExtractText(ctx, image, "image/png")
	if err != nil {
		result.OCRFailed = true
		h.debug("headless: OCR failed", "url", result.URL, "err", err)
		return
	}
	result.OCRText = capOCRText(text)
	result.OCRBytes = len(result.OCRText)
}

// storeHeadlessScreenshot writes dir/YYYY/MM/DD/<sha256>.png with 0700
// directories and a 0600 file, refusing any path that escapes dir.
func storeHeadlessScreenshot(base string, data []byte) (string, error) {
	if base == "" || len(data) == 0 {
		return "", errors.New("empty screenshot")
	}
	sum := sha256.Sum256(data)
	now := time.Now()
	rel := filepath.Join(now.Format("2006"), now.Format("01"), now.Format("02"), hex.EncodeToString(sum[:])+".png")
	cleanBase := filepath.Clean(base)
	full := filepath.Clean(filepath.Join(cleanBase, rel))
	if full != cleanBase && !strings.HasPrefix(full, cleanBase+string(os.PathSeparator)) {
		return "", fmt.Errorf("screenshot path %q escapes %q", full, cleanBase)
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(full), ".headless-*.png")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, full); err != nil {
		return "", err
	}
	return rel, nil
}

// analyzePage runs the shared static analyser on the rendered DOM and then
// the headless-only checks.
func (h *Headless) analyzePage(page HeadlessPageResult, doc *goquery.Document, add func(token, detail string)) {
	pageURL, err := url.Parse(page.FinalURL)
	if err != nil || pageURL.Host == "" {
		pageURL, err = url.Parse(page.URL)
	}
	if err != nil || pageURL == nil || pageURL.Host == "" {
		return
	}
	if doc != nil {
		analyzePageDOM(pageURL, doc, h.protectedDomains, add)
	}
	analyzeHeadlessExtras(pageURL, page, h.protectedDomains, h.opts.brandIcons, add)
	if h.opts.ocr != nil {
		analyzeOCRText(pageURL, page, h.protectedDomains, add)
	}
}

// analyzeHeadlessExtras reports signals that only a rendered page can show.
func analyzeHeadlessExtras(pageURL *url.URL, page HeadlessPageResult, brands []protectedDomain, brandIcons []string, add func(token, detail string)) {
	host := strings.ToLower(pageURL.Hostname())

	// A client-side redirect: the final URL differs from the requested one
	// while the navigation saw no HTTP redirect at all.
	if requested, err := url.Parse(page.URL); err == nil && requested.Host != "" && page.NavigationRedirects == 0 {
		if pageLocationKey(requested) != pageLocationKey(pageURL) {
			add("headless_js_redirect", fmt.Sprintf("script redirect %s -> %s", requested.Host, pageURL.Host))
			if organizationalDomain(strings.ToLower(requested.Hostname())) != organizationalDomain(host) {
				add("headless_js_redirect_cross_domain", fmt.Sprintf("script redirect crosses %s -> %s",
					organizationalDomain(strings.ToLower(requested.Hostname())), organizationalDomain(host)))
			}
		}
	}

	if page.Mutations > 0 {
		add("headless_dom_mutated", fmt.Sprintf("%d DOM mutation(s) after load", page.Mutations))
	}
	if page.VisiblePasswords > 0 {
		add("headless_visible_password", fmt.Sprintf("%d visible password input(s) on %s", page.VisiblePasswords, host))
	}
	if page.DialogsDismissed >= headlessMaxDialogs {
		add("headless_dialog_flood", fmt.Sprintf("%d dialog(s) dismissed", page.DialogsDismissed))
	}
	if page.VisiblePasswords > 0 && strings.EqualFold(pageURL.Scheme, "http") {
		add("headless_login_form_http", fmt.Sprintf("visible password form served over http at %s", host))
	}
	if len(page.BlockedHosts) > 0 {
		add("headless_private_resource_blocked", "blocked "+strings.Join(page.BlockedHosts, ", "))
	}
	if len(page.ResourceDomains) >= headlessManyDomains {
		add("headless_many_resource_domains", fmt.Sprintf("%d resource domains", len(page.ResourceDomains)))
	}

	// Favicon and title brand checks: only when the page is not hosted on the
	// brand's own domain.
	favicon := strings.ToLower(page.FaviconURL)
	if favicon != "" && !strings.HasPrefix(favicon, "data:") {
		faviconHost := hostOfURLString(favicon)
		for _, brand := range brands {
			if domainMatches(host, brand.raw) || domainMatches(faviconHost, brand.raw) {
				continue
			}
			for _, label := range protectedBrandLabels(brand) {
				if label != "" && strings.Contains(favicon, label) {
					add("headless_favicon_brand_match", fmt.Sprintf("favicon %q references brand %q on %s", truncateGraphemes(favicon, 120), label, host))
					return
				}
			}
		}
		for _, icon := range brandIcons {
			if strings.Contains(favicon, icon) {
				add("headless_favicon_brand_match", fmt.Sprintf("favicon %q matches configured brand icon %q on %s", truncateGraphemes(favicon, 120), icon, host))
				return
			}
		}
	}

	title := strings.ToLower(page.Title)
	if title != "" {
		for _, brand := range brands {
			if domainMatches(host, brand.raw) {
				continue
			}
			for _, label := range protectedBrandLabels(brand) {
				if pageMentionsBrand(title, label) {
					add("headless_title_brand_mismatch", fmt.Sprintf("title mentions brand %q while hosted on %s", label, host))
					return
				}
			}
		}
	}
}

// headlessOCRURLPattern finds http(s) URLs in OCR text. OCR often wraps or
// mangles text, so only complete absolute URLs are considered.
var headlessOCRURLPattern = regexp.MustCompile(`(?i)https?://[^\s<>"']+`)

// headlessOCRCredentialTerms is the login lexicon applied to OCR text. It
// reuses the BEC scanner's credential concept so both agree on what counts as
// a login prompt instead of maintaining two lists.
var headlessOCRCredentialTerms = func() []string {
	for _, def := range becConceptDefinitions {
		if def.name == "credential" {
			return def.phrases
		}
	}
	return nil
}()

// analyzeOCRText turns text read from a screenshot into the same kinds of
// signals the DOM analysis reports. Each token is emitted at most once (add
// deduplicates), and a failed OCR is reported as a low-weight token rather
// than an error verdict.
func analyzeOCRText(pageURL *url.URL, page HeadlessPageResult, brands []protectedDomain, add func(token, detail string)) {
	if page.OCRFailed {
		add("headless_ocr_failed", "OCR of the rendered screenshot failed")
		return
	}
	text := strings.TrimSpace(page.OCRText)
	if text == "" {
		return
	}
	lower := strings.ToLower(text)
	host := ""
	if pageURL != nil {
		host = strings.ToLower(pageURL.Hostname())
	}

	if raw := firstOCRURL(lower); raw != "" {
		add("headless_ocr_url", fmt.Sprintf("OCR text shows URL %s on %s",
			truncateGraphemes(raw, headlessOCRDetailMax), host))
	}
	for _, term := range headlessOCRCredentialTerms {
		if pageMentionsBrand(lower, term) {
			add("headless_ocr_credential_terms", fmt.Sprintf("OCR text contains credential term %q", term))
			break
		}
	}

	// Brand text, raw and skeletonized: OCR commonly mangles letters, so the
	// confusable skeleton is checked when the raw label misses.
	if len(brands) > 0 {
		registrable := organizationalDomain(host)
		skeleton := unicodeSkeleton(lower)
		for _, brand := range brands {
			if domainMatches(host, brand.raw) || domainMatches(registrable, brand.raw) {
				continue
			}
			for _, label := range protectedBrandLabels(brand) {
				if pageMentionsBrand(lower, label) {
					add("headless_ocr_brand_text", fmt.Sprintf("OCR text mentions brand %q while hosted on %s", label, host))
					return
				}
				if skel := unicodeSkeleton(label); pageMentionsBrand(skeleton, skel) {
					add("headless_ocr_brand_text", fmt.Sprintf("OCR text contains a lookalike of brand %q while hosted on %s", label, host))
					return
				}
			}
		}
	}
}

// firstOCRURL returns the first parseable http(s) URL in text, cleaned of
// trailing punctuation OCR tends to append.
func firstOCRURL(text string) string {
	for _, match := range headlessOCRURLPattern.FindAllString(text, headlessOCRMaxURLs) {
		match = strings.TrimRight(match, ".,;:!?)]}'\"")
		parsed, err := url.Parse(match)
		if err != nil || parsed.Host == "" {
			continue
		}
		parsed.User = nil
		return safePageURL(parsed)
	}
	return ""
}

// pageLocationKey normalises a URL to scheme://host/path for redirect
// comparison, ignoring query and fragment churn.
func pageLocationKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimSuffix(u.Path, "/")
}

func hostOfURLString(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

// appendHeadlessRedirect records status, scheme and host only.
func appendHeadlessRedirect(redirects *[]HeadlessRedirect, response *network.Response) {
	if response == nil || len(*redirects) >= headlessMaxRedirects {
		return
	}
	entry := HeadlessRedirect{Status: int(response.Status)}
	if parsed, err := url.Parse(response.URL); err == nil {
		entry.Scheme = truncateGraphemes(strings.ToLower(parsed.Scheme), 16)
		entry.Host = truncateGraphemes(strings.ToLower(parsed.Hostname()), 255)
	}
	*redirects = append(*redirects, entry)
}

// recordHeadlessDomain collects the registrable domain of a resource URL,
// capped at headlessMaxResourceDomains unique entries.
func recordHeadlessDomain(mu *sync.Mutex, domains map[string]struct{}, raw string) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return
	}
	domain := organizationalDomain(strings.ToLower(parsed.Hostname()))
	if domain == "" {
		return
	}
	mu.Lock()
	if len(domains) < headlessMaxResourceDomains {
		domains[domain] = struct{}{}
	}
	mu.Unlock()
}

// capHeadlessStrings bounds a captured string list (count and per-item size)
// so page-controlled values cannot bloat the scan record.
func capHeadlessStrings(values []string, maxItems, maxRunes int) []string {
	if len(values) > maxItems {
		values = values[:maxItems]
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value = truncateGraphemes(value, maxRunes); value != "" {
			out = append(out, value)
		}
	}
	return out
}

// selectPageURLs deduplicates http(s) URLs without credentials or fragments and
// stops at max. Shared by the static page-analysis scanner.
func selectPageURLs(raw []string, max int) []string {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, max)
	for _, candidate := range raw {
		if len(out) >= max {
			break
		}
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || len(candidate) > pageAnalysisMaxURLLength {
			continue
		}
		parsed, err := url.Parse(candidate)
		if err != nil || parsed.Host == "" {
			continue
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		parsed.User = nil
		parsed.Fragment = ""
		key := parsed.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out
}

// headlessDo wraps a CDP command as a result-less chromedp action.
func headlessDo[P, R any](command cdp.Command[P, R], params P) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, target *chromedp.Target) (chromedp.Void, error) {
		_, err := cdp.Call(ctx, target, command, params)
		return chromedp.Void{}, err
	}
}

// headlessAction wraps a CDP command with a result as a chromedp action.
func headlessAction[P, R any](command cdp.Command[P, R], params P) chromedp.Action[R] {
	return func(ctx context.Context, target *chromedp.Target) (R, error) {
		return cdp.Call(ctx, target, command, params)
	}
}

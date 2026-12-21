package web

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/web/i18n"
)

// TestSSEHubSlowClientDoesNotBlock: a subscriber that stops reading must be
// skipped, not block the broadcast for everyone else.
func TestSSEHubSlowClientDoesNotBlock(t *testing.T) {
	hub := NewSSEHub()
	slow := hub.Subscribe()
	fast := hub.Subscribe()
	defer hub.Unsubscribe(slow)
	defer hub.Unsubscribe(fast)

	// Fill the slow client's buffer while keeping the fast one drained.
	for i := 0; i < cap(slow); i++ {
		hub.Broadcast([]byte("fill"))
		<-fast
	}

	done := make(chan struct{})
	go func() {
		hub.Broadcast([]byte("overflow"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Broadcast blocked on a slow client")
	}

	select {
	case got := <-fast:
		if string(got) != "overflow" {
			t.Fatalf("fast client got %q, want overflow", got)
		}
	case <-time.After(time.Second):
		t.Fatal("fast client missed the event")
	}
	// The slow client keeps exactly the buffered frames; the overflow was
	// dropped instead of blocking the broadcast.
	for i := 0; i < cap(slow); i++ {
		if got := <-slow; string(got) != "fill" {
			t.Fatalf("slow client frame %d = %q, want fill", i, got)
		}
	}
	select {
	case got := <-slow:
		t.Fatalf("slow client received %q; its full buffer should have dropped it", got)
	default:
	}
}

func TestSecurityHeadersHardening(t *testing.T) {
	handler := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("sensitive response", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		csp := rec.Header().Get("Content-Security-Policy")
		for _, directive := range []string{
			"base-uri 'none'",
			"object-src 'none'",
			"form-action 'self'",
			"frame-ancestors 'none'",
		} {
			if !strings.Contains(csp, directive) {
				t.Errorf("CSP missing %q: %s", directive, csp)
			}
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
	})

	t.Run("static asset keeps caching", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/static/app.css", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if got := rec.Header().Get("Cache-Control"); got != "" {
			t.Errorf("Cache-Control = %q, want empty for static assets", got)
		}
	})
}

// renderAs renders one template for a locale through the real middleware
// stack (security headers + locale negotiation).
func renderAs(t *testing.T, locale, name string, data map[string]interface{}) string {
	t.Helper()
	if err := InitTemplates(); err != nil {
		t.Fatalf("InitTemplates: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/?lang="+locale, nil)
	rec := httptest.NewRecorder()
	handler := SecurityHeaders(i18n.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Render(w, r, name, data)
	})))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func TestEveryLocaleRendersWithLangDirAndNonce(t *testing.T) {
	bundle, err := i18n.Default()
	if err != nil {
		t.Fatalf("i18n.Default: %v", err)
	}
	for _, loc := range bundle.Locales() {
		t.Run(loc.Code, func(t *testing.T) {
			body := renderAs(t, loc.Code, "login.html", map[string]interface{}{"CSRFToken": "test-csrf"})
			if !strings.Contains(body, `lang="`+loc.Code+`"`) {
				t.Errorf("missing lang=%q", loc.Code)
			}
			if !strings.Contains(body, `dir="`+loc.Dir+`"`) {
				t.Errorf("missing dir=%q", loc.Dir)
			}
			// The bootstrap script is inline and must carry the CSP nonce.
			idx := strings.Index(body, "window.I18N =")
			if idx < 0 {
				t.Fatal("bootstrap script missing")
			}
			start := strings.LastIndex(body[:idx], "<script")
			tag := body[start : start+strings.Index(body[start:], ">")+1]
			if !strings.Contains(tag, `nonce="`) || strings.Contains(tag, `nonce=""`) {
				t.Errorf("bootstrap script has no nonce: %s", tag)
			}
		})
	}
}

func TestBootstrapJSONIsValidAndNonce(t *testing.T) {
	body := renderAs(t, "ar", "login.html", map[string]interface{}{"CSRFToken": "x"})
	const marker = "window.I18N = "
	idx := strings.Index(body, marker)
	if idx < 0 {
		t.Fatal("bootstrap assignment missing")
	}
	line := body[idx+len(marker):]
	line = line[:strings.Index(line, ";\n")]
	var messages map[string]string
	if err := json.Unmarshal([]byte(line), &messages); err != nil {
		t.Fatalf("bootstrap JSON invalid: %v (%q)", err, line)
	}
	if len(messages) == 0 {
		t.Fatal("bootstrap catalog is empty")
	}
	for key, value := range messages {
		if !strings.HasPrefix(key, "js.") {
			t.Errorf("bootstrap leaked non-js key %q", key)
		}
		if value == "" {
			t.Errorf("bootstrap key %q has an empty value", key)
		}
	}
	// Arabic falls back to English for untranslated js.* keys.
	if messages["js.requestFailed"] != "Request failed" {
		t.Errorf("js.requestFailed = %q, want English fallback", messages["js.requestFailed"])
	}
	if messages["js.saved"] != "تم الحفظ" {
		t.Errorf("js.saved = %q, want Arabic translation", messages["js.saved"])
	}
}

func TestRTLCSSLinkedOnlyForRTL(t *testing.T) {
	rtl := renderAs(t, "ar", "login.html", map[string]interface{}{"CSRFToken": "x"})
	if !strings.Contains(rtl, `href="/static/rtl.css"`) {
		t.Error("Arabic page is missing rtl.css")
	}
	ltr := renderAs(t, "en", "login.html", map[string]interface{}{"CSRFToken": "x"})
	if strings.Contains(ltr, `href="/static/rtl.css"`) {
		t.Error("English page must not load rtl.css")
	}
}

func TestRTLStaticAssetIsServed(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/rtl.css", nil)
	rec := httptest.NewRecorder()
	StaticHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`[dir="rtl"] .ml-auto`, `[dir="rtl"] .text-left`, `.rtl-flip`} {
		if !strings.Contains(body, want) {
			t.Errorf("rtl.css missing %q", want)
		}
	}
}

// TestNoInlineScriptWithoutNonce guards the CSP: every inline <script> in every
// template must carry the request nonce.
func TestNoInlineScriptWithoutNonce(t *testing.T) {
	err := fs.WalkDir(templateFS, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		src, err := fs.ReadFile(templateFS, path)
		if err != nil {
			return err
		}
		for _, tag := range scriptTag.FindAllString(string(src), -1) {
			if strings.Contains(tag, "src=") {
				continue
			}
			if !strings.Contains(tag, "nonce=") {
				t.Errorf("%s: inline script without nonce: %s", path, tag)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk templates: %v", err)
	}
}

var scriptTag = regexp.MustCompile(`<script[^>]*>`)

// TestSettingsLanguageSelectRendersLocales verifies the language picker gets
// the supported locales injected by Render and that the page's Alpine state
// starts from the negotiated locale.
func TestSettingsLanguageSelectRendersLocales(t *testing.T) {
	body := renderAs(t, "ar", "settings.html", map[string]interface{}{"CSRFToken": "x", "LocalePref": "de"})
	for _, want := range []string{
		`id="locale-select"`,
		`data-locale="de"`,
		`<option value="de">Deutsch</option>`,
		`<option value="ar">العربية</option>`,
		`<option value="">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page missing %q", want)
		}
	}
}

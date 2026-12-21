package i18n

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// runMiddleware executes one request through the locale middleware and returns
// the negotiated locale plus the recorded response.
func runMiddleware(t *testing.T, bundle *Bundle, target string, headers map[string]string, cookies ...*http.Cookie) (*Translator, *httptest.ResponseRecorder) {
	t.Helper()
	var got *Translator
	handler := MiddlewareWithBundle(bundle, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = FromContext(r)
	}))
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if strings.HasPrefix(target, "https://") {
		req.TLS = &tls.ConnectionState{}
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return got, rec
}

func middlewareBundle(t *testing.T) *Bundle {
	t.Helper()
	return testBundle(t, map[string]string{
		"en": `{"_meta.locale":"en"}`,
		"de": `{"_meta.locale":"de"}`,
		"ar": `{"_meta.locale":"ar"}`,
	})
}

func TestMiddlewareAcceptLanguageQValues(t *testing.T) {
	bundle := middlewareBundle(t)
	tr, _ := runMiddleware(t, bundle, "http://example.com/", map[string]string{
		"Accept-Language": "de;q=0.8, ar;q=0.9, en;q=0.5",
	})
	if tr == nil || tr.Code() != "ar" {
		t.Fatalf("locale = %v, want ar (highest q)", tr)
	}
}

func TestMiddlewareQueryBeatsCookieAndHeader(t *testing.T) {
	bundle := middlewareBundle(t)
	tr, rec := runMiddleware(t, bundle, "http://example.com/?lang=ar", map[string]string{
		"Accept-Language": "de",
	}, &http.Cookie{Name: CookieName, Value: "de"})
	if tr == nil || tr.Code() != "ar" {
		t.Fatalf("locale = %v, want ar", tr)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != CookieName || cookies[0].Value != "ar" {
		t.Fatalf("?lang= must persist a cookie, got %+v", cookies)
	}
	if cookies[0].MaxAge != CookieMaxAge || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie attributes = %+v", cookies[0])
	}
	if cookies[0].Secure {
		t.Error("plain HTTP request must not set Secure")
	}
}

func TestMiddlewareCookieBeatsHeader(t *testing.T) {
	bundle := middlewareBundle(t)
	tr, _ := runMiddleware(t, bundle, "http://example.com/", map[string]string{
		"Accept-Language": "ar",
	}, &http.Cookie{Name: CookieName, Value: "de"})
	if tr == nil || tr.Code() != "de" {
		t.Fatalf("locale = %v, want de from cookie", tr)
	}
}

func TestMiddlewareInvalidInputsFallThrough(t *testing.T) {
	bundle := middlewareBundle(t)
	// Unsupported ?lang and unknown cookie language: Accept-Language wins.
	tr, rec := runMiddleware(t, bundle, "http://example.com/?lang=xx", map[string]string{
		"Accept-Language": "de",
	}, &http.Cookie{Name: CookieName, Value: "zz"})
	if tr == nil || tr.Code() != "de" {
		t.Fatalf("locale = %v, want de", tr)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == CookieName {
			t.Errorf("invalid ?lang must not set a cookie: %+v", cookie)
		}
	}
}

func TestMiddlewareDefaultsToEnglish(t *testing.T) {
	bundle := middlewareBundle(t)
	tr, _ := runMiddleware(t, bundle, "http://example.com/", map[string]string{
		"Accept-Language": "fr-FR,fr;q=0.9",
	})
	if tr == nil || tr.Code() != "en" {
		t.Fatalf("locale = %v, want en fallback", tr)
	}
}

func TestMiddlewareSetsSecureCookieOnTLS(t *testing.T) {
	bundle := middlewareBundle(t)
	_, rec := runMiddleware(t, bundle, "https://example.com/?lang=de", nil)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].Secure {
		t.Fatalf("TLS request must set Secure, got %+v", cookies)
	}
}

func TestSetCookieIgnoresUnsupportedLocale(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	SetCookie(rec, req, "not-a-locale")
	if cookies := rec.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("unsupported locale wrote cookie %+v", cookies)
	}
}

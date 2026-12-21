package i18n

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
)

type localeContextKey struct{}

// FromContext returns the locale negotiated for the request, or nil when the
// locale middleware is not installed (unit tests, static assets).
func FromContext(r *http.Request) *Translator {
	if t, ok := r.Context().Value(localeContextKey{}).(*Translator); ok {
		return t
	}
	return nil
}

// Middleware negotiates the request locale and stores it in the request
// context. Precedence: a valid ?lang= query (which also persists a cookie), the
// mailhook_lang cookie, Accept-Language, then English.
func Middleware(next http.Handler) http.Handler {
	return MiddlewareWithBundle(nil, next)
}

// MiddlewareWithBundle is Middleware with an explicit bundle; a nil bundle
// loads the embedded catalogs.
func MiddlewareWithBundle(bundle *Bundle, next http.Handler) http.Handler {
	if bundle == nil {
		loaded, err := Default()
		if err != nil {
			slog.Error("i18n: locale middleware disabled", "err", err)
			return next
		}
		bundle = loaded
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		translator := resolveRequestLocale(bundle, w, r)
		if translator == nil {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Language", translator.Code())
		ctx := context.WithValue(r.Context(), localeContextKey{}, translator)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func resolveRequestLocale(bundle *Bundle, w http.ResponseWriter, r *http.Request) *Translator {
	if requested := strings.TrimSpace(r.URL.Query().Get("lang")); requested != "" {
		if translator, ok := bundle.Resolve(requested); ok {
			setCookie(w, r, translator.Code())
			return translator
		}
	}
	if cookie, err := r.Cookie(CookieName); err == nil {
		if translator, ok := bundle.Resolve(cookie.Value); ok {
			return translator
		}
	}
	return bundle.Match(r.Header.Get("Accept-Language"))
}

// SetCookie persists a locale preference after validating it against the
// embedded catalogs.
func SetCookie(w http.ResponseWriter, r *http.Request, code string) {
	if !Supported(code) {
		return
	}
	setCookie(w, r, code)
}

// setCookie writes the preference cookie. Secure follows the actual request
// scheme (TLS); HttpOnly and SameSite=Lax keep it out of scripts and off
// cross-site requests.
func setCookie(w http.ResponseWriter, r *http.Request, code string) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly + SameSite=Lax always set; Secure follows the request scheme
		Name:     CookieName,
		Value:    code,
		Path:     "/",
		MaxAge:   CookieMaxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})
}

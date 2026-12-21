package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSameOrigin(t *testing.T) {
	m := NewMiddleware(NewStore(time.Hour), nil, []byte("0123456789abcdef0123456789abcdef"), false)
	next := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }

	cases := []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"no browser headers (API client)", nil, http.StatusNoContent},
		{"same origin", map[string]string{"Origin": "https://mail.example.com"}, http.StatusNoContent},
		{"cross-site origin", map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden},
		{"opaque origin", map[string]string{"Origin": "null"}, http.StatusForbidden},
		{"sec-fetch same-origin", map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusNoContent},
		{"sec-fetch none", map[string]string{"Sec-Fetch-Site": "none"}, http.StatusNoContent},
		{"sec-fetch same-site", map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		{"sec-fetch cross-site", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"cross-site referer fallback", map[string]string{"Referer": "https://evil.example/login"}, http.StatusForbidden},
		{"same-origin referer fallback", map[string]string{"Referer": "https://mail.example.com/login"}, http.StatusNoContent},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://mail.example.com/login", nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			m.SameOrigin(next)(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

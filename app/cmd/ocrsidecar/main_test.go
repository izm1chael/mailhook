package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var pngMagic = []byte("\x89PNG\r\n\x1a\n")

// fakeTesseract writes an executable shell script standing in for the real
// binary. It receives the same arguments: <file> stdout -l <lang>.
func fakeTesseract(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tesseract")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatalf("write fake tesseract: %v", err)
	}
	return path
}

func newTestServer(t *testing.T, mutate func(*serverConfig)) *httptest.Server {
	t.Helper()
	cfg := serverConfig{
		tesseract: fakeTesseract(t, `echo "hello ocr"`),
		lang:      "eng",
		maxBytes:  1 << 20,
		timeout:   5 * time.Second,
		limiter:   newLimiter(1000, 1000),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv := httptest.NewServer(newServer(cfg).routes())
	t.Cleanup(srv.Close)
	return srv
}

func postImage(t *testing.T, srv *httptest.Server, path string, body []byte) *http.Response {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(srv.URL+path, "image/png", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func decodeJSON(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("body is not JSON: %v (%q)", err, raw)
	}
	return payload
}

func TestHealthz(t *testing.T) {
	srv := newTestServer(t, nil)
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if status, _ := decodeJSON(t, resp)["status"].(string); status != "ok" {
		t.Fatalf("status field = %q, want ok", status)
	}
}

func TestOCRSuccessUsesPrivateTempFile(t *testing.T) {
	out := t.TempDir()
	t.Setenv("FAKE_OUT", out)
	tesseract := fakeTesseract(t, `
stat -c '%a' "$1" > "$FAKE_OUT/perm"
cp "$1" "$FAKE_OUT/input"
printf '%s' "$1" > "$FAKE_OUT/path"
printf 'Account password https://evil.test/verify'
`)
	srv := newTestServer(t, func(cfg *serverConfig) { cfg.tesseract = tesseract })

	body := append(append([]byte{}, pngMagic...), []byte("fake png payload")...)
	resp := postImage(t, srv, "/ocr", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%v)", resp.StatusCode, decodeJSON(t, resp))
	}
	payload := decodeJSON(t, resp)
	if text, _ := payload["text"].(string); !strings.Contains(text, "evil.test") {
		t.Fatalf("text = %q, want the fake tesseract output", text)
	}
	if lang, _ := payload["language"].(string); lang != "eng" {
		t.Fatalf("language = %q, want eng", lang)
	}

	perm, err := os.ReadFile(filepath.Join(out, "perm"))
	if err != nil {
		t.Fatalf("read perm: %v", err)
	}
	if strings.TrimSpace(string(perm)) != "600" {
		t.Fatalf("temp file mode = %q, want 600", perm)
	}
	stored, err := os.ReadFile(filepath.Join(out, "input"))
	if err != nil {
		t.Fatalf("read input: %v", err)
	}
	if !bytes.Equal(stored, body) {
		t.Fatalf("tesseract saw %q, want the posted image", stored)
	}
	path, err := os.ReadFile(filepath.Join(out, "path"))
	if err != nil {
		t.Fatalf("read path: %v", err)
	}
	if _, err := os.Stat(string(path)); !os.IsNotExist(err) {
		t.Fatalf("temp file %q was not removed (err %v)", path, err)
	}
}

func TestOCRLanguageQueryAndArgument(t *testing.T) {
	tesseract := fakeTesseract(t, `printf 'lang=%s' "$4"`)
	srv := newTestServer(t, func(cfg *serverConfig) { cfg.tesseract = tesseract })

	body := append(append([]byte{}, pngMagic...), []byte("x")...)
	resp := postImage(t, srv, "/ocr?lang=deu", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if text, _ := decodeJSON(t, resp)["text"].(string); text != "lang=deu" {
		t.Fatalf("text = %q, want lang=deu", text)
	}

	// A language that could be mistaken for extra arguments is rejected
	// before tesseract runs.
	resp = postImage(t, srv, "/ocr?lang=deu%3Btouch%20%2Ftmp%2Fpwned", body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for an invalid language", resp.StatusCode)
	}
}

func TestOCRRejectsUnknownMagic(t *testing.T) {
	srv := newTestServer(t, nil)
	resp := postImage(t, srv, "/ocr", []byte("this is not an image"))
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415", resp.StatusCode)
	}
	if msg, _ := decodeJSON(t, resp)["error"].(string); !strings.Contains(msg, "unsupported image") {
		t.Fatalf("error = %q", msg)
	}
}

func TestOCRRejectsOversizeImage(t *testing.T) {
	srv := newTestServer(t, func(cfg *serverConfig) { cfg.maxBytes = 16 })
	body := append(append([]byte{}, pngMagic...), bytes.Repeat([]byte("a"), 64)...)
	resp := postImage(t, srv, "/ocr", body)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
}

func TestOCRTimeout(t *testing.T) {
	tesseract := fakeTesseract(t, `exec sleep 5`)
	srv := newTestServer(t, func(cfg *serverConfig) {
		cfg.tesseract = tesseract
		cfg.timeout = 100 * time.Millisecond
	})
	start := time.Now()
	resp := postImage(t, srv, "/ocr", append(append([]byte{}, pngMagic...), []byte("x")...))
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504", resp.StatusCode)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout took %s, want the 100ms context to stop tesseract", elapsed)
	}
	if msg, _ := decodeJSON(t, resp)["error"].(string); !strings.Contains(msg, "timed out") {
		t.Fatalf("error = %q, want a timeout message", msg)
	}
}

func TestOCRPropagatesTesseractError(t *testing.T) {
	tesseract := fakeTesseract(t, `echo "unable to read traineddata" >&2; exit 1`)
	srv := newTestServer(t, func(cfg *serverConfig) { cfg.tesseract = tesseract })
	resp := postImage(t, srv, "/ocr", append(append([]byte{}, pngMagic...), []byte("x")...))
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if msg, _ := decodeJSON(t, resp)["error"].(string); !strings.Contains(msg, "traineddata") {
		t.Fatalf("error = %q, want tesseract's stderr", msg)
	}
}

func TestOCRMethodNotAllowed(t *testing.T) {
	srv := newTestServer(t, nil)
	resp, err := http.Get(srv.URL + "/ocr")
	if err != nil {
		t.Fatalf("GET /ocr: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", resp.StatusCode)
	}
	if allow := resp.Header.Get("Allow"); allow != http.MethodPost {
		t.Fatalf("Allow = %q, want POST", allow)
	}
}

func TestOCRRateLimited(t *testing.T) {
	srv := newTestServer(t, func(cfg *serverConfig) { cfg.limiter = newLimiter(0, 0) })
	resp := postImage(t, srv, "/ocr", append(append([]byte{}, pngMagic...), []byte("x")...))
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	if retry := resp.Header.Get("Retry-After"); retry == "" {
		t.Fatal("missing Retry-After on 429")
	}
}

func TestDetectImage(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want string
		ok   bool
	}{
		{"png", []byte("\x89PNG\r\n\x1a\nrest"), "image/png", true},
		{"jpeg", []byte{0xff, 0xd8, 0xff, 0xe0}, "image/jpeg", true},
		{"tiff little endian", []byte("II*\x00rest"), "image/tiff", true},
		{"tiff big endian", []byte("MM\x00*rest"), "image/tiff", true},
		{"webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8 "), "image/webp", true},
		{"unknown", []byte("GIF89a"), "", false},
		{"empty", nil, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kind, ok := detectImage(tc.data)
			if ok != tc.ok || kind.contentType != tc.want {
				t.Fatalf("detectImage = (%+v, %v), want (%q, %v)", kind, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestNormalizeLang(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"eng", "eng"},
		{" eng ", "eng"},
		{"eng,deu", "eng+deu"},
		{"eng, deu", "eng+deu"},
	} {
		if got := normalizeLang(tc.in); got != tc.want {
			t.Errorf("normalizeLang(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHealthcheckURL(t *testing.T) {
	for _, tc := range []struct{ addr, want string }{
		{":8080", "http://127.0.0.1:8080/healthz"},
		{"0.0.0.0:9000", "http://127.0.0.1:9000/healthz"},
		{"[::]:8080", "http://127.0.0.1:8080/healthz"},
		{"ocr:8080", "http://ocr:8080/healthz"},
	} {
		if got := healthcheckURL(tc.addr); got != tc.want {
			t.Errorf("healthcheckURL(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

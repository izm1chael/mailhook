package scanners

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestHTTPOCRClient_Success(t *testing.T) {
	var got struct {
		method, path, lang, contentType string
		body                            []byte
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method = r.Method
		got.path = r.URL.Path
		got.lang = r.URL.Query().Get("lang")
		got.contentType = r.Header.Get("Content-Type")
		got.body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"text":"  Account password  ","confidence":0.91,"language":"eng"}`))
	}))
	defer srv.Close()

	client := NewHTTPOCRClient(OCRConfig{
		Endpoint:  srv.URL + "/",
		Timeout:   time.Second,
		MaxBytes:  1024,
		Languages: []string{"eng", "deu"},
	})
	image := []byte("fake-png-bytes")
	text, err := client.ExtractText(context.Background(), image, "image/png")
	if err != nil {
		t.Fatalf("ExtractText: %v", err)
	}
	if text != "Account password" {
		t.Fatalf("text = %q, want trimmed sidecar text", text)
	}
	if got.method != http.MethodPost || got.path != "/ocr" {
		t.Fatalf("request = %s %s, want POST /ocr", got.method, got.path)
	}
	if got.lang != "eng+deu" {
		t.Fatalf("lang query = %q, want eng+deu", got.lang)
	}
	if got.contentType != "image/png" {
		t.Fatalf("content type = %q, want image/png", got.contentType)
	}
	if !bytes.Equal(got.body, image) {
		t.Fatalf("body = %q, want the raw image", got.body)
	}
}

func TestHTTPOCRClient_EndpointAlreadyHasPath(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = w.Write([]byte(`{"text":"x"}`))
	}))
	defer srv.Close()

	client := NewHTTPOCRClient(OCRConfig{Endpoint: srv.URL + "/ocr", Timeout: time.Second})
	if _, err := client.ExtractText(context.Background(), []byte("img"), ""); err != nil {
		t.Fatalf("ExtractText: %v", err)
	}
	if path != "/ocr" {
		t.Fatalf("path = %q, want /ocr (not /ocr/ocr)", path)
	}
}

func TestHTTPOCRClient_Errors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{
			name: "sidecar error field",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"error":"tesseract failed"}`))
			},
			want: "tesseract failed",
		},
		{
			name: "non-200",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("sidecar exploded"))
			},
			want: "502",
		},
		{
			name: "bad JSON",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("not json"))
			},
			want: "invalid sidecar response",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			client := NewHTTPOCRClient(OCRConfig{Endpoint: srv.URL, Timeout: time.Second})
			_, err := client.ExtractText(context.Background(), []byte("img"), "image/png")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// blockingTransport holds a request until its context is done, modelling a
// sidecar that never answers.
type blockingTransport struct{}

func (blockingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestHTTPOCRClient_Timeout(t *testing.T) {
	client := NewHTTPOCRClient(OCRConfig{Endpoint: "http://ocr:8080", Timeout: 50 * time.Millisecond})
	client.client = &http.Client{Transport: blockingTransport{}}
	start := time.Now()
	_, err := client.ExtractText(context.Background(), []byte("img"), "image/png")
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout took %s, want it bounded by the 50ms client timeout", elapsed)
	}
	if !strings.Contains(err.Error(), "request timed out after") {
		t.Fatalf("error = %v, want a timeout message", err)
	}
}

func TestHTTPOCRClient_ContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"text":"late"}`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := NewHTTPOCRClient(OCRConfig{Endpoint: srv.URL, Timeout: time.Second})
	if _, err := client.ExtractText(ctx, []byte("img"), "image/png"); err == nil {
		t.Fatal("expected an error for a cancelled context")
	}
}

func TestHTTPOCRClient_SizeCap(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"text":"x"}`))
	}))
	defer srv.Close()

	client := NewHTTPOCRClient(OCRConfig{Endpoint: srv.URL, Timeout: time.Second, MaxBytes: 8})
	if _, err := client.ExtractText(context.Background(), []byte("123456789"), "image/png"); err == nil ||
		!strings.Contains(err.Error(), "cap is 8") {
		t.Fatalf("error = %v, want a size-cap error", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("oversized image reached the sidecar %d time(s)", hits.Load())
	}
}

func TestHTTPOCRClient_TextCap(t *testing.T) {
	huge := strings.Repeat("A", ocrMaxTextBytes+1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"text":"` + huge + `"}`))
	}))
	defer srv.Close()

	client := NewHTTPOCRClient(OCRConfig{Endpoint: srv.URL, Timeout: time.Second})
	text, err := client.ExtractText(context.Background(), []byte("img"), "image/png")
	if err != nil {
		t.Fatalf("ExtractText: %v", err)
	}
	if len(text) > ocrMaxTextBytes {
		t.Fatalf("text is %d bytes, want at most %d", len(text), ocrMaxTextBytes)
	}
	if !utf8.ValidString(text) {
		t.Fatal("capped text is not valid UTF-8")
	}
}

func TestHTTPOCRClient_InputValidation(t *testing.T) {
	client := NewHTTPOCRClient(OCRConfig{})
	if _, err := client.ExtractText(context.Background(), []byte("img"), ""); err == nil ||
		!strings.Contains(err.Error(), "endpoint not configured") {
		t.Fatalf("error = %v, want a missing-endpoint error", err)
	}
	client = NewHTTPOCRClient(OCRConfig{Endpoint: "http://ocr:8080"})
	if _, err := client.ExtractText(context.Background(), nil, ""); err == nil ||
		!strings.Contains(err.Error(), "empty image") {
		t.Fatalf("error = %v, want an empty-image error", err)
	}
}

func TestHTTPOCRClient_DefaultsClampMaxBytes(t *testing.T) {
	client := NewHTTPOCRClient(OCRConfig{Endpoint: "http://ocr:8080", MaxBytes: 1 << 30})
	if client.maxBytes != ocrMaxImageBytes {
		t.Fatalf("maxBytes = %d, want the 2 MiB hard cap", client.maxBytes)
	}
	if client.timeout != ocrDefaultTimeout {
		t.Fatalf("timeout = %v, want %v", client.timeout, ocrDefaultTimeout)
	}
}

func TestCapOCRText(t *testing.T) {
	// A cut in the middle of a multi-byte rune must back off to its start.
	text := strings.Repeat("é", ocrMaxTextBytes/2+10)
	capped := capOCRText(text)
	if len(capped) > ocrMaxTextBytes {
		t.Fatalf("capped text is %d bytes, want at most %d", len(capped), ocrMaxTextBytes)
	}
	if !utf8.ValidString(capped) {
		t.Fatal("capped text is not valid UTF-8")
	}
}

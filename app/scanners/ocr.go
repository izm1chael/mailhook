package scanners

// OCR client for headless screenshots.
//
// Headless page analysis renders a page in Chromium and captures a PNG. When
// OCR is enabled that PNG is POSTed to a sidecar (cmd/ocrsidecar, a thin
// Tesseract wrapper) and the extracted text is fed back into the same text
// analysis as the rendered DOM. Everything is bounded: image size, request
// timeout and response text, and a failure is a signal, never a scan error.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ocrMaxImageBytes is the hard cap on one screenshot sent to the sidecar
	// (2 MiB, matching the headless screenshot cap).
	ocrMaxImageBytes = 2 << 20
	// ocrMaxTextBytes caps the extracted text kept from a response (64 KiB).
	ocrMaxTextBytes = 64 << 10
	// ocrMaxResponseBytes bounds the JSON envelope read from the sidecar:
	// 64 KiB of text can be several times larger once JSON-escaped.
	ocrMaxResponseBytes = 512 << 10
	ocrDefaultTimeout   = 10 * time.Second
	ocrUserAgent        = "MailHook-OCR/1.0"
)

// OCRClient extracts text from one rendered image. Implementations must be
// safe for concurrent use and must honour ctx.
type OCRClient interface {
	ExtractText(ctx context.Context, image []byte, contentType string) (string, error)
}

// OCRConfig configures HTTPOCRClient. Zero values get the documented
// defaults; MaxBytes is clamped to ocrMaxImageBytes.
type OCRConfig struct {
	Endpoint  string
	Timeout   time.Duration
	MaxBytes  int64
	Languages []string
}

// HTTPOCRClient posts images to POST <endpoint>/ocr as a raw body.
type HTTPOCRClient struct {
	endpoint  string
	languages string
	maxBytes  int64
	timeout   time.Duration
	client    *http.Client
}

// NewHTTPOCRClient builds a client. The endpoint may be a base URL
// (http://ocr:8080) or already end in /ocr.
func NewHTTPOCRClient(cfg OCRConfig) *HTTPOCRClient {
	if cfg.Timeout <= 0 {
		cfg.Timeout = ocrDefaultTimeout
	}
	if cfg.MaxBytes <= 0 || cfg.MaxBytes > ocrMaxImageBytes {
		cfg.MaxBytes = ocrMaxImageBytes
	}
	var languages []string
	for _, lang := range cfg.Languages {
		if lang = strings.TrimSpace(lang); lang != "" {
			languages = append(languages, lang)
		}
	}
	return &HTTPOCRClient{
		endpoint:  strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/"),
		languages: strings.Join(languages, "+"),
		maxBytes:  cfg.MaxBytes,
		timeout:   cfg.Timeout,
		client:    &http.Client{Timeout: cfg.Timeout},
	}
}

// Enabled reports whether the client has an endpoint to talk to.
func (c *HTTPOCRClient) Enabled() bool { return c != nil && c.endpoint != "" }

// requestURL appends /ocr and the optional Tesseract language list.
func (c *HTTPOCRClient) requestURL() string {
	raw := c.endpoint
	if !strings.HasSuffix(raw, "/ocr") {
		raw += "/ocr"
	}
	if c.languages != "" {
		raw += "?lang=" + url.QueryEscape(c.languages)
	}
	return raw
}

// ocrResponse is the sidecar's JSON body.
type ocrResponse struct {
	Text       string  `json:"text"`
	Confidence float64 `json:"confidence,omitempty"`
	Language   string  `json:"language,omitempty"`
	Error      string  `json:"error,omitempty"`
}

// ExtractText sends one image to the sidecar and returns its text, truncated
// to ocrMaxTextBytes. The image is never larger than the configured cap.
func (c *HTTPOCRClient) ExtractText(ctx context.Context, image []byte, contentType string) (string, error) {
	if !c.Enabled() {
		return "", errors.New("ocr: endpoint not configured")
	}
	if len(image) == 0 {
		return "", errors.New("ocr: empty image")
	}
	if int64(len(image)) > c.maxBytes {
		return "", fmt.Errorf("ocr: image is %d bytes, cap is %d", len(image), c.maxBytes)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if contentType == "" {
		contentType = "image/png"
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.requestURL(), bytes.NewReader(image))
	if err != nil {
		return "", fmt.Errorf("ocr: build request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", ocrUserAgent)

	resp, err := c.client.Do(req)
	if err != nil {
		switch {
		case errors.Is(reqCtx.Err(), context.DeadlineExceeded):
			return "", fmt.Errorf("ocr: request timed out after %s: %w", c.timeout, reqCtx.Err())
		case reqCtx.Err() != nil:
			return "", fmt.Errorf("ocr: request cancelled: %w", reqCtx.Err())
		}
		return "", fmt.Errorf("ocr: request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	body, err := io.ReadAll(io.LimitReader(resp.Body, ocrMaxResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("ocr: read response: %w", err)
	}
	if len(body) > ocrMaxResponseBytes {
		return "", fmt.Errorf("ocr: response exceeds %d bytes", ocrMaxResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ocr: sidecar returned %s: %s", resp.Status,
			truncateGraphemes(strings.TrimSpace(string(body)), 200))
	}
	var payload ocrResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("ocr: invalid sidecar response: %w", err)
	}
	if payload.Error != "" {
		return "", fmt.Errorf("ocr: sidecar: %s", truncateGraphemes(payload.Error, 300))
	}
	return capOCRText(payload.Text), nil
}

// capOCRText trims and truncates text to ocrMaxTextBytes without splitting a
// UTF-8 rune.
func capOCRText(text string) string {
	if len(text) > ocrMaxTextBytes {
		cut := ocrMaxTextBytes
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut]
	}
	return strings.TrimSpace(text)
}

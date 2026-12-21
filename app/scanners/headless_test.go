package scanners

// Hermetic tests for OCR of headless screenshots: a fake OCR client stands in
// for the sidecar, no browser or network is involved.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

type fakeOCRClient struct {
	text        string
	err         error
	calls       int
	image       []byte
	contentType string
}

func (f *fakeOCRClient) ExtractText(_ context.Context, image []byte, contentType string) (string, error) {
	f.calls++
	f.image = append([]byte(nil), image...)
	f.contentType = contentType
	if f.err != nil {
		return "", f.err
	}
	return f.text, nil
}

func TestHeadlessOCR_SignalsFromScreenshot(t *testing.T) {
	fake := &fakeOCRClient{text: "Example Bank: sign in with your password at https://evil.test/verify"}
	h := &Headless{opts: headlessOptions{ocr: fake}, protectedDomains: testProtectedBrands()}
	page := HeadlessPageResult{URL: "https://evil.test/", FinalURL: "https://evil.test/"}

	h.ocrScreenshot(context.Background(), &page, []byte("png-bytes"))
	if fake.calls != 1 {
		t.Fatalf("OCR calls = %d, want 1", fake.calls)
	}
	if string(fake.image) != "png-bytes" || fake.contentType != "image/png" {
		t.Fatalf("OCR got image %q type %q, want the PNG bytes as image/png", fake.image, fake.contentType)
	}
	if page.OCRFailed || page.OCRText == "" || page.OCRBytes != len(page.OCRText) {
		t.Fatalf("page OCR fields = failed:%v text:%q bytes:%d", page.OCRFailed, page.OCRText, page.OCRBytes)
	}

	add, signals := collectPageSignals()
	h.analyzePage(page, nil, add)
	for _, token := range []string{"headless_ocr_url", "headless_ocr_credential_terms", "headless_ocr_brand_text"} {
		if _, ok := signals[token]; !ok {
			t.Errorf("missing %s: %v", token, signals)
		}
	}
}

func TestHeadlessOCR_FailureDegradesToToken(t *testing.T) {
	fake := &fakeOCRClient{err: errors.New("sidecar unavailable")}
	h := &Headless{opts: headlessOptions{ocr: fake}, protectedDomains: testProtectedBrands()}
	page := HeadlessPageResult{URL: "https://evil.test/", FinalURL: "https://evil.test/"}

	h.ocrScreenshot(context.Background(), &page, []byte("png-bytes"))
	if !page.OCRFailed || page.OCRText != "" {
		t.Fatalf("page = failed:%v text:%q, want a recorded failure", page.OCRFailed, page.OCRText)
	}

	add, signals := collectPageSignals()
	h.analyzePage(page, nil, add)
	if _, ok := signals["headless_ocr_failed"]; !ok {
		t.Fatalf("missing headless_ocr_failed: %v", signals)
	}
	for token := range signals {
		if strings.HasPrefix(token, "headless_ocr_") && token != "headless_ocr_failed" {
			t.Errorf("failure also produced %s", token)
		}
	}
	if verdict, _ := classifyPageSignals([]PageSignal{{Token: "headless_ocr_failed"}}); verdict != "clean" {
		t.Fatalf("verdict = %q, want clean for an OCR failure alone", verdict)
	}
}

func TestHeadlessOCR_DisabledSkipsEverything(t *testing.T) {
	h := &Headless{opts: headlessOptions{}, protectedDomains: testProtectedBrands()}
	page := HeadlessPageResult{URL: "https://evil.test/", FinalURL: "https://evil.test/"}
	h.ocrScreenshot(context.Background(), &page, []byte("png-bytes"))
	if page.OCRFailed || page.OCRText != "" {
		t.Fatalf("disabled OCR changed the page: %+v", page)
	}

	// Even text set by another path is not analysed while OCR is disabled.
	page.OCRText = "Example Bank password https://evil.test/"
	add, signals := collectPageSignals()
	h.analyzePage(page, nil, add)
	for token := range signals {
		if strings.HasPrefix(token, "headless_ocr_") {
			t.Errorf("disabled OCR produced %s", token)
		}
	}
}

func TestHeadlessOCR_BrandOnOwnDomainNotFlagged(t *testing.T) {
	h := &Headless{opts: headlessOptions{ocr: &fakeOCRClient{}}, protectedDomains: testProtectedBrands()}
	page := HeadlessPageResult{
		URL: "https://example.com/", FinalURL: "https://example.com/",
		OCRText: "Example Bank sign in",
	}
	add, signals := collectPageSignals()
	h.analyzePage(page, nil, add)
	if _, ok := signals["headless_ocr_brand_text"]; ok {
		t.Fatalf("brand flagged on its own domain: %v", signals)
	}
}

func TestHeadlessOCR_SkeletonLookalike(t *testing.T) {
	// Cyrillic Е skeletons to ASCII "e", so the raw text does not contain
	// "example" but the confusable skeleton does.
	h := &Headless{opts: headlessOptions{ocr: &fakeOCRClient{}}, protectedDomains: testProtectedBrands()}
	page := HeadlessPageResult{
		URL: "https://evil.test/", FinalURL: "https://evil.test/",
		OCRText: "Еxample Bank sign in",
	}
	add, signals := collectPageSignals()
	h.analyzePage(page, nil, add)
	if detail := signals["headless_ocr_brand_text"]; !strings.Contains(detail, "lookalike") {
		t.Fatalf("headless_ocr_brand_text = %q, want a lookalike match (signals %v)", detail, signals)
	}
}

func TestHeadlessOCR_PayloadDoesNotPersistText(t *testing.T) {
	page := HeadlessPageResult{URL: "https://a.test/", OCRText: "secret account number", OCRFailed: true, OCRBytes: 21}
	raw, err := json.Marshal(headlessPayload([]HeadlessPageResult{page}, nil))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "secret account number") {
		t.Fatalf("OCR text was persisted: %s", raw)
	}
	if !strings.Contains(string(raw), `"ocr_failed":true`) || !strings.Contains(string(raw), `"ocr_bytes":21`) {
		t.Fatalf("OCR metadata missing from payload: %s", raw)
	}
}

// TestHeadlessBrowser_OCRUsesFakeClient goes through the real render path
// (needs Chromium) with a fake OCR client: the captured PNG must reach the
// client and its text must become signals. The real sidecar is never used.
func TestHeadlessBrowser_OCRUsesFakeClient(t *testing.T) {
	chromiumForTest(t)
	scanner := newHeadlessTestScanner(t, nil)
	fake := &fakeOCRClient{text: "Example Bank: sign in with your password at https://evil.test/verify"}
	scanner.opts.ocr = fake

	srv := headlessTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><body><h1>Welcome</h1></body></html>`)
	}))
	res := scanOneURL(t, scanner, srv.URL)
	if fake.calls != 1 {
		t.Fatalf("OCR calls = %d, want 1", fake.calls)
	}
	if !bytes.HasPrefix(fake.image, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatalf("OCR received %d bytes that are not a PNG", len(fake.image))
	}
	signals, _ := headlessMatches(t, res)
	for _, token := range []string{"headless_ocr_url", "headless_ocr_credential_terms", "headless_ocr_brand_text"} {
		if _, ok := signals[token]; !ok {
			t.Errorf("missing %s: %v", token, signals)
		}
	}
}

func TestFirstOCRURL(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"visit https://evil.test/verify.", "https://evil.test/verify"},
		// safePageURL drops query and fragment from stored evidence.
		{"(http://evil.test/a?b=c), then", "http://evil.test/a"},
		{"no url here", ""},
		{"http:// broken", ""},
	} {
		if got := firstOCRURL(tc.in); got != tc.want {
			t.Errorf("firstOCRURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

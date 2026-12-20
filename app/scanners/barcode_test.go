package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/oned"

	"github.com/izm1chael/mailhook/pipeline"
)

// barcodeTestMatrixImage renders a gozxing bit matrix as a black-on-white
// paletted image.
func barcodeTestMatrixImage(m *gozxing.BitMatrix) image.Image {
	img := image.NewPaletted(
		image.Rect(0, 0, m.GetWidth(), m.GetHeight()),
		color.Palette{color.White, color.Black},
	)
	for y := 0; y < m.GetHeight(); y++ {
		for x := 0; x < m.GetWidth(); x++ {
			if m.Get(x, y) {
				img.SetColorIndex(x, y, 1)
			}
		}
	}
	return img
}

func barcodeTestPNG(t *testing.T, w gozxing.Writer, format gozxing.BarcodeFormat, content string) []byte {
	t.Helper()
	m, err := w.Encode(content, format, 400, 120, nil)
	if err != nil {
		t.Fatalf("encode %v %q: %v", format, content, err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, barcodeTestMatrixImage(m)); err != nil {
		t.Fatalf("encode PNG: %v", err)
	}
	return buf.Bytes()
}

// TestBarcodeDecodesSupportedFormats round-trips each supported symbology
// through its gozxing writer and the scanner's decoder set.
func TestBarcodeDecodesSupportedFormats(t *testing.T) {
	cases := []struct {
		name    string
		writer  gozxing.Writer
		format  gozxing.BarcodeFormat
		content string
		want    string
	}{
		{"code128", oned.NewCode128Writer(), gozxing.BarcodeFormat_CODE_128, "https://phish.example/abc", "CODE_128"},
		{"code39", oned.NewCode39Writer(), gozxing.BarcodeFormat_CODE_39, "HELLO-123", "CODE_39"},
		{"ean13", oned.NewEAN13Writer(), gozxing.BarcodeFormat_EAN_13, "4006381333931", "EAN_13"},
		{"itf", oned.NewITFWriter(), gozxing.BarcodeFormat_ITF, "1234567890", "ITF"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := tc.writer.Encode(tc.content, tc.format, 400, 120, nil)
			if err != nil {
				t.Fatalf("encode barcode: %v", err)
			}
			hits := barcodeDecode(barcodeTestMatrixImage(m))
			for _, h := range hits {
				if h.Text == tc.content && h.Format == tc.want {
					return
				}
			}
			t.Fatalf("decoded %+v, want %s %q", hits, tc.want, tc.content)
		})
	}
}

// TestBarcodeScanURLIsSuspicious verifies the scanner verdict for a URL-bearing
// barcode carried in a PNG attachment.
func TestBarcodeScanURLIsSuspicious(t *testing.T) {
	raw := barcodeTestPNG(t, oned.NewCode128Writer(), gozxing.BarcodeFormat_CODE_128, "https://phish.example/payload")
	s := NewBarcode()
	res := s.Scan(context.Background(), &pipeline.Email{Attachments: []pipeline.Attachment{{
		Filename:    "label.png",
		ContentType: "image/png",
		SizeBytes:   int64(len(raw)),
		Raw:         raw,
	}}})
	if res.Verdict != "suspicious" || res.Score < 50 {
		t.Fatalf("verdict = %q score = %v, want suspicious >= 50", res.Verdict, res.Score)
	}
	var hits []BarcodeHit
	if err := json.Unmarshal(res.Matches, &hits); err != nil {
		t.Fatalf("matches are not []BarcodeHit: %v", err)
	}
	if len(hits) != 1 || hits[0].Text != "https://phish.example/payload" || hits[0].Format != "CODE_128" {
		t.Fatalf("hits = %+v", hits)
	}
}

// TestBarcodeScanProductCodeIsClean verifies a non-URL payload is reported
// without a suspicious verdict.
func TestBarcodeScanProductCodeIsClean(t *testing.T) {
	raw := barcodeTestPNG(t, oned.NewEAN13Writer(), gozxing.BarcodeFormat_EAN_13, "4006381333931")
	res := NewBarcode().Scan(context.Background(), &pipeline.Email{Attachments: []pipeline.Attachment{{
		Filename:    "product.png",
		ContentType: "image/png",
		SizeBytes:   int64(len(raw)),
		Raw:         raw,
	}}})
	if res.Verdict != "clean" {
		t.Fatalf("verdict = %q, want clean (%s)", res.Verdict, res.Detail)
	}
}

// TestBarcodeSniffedTypeAndSkips verifies the attachment gate uses the sniffed
// type when the claimed type lies, and that non-images are skipped.
func TestBarcodeSniffedTypeAndSkips(t *testing.T) {
	raw := barcodeTestPNG(t, oned.NewCode128Writer(), gozxing.BarcodeFormat_CODE_128, "https://phish.example/sniffed")
	s := NewBarcode()
	res := s.Scan(context.Background(), &pipeline.Email{Attachments: []pipeline.Attachment{{
		Filename:     "notes.txt",
		ContentType:  "text/plain",
		DetectedType: "image/png",
		SizeBytes:    int64(len(raw)),
		Raw:          raw,
	}}})
	if res.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious via sniffed image type (%s)", res.Verdict, res.Detail)
	}

	res = s.Scan(context.Background(), &pipeline.Email{Attachments: []pipeline.Attachment{{
		Filename:    "doc.pdf",
		ContentType: "application/pdf",
		SizeBytes:   4,
		Raw:         []byte("%PDF"),
	}}})
	if res.Verdict != "clean" {
		t.Fatalf("verdict = %q, want clean for non-image attachment", res.Verdict)
	}
}

func TestBarcodeDisabled(t *testing.T) {
	s := NewBarcode()
	s.SetEnabled(false)
	res := s.Scan(context.Background(), &pipeline.Email{})
	if res.Verdict != "skip" {
		t.Fatalf("verdict = %q, want skip", res.Verdict)
	}
}

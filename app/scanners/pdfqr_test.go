package scanners

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/izm1chael/mailhook/pipeline"
)

func pdfQRTestImage(t *testing.T, content string, size int) image.Image {
	t.Helper()
	matrix, err := qrcode.NewQRCodeWriter().Encode(content, gozxing.BarcodeFormat_QR_CODE, size, size, nil)
	if err != nil {
		t.Fatalf("encode QR: %v", err)
	}
	img := image.NewPaletted(
		image.Rect(0, 0, matrix.GetWidth(), matrix.GetHeight()),
		color.Palette{color.White, color.Black},
	)
	for y := 0; y < matrix.GetHeight(); y++ {
		for x := 0; x < matrix.GetWidth(); x++ {
			if matrix.Get(x, y) {
				img.SetColorIndex(x, y, 1)
			}
		}
	}
	return img
}

// pdfQRTestPDF wraps img as an image XObject. filter is "flate" or "jpeg";
// predictor adds a PNG Up-predictor to the Flate stream.
func pdfQRTestPDF(t *testing.T, img image.Image, filter string, predictor bool, extra string) []byte {
	t.Helper()
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()

	var stream []byte
	dictFilter := ""
	switch filter {
	case "flate":
		raw := make([]byte, 0, w*h*3)
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				r, g, bl, _ := img.At(x, y).RGBA()
				raw = append(raw, byte(r>>8), byte(g>>8), byte(bl>>8))
			}
		}
		if predictor {
			filtered := make([]byte, 0, h*(w*3+1))
			prev := make([]byte, w*3)
			for y := 0; y < h; y++ {
				row := raw[y*w*3 : (y+1)*w*3]
				filtered = append(filtered, 2) // PNG Up
				for i := range row {
					filtered = append(filtered, row[i]-prev[i])
				}
				copy(prev, row)
			}
			raw = filtered
		}
		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)
		if _, err := zw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		stream = zbuf.Bytes()
		dictFilter = "/Filter /FlateDecode"
		if predictor {
			dictFilter += fmt.Sprintf(" /DecodeParms << /Predictor 15 /Colors 3 /Columns %d >>", w)
		}
	case "jpeg":
		var jbuf bytes.Buffer
		if err := jpeg.Encode(&jbuf, img, &jpeg.Options{Quality: 100}); err != nil {
			t.Fatal(err)
		}
		stream = jbuf.Bytes()
		dictFilter = "/Filter /DCTDecode"
	default:
		t.Fatalf("unknown filter %q", filter)
	}

	var out bytes.Buffer
	fmt.Fprintf(&out,
		"%%PDF-1.4\n1 0 obj\n<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 %s /Length %d >>\nstream\n",
		w, h, dictFilter, len(stream))
	out.Write(stream)
	out.WriteString("\nendstream\nendobj\n")
	out.WriteString(extra)
	out.WriteString("\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
	return out.Bytes()
}

func pdfQRTestScan(t *testing.T, s *PDFQR, raw []byte) (pipeline.ScanResult, []PDFQRHit) {
	t.Helper()
	r := s.Scan(context.Background(), &pipeline.Email{
		Attachments: []pipeline.Attachment{{
			Filename:    "qr.pdf",
			Extension:   ".pdf",
			ContentType: "application/pdf",
			Raw:         raw,
		}},
	})
	var hits []PDFQRHit
	if len(r.Matches) > 0 {
		if err := json.Unmarshal(r.Matches, &hits); err != nil {
			t.Fatalf("matches are not []PDFQRHit: %v (%s)", err, r.Matches)
		}
	}
	return r, hits
}

func TestPDFQRDecodesFlateImage(t *testing.T) {
	const want = "https://example.com/qr-flate"
	img := pdfQRTestImage(t, want, 256)
	r, hits := pdfQRTestScan(t, NewPDFQR(), pdfQRTestPDF(t, img, "flate", false, ""))
	if r.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious (%+v)", r.Verdict, hits)
	}
	if len(hits) == 0 || hits[0].URL != want || hits[0].Source != "image" {
		t.Fatalf("hits = %+v, want image hit %q", hits, want)
	}
}

func TestPDFQRDecodesFlateImageWithPredictor(t *testing.T) {
	const want = "https://example.com/qr-predictor"
	img := pdfQRTestImage(t, want, 256)
	_, hits := pdfQRTestScan(t, NewPDFQR(), pdfQRTestPDF(t, img, "flate", true, ""))
	if len(hits) == 0 || hits[0].URL != want {
		t.Fatalf("hits = %+v, want %q", hits, want)
	}
}

func TestPDFQRDecodesDCTImage(t *testing.T) {
	const want = "https://example.com/qr-jpeg"
	img := pdfQRTestImage(t, want, 256)
	r, hits := pdfQRTestScan(t, NewPDFQR(), pdfQRTestPDF(t, img, "jpeg", false, ""))
	if r.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious (%+v)", r.Verdict, hits)
	}
	if len(hits) == 0 || hits[0].URL != want {
		t.Fatalf("hits = %+v, want %q", hits, want)
	}
}

func TestPDFQRPNGSourceImageStillDecodes(t *testing.T) {
	// The QR is generated and round-tripped through PNG (as a real-world
	// generator would), then embedded as PDF RGB samples.
	const want = "https://example.com/qr-png"
	source := pdfQRTestImage(t, want, 256)
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, source); err != nil {
		t.Fatal(err)
	}
	decoded, err := png.Decode(&pngBuf)
	if err != nil {
		t.Fatal(err)
	}
	_, hits := pdfQRTestScan(t, NewPDFQR(), pdfQRTestPDF(t, decoded, "flate", false, ""))
	if len(hits) == 0 || hits[0].URL != want {
		t.Fatalf("hits = %+v, want %q", hits, want)
	}
}

func TestPDFQRTextFallback(t *testing.T) {
	raw := []byte("%PDF-1.4\n1 0 obj << /Type /Annot /Contents (Scan the QR code) /A << /S /URI /URI (https://example.com/scan-me) >> >> endobj\n%%EOF\n")
	r, hits := pdfQRTestScan(t, NewPDFQR(), raw)
	if r.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious (%+v)", r.Verdict, hits)
	}
	if len(hits) == 0 || hits[0].URL != "https://example.com/scan-me" || hits[0].Source != "text" {
		t.Fatalf("hits = %+v, want text hit", hits)
	}
}

func TestPDFQRTextFallbackIgnoresUnrelatedURI(t *testing.T) {
	raw := []byte("%PDF-1.4\n1 0 obj << /A << /S /URI /URI (https://example.com/plain-link) >> >> endobj\n%%EOF\n")
	r, hits := pdfQRTestScan(t, NewPDFQR(), raw)
	if r.Verdict != "clean" || len(hits) != 0 {
		t.Fatalf("verdict = %q hits = %+v, want clean", r.Verdict, hits)
	}
}

func TestPDFQRMalformedInputsDoNotPanic(t *testing.T) {
	cases := [][]byte{
		nil,
		[]byte("%PDF-1.4"),
		[]byte("%PDF-1.4\nstream\njunk without endstream"),
		[]byte("%PDF-1.4\nstream\n\x00\x01\x02\nendstream"),
		[]byte("%PDF-1.4\n/URI (\n%%EOF"),
	}
	s := NewPDFQR()
	for i, raw := range cases {
		r, _ := pdfQRTestScan(t, s, raw)
		if r.Scanner != "pdfqr" {
			t.Fatalf("case %d: scanner = %q", i, r.Scanner)
		}
	}
}

func TestPDFQRDisabled(t *testing.T) {
	s := NewPDFQR()
	s.SetEnabled(false)
	r, _ := pdfQRTestScan(t, s, pdfQRTestPDF(t, pdfQRTestImage(t, "https://example.com/x", 128), "flate", false, ""))
	if r.Verdict != "skip" {
		t.Fatalf("verdict = %q, want skip", r.Verdict)
	}
}

func TestPDFAvgMatchesIntegerAverage(t *testing.T) {
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			want := byte((a + b) / 2)
			if got := pdfAvg(byte(a), byte(b)); got != want {
				t.Fatalf("pdfAvg(%d, %d) = %d, want %d", a, b, got, want)
			}
		}
	}
}

func TestPDFUnpredictRejectsOutOfRangePredictor(t *testing.T) {
	// 16 used to truncate to filter 6, and 266 used to alias to filter 0.
	for _, predictor := range []int{16, 266} {
		if _, ok := pdfUnpredict([]byte{1, 2}, 2, 1, 1, predictor); ok {
			t.Fatalf("predictor %d was accepted", predictor)
		}
	}
}

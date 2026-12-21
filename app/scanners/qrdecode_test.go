package scanners

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/izm1chael/mailhook/pipeline"
	enterprisePolicy "github.com/izm1chael/mailhook/policy"
)

// qrDecodeTestImage renders payload as a QR code on a white background.
func qrDecodeTestImage(t *testing.T, payload string, size int) image.Image {
	t.Helper()
	matrix, err := qrcode.NewQRCodeWriter().Encode(payload, gozxing.BarcodeFormat_QR_CODE, size, size, nil)
	if err != nil {
		t.Fatalf("encode QR: %v", err)
	}
	img := image.NewGray(image.Rect(0, 0, matrix.GetWidth(), matrix.GetHeight()))
	for y := 0; y < matrix.GetHeight(); y++ {
		for x := 0; x < matrix.GetWidth(); x++ {
			v := uint8(255)
			if matrix.Get(x, y) {
				v = 0
			}
			img.SetGray(x, y, color.Gray{Y: v})
		}
	}
	return img
}

// invertQRTestImage swaps light and dark, as a dark-themed screenshot would.
func invertQRTestImage(img image.Image) image.Image {
	b := img.Bounds()
	out := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			r, g, bl, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			out.SetRGBA(x, y, color.RGBA{
				R: 255 - uint8(r>>8),
				G: 255 - uint8(g>>8),
				B: 255 - uint8(bl>>8),
				A: 255,
			})
		}
	}
	return out
}

// rotateQRTestImage rotates img clockwise by 90, 180 or 270 degrees.
func rotateQRTestImage(img image.Image, deg int) image.Image {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	var out *image.RGBA
	if deg == 90 || deg == 270 {
		out = image.NewRGBA(image.Rect(0, 0, h, w))
	} else {
		out = image.NewRGBA(image.Rect(0, 0, w, h))
	}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var dx, dy int
			switch deg {
			case 90:
				dx, dy = h-1-y, x
			case 180:
				dx, dy = w-1-x, h-1-y
			case 270:
				dx, dy = y, w-1-x
			}
			out.Set(dx, dy, img.At(b.Min.X+x, b.Min.Y+y))
		}
	}
	return out
}

func TestDecodeQRImage_Inverted(t *testing.T) {
	const payload = "https://inverted.example/qr"
	text, variant := decodeQRImage(invertQRTestImage(qrDecodeTestImage(t, payload, 256)))
	if text != payload {
		t.Fatalf("text = %q, want %q", text, payload)
	}
	if variant != "inverted" {
		t.Fatalf("variant = %q, want inverted", variant)
	}
}

func TestDecodeQRImage_Rotated(t *testing.T) {
	const payload = "https://rotated.example/qr"
	for _, deg := range []int{90, 180, 270} {
		img := rotateQRTestImage(qrDecodeTestImage(t, payload, 256), deg)
		if text, _ := decodeQRImage(img); text != payload {
			t.Errorf("rotate %d: text = %q, want %q", deg, text, payload)
		}
	}
}

func TestDecodeQRImage_SmallImage(t *testing.T) {
	const payload = "https://small.example/qr"
	// Under qrUpscaleMaxDim, so the 2x retry is available if the plain
	// decode of the tiny bitmap fails.
	if text, _ := decodeQRImage(qrDecodeTestImage(t, payload, 96)); text != payload {
		t.Fatalf("text = %q, want %q", text, payload)
	}
}

func TestDecodeQRImage_BoundedVariants(t *testing.T) {
	const payload = "https://bounded.example/qr"
	img := invertQRTestImage(qrDecodeTestImage(t, payload, 256))
	// One attempt means the original only: an inverted code must not decode.
	if text, _ := pipeline.DecodeQRImage(img, 1); text != "" {
		t.Fatalf("maxVariants=1 decoded %q, want no attempt beyond the original", text)
	}
}

func TestDecodeQRImage_NonQR(t *testing.T) {
	img := image.NewGray(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			img.SetGray(x, y, color.Gray{Y: uint8((x * 4) % 255)})
		}
	}
	if text, variant := decodeQRImage(img); text != "" || variant != "" {
		t.Fatalf("non-QR image decoded as %q (%q)", text, variant)
	}
}

func TestQRURLsFromImageBytes(t *testing.T) {
	const payload = "https://bytes.example/qr"
	var buf bytes.Buffer
	if err := png.Encode(&buf, qrDecodeTestImage(t, payload, 256)); err != nil {
		t.Fatal(err)
	}
	got := QRURLsFromImageBytes(buf.Bytes())
	if len(got) != 1 || got[0] != payload {
		t.Fatalf("QRURLsFromImageBytes = %v, want [%s]", got, payload)
	}
	if got := QRURLsFromImageBytes([]byte("not an image")); got != nil {
		t.Fatalf("garbage decoded as %v, want nil", got)
	}
}

// TestQRURLsFromImageBytes_Screenshot places a QR inside a large screenshot-
// sized canvas, the shape the headless scanner would feed in.
func TestQRURLsFromImageBytes_Screenshot(t *testing.T) {
	const payload = "https://shot.example/qr"
	canvas := image.NewRGBA(image.Rect(0, 0, 800, 600))
	draw.Draw(canvas, canvas.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	code := qrDecodeTestImage(t, payload, 200)
	draw.Draw(canvas, image.Rect(300, 200, 500, 400), code, code.Bounds().Min, draw.Src)

	var buf bytes.Buffer
	if err := png.Encode(&buf, canvas); err != nil {
		t.Fatal(err)
	}
	got := QRURLsFromImageBytes(buf.Bytes())
	if len(got) != 1 || got[0] != payload {
		t.Fatalf("QRURLsFromImageBytes = %v, want [%s]", got, payload)
	}
}

func TestPDFQRInvertedImageReportsPolicyToken(t *testing.T) {
	const want = "https://example.com/qr-inverted"
	img := invertQRTestImage(pdfQRTestImage(t, want, 256))
	r, hits := pdfQRTestScan(t, NewPDFQR(), pdfQRTestPDF(t, img, "flate", false, ""))
	if len(hits) == 0 || hits[0].URL != want {
		t.Fatalf("hits = %+v, want %q", hits, want)
	}
	if hits[0].Type != QRSignalInvertedDecoded {
		t.Fatalf("hit type = %q, want %q", hits[0].Type, QRSignalInvertedDecoded)
	}
	found := false
	for _, token := range enterprisePolicy.ParseSignalTypes(r.Matches) {
		if token == QRSignalInvertedDecoded {
			found = true
		}
	}
	if !found {
		t.Fatalf("policy tokens %v do not contain %q", enterprisePolicy.ParseSignalTypes(r.Matches), QRSignalInvertedDecoded)
	}
}

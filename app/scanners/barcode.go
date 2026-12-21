package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"strings"
	"sync/atomic"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/oned"

	"github.com/izm1chael/mailhook/pipeline"
)

// Bounds for 1D barcode extraction from image attachments.
const (
	barcodeMaxImageBytes = 4 << 20 // max bytes of one attachment examined
	barcodeMaxDimension  = 4096    // max width or height of a decoded image
	barcodeMaxCodes      = 16      // max barcodes reported per email
)

// barcodeReader pairs a stable format name with a gozxing 1D reader.
type barcodeReader struct {
	format string
	reader gozxing.Reader
}

// barcodeReaders is the set of 1D symbologies decoded per image. Every reader
// is tried because a bitmap does not say which symbology it carries; a Code 39
// symbol is not decodable by the Code 128 reader and vice versa. The order
// decides the reported format when two readers decode the same text.
func barcodeReaders() []barcodeReader {
	return []barcodeReader{
		{"CODE_128", oned.NewCode128Reader()},
		{"CODE_39", oned.NewCode39Reader()},
		{"EAN_13", oned.NewEAN13Reader()},
		{"ITF", oned.NewITFReader()},
	}
}

// Barcode decodes 1D barcodes (Code 128, Code 39, EAN-13, ITF) from image
// attachments. Like a QR code, a barcode can carry a URL that no body or
// header scanner ever sees.
type Barcode struct{ enabled atomic.Bool }

// BarcodeHit is one decoded barcode.
type BarcodeHit struct {
	Filename string `json:"filename"`
	Format   string `json:"format"`
	Text     string `json:"text"`
}

// NewBarcode creates an enabled Barcode scanner.
func NewBarcode() *Barcode {
	s := &Barcode{}
	s.enabled.Store(true)
	return s
}

func (s *Barcode) Name() string      { return "barcode" }
func (s *Barcode) IsEnabled() bool   { return s.enabled.Load() }
func (s *Barcode) SetEnabled(v bool) { s.enabled.Store(v) }

// Scan decodes barcodes from every image attachment and reports a suspicious
// verdict when a payload is a URL (or a bare "www." host). Non-URL payloads
// (product codes) are reported as clean with their decoded text as evidence.
func (s *Barcode) Scan(ctx context.Context, e *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}

	var hits []BarcodeHit
	seen := make(map[string]struct{})
	for _, att := range e.Attachments {
		if ctx.Err() != nil || len(hits) >= barcodeMaxCodes {
			break
		}
		if !barcodeImageAttachment(att) || len(att.Raw) == 0 || att.SizeBytes > barcodeMaxImageBytes {
			continue
		}
		img, ok := barcodeDecodeImage(att.Raw)
		if !ok {
			continue
		}
		for _, hit := range barcodeDecode(img) {
			if _, dup := seen[hit.Text]; dup {
				continue
			}
			seen[hit.Text] = struct{}{}
			hit.Filename = att.Filename
			hits = append(hits, hit)
			if len(hits) >= barcodeMaxCodes {
				break
			}
		}
	}

	if len(hits) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no 1D barcode decoded"}
	}

	matches, _ := json.Marshal(hits)
	var urls int
	formats := make([]string, 0, len(hits))
	firstURL := ""
	for _, hit := range hits {
		formats = append(formats, hit.Format)
		if barcodeURL(hit.Text) {
			urls++
			if firstURL == "" {
				firstURL = hit.Text
			}
		}
	}
	if urls == 0 {
		return pipeline.ScanResult{
			Scanner: s.Name(),
			Verdict: "clean",
			Detail:  "1D barcode(s) decoded without URL payload: " + strings.Join(formats, ", "),
			Matches: matches,
		}
	}
	return pipeline.ScanResult{
		Scanner: s.Name(),
		Verdict: "suspicious",
		Score:   55,
		Detail:  fmt.Sprintf("%d URL-bearing barcode(s), first: %s", urls, truncateBarcodeText(firstURL)),
		Matches: matches,
	}
}

// barcodeImageAttachment reports whether an attachment may hold a barcode
// image, by claimed or sniffed type. Both are consulted so a lying extension
// does not hide an image.
func barcodeImageAttachment(att pipeline.Attachment) bool {
	for _, ct := range []string{att.ContentType, att.DetectedType} {
		ct = strings.ToLower(strings.TrimSpace(ct))
		if idx := strings.IndexByte(ct, ';'); idx >= 0 {
			ct = strings.TrimSpace(ct[:idx])
		}
		if strings.HasPrefix(ct, "image/") {
			return true
		}
	}
	return false
}

// barcodeDecodeImage bounds the image by its header before allocating the full
// bitmap (decompression-bomb protection) and decodes it with the decoders
// registered for this package.
func barcodeDecodeImage(raw []byte) (image.Image, bool) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, false
	}
	if cfg.Width > barcodeMaxDimension || cfg.Height > barcodeMaxDimension {
		return nil, false
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, false
	}
	return img, true
}

// barcodeDecode tries every supported 1D reader against one image and returns
// the plausible payloads. A payload is plausible when it is printable and at
// least four bytes long: shorter or binary output is a misread, not a code.
func barcodeDecode(img image.Image) []BarcodeHit {
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return nil
	}
	var hits []BarcodeHit
	seen := make(map[string]struct{})
	for _, br := range barcodeReaders() {
		res, err := br.reader.Decode(bmp, nil)
		if err != nil {
			continue
		}
		text := strings.TrimSpace(res.GetText())
		if !barcodePayloadPlausible(text) {
			continue
		}
		if _, dup := seen[text]; dup {
			continue
		}
		seen[text] = struct{}{}
		hits = append(hits, BarcodeHit{Format: br.format, Text: text})
	}
	return hits
}

// barcodePayloadPlausible rejects misreads: short strings and strings with
// control or non-printable runes.
func barcodePayloadPlausible(text string) bool {
	if len(text) < 4 {
		return false
	}
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// barcodeURL reports whether a barcode payload is a URL or a bare host a
// phone would open.
func barcodeURL(text string) bool {
	t := strings.ToLower(strings.TrimSpace(text))
	return strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") || strings.HasPrefix(t, "www.")
}

// truncateBarcodeText bounds a payload for the human-readable detail.
func truncateBarcodeText(text string) string {
	if len(text) <= 120 {
		return text
	}
	return text[:120] + "…"
}

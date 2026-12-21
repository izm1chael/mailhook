package scanners

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"image"
	_ "image/jpeg" // register the JPEG decoder used by DCTDecode image XObjects
	"io"
	"strings"
	"sync/atomic"
	"time"

	_ "golang.org/x/image/bmp"  // register BMP decoding for image XObjects
	_ "golang.org/x/image/tiff" // register TIFF decoding for image XObjects
	_ "golang.org/x/image/webp" // register WebP decoding for image XObjects

	"github.com/izm1chael/mailhook/pipeline"
)

// Bounds and limits for QR extraction from PDFs.
const (
	pdfQRMaxImages     = 32
	pdfQRMaxImageBytes = 8 << 20
	pdfQRMaxInflated   = 16 << 20
	pdfQRMaxDimension  = 4096
	pdfQRMaxURLs       = 32
	pdfQRTimeout       = 5 * time.Second
	pdfQRTextWindow    = 300
	pdfQRDictWindow    = 8192
)

// PDFQR extracts embedded image XObjects from PDF attachments and decodes QR
// codes from them. When no image decodes, it falls back to /URI actions that
// appear near QR-like text ("scan", "qr") in the raw PDF.
type PDFQR struct{ enabled atomic.Bool }

// PDFQRHit is one URL recovered from a PDF, with the source that produced it.
type PDFQRHit struct {
	URL    string `json:"url"`
	Source string `json:"source"` // image | text
	// Type is the policy signal token describing how an image decoded, for
	// example qr_inverted_decoded when inverted colours were needed. Empty
	// for the text fallback.
	Type string `json:"type,omitempty"`
}

// NewPDFQR creates an enabled PDFQR scanner.
func NewPDFQR() *PDFQR {
	s := &PDFQR{}
	s.enabled.Store(true)
	return s
}

func (s *PDFQR) Name() string      { return "pdfqr" }
func (s *PDFQR) IsEnabled() bool   { return s.enabled.Load() }
func (s *PDFQR) SetEnabled(v bool) { s.enabled.Store(v) }

// Scan decodes QR URLs from image XObjects in every PDF attachment. The work
// is bounded in images, bytes, dimensions and wall-clock time.
func (s *PDFQR) Scan(ctx context.Context, e *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	ctx, cancel := context.WithTimeout(ctx, pdfQRTimeout)
	defer cancel()

	var hits []PDFQRHit
	seen := make(map[string]struct{})
	for _, att := range e.Attachments {
		if ctx.Err() != nil {
			break
		}
		if !pdfAttachment(att) || len(att.Raw) == 0 {
			continue
		}
		data := att.Raw
		if len(data) > pdfScanByteLimit {
			data = data[:pdfScanByteLimit]
		}
		found := pdfQRURLsFromImages(ctx, data)
		if len(found) == 0 {
			for _, u := range pdfQRTextFallback(ctx, data) {
				found = append(found, PDFQRHit{URL: u, Source: "text"})
			}
		}
		for _, hit := range found {
			if len(hits) >= pdfQRMaxURLs {
				break
			}
			if _, ok := seen[hit.URL]; ok {
				continue
			}
			seen[hit.URL] = struct{}{}
			hits = append(hits, hit)
		}
	}

	if len(hits) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no QR or QR-adjacent URLs"}
	}
	matches, _ := json.Marshal(hits)
	return pipeline.ScanResult{
		Scanner: s.Name(),
		Verdict: "suspicious",
		Score:   55,
		Detail:  fmt.Sprintf("%d URL(s) recovered from PDF, first: %s", len(hits), hits[0].URL),
		Matches: matches,
	}
}

// pdfStream is one raw PDF stream with a window of the dictionary that
// preceded it.
type pdfStream struct {
	dict []byte
	data []byte
}

// pdfNextStream locates the next "stream ... endstream" pair at or after pos.
// It never scans unbounded: the dictionary window is capped and a missing
// endstream terminates the walk.
func pdfNextStream(data []byte, pos int) (pdfStream, int, bool) {
	for pos < len(data) {
		idx := bytes.Index(data[pos:], []byte("stream"))
		if idx < 0 {
			return pdfStream{}, len(data), false
		}
		start := pos + idx
		// Skip the "stream" inside "endstream".
		if start >= 3 && bytes.Equal(data[start-3:start], []byte("end")) {
			pos = start + len("stream")
			continue
		}
		ds := start + len("stream")
		if ds < len(data) && data[ds] == '\r' {
			ds++
		}
		if ds < len(data) && data[ds] == '\n' {
			ds++
		} else {
			pos = start + len("stream")
			continue
		}
		end := bytes.Index(data[ds:], []byte("endstream"))
		if end < 0 {
			return pdfStream{}, len(data), false
		}
		dataEnd := ds + end
		for dataEnd > ds && (data[dataEnd-1] == '\n' || data[dataEnd-1] == '\r') {
			dataEnd--
		}
		dictStart := start - pdfQRDictWindow
		if dictStart < 0 {
			dictStart = 0
		}
		dict := data[dictStart:start]
		// Keep only the dictionary of the object owning this stream so a
		// previous image object cannot make this stream look like an image.
		if idx := bytes.LastIndex(dict, []byte("obj")); idx >= 0 {
			dict = dict[idx+len("obj"):]
		}
		return pdfStream{
			dict: dict,
			data: data[ds:dataEnd],
		}, ds + end + len("endstream"), true
	}
	return pdfStream{}, len(data), false
}

func pdfQRURLsFromImages(ctx context.Context, data []byte) []PDFQRHit {
	var hits []PDFQRHit
	seen := make(map[string]bool)
	pos, images := 0, 0
	for images < pdfQRMaxImages && len(hits) < pdfQRMaxURLs {
		if ctx.Err() != nil {
			break
		}
		st, next, ok := pdfNextStream(data, pos)
		if !ok {
			break
		}
		pos = next
		if !pdfDictIsImage(st.dict) {
			continue
		}
		images++
		if len(st.data) == 0 || len(st.data) > pdfQRMaxImageBytes {
			continue
		}
		img := pdfDecodeImage(st.dict, st.data)
		if img == nil {
			continue
		}
		text, variant := decodeQRImage(img)
		if text == "" {
			continue
		}
		if u, ok := pdfNormalizeQRURL(text); ok && !seen[u] {
			seen[u] = true
			hits = append(hits, PDFQRHit{URL: u, Source: "image", Type: qrVariantSignal(variant)})
		}
	}
	return hits
}

func pdfDictIsImage(dict []byte) bool {
	for i := 0; ; {
		idx := pdfIndexFold(dict[i:], "/subtype")
		if idx < 0 {
			return false
		}
		j := i + idx + len("/subtype")
		windowEnd := j + 64
		if windowEnd > len(dict) {
			windowEnd = len(dict)
		}
		if pdfIndexFold(dict[j:windowEnd], "/image") >= 0 {
			return true
		}
		i = j
	}
}

// pdfDictInt reads an integer value for key (e.g. "/Width 640").
func pdfDictInt(dict []byte, key string) int {
	idx := pdfIndexFold(dict, key)
	if idx < 0 {
		return 0
	}
	i := idx + len(key)
	for i < len(dict) && pdfWhitespace(dict[i]) {
		i++
	}
	val := 0
	digits := 0
	for i < len(dict) && dict[i] >= '0' && dict[i] <= '9' {
		val = val*10 + int(dict[i]-'0')
		digits++
		i++
	}
	if digits == 0 {
		return 0
	}
	return val
}

func pdfDictHasName(dict []byte, name string) bool { return pdfIndexFold(dict, name) >= 0 }

func pdfDictHasAnyFilter(dict []byte) bool {
	if pdfIndexFold(dict, "/filter") >= 0 {
		return true
	}
	// Abbreviated dictionary key.
	return pdfIndexFold(dict, "/f/") >= 0 || pdfIndexFold(dict, "/f ") >= 0
}

func pdfColorComponents(dict []byte) int {
	idx := pdfIndexFold(dict, "/colorspace")
	if idx < 0 {
		idx = pdfIndexFold(dict, "/cs")
	}
	if idx < 0 {
		return 0
	}
	rest := dict[idx:]
	if len(rest) > 256 {
		rest = rest[:256]
	}
	switch {
	case pdfIndexFold(rest, "/devicegray") >= 0 || pdfIndexFold(rest, "/g") >= 0:
		return 1
	case pdfIndexFold(rest, "/devicergb") >= 0 || pdfIndexFold(rest, "/rgb") >= 0:
		return 3
	case pdfIndexFold(rest, "/devicecmyk") >= 0 || pdfIndexFold(rest, "/cmyk") >= 0:
		return 4
	}
	return 0
}

// pdfDecodeImage rebuilds a Go image from a PDF image XObject. Supported:
// DCTDecode (JPEG) and raw/FlateDecode 8-bit samples in DeviceGray/DeviceRGB,
// including PNG predictors. Everything else is skipped rather than guessed at.
func pdfDecodeImage(dict, raw []byte) image.Image {
	w := pdfDictInt(dict, "/width")
	h := pdfDictInt(dict, "/height")
	if w <= 0 || h <= 0 || w > pdfQRMaxDimension || h > pdfQRMaxDimension {
		return nil
	}
	comps := pdfColorComponents(dict)
	if comps == 0 || comps == 4 {
		return nil // CMYK needs colour conversion; skip rather than mis-decode
	}
	bpc := pdfDictInt(dict, "/bitspercomponent")
	if bpc == 0 {
		bpc = 8
	}
	if bpc != 8 {
		return nil
	}

	if pdfDictHasName(dict, "/dctdecode") || pdfDictHasName(dict, "/dct") {
		cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
		if err != nil || cfg.Width > pdfQRMaxDimension || cfg.Height > pdfQRMaxDimension {
			return nil
		}
		img, _, err := image.Decode(bytes.NewReader(raw))
		if err != nil {
			return nil
		}
		return img
	}

	var samples []byte
	switch {
	case pdfDictHasName(dict, "/flatedecode") || pdfDictHasName(dict, "/fl"):
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil
		}
		defer zr.Close() //nolint:errcheck
		buf, err := io.ReadAll(io.LimitReader(zr, pdfQRMaxInflated+1))
		if err != nil || len(buf) > pdfQRMaxInflated {
			return nil
		}
		samples = buf
	case !pdfDictHasAnyFilter(dict):
		samples = raw
	default:
		return nil
	}

	if predictor := pdfDictInt(dict, "/predictor"); predictor >= 10 {
		var ok bool
		samples, ok = pdfUnpredict(samples, w, h, comps, predictor)
		if !ok {
			return nil
		}
	}
	if len(samples) < w*h*comps {
		return nil
	}
	return pdfImageFromSamples(samples, w, h, comps)
}

// pdfUnpredict reverses the TIFF/PNG predictors used with FlateDecode.
func pdfUnpredict(data []byte, w, h, comps, predictor int) ([]byte, bool) {
	rowLen := w * comps
	stride := rowLen
	if predictor == 15 {
		stride = rowLen + 1
	}
	if rowLen <= 0 || stride <= 0 || len(data) < stride*h {
		return nil, false
	}
	out := make([]byte, rowLen*h)
	prev := make([]byte, rowLen)
	for row := 0; row < h; row++ {
		src := data[row*stride : (row+1)*stride]
		filter := byte(0)
		switch {
		case predictor == 15:
			filter = src[0]
			src = src[1:]
		case predictor >= 11:
			if predictor > 15 {
				return nil, false
			}
			filter = byte(predictor - 10)
		}
		cur := out[row*rowLen : (row+1)*rowLen]
		for i := 0; i < rowLen; i++ {
			x := src[i]
			var left, up, upLeft byte
			if i >= comps {
				left = cur[i-comps]
				upLeft = prev[i-comps]
			}
			up = prev[i]
			switch filter {
			case 0:
				cur[i] = x
			case 1:
				cur[i] = x + left
			case 2:
				cur[i] = x + up
			case 3:
				cur[i] = x + pdfAvg(left, up)
			case 4:
				cur[i] = x + pdfPaeth(left, up, upLeft)
			default:
				return nil, false
			}
		}
		copy(prev, cur)
	}
	return out, true
}

// pdfAvg returns floor((a+b)/2) using byte arithmetic only, so the result
// provably fits in a byte.
func pdfAvg(a, b byte) byte {
	avg := a/2 + b/2
	if a&1 == 1 && b&1 == 1 {
		avg++
	}
	return avg
}

func pdfPaeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := absInt(p-int(a)), absInt(p-int(b)), absInt(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	}
	return c
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func pdfImageFromSamples(samples []byte, w, h, comps int) image.Image {
	switch comps {
	case 1:
		img := image.NewGray(image.Rect(0, 0, w, h))
		copy(img.Pix, samples[:w*h])
		return img
	case 3:
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				src := (y*w + x) * 3
				dst := img.PixOffset(x, y)
				img.Pix[dst] = samples[src]
				img.Pix[dst+1] = samples[src+1]
				img.Pix[dst+2] = samples[src+2]
				img.Pix[dst+3] = 0xff
			}
		}
		return img
	}
	return nil
}

// pdfQRTextFallback collects /URI action values whose surrounding text looks
// QR-related. It is used only when no image XObject decodes.
func pdfQRTextFallback(ctx context.Context, data []byte) []string {
	var urls []string
	pos := 0
	for len(urls) < pdfQRMaxURLs {
		if ctx.Err() != nil {
			break
		}
		idx := pdfIndexFold(data[pos:], "/uri")
		if idx < 0 {
			break
		}
		at := pos + idx
		pos = at + len("/uri")

		lo := at - pdfQRTextWindow
		if lo < 0 {
			lo = 0
		}
		hi := at + pdfQRTextWindow
		if hi > len(data) {
			hi = len(data)
		}
		window := data[lo:hi]
		if pdfIndexFold(window, "qr") < 0 && pdfIndexFold(window, "scan") < 0 {
			continue
		}
		if u := pdfReadURIValue(data[pos:]); u != "" {
			urls = append(urls, u)
		}
	}
	return urls
}

// pdfReadURIValue parses the value following /URI: a literal string with
// escapes or a hex string. Only absolute http(s) URLs are returned.
func pdfReadURIValue(data []byte) string {
	i := 0
	for i < len(data) && pdfWhitespace(data[i]) {
		i++
	}
	if i >= len(data) {
		return ""
	}
	var raw []byte
	switch data[i] {
	case '(':
		depth := 1
		i++
		for i < len(data) && depth > 0 {
			c := data[i]
			switch {
			case c == '\\' && i+1 < len(data):
				i++
				esc := data[i]
				switch esc {
				case 'n':
					raw = append(raw, '\n')
				case 'r':
					raw = append(raw, '\r')
				case 't':
					raw = append(raw, '\t')
				case '(', ')', '\\':
					raw = append(raw, esc)
				default:
					if esc >= '0' && esc <= '7' {
						val := int(esc - '0')
						for k := 0; k < 2 && i+1 < len(data) && data[i+1] >= '0' && data[i+1] <= '7'; k++ {
							i++
							val = val*8 + int(data[i]-'0')
						}
						raw = append(raw, byte(val))
					} else {
						raw = append(raw, esc)
					}
				}
			case c == '(':
				depth++
				raw = append(raw, c)
			case c == ')':
				depth--
				if depth > 0 {
					raw = append(raw, c)
				}
			default:
				raw = append(raw, c)
			}
			i++
		}
	case '<':
		i++
		var hi byte
		haveHi := false
		for i < len(data) && data[i] != '>' {
			if v, ok := pdfHexVal(data[i]); ok {
				if !haveHi {
					hi = v
					haveHi = true
				} else {
					raw = append(raw, hi<<4|v)
					haveHi = false
				}
			}
			i++
		}
	default:
		return ""
	}
	if u, ok := pdfNormalizeQRURL(string(raw)); ok {
		return u
	}
	return ""
}

// pdfNormalizeQRURL keeps only absolute http(s) URLs without control bytes.
func pdfNormalizeQRURL(s string) (string, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, ".,;:!?\"')]}")
	lower := strings.ToLower(s)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return "", false
	}
	if len(s) > 2048 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", false
		}
	}
	return s, true
}

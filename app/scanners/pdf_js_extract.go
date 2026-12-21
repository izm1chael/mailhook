package scanners

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"

	"github.com/izm1chael/mailhook/scanners/pdfjs"
)

// Bounds for PDF JavaScript extraction. Blobs are recovered from raw bytes and
// from the object graph, then deobfuscated under a shared step budget.
const (
	pdfJSMaxBlobs     = 64        // max JS blobs per PDF
	pdfJSMaxBlobBytes = 256 << 10 // max bytes of one JS blob
	pdfJSMaxTotal     = 1 << 20   // max bytes across blobs
	pdfJSMaxSteps     = 50000     // shared deobfuscation steps
	pdfJSMaxRefs      = 16        // max indirect /JS references resolved per PDF
)

// pdfRawJSBlobs extracts string, hex and resolvable indirect /JS values from
// the raw PDF bytes. It is tolerant of truncation and never trusts lengths.
func pdfRawJSBlobs(data []byte) []string {
	var blobs []string
	total := 0
	refs := 0
	add := func(b []byte) bool {
		if len(b) == 0 || len(blobs) >= pdfJSMaxBlobs {
			return false
		}
		if len(b) > pdfJSMaxBlobBytes {
			b = b[:pdfJSMaxBlobBytes]
		}
		if total+len(b) > pdfJSMaxTotal {
			return false
		}
		total += len(b)
		blobs = append(blobs, string(b))
		return len(blobs) < pdfJSMaxBlobs
	}

	for i := 0; i < len(data); {
		idx := bytes.IndexByte(data[i:], '/')
		if idx < 0 {
			break
		}
		start := i + idx
		name, end := pdfReadName(data, start)
		i = end
		if end == start+1 {
			i = start + 1
			continue
		}
		lower := strings.ToLower(name)
		if lower != "js" && lower != "javascript" {
			continue
		}
		pos := pdfSkipSpaceAndComments(data, end)
		if pos >= len(data) {
			break
		}
		switch data[pos] {
		case '(':
			if body, next, ok := pdfReadLiteralString(data, pos); ok {
				add(body)
				i = next
			}
		case '<':
			if pos+1 < len(data) && data[pos+1] == '<' {
				continue // dictionary: its nested /JS is found by the outer walk
			}
			if body, next, ok := pdfReadHexString(data, pos); ok {
				add(body)
				i = next
			}
		default:
			if data[pos] >= '0' && data[pos] <= '9' && refs < pdfJSMaxRefs {
				if num, gen, next, ok := pdfReadRef(data, pos); ok {
					refs++
					if body := pdfResolveIndirectJS(data, num, gen); len(body) > 0 {
						add(body)
					}
					i = next
				}
			}
		}
	}
	return blobs
}

// pdfReadName decodes a /Name starting at slash, returning the decoded name and
// the position after it.
func pdfReadName(data []byte, slash int) (string, int) {
	j := slash + 1
	var b strings.Builder
	for j < len(data) {
		c := data[j]
		if pdfDelimiter(c) || pdfWhitespace(c) {
			break
		}
		if c == '#' && j+2 < len(data) {
			hi, ok1 := pdfHexVal(data[j+1])
			lo, ok2 := pdfHexVal(data[j+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				j += 3
				continue
			}
		}
		b.WriteByte(c)
		j++
	}
	return b.String(), j
}

func pdfSkipSpaceAndComments(data []byte, pos int) int {
	for pos < len(data) {
		if pdfWhitespace(data[pos]) {
			pos++
			continue
		}
		if data[pos] == '%' {
			for pos < len(data) && data[pos] != '\n' && data[pos] != '\r' {
				pos++
			}
			continue
		}
		break
	}
	return pos
}

// pdfReadLiteralString parses a balanced literal string, decoding the defined
// PDF escapes. Unknown escapes keep their backslash so JavaScript escape
// sequences such as \x90 survive for analysis.
func pdfReadLiteralString(data []byte, open int) ([]byte, int, bool) {
	if open >= len(data) || data[open] != '(' {
		return nil, open, false
	}
	var b bytes.Buffer
	depth := 1
	pos := open + 1
	for pos < len(data) {
		c := data[pos]
		switch c {
		case '(':
			depth++
			b.WriteByte(c)
			pos++
		case ')':
			depth--
			pos++
			if depth == 0 {
				return b.Bytes(), pos, true
			}
			b.WriteByte(c)
		case '\\':
			if pos+1 >= len(data) {
				pos++
				continue
			}
			e := data[pos+1]
			pos += 2
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case '(', ')', '\\':
				b.WriteByte(e)
			case '\r':
				if pos < len(data) && data[pos] == '\n' {
					pos++
				}
			case '\n':
				// line continuation
			default:
				if e >= '0' && e <= '7' {
					v := int(e - '0')
					for k := 0; k < 2 && pos < len(data) && data[pos] >= '0' && data[pos] <= '7'; k++ {
						v = v*8 + int(data[pos]-'0')
						pos++
					}
					b.WriteByte(byte(v))
				} else {
					// Preserve the escape: it is meaningful to the JS layer.
					b.WriteByte('\\')
					b.WriteByte(e)
				}
			}
		default:
			b.WriteByte(c)
			pos++
		}
		if b.Len() > pdfJSMaxBlobBytes {
			return b.Bytes()[:pdfJSMaxBlobBytes], pos, true
		}
	}
	return b.Bytes(), pos, true // unterminated: keep what was read
}

func pdfReadHexString(data []byte, open int) ([]byte, int, bool) {
	if open >= len(data) || data[open] != '<' || (open+1 < len(data) && data[open+1] == '<') {
		return nil, open, false
	}
	var out []byte
	var hi byte
	haveHi := false
	pos := open + 1
	for pos < len(data) {
		c := data[pos]
		pos++
		if c == '>' {
			break
		}
		v, ok := pdfHexVal(c)
		if !ok {
			continue
		}
		if !haveHi {
			hi = v
			haveHi = true
			continue
		}
		out = append(out, hi<<4|v)
		haveHi = false
		if len(out) >= pdfJSMaxBlobBytes {
			break
		}
	}
	if haveHi {
		out = append(out, hi<<4)
	}
	return out, pos, true
}

// pdfReadRef parses "num gen R" at pos.
func pdfReadRef(data []byte, pos int) (num, gen, next int, ok bool) {
	nums, end := pdfReadTwoInts(data, pos)
	if len(nums) != 2 {
		return 0, 0, pos, false
	}
	j := pdfSkipSpaceAndComments(data, end)
	if j >= len(data) || data[j] != 'R' {
		return 0, 0, pos, false
	}
	return nums[0], nums[1], j + 1, true
}

func pdfReadTwoInts(data []byte, pos int) ([]int, int) {
	var out []int
	for len(out) < 3 {
		pos = pdfSkipSpaceAndComments(data, pos)
		start := pos
		for pos < len(data) && data[pos] >= '0' && data[pos] <= '9' {
			pos++
		}
		if pos == start {
			break
		}
		n, err := strconv.Atoi(string(data[start:pos]))
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out, pos
}

// pdfResolveIndirectJS locates "num gen obj" and extracts the first JS value
// from that object: a literal/hex string, a /JS entry, or a JS stream.
func pdfResolveIndirectJS(data []byte, num, gen int) []byte {
	if num < 0 || gen < 0 || len(data) > pdfObjectByteLimit {
		data = data[:min(len(data), pdfObjectByteLimit)]
	}
	needle := []byte(fmt.Sprintf("%d %d obj", num, gen))
	idx := bytes.Index(data, needle)
	if idx < 0 {
		return nil
	}
	pos := idx + len(needle)
	// Bound the object body so a hostile file cannot point at the whole PDF.
	end := min(len(data), pos+pdfJSMaxBlobBytes*4)
	body := data[pos:end]
	if stop := bytes.Index(body, []byte("endobj")); stop >= 0 {
		body = body[:stop]
	}
	// A bare string value.
	if p := pdfSkipSpaceAndComments(body, 0); p < len(body) {
		switch body[p] {
		case '(':
			if s, _, ok := pdfReadLiteralString(body, p); ok {
				return s
			}
		case '<':
			if p+1 < len(body) && body[p+1] != '<' {
				if s, _, ok := pdfReadHexString(body, p); ok {
					return s
				}
			}
		}
	}
	// A /JS entry inside the object wins.
	if jsIdx := attachIndexFold(body, "/js"); jsIdx >= 0 {
		p := pdfSkipSpaceAndComments(body, jsIdx+3)
		if p < len(body) {
			switch body[p] {
			case '(':
				if s, _, ok := pdfReadLiteralString(body, p); ok {
					return s
				}
			case '<':
				if p+1 < len(body) && body[p+1] != '<' {
					if s, _, ok := pdfReadHexString(body, p); ok {
						return s
					}
				}
			}
		}
	}
	// A stream payload.
	if sIdx := attachIndexFold(body, "stream"); sIdx >= 0 {
		p := sIdx + len("stream")
		if p < len(body) && body[p] == '\r' {
			p++
		}
		if p < len(body) && body[p] == '\n' {
			p++
		}
		endStream := attachIndexFold(body[p:], "endstream")
		if endStream < 0 {
			endStream = len(body) - p
		}
		if endStream > pdfJSMaxBlobBytes {
			endStream = pdfJSMaxBlobBytes
		}
		return bytes.TrimRight(body[p:p+endStream], "\r\n")
	}
	return nil
}

// pdfCollectJSValue records JS payloads found as a value of a /JS entry.
func pdfCollectJSValue(scan *pdfObjectScan, obj types.Object, objects map[int]types.Object) {
	if scan == nil || obj == nil || len(scan.js) >= pdfJSMaxBlobs {
		return
	}
	switch o := obj.(type) {
	case types.StringLiteral:
		scan.addJS(string(o))
	case types.HexLiteral:
		scan.addJS(string(o))
	case types.Array:
		for _, el := range o {
			pdfCollectJSValue(scan, el, objects)
			if len(scan.js) >= pdfJSMaxBlobs {
				return
			}
		}
	case types.IndirectRef:
		if target, ok := objects[int(o.ObjectNumber)]; ok {
			pdfCollectJSValue(scan, target, objects)
		}
	case types.LazyObjectStreamObject:
		if scan.ctx != nil {
			if decoded, err := (&o).DecodedObject(scan.ctx); err == nil && decoded != nil {
				pdfCollectJSValue(scan, decoded, objects)
			}
		}
	case types.StreamDict:
		// Only streams that are the value of /JS are decoded, and only up to
		// the blob cap.
		sd := o
		if err := sd.DecodeWithLimit(pdfJSMaxBlobBytes); err == nil {
			scan.addJS(string(sd.Content))
		}
	}
}

// pdfJSFindings analyses /JS payloads from raw bytes and the object graph.
// It parses the object graph itself; callers that already parsed it should use
// pdfJSFindingsFrom.
func pdfJSFindings(ctx context.Context, filename string, data []byte) []PDFFinding {
	return pdfJSFindingsFrom(ctx, filename, data, pdfObjectScanAll(ctx, data))
}

// pdfJSFindingsFrom analyses /JS payloads, reusing an existing object scan.
func pdfJSFindingsFrom(ctx context.Context, filename string, data []byte, scan *pdfObjectScan) []PDFFinding {
	if ctx.Err() != nil {
		return nil
	}
	blobs := pdfRawJSBlobs(data)
	if scan != nil {
		for _, blob := range scan.js {
			if len(blobs) >= pdfJSMaxBlobs {
				break
			}
			blobs = append(blobs, blob)
		}
	}
	blobs = dedupeBlobs(blobs)

	steps := pdfJSMaxSteps
	merged := make(map[string]*PDFFinding)
	var order []string
	merge := func(sig pdfjs.Signal) {
		if f, ok := merged[sig.Token]; ok {
			f.Count += sig.Count
			return
		}
		merged[sig.Token] = &PDFFinding{
			Filename: filename,
			Token:    sig.Token,
			Count:    sig.Count,
			Detail:   sig.Token + ": " + sig.Evidence,
			Evidence: sig.Evidence,
		}
		order = append(order, sig.Token)
	}

	for _, blob := range blobs {
		if ctx.Err() != nil || steps <= 0 {
			break
		}
		limits := pdfjs.DefaultLimits()
		limits.Steps = steps
		res := pdfjs.Analyze(blob, limits)
		steps -= res.Steps
		for _, sig := range pdfjs.Classify(res, blob) {
			merge(sig)
		}
	}
	out := make([]PDFFinding, 0, len(order))
	for _, token := range order {
		out = append(out, *merged[token])
	}
	return out
}

func dedupeBlobs(blobs []string) []string {
	seen := make(map[string]struct{}, len(blobs))
	out := blobs[:0]
	for _, b := range blobs {
		if _, ok := seen[b]; ok {
			continue
		}
		seen[b] = struct{}{}
		out = append(out, b)
	}
	return out
}

package scanners

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/richardlehane/mscfb"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/encoding/unicode"

	"github.com/izm1chael/mailhook/scanners/vba"
)

// Bounds for VBA extraction. A hostile project can declare enormous modules or
// compression ratios; every read and every expansion is capped independently.
const (
	vbaProjectByteLimit = 8 << 20  // max bytes of one VBA project (dir + modules)
	vbaMaxModules       = 256      // max modules in one project
	vbaModuleByteLimit  = 8 << 20  // max decompressed bytes per module
	vbaTotalSourceLimit = 16 << 20 // max decoded source across modules
	vbaMaxChunks        = 65536    // max compressed chunks per module
	vbaDefaultCodePage  = 1252
)

// VBA dir-stream record identifiers (MS-OVBA 2.3.4.2).
const (
	vbaRecProjectCodePage  = 0x0004
	vbaRecProjectModules   = 0x000F
	vbaRecModuleName       = 0x0019
	vbaRecModuleStreamName = 0x001A
	vbaRecModuleOffset     = 0x0031
	vbaRecModuleTerminator = 0x002B
)

// vbaModuleInfo is one module entry from the dir stream.
type vbaModuleInfo struct {
	name       string
	streamName string
	offset     uint32
}

// extractVBAModules extracts VBA source from a CFB project (vbaProject.bin or
// the VBA storage of a legacy document). When allowRaw is set and data is not a
// CFB, it is treated as a single raw source module so the plain-text fallback
// stays usable for OOXML vbaProject.bin members.
func extractVBAModules(data []byte, allowRaw bool) []vba.Module {
	if len(data) == 0 {
		return nil
	}
	if !bytes.HasPrefix(data, oleCompoundMagic) {
		if !allowRaw {
			return nil
		}
		return []vba.Module{{Name: "vbaProject", Code: decodeVBACodePage(data, vbaDefaultCodePage)}}
	}
	r, err := mscfb.New(bytes.NewReader(data))
	if err != nil {
		return nil
	}

	// Collect the streams that belong to the VBA project, bounded in total.
	streams := make(map[string][]byte)
	var dirStream []byte
	var total int
	readEntry := func(entry *mscfb.File) {
		if entry == nil || total >= vbaProjectByteLimit {
			return
		}
		key := strings.ToLower(entry.Name)
		if _, exists := streams[key]; exists {
			return
		}
		limit := int64(oleStreamByteLimit)
		if remaining := int64(vbaProjectByteLimit - total); limit > remaining {
			limit = remaining
		}
		body, _ := io.ReadAll(io.LimitReader(entry, limit))
		total += len(body)
		streams[key] = body
		if strings.EqualFold(entry.Name, "dir") {
			dirStream = body
		}
	}
	for _, entry := range r.File {
		if entry == nil || entry.FileInfo().IsDir() {
			continue
		}
		if vbaRelevantStream(entry.Path, entry.Name) {
			readEntry(entry)
		}
	}
	// The dir stream anchors the project: module streams are siblings in the
	// same storage even when their names are unrecognisable, so read the rest
	// under the same budget.
	if dirStream != nil {
		for _, entry := range r.File {
			if entry == nil || entry.FileInfo().IsDir() {
				continue
			}
			readEntry(entry)
		}
	}
	if len(streams) == 0 {
		return nil
	}

	codePage := uint16(vbaDefaultCodePage)
	var infos []vbaModuleInfo
	if dirStream != nil {
		cp, mods := parseVBADir(dirStream)
		// A dir stream that is itself compressed (non-standard) is retried
		// only when the raw records yielded nothing.
		if len(mods) == 0 && len(dirStream) >= 3 && dirStream[0] == 0x01 &&
			binary.LittleEndian.Uint16(dirStream[1:])&0xF000 == 0x3000 {
			if raw, ok := vbaDecompress(dirStream, vbaProjectByteLimit); ok {
				cp, mods = parseVBADir(raw)
			}
		}
		if cp != 0 {
			codePage = cp
		}
		infos = mods
	}

	var modules []vba.Module
	var sourceTotal int
	addModule := func(name string, code []byte) {
		if len(modules) >= vbaMaxModules || sourceTotal >= vbaTotalSourceLimit {
			return
		}
		if remaining := vbaTotalSourceLimit - sourceTotal; len(code) > remaining {
			code = code[:remaining]
		}
		text := decodeVBACodePage(code, codePage)
		if text == "" {
			return
		}
		sourceTotal += len(code)
		modules = append(modules, vba.Module{Name: name, Code: text})
	}

	for _, info := range infos {
		if len(modules) >= vbaMaxModules {
			break
		}
		streamName := info.streamName
		if streamName == "" {
			streamName = info.name
		}
		body, ok := streams[strings.ToLower(streamName)]
		if !ok {
			continue
		}
		start := int(info.offset)
		if start < 0 || start > len(body) {
			start = 0
		}
		raw, _ := vbaDecompress(body[start:], vbaModuleByteLimit)
		name := info.name
		if name == "" {
			name = streamName
		}
		addModule(name, raw)
	}

	// No dir-driven modules: analyse every VBA stream as source so a broken
	// directory cannot hide code.
	if len(modules) == 0 {
		for name, body := range streams {
			switch name {
			case "dir", "_vba_project", "project", "projectwm":
				continue
			}
			raw, _ := vbaDecompress(body, vbaModuleByteLimit)
			addModule(name, raw)
		}
	}
	return modules
}

// vbaRelevantStream reports whether a CFB entry lives under a VBA storage.
func vbaRelevantStream(path []string, name string) bool {
	if strings.EqualFold(name, "dir") {
		return true
	}
	for _, p := range path {
		switch strings.ToLower(p) {
		case "vba", "_vba_project", "macros", "vba_project":
			return true
		}
	}
	// Some writers place module streams directly beside a VBA storage.
	switch strings.ToLower(name) {
	case "_vba_project", "project", "projectwm", "dir":
		return true
	}
	return false
}

// parseVBADir walks dir-stream records and returns the project code page and
// module descriptors. Every record is bounds checked; a truncated record ends
// the walk.
func parseVBADir(dir []byte) (uint16, []vbaModuleInfo) {
	codePage := uint16(vbaDefaultCodePage)
	var mods []vbaModuleInfo
	var cur vbaModuleInfo
	inModule := false
	flush := func() {
		if inModule && (cur.name != "" || cur.streamName != "") {
			if len(mods) < vbaMaxModules {
				mods = append(mods, cur)
			}
		}
		cur = vbaModuleInfo{}
		inModule = false
	}
	for pos := 0; pos+6 <= len(dir); {
		id := binary.LittleEndian.Uint16(dir[pos:])
		size := int(binary.LittleEndian.Uint32(dir[pos+2:]))
		pos += 6
		if size < 0 || size > len(dir)-pos {
			size = len(dir) - pos
		}
		data := dir[pos : pos+size]
		pos += size
		switch id {
		case vbaRecProjectCodePage:
			if len(data) >= 2 {
				codePage = binary.LittleEndian.Uint16(data)
			}
		case vbaRecProjectModules:
			// Declared module count; the actual records are authoritative and
			// capped by vbaMaxModules.
		case vbaRecModuleName:
			flush()
			inModule = true
			cur.name = utf16String(data)
		case vbaRecModuleStreamName:
			if !inModule {
				inModule = true
			}
			cur.streamName = vbaStreamName(data, codePage)
		case vbaRecModuleOffset:
			if len(data) >= 4 {
				cur.offset = binary.LittleEndian.Uint32(data)
			}
		case vbaRecModuleTerminator:
			flush()
		}
	}
	flush()
	return codePage, mods
}

// vbaStreamName decodes the MODULESTREAMNAME payload: a NUL-terminated UTF-16
// name followed by a reserved word, a length and an ANSI name.
func vbaStreamName(data []byte, codePage uint16) string {
	if len(data) < 2 {
		return ""
	}
	end := len(data)
	for i := 0; i+1 < len(data); i += 2 {
		if data[i] == 0 && data[i+1] == 0 {
			end = i
			break
		}
	}
	name := utf16String(data[:end])
	rest := data[end:]
	if len(rest) >= 6 {
		n := int(binary.LittleEndian.Uint32(rest[2:6]))
		if n > 0 && n <= len(rest)-6 {
			if ansi := decodeVBACodePage(rest[6:6+n], codePage); ansi != "" {
				name = ansi
			}
		}
	}
	return name
}

// vbaDecompress implements MS-OVBA 2.4.1.3.6 decompression (the 0x01
// CompressedContainer of 4096-byte chunks with copy tokens). Malformed input
// stops the chunk instead of panicking; the second result reports whether a
// compressed container was recognised.
func vbaDecompress(src []byte, maxOut int) ([]byte, bool) {
	if maxOut <= 0 || len(src) == 0 {
		return nil, false
	}
	if src[0] != 0x01 {
		if len(src) > maxOut {
			src = src[:maxOut]
		}
		return src, false
	}
	// A leading 0x01 that is not a valid chunk header is not a compressed
	// container; keep the bytes as raw source rather than losing them.
	if len(src) < 3 || binary.LittleEndian.Uint16(src[1:])&0xF000 != 0x3000 {
		if len(src) > maxOut {
			src = src[:maxOut]
		}
		return src, false
	}
	out := make([]byte, 0, 4096)
	pos := 1
	chunks := 0
	for pos+2 <= len(src) && chunks < vbaMaxChunks && len(out) < maxOut {
		chunks++
		header := binary.LittleEndian.Uint16(src[pos:])
		pos += 2
		if header&0xF000 != 0x3000 {
			break
		}
		chunkSize := int(header&0x0FFF) + 3
		if chunkSize < 3 {
			break
		}
		chunkEnd := pos + chunkSize - 2
		if chunkEnd > len(src) {
			chunkEnd = len(src) // tolerate truncation
		}
		chunkStart := len(out)
		chunkOut := 0
		var flags byte
		for pos < chunkEnd && chunkOut < 4096 && len(out) < maxOut {
			for bit := 0; bit < 8 && pos < chunkEnd && chunkOut < 4096 && len(out) < maxOut; bit++ {
				if bit == 0 {
					flags = src[pos]
					pos++
					if pos >= chunkEnd {
						break
					}
				}
				if flags&(1<<bit) == 0 {
					out = append(out, src[pos])
					pos++
					chunkOut++
					continue
				}
				if pos+2 > chunkEnd {
					pos = chunkEnd
					break
				}
				token := binary.LittleEndian.Uint16(src[pos:])
				pos += 2
				bitCount := 0
				for (1 << bitCount) < chunkOut {
					bitCount++
				}
				if bitCount < 4 {
					bitCount = 4
				}
				lengthMask := uint16(0xFFFF) >> bitCount
				length := int(token&lengthMask) + 3
				offset := int((token&^lengthMask)>>(16-bitCount)) + 1
				if offset > chunkOut || offset > 4096 || offset > len(out)-chunkStart {
					pos = chunkEnd // invalid copy: stop this chunk
					break
				}
				for k := 0; k < length && chunkOut < 4096 && len(out) < maxOut; k++ {
					out = append(out, out[len(out)-offset])
					chunkOut++
				}
			}
		}
		if chunkEnd < pos {
			chunkEnd = pos
		}
		pos = chunkEnd
	}
	return out, true
}

// codePageEncoding maps a VBA code page to an x/text encoding. Unknown pages
// fall back to Windows-1252, the VBA default.
func codePageEncoding(cp uint16) encoding.Encoding {
	switch cp {
	case 65001:
		return unicode.UTF8
	case 1200:
		return unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM)
	case 1250:
		return charmap.Windows1250
	case 1251:
		return charmap.Windows1251
	case 1252, 0:
		return charmap.Windows1252
	case 1253:
		return charmap.Windows1253
	case 1254:
		return charmap.Windows1254
	case 1255:
		return charmap.Windows1255
	case 1256:
		return charmap.Windows1256
	case 1257:
		return charmap.Windows1257
	case 1258:
		return charmap.Windows1258
	case 437:
		return charmap.CodePage437
	case 850:
		return charmap.CodePage850
	case 852:
		return charmap.CodePage852
	case 855:
		return charmap.CodePage855
	case 858:
		return charmap.CodePage858
	case 860:
		return charmap.CodePage860
	case 862:
		return charmap.CodePage862
	case 863:
		return charmap.CodePage863
	case 865:
		return charmap.CodePage865
	case 866:
		return charmap.CodePage866
	case 1047:
		return charmap.CodePage1047
	case 1140:
		return charmap.CodePage1140
	case 932:
		return japanese.ShiftJIS
	case 936, 20936:
		return simplifiedchinese.GBK
	case 54936:
		return simplifiedchinese.GB18030
	case 949:
		return korean.EUCKR
	case 950:
		return traditionalchinese.Big5
	}
	return charmap.Windows1252
}

// decodeVBACodePage converts macro source from its declared code page. Invalid
// sequences are replaced rather than dropped so no code is lost.
func decodeVBACodePage(data []byte, cp uint16) string {
	if len(data) == 0 {
		return ""
	}
	enc := codePageEncoding(cp)
	decoded, err := enc.NewDecoder().Bytes(data)
	if err != nil {
		// Decode what could be decoded and keep the rest byte-for-byte.
		return strings.ToValidUTF8(string(data), "\uFFFD")
	}
	return string(decoded)
}

// oleAnalyzeVBA extracts modules from a VBA project, runs the bounded
// interpreter and records behavioural findings.
func oleAnalyzeVBA(ctx context.Context, filename string, project []byte, allowRaw bool, findings *[]OLEFinding, seen map[string]struct{}) {
	if ctx.Err() != nil || len(project) == 0 || len(*findings) >= oleMaxFindings {
		return
	}
	modules := extractVBAModules(project, allowRaw)
	if len(modules) == 0 {
		return
	}
	res := vba.Analyze(ctx, modules)
	for _, f := range res.Findings {
		oleAddVBAFinding(findings, seen, filename, f)
		if len(*findings) >= oleMaxFindings {
			return
		}
	}
}

// oleAddVBAFinding appends one interpreter finding with its module, line and
// bounded evidence.
func oleAddVBAFinding(findings *[]OLEFinding, seen map[string]struct{}, filename string, f vba.Finding) {
	if len(*findings) >= oleMaxFindings {
		return
	}
	key := filename + "\x00" + f.Token + "\x00" + f.Module + "\x00" + strconv.Itoa(f.Line)
	if _, ok := seen[key]; ok {
		return
	}
	seen[key] = struct{}{}
	detail := f.Module
	if f.Line > 0 {
		detail += " line " + strconv.Itoa(f.Line)
	}
	if f.Evidence != "" {
		detail += ": " + f.Evidence
	}
	*findings = append(*findings, OLEFinding{
		Filename: filename,
		Token:    f.Token,
		Detail:   detail,
		Module:   f.Module,
		Line:     f.Line,
		Evidence: f.Evidence,
	})
}

// oleIndicatorClass buckets a finding token for scoring.
type oleIndicatorClass int

const (
	oleClassWeak oleIndicatorClass = iota
	oleClassMacro
	oleClassAutoExec
	oleClassEmbedded
	oleClassHigh
	oleClassCritical
)

// oleClassifyToken maps a finding token to its scoring bucket. VBA behavioural
// tokens take their severity from the interpreter's catalog.
func oleClassifyToken(token string) oleIndicatorClass {
	switch token {
	case "ole_macro", "ooxml_macro":
		return oleClassMacro
	case "ole_autoexec", "ooxml_autoexec", vba.TokenAutoExec:
		return oleClassAutoExec
	case "ole_embedded_executable", "ooxml_embedded_executable":
		return oleClassEmbedded
	case "dde_field", "xlm_macro":
		return oleClassHigh
	}
	if strings.HasPrefix(token, "vba_") {
		switch vba.SeverityOf(token) {
		case vba.SeverityCritical:
			return oleClassCritical
		case vba.SeverityHigh:
			return oleClassHigh
		}
	}
	return oleClassWeak
}

// utf16String decodes UTF-16LE and drops trailing NULs.
func utf16String(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return strings.TrimRight(string(utf16.Decode(u)), "\x00")
}

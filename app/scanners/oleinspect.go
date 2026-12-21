package scanners

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/richardlehane/mscfb"

	"github.com/izm1chael/mailhook/pipeline"
)

// Bounds for OLE/OOXML inspection. Attachments are already size-capped by the
// pipeline, but a scanner must never trust an attachment to be small or
// well-formed: every read below is bounded independently.
const (
	oleScanByteLimit     = 32 << 20 // max bytes of a single attachment inspected
	oleMaxZIPEntries     = 2000     // max members walked in an OOXML package
	oleMaxZIPMemberBytes = 16 << 20 // max uncompressed bytes read from one member
	oleMaxZIPTotalBytes  = 64 << 20 // max uncompressed bytes read across members
	oleMaxFindings       = 64       // max findings reported per email
	oleMaxPECandidates   = 128      // max MZ candidates examined per buffer
	oleMaxStreams        = 512      // max CFB directory entries walked
	oleStreamByteLimit   = 8 << 20  // max bytes read from one CFB stream
)

// oleCompoundMagic is the OLE2 / Compound File Binary signature.
var oleCompoundMagic = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

// OLEInspect inspects OLE2 compound documents (legacy .doc/.xls/.ppt/.msi) and
// OOXML packages (.docm/.xlsm/.pptm) for macro, auto-exec, DDE, external-link
// and embedded-executable indicators. It is a static scanner: nothing is
// executed or extracted to disk.
type OLEInspect struct{ enabled atomic.Bool }

// OLEFinding is one attachment indicator. Token is the stable vocabulary used
// in ScanResult.Matches (see docs/ATTACHMENT-ANALYSIS.md). Module, Line and
// Evidence are populated for VBA behavioural findings and omitted otherwise.
type OLEFinding struct {
	Filename string `json:"filename"`
	Token    string `json:"token"`
	Detail   string `json:"detail"`
	Module   string `json:"module,omitempty"`
	Line     int    `json:"line,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// NewOLEInspect creates an enabled OLEInspect scanner.
func NewOLEInspect() *OLEInspect {
	s := &OLEInspect{}
	s.enabled.Store(true)
	return s
}

func (s *OLEInspect) Name() string      { return "oleinspect" }
func (s *OLEInspect) IsEnabled() bool   { return s.enabled.Load() }
func (s *OLEInspect) SetEnabled(v bool) { s.enabled.Store(v) }

// Scan examines every OLE2 or ZIP/OOXML attachment and returns a
// ScanResult-compatible verdict. Non-OLE, non-ZIP attachments are ignored.
func (s *OLEInspect) Scan(ctx context.Context, e *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}

	var findings []OLEFinding
	seen := make(map[string]struct{})
	for _, att := range e.Attachments {
		if ctx.Err() != nil {
			break
		}
		if len(att.Raw) == 0 {
			continue
		}
		data := att.Raw
		if len(data) > oleScanByteLimit {
			data = data[:oleScanByteLimit]
		}
		switch {
		case bytes.HasPrefix(data, oleCompoundMagic):
			oleInspectCompound(ctx, att.Filename, data, &findings, seen)
		case bytes.HasPrefix(data, []byte("PK\x03\x04")):
			oleInspectOOXML(ctx, att.Filename, att.Raw, &findings, seen)
		}
		if len(findings) >= oleMaxFindings {
			break
		}
	}

	return oleResult(s.Name(), findings)
}

// oleResult converts findings into a pipeline.ScanResult. Behavioural VBA
// findings drive the score by severity: a critical token is malicious, a high
// token with an auto-exec entry point is malicious, a high token alone is
// suspicious, and weak tokens stay suspicious. Embedded executables are always
// malicious.
func oleResult(scanner string, findings []OLEFinding) pipeline.ScanResult {
	if len(findings) == 0 {
		return pipeline.ScanResult{Scanner: scanner, Verdict: "clean", Detail: "no macro or embedded-executable indicators"}
	}
	var hasAutoExec, hasEmbedded, hasHigh, hasCritical bool
	tokens := make([]string, 0, 8)
	seenTokens := make(map[string]struct{})
	for _, f := range findings {
		switch oleClassifyToken(f.Token) {
		case oleClassAutoExec:
			hasAutoExec = true
		case oleClassEmbedded:
			hasEmbedded = true
		case oleClassHigh:
			hasHigh = true
		case oleClassCritical:
			hasCritical = true
		}
		if _, ok := seenTokens[f.Token]; !ok {
			seenTokens[f.Token] = struct{}{}
			tokens = append(tokens, f.Token)
		}
	}
	verdict, score := "suspicious", 55.0
	switch {
	case hasCritical:
		verdict, score = "malicious", 95.0
	case hasEmbedded:
		verdict, score = "malicious", 90.0
	case hasHigh && hasAutoExec:
		verdict, score = "malicious", 90.0
	case hasHigh:
		verdict, score = "suspicious", 75.0
	}
	detail := "attachment indicators: " + strings.Join(tokens, ", ")
	if len(detail) > 400 {
		detail = detail[:400] + "…"
	}
	matches, _ := json.Marshal(findings)
	return pipeline.ScanResult{
		Scanner: scanner,
		Verdict: verdict,
		Score:   score,
		Detail:  detail,
		Matches: matches,
	}
}

func oleAddFinding(findings *[]OLEFinding, seen map[string]struct{}, filename, token, detail string) {
	if len(*findings) >= oleMaxFindings {
		return
	}
	key := filename + "\x00" + token + "\x00" + detail
	if _, ok := seen[key]; ok {
		return
	}
	seen[key] = struct{}{}
	*findings = append(*findings, OLEFinding{Filename: filename, Token: token, Detail: detail})
}

// oleInspectCompound walks an OLE2 compound file with the mscfb parser and
// applies the macro/auto-exec/embedded-executable heuristics to each stream.
// When the buffer is not a parsable CFB (truncated or deliberately malformed),
// it falls back to bounded byte matching over the raw data, so breaking the
// directory cannot hide indicators.
func oleInspectCompound(ctx context.Context, filename string, data []byte, findings *[]OLEFinding, seen map[string]struct{}) {
	if ctx.Err() != nil {
		return
	}
	oleAnalyzeVBA(ctx, filename, data, false, findings, seen)
	if oleInspectCFBStreams(ctx, filename, data, findings, seen) {
		return
	}
	oleInspectCompoundRaw(ctx, filename, data, findings, seen)
}

// oleInspectCFBStreams parses data as a Compound File Binary and inspects each
// stream's content. It reports whether the file parsed: a false result means
// the caller should fall back to raw matching.
func oleInspectCFBStreams(ctx context.Context, filename string, data []byte, findings *[]OLEFinding, seen map[string]struct{}) bool {
	r, err := mscfb.New(bytes.NewReader(data))
	if err != nil {
		return false
	}
	for streams := 0; ; streams++ {
		if ctx.Err() != nil || len(*findings) >= oleMaxFindings || streams >= oleMaxStreams {
			return true
		}
		entry, err := r.Next()
		if err != nil || entry == nil {
			// io.EOF ends the walk; a read error mid-chain leaves the
			// streams inspected so far as evidence.
			return true
		}
		if oleMacroPath(entry.Name, entry.Path) {
			oleAddFinding(findings, seen, filename, "ole_macro", "VBA macro container present: "+entry.Name)
		}
		if entry.FileInfo().IsDir() {
			continue // storage object, not a stream
		}
		// Read at most oleStreamByteLimit of the stream; a hostile stream
		// size must not turn into an unbounded allocation.
		body, _ := io.ReadAll(io.LimitReader(entry, oleStreamByteLimit))
		for _, trigger := range []string{"AutoOpen", "AutoExec", "Document_Open", "Workbook_Open"} {
			if attachIndexUTF16LE(body, trigger) >= 0 || attachIndexFold(body, trigger) >= 0 {
				oleAddFinding(findings, seen, filename, "ole_autoexec", "auto-exec macro trigger: "+trigger)
			}
		}
		if off, ok := oleFindPE(body, oleMaxPECandidates); ok {
			oleAddFinding(findings, seen, filename, "ole_embedded_executable",
				fmt.Sprintf("embedded PE executable at offset %d in stream %s", off, entry.Name))
		}
	}
}

// oleMacroPath reports whether a directory entry name or one of its parent
// storages marks a VBA macro container.
func oleMacroPath(name string, path []string) bool {
	parts := append(append([]string{}, path...), name)
	for _, p := range parts {
		switch strings.ToLower(p) {
		case "vba", "_vba_project", "macros", "vbaproject.bin", "project":
			return true
		}
	}
	return false
}

// oleInspectCompoundRaw walks an OLE2 compound file with plain bounded byte
// matching. Directory entry names are stored UTF-16LE while macro source and
// trigger strings may appear as ASCII or UTF-16LE, so both encodings are
// checked. No sector chain is followed, which keeps malformed files harmless.
func oleInspectCompoundRaw(ctx context.Context, filename string, data []byte, findings *[]OLEFinding, seen map[string]struct{}) {
	if ctx.Err() != nil {
		return
	}
	for _, stream := range []string{"VBA", "_VBA_PROJECT", "Macros"} {
		if attachIndexUTF16LE(data, stream) >= 0 || attachIndexFold(data, stream) >= 0 {
			oleAddFinding(findings, seen, filename, "ole_macro", "VBA macro stream present: "+stream)
			break
		}
	}
	for _, trigger := range []string{"AutoOpen", "AutoExec", "Document_Open", "Workbook_Open"} {
		if attachIndexUTF16LE(data, trigger) >= 0 || attachIndexFold(data, trigger) >= 0 {
			oleAddFinding(findings, seen, filename, "ole_autoexec", "auto-exec macro trigger: "+trigger)
		}
	}
	if off, ok := oleFindPE(data, oleMaxPECandidates); ok {
		oleAddFinding(findings, seen, filename, "ole_embedded_executable",
			fmt.Sprintf("embedded PE executable at offset %d", off))
	}
}

// oleInspectOOXML reads an OOXML ZIP package member by member with a hard
// budget. Only OOXML packages (a [Content_Types].xml, word/, xl/, ppt/ tree or
// a vbaProject.bin) are examined; ordinary ZIPs are left to archiveinspect.
func oleInspectOOXML(ctx context.Context, filename string, raw []byte, findings *[]OLEFinding, seen map[string]struct{}) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return
	}
	if len(zr.File) > oleMaxZIPEntries {
		oleAddFinding(findings, seen, filename, "ooxml_archive_bomb",
			fmt.Sprintf("OOXML package declares %d members (limit %d)", len(zr.File), oleMaxZIPEntries))
		return
	}

	isOOXML := false
	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if name == "[content_types].xml" ||
			strings.HasPrefix(name, "word/") ||
			strings.HasPrefix(name, "xl/") ||
			strings.HasPrefix(name, "ppt/") ||
			strings.HasSuffix(name, "vbaproject.bin") {
			isOOXML = true
			break
		}
	}
	if !isOOXML {
		return
	}

	var total int64
	readMember := func(f *zip.File, limit int64) []byte {
		if total >= oleMaxZIPTotalBytes {
			return nil
		}
		if remaining := int64(oleMaxZIPTotalBytes) - total; limit > remaining {
			limit = remaining
		}
		rc, err := f.Open()
		if err != nil {
			return nil
		}
		defer rc.Close() //nolint:errcheck
		b, _ := io.ReadAll(io.LimitReader(rc, limit))
		total += int64(len(b))
		return b
	}

	for _, f := range zr.File {
		if ctx.Err() != nil || len(*findings) >= oleMaxFindings {
			return
		}
		name := strings.ToLower(f.Name)
		if f.UncompressedSize64 > uint64(oleMaxZIPMemberBytes) {
			continue
		}

		switch {
		case strings.HasSuffix(name, "vbaproject.bin"):
			oleAddFinding(findings, seen, filename, "ooxml_macro", "VBA project embedded: "+f.Name)
			body := readMember(f, vbaProjectByteLimit)
			for _, trigger := range []string{"AutoOpen", "AutoExec", "Document_Open", "Workbook_Open"} {
				if attachIndexFold(body, trigger) >= 0 || attachIndexUTF16LE(body, trigger) >= 0 {
					oleAddFinding(findings, seen, filename, "ooxml_autoexec", "auto-exec macro trigger: "+trigger)
					break
				}
			}
			oleAnalyzeVBA(ctx, filename, body, true, findings, seen)

		case strings.HasPrefix(name, "xl/macrosheets/") || strings.HasPrefix(name, "xl/dialogsheets/"):
			oleAddFinding(findings, seen, filename, "xlm_macro", "Excel 4.0 (XLM) macro sheet: "+f.Name)

		case strings.Contains(name, "externallink"):
			oleAddFinding(findings, seen, filename, "ooxml_external_link", "external workbook link part: "+f.Name)

		case strings.HasSuffix(name, ".rels"):
			body := readMember(f, 1<<20)
			if attachIndexFold(body, `targetmode="external"`) >= 0 || attachIndexFold(body, "targetmode='external'") >= 0 {
				oleAddFinding(findings, seen, filename, "ooxml_external_link", "relationship targets an external resource: "+f.Name)
			}

		case strings.HasSuffix(name, ".xml") && oleIsActiveContentXML(name):
			body := readMember(f, 4<<20)
			if attachIndexFold(body, "ddeauto") >= 0 || attachIndexFold(body, "dde ") >= 0 || attachIndexFold(body, "dde\"") >= 0 {
				oleAddFinding(findings, seen, filename, "dde_field", "DDE field instruction in: "+f.Name)
			}

		case oleExecutableMember(name):
			body := readMember(f, 4096)
			if off, ok := oleFindPE(body, 8); ok {
				oleAddFinding(findings, seen, filename, "ooxml_embedded_executable",
					fmt.Sprintf("embedded executable %s (PE at offset %d)", f.Name, off))
			}
		}
	}
}

func oleIsActiveContentXML(name string) bool {
	for _, part := range []string{"word/document.xml", "word/settings.xml", "word/header", "word/footer",
		"xl/workbook.xml", "xl/worksheets/", "ppt/presentation.xml", "ppt/slides/"} {
		if strings.HasPrefix(name, part) {
			return true
		}
	}
	return false
}

func oleExecutableMember(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".bat", ".cmd", ".ps1", ".js", ".jse", ".vbs", ".vbe", ".hta", ".lnk", ".iso", ".img":
		return true
	}
	return false
}

// oleFindPE locates the first MZ header whose e_lfanew points at a valid PE
// signature. It examines at most limit MZ candidates so hostile input cannot
// make the search quadratic.
func oleFindPE(data []byte, limit int) (int, bool) {
	off := 0
	for candidates := 0; candidates < limit; candidates++ {
		idx := bytes.Index(data[off:], []byte("MZ"))
		if idx < 0 {
			return 0, false
		}
		pos := off + idx
		off = pos + 2
		if pos+0x40 > len(data) {
			continue
		}
		lfanew := int(binary.LittleEndian.Uint32(data[pos+0x3c:]))
		if lfanew < 0x40 || lfanew > len(data)-pos-4 {
			continue
		}
		if bytes.Equal(data[pos+lfanew:pos+lfanew+4], []byte("PE\x00\x00")) {
			return pos, true
		}
	}
	return 0, false
}

// attachIndexFold is a case-insensitive ASCII search that folds the haystack
// one chunk at a time, so hostile input cannot trigger quadratic behaviour and
// no full-size copy of a large attachment is allocated.
func attachIndexFold(haystack []byte, needle string) int {
	n := len(needle)
	if n == 0 {
		return 0
	}
	if len(haystack) < n {
		return -1
	}
	folded := make([]byte, n)
	for i := 0; i < n; i++ {
		folded[i] = attachFoldByte(needle[i])
	}
	const chunk = 1 << 20
	buf := make([]byte, 0, chunk+n-1)
	for off := 0; off < len(haystack); off += chunk {
		end := off + chunk
		if end > len(haystack) {
			end = len(haystack)
		}
		// Overlap the previous chunk by n-1 bytes so a match spanning a
		// chunk boundary is still found.
		start := off
		if start > 0 {
			start -= n - 1
		}
		buf = buf[:0]
		for _, c := range haystack[start:end] {
			buf = append(buf, attachFoldByte(c))
		}
		if idx := bytes.Index(buf, folded); idx >= 0 {
			return start + idx
		}
	}
	return -1
}

func attachFoldByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// attachIndexUTF16LE finds an ASCII string encoded as UTF-16 little endian.
func attachIndexUTF16LE(haystack []byte, needle string) int {
	if len(needle) == 0 {
		return 0
	}
	span := len(needle) * 2
	if len(haystack) < span {
		return -1
	}
	first := []byte{needle[0], 0}
	for off := 0; off+span <= len(haystack); {
		idx := bytes.Index(haystack[off:], first)
		if idx < 0 {
			return -1
		}
		pos := off + idx
		if pos+span > len(haystack) {
			return -1
		}
		ok := true
		for j := 1; j < len(needle); j++ {
			if haystack[pos+2*j] != needle[j] || haystack[pos+2*j+1] != 0 {
				ok = false
				break
			}
		}
		if ok {
			return pos
		}
		off = pos + 1
	}
	return -1
}

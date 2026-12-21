package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/scanners/pdfjs"
)

// Bounds for raw PDF inspection. The pipeline already caps attachment size,
// but PDFs are attacker-controlled and may be arbitrarily malformed.
const (
	pdfScanByteLimit = 32 << 20
	pdfMaxNameCounts = 1000
	pdfMaxObfuscated = 20
	pdfMaxMarkers    = 100
)

// PDFInspect statically inspects PDF attachments. A cheap raw token scan walks
// every /Name (decoding #XX escapes), then pdfcpu parses the object graph so
// active-content names are also found compressed inside object streams. Both
// layers are tolerant of malformed files.
type PDFInspect struct{ enabled atomic.Bool }

// PDFFinding is one PDF indicator. Token is the stable vocabulary used in
// ScanResult.Matches (see docs/ATTACHMENT-ANALYSIS.md). Evidence carries the
// bounded context for JavaScript findings.
type PDFFinding struct {
	Filename string `json:"filename"`
	Token    string `json:"token"`
	Count    int    `json:"count"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence,omitempty"`
}

// NewPDFInspect creates an enabled PDFInspect scanner.
func NewPDFInspect() *PDFInspect {
	s := &PDFInspect{}
	s.enabled.Store(true)
	return s
}

func (s *PDFInspect) Name() string      { return "pdfinspect" }
func (s *PDFInspect) IsEnabled() bool   { return s.enabled.Load() }
func (s *PDFInspect) SetEnabled(v bool) { s.enabled.Store(v) }

// pdfStats accumulates the raw findings for one PDF.
type pdfStats struct {
	names       map[string]int
	obfuscated  []string
	eofMarkers  int
	prevMarkers int
}

// Scan inspects every PDF attachment and returns a ScanResult-compatible
// verdict. Non-PDF attachments are ignored.
func (s *PDFInspect) Scan(ctx context.Context, e *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}

	var findings []PDFFinding
	score := 0.0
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
		stats := pdfInspectData(ctx, data)
		// Merge the object-graph names with the raw prefilter: the graph is a
		// superset for compressed objects, while the raw scan still catches
		// names in malformed files pdfcpu refuses. Taking the maximum avoids
		// double counting the names both layers see. The same parse supplies
		// JavaScript blobs to the deobfuscator.
		scan := pdfObjectScanAll(ctx, data)
		if scan != nil {
			for token, count := range scan.names {
				if count > stats.names[token] {
					stats.names[token] = count
				}
			}
		}
		attFindings := pdfStatsFindings(att.Filename, stats)
		attFindings = append(attFindings, pdfJSFindingsFrom(ctx, att.Filename, data, scan)...)
		if len(attFindings) == 0 {
			continue
		}
		findings = append(findings, attFindings...)
		if sc := pdfScore(attFindings); sc > score {
			score = sc
		}
	}

	if len(findings) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no active-content indicators"}
	}

	verdict := "clean"
	switch {
	case score >= 70:
		verdict = "malicious"
	case score >= 25:
		verdict = "suspicious"
	}

	tokens := make([]string, 0, 8)
	seen := make(map[string]struct{})
	for _, f := range findings {
		if _, ok := seen[f.Token]; !ok {
			seen[f.Token] = struct{}{}
			tokens = append(tokens, f.Token)
		}
	}
	detail := "PDF indicators: " + strings.Join(tokens, ", ")
	if len(detail) > 400 {
		detail = detail[:400] + "…"
	}
	matches, _ := json.Marshal(findings)
	return pipeline.ScanResult{
		Scanner: s.Name(),
		Verdict: verdict,
		Score:   score,
		Detail:  detail,
		Matches: matches,
	}
}

func pdfAttachment(att pipeline.Attachment) bool {
	if strings.EqualFold(att.Extension, ".pdf") {
		return true
	}
	if att.DetectedType == "application/pdf" {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(att.ContentType))
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = strings.TrimSpace(ct[:idx])
	}
	if ct == "application/pdf" || ct == "application/x-pdf" {
		return true
	}
	return bytes.HasPrefix(att.Raw, []byte("%PDF-"))
}

// pdfInspectData walks all PDF names and counts update markers. Names are
// decoded (#XX escapes) before classification so /J#61vaScript is treated as
// /JavaScript.
func pdfInspectData(ctx context.Context, data []byte) pdfStats {
	st := pdfStats{names: make(map[string]int)}
	for i := 0; i < len(data); {
		if ctx.Err() != nil {
			break
		}
		idx := bytes.IndexByte(data[i:], '/')
		if idx < 0 {
			break
		}
		start := i + idx
		j := start + 1
		decoded := make([]byte, 0, 24)
		escaped := false
		for j < len(data) {
			c := data[j]
			if pdfDelimiter(c) || pdfWhitespace(c) {
				break
			}
			if c == '#' && j+2 < len(data) {
				hi, ok1 := pdfHexVal(data[j+1])
				lo, ok2 := pdfHexVal(data[j+2])
				if ok1 && ok2 {
					decoded = append(decoded, hi<<4|lo)
					escaped = true
					j += 3
					continue
				}
			}
			decoded = append(decoded, c)
			j++
		}
		if token := pdfSensitiveName(string(decoded)); token != "" {
			if st.names[token] < pdfMaxNameCounts {
				st.names[token]++
			}
			if escaped && len(st.obfuscated) < pdfMaxObfuscated {
				st.obfuscated = append(st.obfuscated,
					fmt.Sprintf("%s -> /%s", string(data[start:j]), string(decoded)))
			}
		}
		if j == start+1 {
			i = start + 1 // empty name; always make progress
		} else {
			i = j
		}
	}

	st.eofMarkers = pdfCountMarker(data, "%%EOF")
	st.prevMarkers = pdfCountMarker(data, "/Prev")
	return st
}

// pdfSensitiveName maps a decoded PDF name to the stable finding token.
func pdfSensitiveName(name string) string {
	switch strings.ToLower(name) {
	case "javascript", "js":
		return "pdf_javascript"
	case "openaction":
		return "pdf_openaction"
	case "aa":
		return "pdf_aa"
	case "launch":
		return "pdf_launch"
	case "embeddedfile":
		return "pdf_embeddedfile"
	case "richmedia":
		return "pdf_richmedia"
	case "uri":
		return "pdf_uri"
	case "gotoe":
		return "pdf_gotoe"
	case "submitform":
		return "pdf_submitform"
	case "importdata":
		return "pdf_importdata"
	}
	return ""
}

func pdfStatsFindings(filename string, st pdfStats) []PDFFinding {
	order := []string{
		"pdf_javascript", "pdf_openaction", "pdf_aa", "pdf_launch",
		"pdf_embeddedfile", "pdf_richmedia", "pdf_gotoe", "pdf_submitform",
		"pdf_importdata", "pdf_uri",
	}
	var out []PDFFinding
	for _, token := range order {
		if count := st.names[token]; count > 0 {
			out = append(out, PDFFinding{
				Filename: filename,
				Token:    token,
				Count:    count,
				Detail:   fmt.Sprintf("%s x%d", strings.TrimPrefix(token, "pdf_"), count),
			})
		}
	}
	if len(st.obfuscated) > 0 {
		out = append(out, PDFFinding{ // #nosec G101 -- finding token identifier, not a credential
			Filename: filename,
			Token:    "pdf_obfuscated_name",
			Count:    len(st.obfuscated),
			Detail:   "escaped names: " + strings.Join(st.obfuscated, "; "),
		})
	}
	if st.eofMarkers > 1 || st.prevMarkers > 0 {
		out = append(out, PDFFinding{ // #nosec G101 -- finding token identifier, not a credential
			Filename: filename,
			Token:    "pdf_incremental_update",
			Count:    st.eofMarkers,
			Detail:   fmt.Sprintf("%d %s markers, %d /Prev references", st.eofMarkers, "%%EOF", st.prevMarkers),
		})
	}
	return out
}

func pdfScore(findings []PDFFinding) float64 {
	score := 0.0
	for _, f := range findings {
		switch f.Token {
		case "pdf_launch":
			score += 40
		case "pdf_richmedia":
			score += 35
		case "pdf_embeddedfile":
			score += 30
		case "pdf_javascript":
			score += 30
		case "pdf_aa":
			score += 20
		case "pdf_openaction":
			score += 15
		case "pdf_obfuscated_name":
			score += 15
		case "pdf_gotoe", "pdf_submitform", "pdf_importdata":
			score += 10
		case "pdf_incremental_update":
			score += 5
		case "pdf_uri":
			if f.Count > 20 {
				score += 5
			} else {
				score += 1
			}
		case pdfjs.TokenShellcode:
			score += 45
		case pdfjs.TokenCommand:
			score += 35
		case pdfjs.TokenExfil:
			score += 25
		case pdfjs.TokenLaunch:
			score += 20
		case pdfjs.TokenURL:
			score += 10
		case pdfjs.TokenEval:
			score += 10
		case pdfjs.TokenObfuscated:
			score += 10
		}
	}
	if score > 100 {
		score = 100
	}
	return score
}

func pdfCountMarker(data []byte, marker string) int {
	count, off := 0, 0
	for count < pdfMaxMarkers {
		idx := bytes.Index(data[off:], []byte(marker))
		if idx < 0 {
			break
		}
		count++
		off += idx + len(marker)
	}
	return count
}

func pdfDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func pdfWhitespace(c byte) bool {
	switch c {
	case 0, '\t', '\n', '\f', '\r', ' ':
		return true
	}
	return false
}

func pdfHexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// pdfIndexFold is a thin alias over the shared case-insensitive search so the
// PDF helpers read naturally.
func pdfIndexFold(haystack []byte, needle string) int { return attachIndexFold(haystack, needle) }

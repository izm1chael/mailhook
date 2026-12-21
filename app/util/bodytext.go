package util

import (
	"html/template"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jaytaylor/html2text"
)

// Body-text extraction bounds. The default keeps a searchable body small
// enough that its index stays a fraction of the EML store, while the hard cap
// bounds worst-case memory for one message.
const (
	// DefaultBodyTextMaxBytes is the default output cap (128 KiB).
	DefaultBodyTextMaxBytes = 128 << 10
	// MaxBodyTextBytes is the hard output cap (1 MiB); larger requests clamp.
	MaxBodyTextBytes = 1 << 20
	// MaxHTMLBodyInputBytes caps the HTML fed to html2text (1 MiB). A bigger
	// document is truncated first: the parser is the expensive part.
	MaxHTMLBodyInputBytes = 1 << 20
	// MaxHTMLFragmentBytes caps one HTML fragment converted by
	// HTMLFragmentText (64 KiB), matching the hidden-text scanner's budget.
	MaxHTMLFragmentBytes = 64 << 10
)

// ExtractBodyText returns the searchable text of a message body.
//
// text/plain wins when present; otherwise the HTML body is converted with
// html2text (links omitted, capped at MaxHTMLBodyInputBytes). The result is
// normalized (CRLF folded, control characters except newline/tab removed,
// runs of blank lines collapsed) and truncated rune-safely to maxBytes
// (DefaultBodyTextMaxBytes when <= 0, never more than MaxBodyTextBytes).
// truncated reports that the cap cut content. hasHTML reports that the source
// carried an HTML part, whether or not it was the one extracted.
func ExtractBodyText(textBody, htmlBody string, maxBytes int) (content string, truncated, hasHTML bool) {
	limit := maxBytes
	if limit <= 0 {
		limit = DefaultBodyTextMaxBytes
	}
	if limit > MaxBodyTextBytes {
		limit = MaxBodyTextBytes
	}
	hasHTML = htmlBody != ""

	text := textBody
	if strings.TrimSpace(text) == "" && htmlBody != "" {
		html := htmlBody
		if len(html) > MaxHTMLBodyInputBytes {
			html = html[:MaxHTMLBodyInputBytes]
		}
		if converted, err := html2text.FromString(html, html2text.Options{OmitLinks: true}); err == nil {
			text = converted
		} else {
			text = ""
		}
	}

	content, truncated = normalizeBodyText(text, limit)
	return content, truncated, hasHTML
}

// HTMLFragmentText returns the readable text of one HTML fragment on a single
// line: whitespace runs (including block-boundary newlines) collapse to one
// space. It is the shared converter of the hidden-text scanner and the body
// extractor. The fragment is capped at MaxHTMLFragmentBytes before parsing.
func HTMLFragmentText(fragment string) string {
	if fragment == "" {
		return ""
	}
	if len(fragment) > MaxHTMLFragmentBytes {
		fragment = fragment[:MaxHTMLFragmentBytes]
	}
	txt, err := html2text.FromString(fragment, html2text.Options{OmitLinks: true})
	if err != nil {
		return ""
	}
	return strings.Join(strings.Fields(txt), " ")
}

// normalizeBodyText strips CRLF/control noise, collapses blank lines and
// truncates at a rune boundary.
func normalizeBodyText(s string, maxBytes int) (string, bool) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	newlines := 0
	for _, r := range s {
		switch {
		case r == '\n':
			newlines++
			if newlines <= 2 { // at most one blank line between paragraphs
				b.WriteByte('\n')
			}
		case r == '\t':
			newlines = 0
			b.WriteByte('\t')
		case unicode.IsControl(r):
			// Drop NULs and the rest of C0/C1: they break search tokens and
			// have no display value.
		default:
			newlines = 0
			b.WriteRune(r)
		}
	}
	return truncateRunes(strings.TrimSpace(b.String()), maxBytes)
}

// truncateRunes cuts s to at most maxBytes without splitting a UTF-8 rune and
// trims the dangling whitespace the cut may leave behind.
func truncateRunes(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimRight(s[:cut], " \t\n"), true
}

// SafeHighlight escapes s and re-allows only the <mark> tags the search
// snippet generators emit (FTS5 snippet and ts_headline with StartSel=<mark>).
// Everything else, including any markup the message itself contained, stays
// escaped, so a snippet can never inject HTML into a page.
func SafeHighlight(s string) template.HTML {
	escaped := template.HTMLEscapeString(s)
	escaped = strings.ReplaceAll(escaped, "&lt;mark&gt;", "<mark>")
	escaped = strings.ReplaceAll(escaped, "&lt;/mark&gt;", "</mark>")
	// #nosec G203 -- every byte is escaped above except our own mark tags.
	return template.HTML(escaped) //nolint:gosec
}

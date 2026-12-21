package pdfjs

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"
)

// base64Decode decodes standard base64, tolerating missing padding and
// URL-safe alphabets.
func base64Decode(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', '\t', ' ':
			return -1
		}
		return r
	}, s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if padding := len(s) % 4; padding != 0 {
		s += strings.Repeat("=", 4-padding)
	}
	return base64.StdEncoding.DecodeString(s)
}

// jsUnescape implements JavaScript's unescape: %uXXXX and %XX sequences.
func jsUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		if s[i+1] == 'u' && i+5 < len(s) {
			// %uXXXX is exactly four hex digits, so parse it as a 16-bit
			// value: it always fits in a rune.
			if v, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
				b.WriteRune(rune(v))
				i += 5
				continue
			}
		}
		if i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// jsDecodeURIComponent percent-decodes UTF-8 without the form-encoding
// plus-to-space rule.
func jsDecodeURIComponent(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '%' || i+2 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		hi, ok1 := hexVal(s[i+1])
		lo, ok2 := hexVal(s[i+2])
		if !ok1 || !ok2 {
			b.WriteByte(s[i])
			i++
			continue
		}
		b.WriteByte(hi<<4 | lo)
		i += 3
	}
	out := b.String()
	if utf8.ValidString(out) {
		return out
	}
	return strings.ToValidUTF8(out, "\uFFFD")
}

func hexVal(c byte) (byte, bool) {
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

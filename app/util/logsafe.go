package util

import (
	"strings"
	"unicode/utf8"
)

// MaxLogValueBytes bounds user-controlled values embedded in log entries.
const MaxLogValueBytes = 256

// LogSafe returns s safe to embed in a log entry: carriage returns, line feeds
// and other control characters are removed, and the result is truncated to
// MaxLogValueBytes. A crafted value (HTTP header, filename, username, error
// text) therefore cannot forge extra log lines or flood the log.
func LogSafe(s string) string {
	// The two ReplaceAll calls are what the CodeQL log-injection query
	// recognises as a sanitizer; keep them before any other rewriting.
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > MaxLogValueBytes {
		s = s[:MaxLogValueBytes]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s += "..."
	}
	return s
}

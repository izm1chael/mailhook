package util

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLogSafe(t *testing.T) {
	long := strings.Repeat("a", MaxLogValueBytes+50)
	// Cut a multi-byte rune in half at the truncation point.
	multibyte := strings.Repeat("é", MaxLogValueBytes)

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "mailhook", "mailhook"},
		{"lf", "a\nb", "ab"},
		{"crlf", "a\r\nb", "ab"},
		{"control", "a\x00b\tc\x7fd", "abcd"},
		{"empty", "", ""},
		{"long", long, strings.Repeat("a", MaxLogValueBytes) + "..."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := LogSafe(tc.in); got != tc.want {
				t.Fatalf("LogSafe(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	got := LogSafe(multibyte)
	if len(got) > MaxLogValueBytes+len("...") {
		t.Fatalf("multibyte result too long: %d", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatalf("multibyte result is not valid UTF-8: %q", got)
	}
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("multibyte result kept a line break: %q", got)
	}
}

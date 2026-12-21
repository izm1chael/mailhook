package util

import (
	"strings"
	"testing"
)

func TestExtractBodyText(t *testing.T) {
	cases := []struct {
		name      string
		text      string
		html      string
		maxBytes  int
		want      string
		truncated bool
		hasHTML   bool
	}{
		{
			name: "plain text wins over html",
			text: "plain needle", html: "<p>html needle</p>",
			want: "plain needle", hasHTML: true,
		},
		{
			name: "html converted when no plain part",
			html: "<p>Hello <b>world</b></p>",
			// html2text renders emphasis as markdown asterisks; the body
			// text keeps that deterministic output.
			want: "Hello *world*", hasHTML: true,
		},
		{
			name: "crlf folded",
			text: "a\r\nb\rc",
			want: "a\nb\nc",
		},
		{
			name: "controls stripped but tab and newline kept",
			text: "a\x00b\x07c\td\n\ne",
			want: "abc\td\n\ne",
		},
		{
			name: "blank lines collapsed",
			text: "a\n\n\n\n\nb",
			want: "a\n\nb",
		},
		{
			name: "rune safe truncation",
			text: "éééé", maxBytes: 5,
			want: "éé", truncated: true,
		},
		{
			name: "default cap",
			text: strings.Repeat("a", DefaultBodyTextMaxBytes+10),
			// normalized output is capped at the default
			want: strings.Repeat("a", DefaultBodyTextMaxBytes), truncated: true,
		},
		{
			name: "hard max clamp",
			text: strings.Repeat("a", MaxBodyTextBytes+10), maxBytes: 8 << 20,
			want: strings.Repeat("a", MaxBodyTextBytes), truncated: true,
		},
		{
			name: "empty",
			want: "",
		},
		{
			name: "whitespace only html is empty",
			html: "   \n\t ",
			want: "", hasHTML: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, truncated, hasHTML := ExtractBodyText(tc.text, tc.html, tc.maxBytes)
			if got != tc.want {
				t.Errorf("content = %q (len %d), want %q (len %d)", got, len(got), tc.want, len(tc.want))
			}
			if truncated != tc.truncated {
				t.Errorf("truncated = %v, want %v", truncated, tc.truncated)
			}
			if hasHTML != tc.hasHTML {
				t.Errorf("hasHTML = %v, want %v", hasHTML, tc.hasHTML)
			}
		})
	}
}

// TestExtractBodyTextCapsHTMLInput proves the HTML parser never sees more than
// MaxHTMLBodyInputBytes: a marker past the cap cannot appear in the output.
func TestExtractBodyTextCapsHTMLInput(t *testing.T) {
	html := strings.Repeat("<p>filler</p>", MaxHTMLBodyInputBytes/12+10) + "<p>needle</p>"
	content, _, hasHTML := ExtractBodyText("", html, MaxBodyTextBytes)
	if !hasHTML {
		t.Fatal("hasHTML = false for an HTML-only body")
	}
	if strings.Contains(content, "needle") {
		t.Error("content contains text past the HTML input cap")
	}
	if content == "" {
		t.Error("content is empty; the capped prefix should still convert")
	}
}

func TestHTMLFragmentText(t *testing.T) {
	if got := HTMLFragmentText(""); got != "" {
		t.Errorf("empty fragment = %q, want empty", got)
	}
	got := HTMLFragmentText("<p>one <b>two</b></p><p>three</p>")
	if got != "one *two* three" {
		t.Errorf("fragment text = %q, want %q", got, "one *two* three")
	}
	// The 64 KiB cap applies before parsing: text after it is never seen.
	huge := strings.Repeat("x", MaxHTMLFragmentBytes) + "<p>needle</p>"
	if strings.Contains(HTMLFragmentText(huge), "needle") {
		t.Error("fragment text contains content past the cap")
	}
}

func TestSafeHighlight(t *testing.T) {
	got := string(SafeHighlight(`x<mark>y</mark><script>alert("z")</script>`))
	want := `x<mark>y</mark>&lt;script&gt;alert(&#34;z&#34;)&lt;/script&gt;`
	if got != want {
		t.Errorf("SafeHighlight = %q, want %q", got, want)
	}
}

func BenchmarkExtractBodyText10MBHTML(b *testing.B) {
	html := strings.Repeat("<p>Hello invoice payment reminder</p>", (10<<20)/40)
	b.SetBytes(int64(len(html)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		content, _, _ := ExtractBodyText("", html, DefaultBodyTextMaxBytes)
		if content == "" {
			b.Fatal("empty content")
		}
	}
}

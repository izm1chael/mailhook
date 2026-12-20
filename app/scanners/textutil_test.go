package scanners

import (
	"strings"
	"testing"

	"github.com/rivo/uniseg"
)

func TestTruncateGraphemes(t *testing.T) {
	// A family emoji: several runes joined by zero-width joiners, one cluster.
	family := "👨‍👩‍👧‍👦"
	if n := uniseg.GraphemeClusterCount(family); n != 1 {
		t.Fatalf("fixture is %d clusters, want 1", n)
	}

	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 10, "abc"},
		{"abcdef", 3, "abc…"},
		{"", 0, ""},
		{"ab" + family + "cd", 3, "ab" + family + "…"},
		{strings.Repeat(family, 3), 2, strings.Repeat(family, 2) + "…"},
	}
	for _, tc := range cases {
		if got := truncateGraphemes(tc.in, tc.max); got != tc.want {
			t.Errorf("truncateGraphemes(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}

	// The cut never ends inside a cluster: the result is a whole number of
	// clusters (the ellipsis is one more).
	cut, shortened := cutGraphemes(strings.Repeat(family, 3), 2)
	if !shortened || cut != strings.Repeat(family, 2) {
		t.Fatalf("cutGraphemes = %q, %v", cut, shortened)
	}
	if n := uniseg.GraphemeClusterCount(cut); n != 2 {
		t.Errorf("cut has %d clusters, want 2", n)
	}
}

// TestHiddenText_SampleGraphemeSafe verifies the stored sample is cut on a
// cluster boundary, not in the middle of a multi-rune glyph.
func TestHiddenText_SampleGraphemeSafe(t *testing.T) {
	s := newHiddenTextScanner(t, true)
	body := `<span style="font-size:0">` + strings.Repeat("👨‍👩‍👧‍👦", 100) + `</span>`
	hits, verdict := scanHTMLBody(t, s, body)
	if verdict != "suspicious" {
		t.Fatalf("expected suspicious, got %s", verdict)
	}
	hit := findTechnique(hits, "zero_font")
	if hit == nil {
		t.Fatal("expected zero_font technique")
	}
	if n := uniseg.GraphemeClusterCount(hit.Sample); n > 80 {
		t.Errorf("sample has %d clusters, want <= 80", n)
	}
	if strings.HasSuffix(hit.Sample, "\u200d") {
		t.Errorf("sample ends with a dangling zero-width joiner: %q", hit.Sample)
	}
}

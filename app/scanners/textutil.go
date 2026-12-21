package scanners

import (
	"strings"

	"github.com/rivo/uniseg"
)

// cutGraphemes returns s cut to at most max grapheme clusters and whether it
// was shortened. Counting runes is not equivalent: a flag, a family emoji or a
// letter with combining marks is several runes but one displayed glyph, and
// cutting inside it leaves a broken cluster in a stored detail string.
func cutGraphemes(s string, max int) (string, bool) {
	if max < 0 {
		max = 0
	}
	g := uniseg.NewGraphemes(s)
	var b strings.Builder
	n := 0
	for g.Next() {
		if n == max {
			return b.String(), true
		}
		b.WriteString(g.Str())
		n++
	}
	return s, false
}

// truncateGraphemes shortens s to at most max grapheme clusters, appending an
// ellipsis when it was cut.
func truncateGraphemes(s string, max int) string {
	cut, shortened := cutGraphemes(s, max)
	if !shortened {
		return s
	}
	return cut + "…"
}

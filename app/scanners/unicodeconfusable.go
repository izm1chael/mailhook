package scanners

import (
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// confusableOverrides supplements the generated confusables subset with
// classic visual pairs whose Unicode confusables.txt target does not resolve
// to ASCII (for example Greek kappa maps to LATIN SMALL LETTER KRA, which has
// no further mapping). Each entry is a deliberate visual judgement, not
// Unicode data.
var confusableOverrides = map[rune]rune{
	'\u03B7': 'n', // GREEK SMALL LETTER ETA
	'\u03BA': 'k', // GREEK SMALL LETTER KAPPA
	'\u03BC': 'u', // GREEK SMALL LETTER MU
	'\u03C9': 'w', // GREEK SMALL LETTER OMEGA
	'\u043A': 'k', // CYRILLIC SMALL LETTER KA
	'\u043C': 'm', // CYRILLIC SMALL LETTER EM
	'\u043D': 'h', // CYRILLIC SMALL LETTER EN
	'\u0442': 't', // CYRILLIC SMALL LETTER TE
}

// unicodeSkeleton returns a UTS #39-style skeleton: the input is NFD
// normalized, default-ignorable code points are dropped, and confusable
// characters are mapped to their ASCII lookalike. Unmapped characters are
// lower-cased and kept, so non-Latin scripts stay distinguishable.
//
// Passes repeat to a fixed point because a mapping or case fold can expose a
// new confusable in the trailing normalization (for example Cyrillic "Б"
// folds to "б", which maps to "6"). Two passes suffice for this table; the
// bound only guards against unexpected data.
func unicodeSkeleton(v string) string {
	for i := 0; i < 8; i++ {
		next := skeletonPass(v)
		if next == v {
			return next
		}
		v = next
	}
	return v
}

func skeletonPass(v string) string {
	v = norm.NFD.String(v)
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		if isDefaultIgnorable(r) {
			continue
		}
		if m, ok := confusables[r]; ok {
			b.WriteRune(m)
			continue
		}
		if m, ok := confusableOverrides[r]; ok {
			b.WriteRune(m)
			continue
		}
		// Case-fold after the first lookup so an unmapped capital that has a
		// mapped lower-case form (e.g. Cyrillic Б -> б -> "6") is still
		// skeletonized.
		lr := unicode.ToLower(r)
		if m, ok := confusables[lr]; ok {
			b.WriteRune(m)
			continue
		}
		if m, ok := confusableOverrides[lr]; ok {
			b.WriteRune(m)
			continue
		}
		b.WriteRune(lr)
	}
	// UTS #39 normalizes again after mapping: mappings can leave combining
	// marks out of canonical order, so a second NFD keeps the skeleton stable.
	return norm.NFD.String(b.String())
}

// isDefaultIgnorable reports whether r has the Default_Ignorable_Code_Point
// property (UTS #39 §5.2). Go does not expose that property directly, so this
// combines the Cf category with the explicit ranges that are not Cf.
func isDefaultIgnorable(r rune) bool {
	switch {
	case r == 0x00AD || r == 0x034F || r == 0x061C || r == 0x115F || r == 0x1160 ||
		r == 0x17B4 || r == 0x17B5 || r == 0x3164 || r == 0xFFA0 || r == 0xFEFF:
		return true
	case r >= 0x180B && r <= 0x180F:
		return true
	case r >= 0x200B && r <= 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x206F:
		return true
	case r >= 0xFE00 && r <= 0xFE0F:
		return true
	case r >= 0xFFF0 && r <= 0xFFF8:
		return true
	case r >= 0x1BCA0 && r <= 0x1BCA3:
		return true
	case r >= 0x1D173 && r <= 0x1D17A:
		return true
	case r >= 0xE0000 && r <= 0xE0FFF:
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// scriptOf names the Unicode script of r for identity analysis. It returns ""
// for common, inherited and non-letter runes (digits, punctuation, combining
// marks), which do not carry script identity on their own.
func scriptOf(r rune) string {
	switch {
	case unicode.In(r, unicode.Latin):
		return "Latin"
	case unicode.In(r, unicode.Cyrillic):
		return "Cyrillic"
	case unicode.In(r, unicode.Greek):
		return "Greek"
	case unicode.In(r, unicode.Armenian):
		return "Armenian"
	case unicode.In(r, unicode.Cherokee):
		return "Cherokee"
	case unicode.In(r, unicode.Han):
		return "Han"
	case unicode.In(r, unicode.Hiragana):
		return "Hiragana"
	case unicode.In(r, unicode.Katakana):
		return "Katakana"
	case unicode.In(r, unicode.Hangul):
		return "Hangul"
	case unicode.In(r, unicode.Arabic):
		return "Arabic"
	case unicode.In(r, unicode.Hebrew):
		return "Hebrew"
	case unicode.In(r, unicode.Devanagari):
		return "Devanagari"
	case unicode.In(r, unicode.Thai):
		return "Thai"
	case unicode.IsLetter(r):
		return "Other"
	}
	return ""
}

// mixedScripts reports the scripts present in s when the mix is suspicious,
// and nil otherwise. Latin mixed with Cyrillic or Greek is suspicious, as is
// more than one non-Latin script, except for the combinations that make up
// Japanese (Han, Hiragana, Katakana) and Korean (Han, Hangul).
func mixedScripts(s string) []string {
	seen := make(map[string]bool, 4)
	order := make([]string, 0, 4)
	for _, r := range s {
		name := scriptOf(r)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		order = append(order, name)
	}
	if len(order) < 2 {
		return nil
	}
	hasLatin := seen["Latin"]
	groups := make(map[string]bool, len(order))
	for _, name := range order {
		if name == "Latin" {
			continue
		}
		switch name {
		case "Han":
			switch {
			case seen["Hiragana"] || seen["Katakana"]:
				groups["Japanese"] = true
			case seen["Hangul"]:
				groups["Korean"] = true
			default:
				groups["Han"] = true
			}
		case "Hiragana", "Katakana":
			groups["Japanese"] = true
		case "Hangul":
			if seen["Han"] {
				groups["Korean"] = true
			} else {
				groups["Hangul"] = true
			}
		default:
			groups[name] = true
		}
	}
	suspicious := len(groups) > 1
	if hasLatin && (seen["Cyrillic"] || seen["Greek"]) {
		suspicious = true
	}
	if !suspicious {
		return nil
	}
	return order
}

// domainAnalysis is the Unicode-aware view of one sender domain.
type domainAnalysis struct {
	raw      string   // normalized domain as received
	decoded  string   // punycode-decoded domain (raw when no xn-- label)
	skeleton string   // UTS #39-style skeleton of decoded
	scripts  []string // offending scripts found in a single label
	punycode bool     // decoded from at least one xn-- label
	ascii    bool     // decoded is pure ASCII
}

func analyzeDomain(domain string) domainAnalysis {
	a := domainAnalysis{raw: normalizeDomain(domain)}
	a.decoded, a.punycode = decodePunycode(a.raw)
	a.skeleton = unicodeSkeleton(a.decoded)
	a.ascii = isASCII(a.decoded)
	for _, label := range strings.Split(a.decoded, ".") {
		a.scripts = appendUnique(a.scripts, mixedScripts(label)...)
	}
	return a
}

// decodePunycode converts xn-- labels to Unicode. Labels are decoded one by
// one when the whole domain fails validation, and invalid decodes (empty or
// containing control characters) are rejected so malformed input stays as-is.
func decodePunycode(domain string) (string, bool) {
	if !strings.Contains(domain, "xn--") {
		return domain, false
	}
	if u, err := idna.ToUnicode(domain); err == nil && validDecodedName(u) {
		return normalizeDomain(u), true
	}
	labels := strings.Split(domain, ".")
	decoded := false
	for i, label := range labels {
		if !strings.HasPrefix(strings.ToLower(label), "xn--") {
			continue
		}
		u, err := idna.ToUnicode(label)
		if err != nil || !validDecodedName(u) {
			continue
		}
		labels[i] = u
		decoded = true
	}
	if !decoded {
		return domain, false
	}
	return normalizeDomain(strings.Join(labels, ".")), true
}

func validDecodedName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func appendUnique(dst []string, values ...string) []string {
	for _, v := range values {
		found := false
		for _, existing := range dst {
			if existing == v {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, v)
		}
	}
	return dst
}

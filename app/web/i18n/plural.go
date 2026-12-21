package i18n

import (
	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

// PluralCategory returns the CLDR cardinal category name for n in tag (e.g.
// "one", "few", "other"). It is exported so CLI tools and tests share the exact
// selection used for N.
func PluralCategory(tag language.Tag, n int) string { return pluralCategory(tag, n) }

// PluralForm returns the x/text plural form for n in tag.
func PluralForm(tag language.Tag, n int) plural.Form { return pluralForm(tag, n) }

func pluralForm(tag language.Tag, n int) plural.Form {
	if n < 0 {
		n = -n
	}
	// Integer count: visible fraction digits are zero.
	return plural.Cardinal.MatchPlural(tag, n, 0, 0, 0, 0)
}

// formNames maps x/text's compact Form enum to the CLDR category names used
// as catalog keys.
var formNames = map[plural.Form]string{
	plural.Zero:  "zero",
	plural.One:   "one",
	plural.Two:   "two",
	plural.Few:   "few",
	plural.Many:  "many",
	plural.Other: "other",
}

func pluralCategory(tag language.Tag, n int) string {
	if name, ok := formNames[pluralForm(tag, n)]; ok {
		return name
	}
	return "other"
}

package i18n

import (
	"encoding/json"
	"html/template"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"golang.org/x/text/language"
)

// testFS builds a bundle from inline catalogs. The English catalog is the
// source of truth; other locales may lag.
func testFS(t *testing.T, catalogs map[string]string) fstest.MapFS {
	t.Helper()
	fsys := fstest.MapFS{}
	for code, body := range catalogs {
		fsys["locales/"+code+".json"] = &fstest.MapFile{Data: []byte(body)}
	}
	return fsys
}

func testBundle(t *testing.T, catalogs map[string]string) *Bundle {
	t.Helper()
	bundle, err := LoadFS(testFS(t, catalogs))
	if err != nil {
		t.Fatalf("LoadFS: %v", err)
	}
	return bundle
}

const testEnglish = `{
  "_meta.locale": "en",
  "_meta.name": "English",
  "_date.short": "Jan 2, 2006",
  "greeting": "Hello {0}",
  "items": {"one": "one item", "other": "many items"},
  "swap": "{1} then {0}",
  "only.en": "English only"
}`

func TestEmbeddedCatalogsLoad(t *testing.T) {
	bundle, err := Default()
	if err != nil {
		t.Fatalf("Default: %v", err)
	}
	locales := bundle.Locales()
	if len(locales) < 3 {
		t.Fatalf("locales = %d, want at least en/de/ar", len(locales))
	}
	codes := map[string]bool{}
	for _, loc := range locales {
		codes[loc.Code] = true
		if loc.Name == "" {
			t.Errorf("locale %s has no display name", loc.Code)
		}
	}
	for _, want := range []string{"en", "de", "ar"} {
		if !codes[want] {
			t.Errorf("missing embedded locale %q", want)
		}
	}
}

func TestDuplicateKeyRejected(t *testing.T) {
	_, err := LoadFS(testFS(t, map[string]string{"en": `{"_meta.locale":"en","a":"1","a":"2"}`}))
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("err = %v, want duplicate key", err)
	}
}

func TestInvalidCatalogsRejected(t *testing.T) {
	cases := map[string]string{
		"unknown plural category": `{"_meta.locale":"en","k":{"singular":"x","other":"y"}}`,
		"missing other":           `{"_meta.locale":"en","k":{"one":"x"}}`,
		"nested object":           `{"_meta.locale":"en","k":{"other":{"deep":"x"}}}`,
		"empty message":           `{"_meta.locale":"en","k":"  "}`,
		"meta mismatch":           `{"_meta.locale":"de","k":"x"}`,
		"missing meta":            `{"k":"x"}`,
		"non-string value":        `{"_meta.locale":"en","k":3}`,
		"empty key":               `{"_meta.locale":"en","":"x"}`,
	}
	for name, body := range cases {
		if _, err := LoadFS(testFS(t, map[string]string{"en": body})); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestPluralCategoryMustBeValidForLocale(t *testing.T) {
	// German has no "zero" category; Arabic uses all six.
	if _, err := LoadFS(testFS(t, map[string]string{"en": `{"_meta.locale":"en","k":{"other":"x"}}`, "de": `{"_meta.locale":"de","k":{"zero":"x","other":"y"}}`})); err == nil {
		t.Fatal("expected de plural category zero to be rejected")
	}
	if _, err := LoadFS(testFS(t, map[string]string{"en": `{"_meta.locale":"en","k":{"other":"x"}}`, "ar": `{"_meta.locale":"ar","k":{"zero":"a","one":"b","two":"c","few":"d","many":"e","other":"f"}}`})); err != nil {
		t.Fatalf("Arabic plural categories rejected: %v", err)
	}
}

func TestLookupFallsBackToEnglishThenKey(t *testing.T) {
	bundle := testBundle(t, map[string]string{
		"en": testEnglish,
		"de": `{"_meta.locale":"de","greeting":"Hallo {0}"}`,
	})
	de := bundle.ByCode("de")
	if got := de.T("greeting", "Welt"); got != "Hallo Welt" {
		t.Errorf("greeting = %q", got)
	}
	if got := de.T("only.en"); got != "English only" {
		t.Errorf("fallback = %q, want English value", got)
	}
	if got := de.T("does.not.exist"); got != "does.not.exist" {
		t.Errorf("missing = %q, want the key itself", got)
	}
}

func TestPluralSelection(t *testing.T) {
	cases := []struct {
		locale string
		n      int
		want   string
	}{
		{"en", 1, "one"},
		{"en", 0, "other"},
		{"en", 2, "other"},
		{"ar", 0, "zero"},
		{"ar", 1, "one"},
		{"ar", 2, "two"},
		{"ar", 3, "few"},
		{"ar", 11, "many"},
		{"ar", 100, "other"},
		{"he", 1, "one"},
		{"he", 2, "two"},
		{"he", 10, "other"},
		{"de", 1, "one"},
		{"de", 2, "other"},
	}
	for _, tc := range cases {
		if got := PluralCategory(language.MustParse(tc.locale), tc.n); got != tc.want {
			t.Errorf("PluralCategory(%s, %d) = %q, want %q", tc.locale, tc.n, got, tc.want)
		}
	}
}

func TestPluralMessagesUseLocaleRules(t *testing.T) {
	bundle := testBundle(t, map[string]string{
		"en": testEnglish,
		"ar": `{"_meta.locale":"ar","items":{"zero":"none","one":"single","two":"pair","few":"few","many":"many","other":"other"}}`,
		"he": `{"_meta.locale":"he","items":{"one":"single","two":"pair","other":"other"}}`,
	})
	ar := bundle.ByCode("ar")
	for n, want := range map[int]string{0: "none", 1: "single", 2: "pair", 3: "few", 11: "many", 100: "other"} {
		if got := ar.N("items", n); got != want {
			t.Errorf("ar N(items,%d) = %q, want %q", n, got, want)
		}
	}
	he := bundle.ByCode("he")
	if got := he.N("items", 2); got != "pair" {
		t.Errorf("he N(items,2) = %q", got)
	}
	en := bundle.ByCode("en")
	if got := en.N("items", 1); got != "one item" {
		t.Errorf("en N(items,1) = %q", got)
	}
	if got := en.N("items", 5); got != "many items" {
		t.Errorf("en N(items,5) = %q", got)
	}
}

func TestPluralFallsBackToOtherThenEnglish(t *testing.T) {
	bundle := testBundle(t, map[string]string{
		"en": testEnglish,
		// Arabic "items" has no "many": fall back to its own other.
		"ar": `{"_meta.locale":"ar","items":{"one":"single","other":"arabic other"}}`,
	})
	ar := bundle.ByCode("ar")
	if got := ar.N("items", 11); got != "arabic other" {
		t.Errorf("N(items,11) = %q, want locale other", got)
	}
	// A key missing entirely falls back to English's rules.
	if got := ar.N("only.en", 1); got != "English only" {
		t.Errorf("fallback N = %q", got)
	}
}

func TestArgsCanBeReordered(t *testing.T) {
	bundle := testBundle(t, map[string]string{"en": testEnglish})
	if got := bundle.English().T("swap", "first", "second"); got != "second then first" {
		t.Errorf("swap = %q", got)
	}
}

func TestTranslationsAndArgsEscapeThroughHTMLTemplate(t *testing.T) {
	bundle := testBundle(t, map[string]string{
		"en": `{"_meta.locale":"en","greet":"<b>hi</b> {0}"}`,
	})
	tmpl := template.Must(template.New("page").Funcs(template.FuncMap{"t": bundle.English().T}).
		Parse(`{{t "greet" "<script>alert(1)</script>"}}`))
	var out strings.Builder
	if err := tmpl.Execute(&out, nil); err != nil {
		t.Fatalf("execute: %v", err)
	}
	got := out.String()
	if strings.Contains(got, "<b>") || strings.Contains(got, "<script>") {
		t.Fatalf("unescaped output: %q", got)
	}
	if !strings.Contains(got, "&lt;b&gt;hi&lt;/b&gt;") || !strings.Contains(got, "&lt;script&gt;") {
		t.Errorf("unexpected escaping: %q", got)
	}
}

func TestNumberAndDateFormattingPerLocale(t *testing.T) {
	bundle := testBundle(t, map[string]string{
		"en": `{"_meta.locale":"en","_date.short":"Jan 2, 2006"}`,
		"de": `{"_meta.locale":"de","_date.short":"02.01.2006"}`,
	})
	en, de := bundle.ByCode("en"), bundle.ByCode("de")
	if got := en.Number(1234); got != "1,234" {
		t.Errorf("en Number(1234) = %q", got)
	}
	if got := de.Number(1234); got != "1.234" {
		t.Errorf("de Number(1234) = %q", got)
	}
	if got := en.Number(1234.5); got != "1,234.50" {
		t.Errorf("en Number(1234.5) = %q", got)
	}
	if got := de.Number(1234.5); got != "1.234,50" {
		t.Errorf("de Number(1234.5) = %q", got)
	}
	day := time.Date(2024, 3, 5, 10, 30, 0, 0, time.UTC)
	if got := en.Date(day); got != "Mar 5, 2024" {
		t.Errorf("en Date = %q", got)
	}
	if got := de.Date(day); got != "05.03.2024" {
		t.Errorf("de Date = %q", got)
	}
}

func TestDirectionMapping(t *testing.T) {
	for _, code := range []string{"ar", "he", "fa", "ur"} {
		if got := Direction(language.MustParse(code)); got != "rtl" {
			t.Errorf("Direction(%s) = %q, want rtl", code, got)
		}
	}
	for _, code := range []string{"en", "de", "ja"} {
		if got := Direction(language.MustParse(code)); got != "ltr" {
			t.Errorf("Direction(%s) = %q, want ltr", code, got)
		}
	}
}

func TestJSSubsetOnlyContainsStringMessages(t *testing.T) {
	bundle := testBundle(t, map[string]string{
		"en": `{"_meta.locale":"en","js.hello":"Hello","js.count":{"one":"one","other":"many"},"page.title":"Title"}`,
		"de": `{"_meta.locale":"de","js.hello":"Hallo"}`,
	})
	js := bundle.ByCode("de").JS()
	if js["js.hello"] != "Hallo" {
		t.Errorf("js.hello = %q, want German", js["js.hello"])
	}
	if _, ok := js["js.count"]; ok {
		t.Error("plural object must not leak into the JS bootstrap")
	}
	if _, ok := js["page.title"]; ok {
		t.Error("non-js key leaked into the JS bootstrap")
	}
}

func TestNoPluralObjectsUnderJS(t *testing.T) {
	bundle, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, loc := range bundle.Locales() {
		for key := range bundle.ByCode(loc.Code).messages {
			if strings.HasPrefix(key, "js.") {
				if _, ok := bundle.ByCode(loc.Code).messages[key].(string); !ok {
					t.Errorf("%s: %s must be a string for the JS bootstrap", loc.Code, key)
				}
			}
		}
	}
}

func TestNonEnglishCatalogsOnlyOverrideEnglishKeys(t *testing.T) {
	bundle, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	english := bundle.English().messages
	for _, loc := range bundle.Locales() {
		if loc.Code == DefaultLocale {
			continue
		}
		for key := range bundle.ByCode(loc.Code).messages {
			if _, ok := english[key]; !ok {
				t.Errorf("locale %s has key %q that English does not define", loc.Code, key)
			}
		}
	}
}

func TestMissingKeyIsCountedAndLoggedOnce(t *testing.T) {
	bundle := testBundle(t, map[string]string{"en": `{"_meta.locale":"en"}`, "de": `{"_meta.locale":"de"}`})
	de := bundle.ByCode("de")
	before := counterValue(t, MissingTotal.WithLabelValues("de"))
	de.T("nope.test.key")
	de.T("nope.test.key")
	after := counterValue(t, MissingTotal.WithLabelValues("de"))
	if after-before != 2 {
		t.Errorf("missing counter delta = %v, want 2", after-before)
	}
	if _, ok := missingLogged.Load("de\x00nope.test.key"); !ok {
		t.Error("missing key was not recorded for one-time logging")
	}
}

func TestResolveRejectsUnsupportedLanguages(t *testing.T) {
	bundle := testBundle(t, map[string]string{"en": testEnglish})
	if _, ok := bundle.Resolve("fr"); ok {
		t.Error("fr must not resolve without a catalog")
	}
	if tr, ok := bundle.Resolve("en-GB"); !ok || tr.Code() != "en" {
		t.Errorf("en-GB should resolve to en, got %v %v", tr, ok)
	}
}

func TestCatalogJSONRoundTripOfMeta(t *testing.T) {
	bundle, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(bundle.ByCode("ar").messages["_meta.name"])
	if err != nil || string(data) != `"العربية"` {
		t.Errorf("arabic meta name = %s (%v)", data, err)
	}
}

func counterValue(t *testing.T, c prometheus.Counter) float64 {
	t.Helper()
	var metric dto.Metric
	if err := c.Write(&metric); err != nil {
		t.Fatalf("read counter: %v", err)
	}
	return metric.GetCounter().GetValue()
}

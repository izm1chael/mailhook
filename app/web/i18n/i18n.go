// Package i18n provides MailHook's UI message catalogs, locale negotiation and
// locale-aware number/date formatting.
//
// Catalogs are flat JSON objects embedded under locales/. Keys are dotted
// identifiers; the _meta.* and _date.* namespaces are reserved for catalog
// metadata and date layouts. A value is either a string or a plural object
// whose keys are CLDR plural categories and which must contain "other".
package i18n

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

//go:embed locales/*.json
var localeFS embed.FS

const (
	// DefaultLocale is the source-of-truth catalog and the final fallback.
	DefaultLocale = "en"
	// CookieName is the preference cookie shared by the locale middleware,
	// the settings endpoint and the login handler.
	CookieName = "mailhook_lang"
	// CookieMaxAge is one year, matching the preference's low sensitivity.
	CookieMaxAge = 365 * 24 * 60 * 60
)

// Locale describes one supported UI language.
type Locale struct {
	Code string
	Name string
	Tag  language.Tag
	Dir  string
}

// Bundle is an immutable set of compiled catalogs plus locale negotiation.
type Bundle struct {
	locales []Locale
	byCode  map[string]*Translator
	matcher language.Matcher
}

// Translator resolves messages and formats values for one locale. Its zero
// value is not usable; obtain instances from a Bundle.
type Translator struct {
	locale   Locale
	messages map[string]any
	fallback *Translator
	printer  *message.Printer
}

var (
	defaultOnce   sync.Once
	defaultBundle *Bundle
	defaultErr    error
)

// Default loads the embedded catalogs once. Every caller shares the result.
func Default() (*Bundle, error) {
	defaultOnce.Do(func() {
		defaultBundle, defaultErr = LoadFS(localeFS)
	})
	return defaultBundle, defaultErr
}

// LoadFS reads every locales/*.json file from fsys. The file name (without
// .json) is the locale code and must match the catalog's _meta.locale.
func LoadFS(fsys fs.FS) (*Bundle, error) {
	names, err := fs.Glob(fsys, "locales/*.json")
	if err != nil {
		return nil, fmt.Errorf("i18n: list catalogs: %w", err)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("i18n: no locale catalogs found")
	}
	sort.Strings(names)

	b := &Bundle{byCode: make(map[string]*Translator, len(names))}
	tags := make([]language.Tag, 0, len(names))
	for _, name := range names {
		code := strings.TrimSuffix(path.Base(name), ".json")
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("i18n: read %s: %w", name, err)
		}
		tag, err := language.Parse(code)
		if err != nil {
			return nil, fmt.Errorf("i18n: locale %q: %w", code, err)
		}
		messages, err := parseCatalog(code, tag, data)
		if err != nil {
			return nil, fmt.Errorf("i18n: %s: %w", name, err)
		}
		loc := Locale{
			Code: code,
			Name: metaName(messages, code),
			Tag:  tag,
			Dir:  Direction(tag),
		}
		b.locales = append(b.locales, loc)
		b.byCode[code] = &Translator{
			locale:   loc,
			messages: messages,
			printer:  message.NewPrinter(tag),
		}
		tags = append(tags, tag)
	}

	english, ok := b.byCode[DefaultLocale]
	if !ok {
		return nil, fmt.Errorf("i18n: required %q catalog is missing", DefaultLocale)
	}
	for _, loc := range b.locales {
		if loc.Code != DefaultLocale {
			b.byCode[loc.Code].fallback = english
		}
	}
	b.matcher = language.NewMatcher(tags)
	return b, nil
}

// Locales returns the supported locales ordered by code.
func (b *Bundle) Locales() []Locale {
	if b == nil {
		return nil
	}
	out := make([]Locale, len(b.locales))
	copy(out, b.locales)
	return out
}

// English returns the source-of-truth translator.
func (b *Bundle) English() *Translator {
	if b == nil {
		return nil
	}
	return b.byCode[DefaultLocale]
}

// ByCode returns the translator for an exact catalog code, or English when the
// code is unknown.
func (b *Bundle) ByCode(code string) *Translator {
	if b == nil {
		return nil
	}
	if t, ok := b.byCode[code]; ok {
		return t
	}
	return b.byCode[DefaultLocale]
}

// Resolve validates an explicit locale preference (cookie, ?lang=, user
// setting). It accepts regional variants such as de-AT and reports false for
// unsupported languages so callers can ignore an invalid value.
func (b *Bundle) Resolve(code string) (*Translator, bool) {
	code = strings.TrimSpace(code)
	if b == nil || code == "" {
		return nil, false
	}
	tag, err := language.Parse(code)
	if err != nil {
		return nil, false
	}
	base, _ := tag.Base()
	for _, loc := range b.locales {
		locBase, _ := loc.Tag.Base()
		if locBase == base {
			return b.byCode[loc.Code], true
		}
	}
	return nil, false
}

// Match negotiates an Accept-Language header. It never fails: unsupported or
// malformed headers fall back to English.
func (b *Bundle) Match(acceptLanguage string) *Translator {
	if b == nil || b.matcher == nil || strings.TrimSpace(acceptLanguage) == "" {
		if b == nil {
			return nil
		}
		return b.byCode[DefaultLocale]
	}
	tags, _, err := language.ParseAcceptLanguage(acceptLanguage)
	if err != nil || len(tags) == 0 {
		return b.byCode[DefaultLocale]
	}
	_, idx, confidence := b.matcher.Match(tags...)
	if confidence == language.No || idx < 0 || idx >= len(b.locales) {
		return b.byCode[DefaultLocale]
	}
	return b.byCode[b.locales[idx].Code]
}

// LocaleOptions is the display list used by language pickers.
type LocaleOption struct {
	Code string
	Name string
	Dir  string
}

// Options lists every supported locale for template rendering.
func (b *Bundle) Options() []LocaleOption {
	locales := b.Locales()
	out := make([]LocaleOption, 0, len(locales))
	for _, loc := range locales {
		out = append(out, LocaleOption{Code: loc.Code, Name: loc.Name, Dir: loc.Dir})
	}
	return out
}

// Supported reports whether code names a supported locale.
func Supported(code string) bool {
	b, err := Default()
	if err != nil {
		return false
	}
	_, ok := b.Resolve(code)
	return ok
}

// Direction returns "rtl" for right-to-left scripts and "ltr" otherwise.
func Direction(tag language.Tag) string {
	base, _ := tag.Base()
	switch base.String() {
	case "ar", "he", "fa", "ur":
		return "rtl"
	}
	return "ltr"
}

// Locale returns the locale metadata.
func (t *Translator) Locale() Locale { return t.locale }

// Code returns the locale code, e.g. "de".
func (t *Translator) Code() string { return t.locale.Code }

// Dir returns "ltr" or "rtl" for the locale.
func (t *Translator) Dir() string { return t.locale.Dir }

// T looks up key and interpolates {0}, {1}, ... with args. Missing messages fall
// back to English and then to the key itself; a missing key is counted and
// logged once per process.
func (t *Translator) T(key string, args ...any) string {
	if s, ok := t.lookup(key); ok {
		return Format(s, args...)
	}
	t.missing(key)
	return key
}

// N selects the CLDR cardinal plural form of count for the locale and
// interpolates the locale-formatted count as {0} followed by args. A locale
// that lacks the selected category falls back to its "other" form, then to
// English's rules. count accepts int, int64 or any other integer type.
func (t *Translator) N(key string, count any, args ...any) string {
	n, ok := toCount(count)
	if !ok {
		return t.T(key, append([]any{count}, args...)...)
	}
	if s, ok := t.plural(key, n); ok {
		return Format(s, append([]any{t.Number(n)}, args...)...)
	}
	t.missing(key)
	return key
}

// toCount converts the integer types handlers get from database counts.
func toCount(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int8:
		return int(n), true
	case int16:
		return int(n), true
	case int32:
		return int(n), true
	case int64:
		return int(n % 10000000), true // CLDR allows operands modulo 10^7
	case uint:
		return int(n % 10000000), true
	case uint8:
		return int(n), true
	case uint16:
		return int(n), true
	case uint32:
		return int(n % 10000000), true
	case uint64:
		return int(n % 10000000), true
	}
	return 0, false
}

// Number formats v with locale-aware grouping and digits.
func (t *Translator) Number(v any) string {
	if t == nil || t.printer == nil {
		return fmt.Sprint(v)
	}
	switch n := v.(type) {
	case int:
		return t.printer.Sprintf("%d", n)
	case int8:
		return t.printer.Sprintf("%d", n)
	case int16:
		return t.printer.Sprintf("%d", n)
	case int32:
		return t.printer.Sprintf("%d", n)
	case int64:
		return t.printer.Sprintf("%d", n)
	case uint:
		return t.printer.Sprintf("%d", n)
	case uint8:
		return t.printer.Sprintf("%d", n)
	case uint16:
		return t.printer.Sprintf("%d", n)
	case uint32:
		return t.printer.Sprintf("%d", n)
	case uint64:
		return t.printer.Sprintf("%d", n)
	case float32:
		return t.printer.Sprintf("%.2f", n)
	case float64:
		return t.printer.Sprintf("%.2f", n)
	default:
		return fmt.Sprint(v)
	}
}

// Date formats v using the locale's _date.short layout. v may be a time.Time,
// *time.Time, RFC3339 string, "2006-01-02" string or Unix seconds.
func (t *Translator) Date(v any) string { return t.dateLayout(v, "_date.short") }

// DateTime formats v using the locale's _date.datetime layout.
func (t *Translator) DateTime(v any) string { return t.dateLayout(v, "_date.datetime") }

func (t *Translator) dateLayout(v any, key string) string {
	tm, ok := toTime(v)
	if !ok {
		return fmt.Sprint(v)
	}
	layout := "Jan 2, 2006"
	if s, ok := t.lookup(key); ok && s != "" {
		layout = s
	}
	return tm.Format(layout)
}

func toTime(v any) (time.Time, bool) {
	switch value := v.(type) {
	case time.Time:
		return value, true
	case *time.Time:
		if value == nil {
			return time.Time{}, false
		}
		return *value, true
	case int64:
		return time.Unix(value, 0).UTC(), true
	case string:
		for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
			if tm, err := time.Parse(layout, value); err == nil {
				return tm, true
			}
		}
	}
	return time.Time{}, false
}

// JS returns every js.* string message with English filling the gaps. The web
// layer serialises it into the nonce'd bootstrap script for Alpine.
func (t *Translator) JS() map[string]string {
	out := map[string]string{}
	if english := t.english(); english != nil {
		collectJS(english.messages, out)
	}
	collectJS(t.messages, out)
	return out
}

func collectJS(messages map[string]any, out map[string]string) {
	for key, value := range messages {
		if !strings.HasPrefix(key, "js.") {
			continue
		}
		if s, ok := value.(string); ok {
			out[key] = s
		}
	}
}

func (t *Translator) english() *Translator {
	for cur := t; cur != nil; cur = cur.fallback {
		if cur.locale.Code == DefaultLocale {
			return cur
		}
	}
	return nil
}

func (t *Translator) lookup(key string) (string, bool) {
	if t == nil {
		return "", false
	}
	if v, ok := t.messages[key]; ok {
		if s, ok := v.(string); ok {
			return s, true
		}
	}
	if t.fallback != nil {
		return t.fallback.lookup(key)
	}
	return "", false
}

func (t *Translator) plural(key string, n int) (string, bool) {
	if t == nil {
		return "", false
	}
	if v, ok := t.messages[key]; ok {
		switch value := v.(type) {
		case string:
			return value, true
		case map[string]string:
			form := pluralCategory(t.locale.Tag, n)
			if s, ok := value[form]; ok {
				return s, true
			}
			if s, ok := value["other"]; ok {
				return s, true
			}
		}
	}
	if t.fallback != nil {
		return t.fallback.plural(key, n)
	}
	return "", false
}

// Format interpolates positional placeholders. It is deliberately not a
// printf implementation: translators may reorder {0}/{1} freely.
func Format(s string, args ...any) string {
	for i, arg := range args {
		s = strings.ReplaceAll(s, "{"+strconv.Itoa(i)+"}", fmt.Sprint(arg))
	}
	return s
}

func metaName(messages map[string]any, fallback string) string {
	if s, ok := messages["_meta.name"].(string); ok && s != "" {
		return s
	}
	return fallback
}

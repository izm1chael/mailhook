package i18n

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"golang.org/x/text/language"
)

// reservedPrefixes are namespaces owned by the runtime, not by UI copy.
var reservedPrefixes = []string{"_meta.", "_date."}

// pluralCategories is the complete CLDR cardinal set. Per-locale validity is
// checked separately against the x/text plural rules.
var pluralCategories = map[string]bool{
	"zero": true, "one": true, "two": true, "few": true, "many": true, "other": true,
}

// parseCatalog decodes one catalog strictly: duplicate JSON keys, nested
// objects other than plural forms, unknown plural categories, empty values and
// malformed reserved keys are all errors.
func parseCatalog(code string, tag language.Tag, data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("catalog must be a JSON object")
	}

	out := make(map[string]any)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key := keyTok.(string)
		if key == "" {
			return nil, fmt.Errorf("empty message key")
		}
		if strings.HasPrefix(key, ".") || strings.HasSuffix(key, ".") || strings.Contains(key, "..") {
			return nil, fmt.Errorf("malformed dotted key %q", key)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("duplicate key %q", key)
		}
		value, err := parseValue(dec, key)
		if err != nil {
			return nil, err
		}
		if err := validateMessage(code, tag, key, value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("unexpected trailing JSON value %v", tok)
	}

	if _, ok := out["_meta.locale"]; !ok {
		return nil, fmt.Errorf("missing reserved key %q", "_meta.locale")
	}
	if got, _ := out["_meta.locale"].(string); got != code {
		return nil, fmt.Errorf("_meta.locale = %q, want %q", got, code)
	}
	return out, nil
}

// parseValue accepts a string or a one-level object of strings (plural forms).
func parseValue(dec *json.Decoder, key string) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch value := tok.(type) {
	case string:
		return value, nil
	case json.Delim:
		if value != '{' {
			return nil, fmt.Errorf("%q: value must be a string or plural object", key)
		}
		obj := make(map[string]string)
		for dec.More() {
			catTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			category := catTok.(string)
			if _, dup := obj[category]; dup {
				return nil, fmt.Errorf("%q: duplicate plural category %q", key, category)
			}
			valTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			s, ok := valTok.(string)
			if !ok {
				return nil, fmt.Errorf("%q.%s: plural values must be strings", key, category)
			}
			obj[category] = s
		}
		if _, err := dec.Token(); err != nil { // closing '}'
			return nil, err
		}
		return obj, nil
	default:
		return nil, fmt.Errorf("%q: value must be a string or plural object", key)
	}
}

func validateMessage(code string, tag language.Tag, key string, value any) error {
	reserved := false
	for _, prefix := range reservedPrefixes {
		if strings.HasPrefix(key, prefix) {
			reserved = true
			break
		}
	}
	switch v := value.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%q: empty message", key)
		}
	case map[string]string:
		if reserved {
			return fmt.Errorf("%q: reserved keys cannot be plural objects", key)
		}
		if _, ok := v["other"]; !ok {
			return fmt.Errorf("%q: plural object must contain %q", key, "other")
		}
		valid := validPluralCategories(tag)
		for category, text := range v {
			if !pluralCategories[category] {
				return fmt.Errorf("%q: unknown plural category %q", key, category)
			}
			if !valid[category] {
				return fmt.Errorf("%q: plural category %q is not used by locale %q", key, category, code)
			}
			if strings.TrimSpace(text) == "" {
				return fmt.Errorf("%q.%s: empty plural form", key, category)
			}
		}
	default:
		return fmt.Errorf("%q: unsupported value type %T", key, value)
	}
	return nil
}

// validPluralCategories samples the locale's cardinal rules to discover the
// CLDR categories it actually uses. Sampling integers up to a few thousand
// covers every category CLDR defines for integer counts.
func validPluralCategories(tag language.Tag) map[string]bool {
	out := map[string]bool{"other": true}
	for n := 0; n <= 2000; n++ {
		out[pluralCategory(tag, n)] = true
	}
	return out
}

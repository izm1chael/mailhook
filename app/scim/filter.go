package scim

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// AttrKind is how a whitelisted filter attribute compares.
type AttrKind int

const (
	// AttrString compares exactly.
	AttrString AttrKind = iota
	// AttrCaseInsensitiveString compares case-insensitively (userName).
	AttrCaseInsensitiveString
	// AttrBool parses true/false (active).
	AttrBool
	// AttrID parses a non-negative integer resource id.
	AttrID
)

// ErrInvalidFilter marks a filter MailHook cannot evaluate. Handlers map it to
// a SCIM 400 invalidFilter response.
var ErrInvalidFilter = errors.New("invalid filter")

// FilterTerm is one `attr eq value` term. Attr is the canonical lower-case
// attribute name from the whitelist and Value is the decoded string (quotes
// removed, escapes resolved). It is never interpolated into SQL: handlers bind
// it as a query parameter.
type FilterTerm struct {
	Attr  string
	Kind  AttrKind
	Value string
}

// Bool converts a boolean term.
func (t FilterTerm) Bool() (bool, error) {
	v, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(t.Value)))
	if err != nil {
		return false, fmt.Errorf("%w: %s must be true or false", ErrInvalidFilter, t.Attr)
	}
	return v, nil
}

// Uint converts an id term.
func (t FilterTerm) Uint() (uint, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(t.Value), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %s must be a numeric id", ErrInvalidFilter, t.Attr)
	}
	return uint(n), nil
}

// String returns the term value.
func (t FilterTerm) String() string { return t.Value }

// Filter is a conjunction of terms: every term must match (RFC 7644 §3.4.2.2).
type Filter struct {
	Terms []FilterTerm
}

// ParseFilter parses the restricted SCIM grammar MailHook supports:
//
//	attr eq value ("and" attr eq value)*
//
// Only `eq` is accepted, terms must be joined by `and`, and attr must be one of
// the keys of allowed (case-insensitive). String values may be double-quoted
// (with Go/JSON-style escapes) or bare; booleans and ids are typically bare.
// Anything else - `or`, `ne`, `co`, parentheses, `not` - is rejected rather
// than silently ignored, so a client never believes a filter was applied that
// was not.
func ParseFilter(raw string, allowed map[string]AttrKind) (*Filter, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	filter := &Filter{}
	rest := raw
	for {
		rest = strings.TrimSpace(rest)
		if rest == "" {
			break
		}
		attr, tail, err := parseAttr(rest)
		if err != nil {
			return nil, err
		}
		kind, ok := allowed[attr]
		if !ok {
			return nil, fmt.Errorf("%w: unsupported attribute %q", ErrInvalidFilter, attr)
		}
		rest = strings.TrimSpace(tail)
		if len(rest) < 2 || !strings.EqualFold(rest[:2], "eq") {
			return nil, fmt.Errorf("%w: only the eq operator is supported", ErrInvalidFilter)
		}
		if len(rest) > 2 && !isFilterSpace(rest[2]) {
			return nil, fmt.Errorf("%w: only the eq operator is supported", ErrInvalidFilter)
		}
		rest = strings.TrimSpace(rest[2:])
		value, tail, err := parseValue(rest)
		if err != nil {
			return nil, err
		}
		filter.Terms = append(filter.Terms, FilterTerm{Attr: attr, Kind: kind, Value: value})
		rest = strings.TrimSpace(tail)
		if rest == "" {
			break
		}
		if len(rest) < 3 || !strings.EqualFold(rest[:3], "and") ||
			(len(rest) > 3 && !isFilterSpace(rest[3])) {
			return nil, fmt.Errorf("%w: terms must be joined by and", ErrInvalidFilter)
		}
		rest = rest[3:]
	}
	if len(filter.Terms) == 0 {
		return nil, fmt.Errorf("%w: empty filter", ErrInvalidFilter)
	}
	return filter, nil
}

func parseAttr(raw string) (attr, rest string, err error) {
	i := 0
	for i < len(raw) && (isFilterAlnum(raw[i]) || raw[i] == '.' || raw[i] == '_' || raw[i] == '-') {
		i++
	}
	if i == 0 {
		return "", "", fmt.Errorf("%w: expected an attribute name", ErrInvalidFilter)
	}
	return strings.ToLower(raw[:i]), raw[i:], nil
}

func parseValue(raw string) (value, rest string, err error) {
	if raw == "" {
		return "", "", fmt.Errorf("%w: missing value", ErrInvalidFilter)
	}
	if strings.HasPrefix(raw, `"`) {
		end := quotedEnd(raw)
		if end < 0 {
			return "", "", fmt.Errorf("%w: unterminated quoted value", ErrInvalidFilter)
		}
		value, err = strconv.Unquote(raw[:end])
		if err != nil {
			return "", "", fmt.Errorf("%w: malformed quoted value", ErrInvalidFilter)
		}
		return value, raw[end:], nil
	}
	i := strings.IndexFunc(raw, unicode.IsSpace)
	if i < 0 {
		return raw, "", nil
	}
	return raw[:i], raw[i:], nil
}

// quotedEnd returns the index just past the closing quote of a quoted string
// starting at raw[0] == '"', or -1. An escaped quote (preceded by an odd number
// of backslashes) does not close the string.
func quotedEnd(raw string) int {
	for i := 1; i < len(raw); i++ {
		if raw[i] != '"' {
			continue
		}
		backslashes := 0
		for j := i - 1; j >= 0 && raw[j] == '\\'; j-- {
			backslashes++
		}
		if backslashes%2 == 0 {
			return i + 1
		}
	}
	return -1
}

func isFilterAlnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func isFilterSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

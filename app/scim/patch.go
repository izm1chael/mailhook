package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidPatch marks a PATCH document or path MailHook cannot apply.
var ErrInvalidPatch = errors.New("invalid patch")

// ParsePatch decodes a PATCH request body and checks its envelope. Path and
// value semantics are validated by the handlers against their per-resource
// whitelist.
func ParsePatch(body []byte) (*PatchOp, error) {
	var patch PatchOp
	if err := json.Unmarshal(body, &patch); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPatch, err)
	}
	if len(patch.Operations) == 0 {
		return nil, fmt.Errorf("%w: Operations is required", ErrInvalidPatch)
	}
	if len(patch.Operations) > 100 {
		return nil, fmt.Errorf("%w: too many Operations (max 100)", ErrInvalidPatch)
	}
	return &patch, nil
}

// PatchPath is a parsed PATCH path expression:
//
//	attr
//	attr.subAttr
//	attr[filterAttr eq "filterValue"]
//	attr[filterAttr eq "filterValue"].subAttr
//
// Attr and SubAttr are lower-cased attribute names. FilterAttr/FilterValue are
// set only for the bracketed form.
type PatchPath struct {
	Attr        string
	SubAttr     string
	FilterAttr  string
	FilterValue string
}

// HasFilter reports whether the path selected a value inside a multi-valued
// attribute (emails[type eq "work"]).
func (p PatchPath) HasFilter() bool { return p.FilterAttr != "" }

// String renders the path for error messages.
func (p PatchPath) String() string {
	out := p.Attr
	if p.HasFilter() {
		out += fmt.Sprintf("[%s eq %q]", p.FilterAttr, p.FilterValue)
	}
	if p.SubAttr != "" {
		out += "." + p.SubAttr
	}
	return out
}

// ParsePath parses one PATCH path. An empty path is allowed (path-less
// operations carry a value object) and returns the zero PatchPath.
func ParsePath(raw string) (PatchPath, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return PatchPath{}, nil
	}
	var path PatchPath
	i := 0
	for i < len(raw) && (isFilterAlnum(raw[i]) || raw[i] == '_' || raw[i] == '-') {
		i++
	}
	if i == 0 {
		return path, fmt.Errorf("%w: expected an attribute name", ErrInvalidPatch)
	}
	path.Attr = strings.ToLower(raw[:i])
	rest := strings.TrimSpace(raw[i:])
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]")
		if end < 0 {
			return path, fmt.Errorf("%w: unterminated value filter", ErrInvalidPatch)
		}
		filterRaw := strings.TrimSpace(rest[1:end])
		filter, err := ParseFilter(filterRaw, map[string]AttrKind{
			strings.ToLower(strings.TrimSpace(filterAttrName(filterRaw))): AttrString,
		})
		if err != nil || filter == nil || len(filter.Terms) != 1 {
			return path, fmt.Errorf("%w: value filter must be attr eq \"value\"", ErrInvalidPatch)
		}
		path.FilterAttr = filter.Terms[0].Attr
		path.FilterValue = filter.Terms[0].Value
		rest = strings.TrimSpace(rest[end+1:])
	}
	if strings.HasPrefix(rest, ".") {
		sub := strings.TrimSpace(rest[1:])
		if sub == "" || strings.ContainsAny(sub, ".[") {
			return path, fmt.Errorf("%w: invalid sub-attribute", ErrInvalidPatch)
		}
		path.SubAttr = strings.ToLower(sub)
		rest = ""
	}
	if strings.TrimSpace(rest) != "" {
		return path, fmt.Errorf("%w: unexpected %q after path", ErrInvalidPatch, rest)
	}
	return path, nil
}

func filterAttrName(raw string) string {
	i := strings.IndexFunc(raw, func(r rune) bool { return r == ' ' || r == '\t' })
	if i < 0 {
		return raw
	}
	return raw[:i]
}

// Values decodes a PATCH operation value into one of the shapes SCIM uses:
// a JSON array (multi-valued attribute), an object (path-less or complex
// attribute), or a scalar.
func (op PatchOperation) Values() (any, error) {
	if len(op.Value) == 0 {
		return nil, nil
	}
	var value any
	if err := json.Unmarshal(op.Value, &value); err != nil {
		return nil, fmt.Errorf("%w: malformed value", ErrInvalidPatch)
	}
	return value, nil
}

// StringValue decodes the operation value as a string.
func (op PatchOperation) StringValue() (string, error) {
	var value string
	if err := json.Unmarshal(op.Value, &value); err != nil {
		return "", fmt.Errorf("%w: value must be a string", ErrInvalidPatch)
	}
	return value, nil
}

// BoolValue decodes the operation value as a boolean.
func (op PatchOperation) BoolValue() (bool, error) {
	var value bool
	if err := json.Unmarshal(op.Value, &value); err != nil {
		return false, fmt.Errorf("%w: value must be a boolean", ErrInvalidPatch)
	}
	return value, nil
}

// ObjectValue decodes the operation value as a JSON object.
func (op PatchOperation) ObjectValue() (map[string]json.RawMessage, error) {
	var value map[string]json.RawMessage
	if err := json.Unmarshal(op.Value, &value); err != nil || value == nil {
		return nil, fmt.Errorf("%w: value must be an object", ErrInvalidPatch)
	}
	return value, nil
}

// DecodeValue unmarshals the operation value into target.
func (op PatchOperation) DecodeValue(target any) error {
	if len(op.Value) == 0 {
		return fmt.Errorf("%w: value is required", ErrInvalidPatch)
	}
	if err := json.Unmarshal(op.Value, target); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPatch, err)
	}
	return nil
}

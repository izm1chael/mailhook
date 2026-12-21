package scim

import (
	"errors"
	"strings"
	"testing"
)

var testUserAttrs = map[string]AttrKind{
	"username":   AttrCaseInsensitiveString,
	"externalid": AttrString,
	"active":     AttrBool,
	"id":         AttrID,
}

func TestParseFilterValid(t *testing.T) {
	cases := []struct {
		raw   string
		terms []FilterTerm
	}{
		{
			raw:   `userName eq "bjensen"`,
			terms: []FilterTerm{{Attr: "username", Kind: AttrCaseInsensitiveString, Value: "bjensen"}},
		},
		{
			// Attribute names are case-insensitive and escapes are decoded.
			raw:   `USERNAME eq "bj\"ensen"`,
			terms: []FilterTerm{{Attr: "username", Kind: AttrCaseInsensitiveString, Value: `bj"ensen`}},
		},
		{
			raw:   `active eq true`,
			terms: []FilterTerm{{Attr: "active", Kind: AttrBool, Value: "true"}},
		},
		{
			raw:   `id eq 42`,
			terms: []FilterTerm{{Attr: "id", Kind: AttrID, Value: "42"}},
		},
		{
			raw: `userName eq "a" and externalId eq "b" and active eq false`,
			terms: []FilterTerm{
				{Attr: "username", Kind: AttrCaseInsensitiveString, Value: "a"},
				{Attr: "externalid", Kind: AttrString, Value: "b"},
				{Attr: "active", Kind: AttrBool, Value: "false"},
			},
		},
		{
			// A SQL-injection-looking value is just a value: no parsing, no
			// interpolation. Handlers bind it as a parameter.
			raw:   `userName eq "' OR 1=1 --"`,
			terms: []FilterTerm{{Attr: "username", Kind: AttrCaseInsensitiveString, Value: "' OR 1=1 --"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			filter, err := ParseFilter(tc.raw, testUserAttrs)
			if err != nil {
				t.Fatalf("ParseFilter(%q) error: %v", tc.raw, err)
			}
			if len(filter.Terms) != len(tc.terms) {
				t.Fatalf("terms = %+v, want %+v", filter.Terms, tc.terms)
			}
			for i := range tc.terms {
				if filter.Terms[i] != tc.terms[i] {
					t.Errorf("term %d = %+v, want %+v", i, filter.Terms[i], tc.terms[i])
				}
			}
		})
	}
}

func TestParseFilterEmptyIsNil(t *testing.T) {
	filter, err := ParseFilter("   ", testUserAttrs)
	if err != nil || filter != nil {
		t.Fatalf("ParseFilter(empty) = %+v, %v; want nil, nil", filter, err)
	}
}

func TestParseFilterRejectsUnsupportedGrammar(t *testing.T) {
	cases := []string{
		`userName ne "x"`,
		`userName co "x"`,
		`userName sw "x"`,
		`userName eq "x" or active eq true`,
		`userName eq "x" and (active eq true)`,
		`not (userName eq "x")`,
		`nickName eq "x"`, // not whitelisted
		`userName eq "unterminated`,
		`userName eq "bad\q"`,
		`userNameeq"x"`,
		`eq "x"`,
		`userName`,
		`userName eq`,
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			if _, err := ParseFilter(raw, testUserAttrs); !errors.Is(err, ErrInvalidFilter) {
				t.Fatalf("ParseFilter(%q) error = %v, want ErrInvalidFilter", raw, err)
			}
		})
	}
}

func TestFilterTermConversions(t *testing.T) {
	filter, err := ParseFilter(`active eq true and id eq 7`, testUserAttrs)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if active, err := filter.Terms[0].Bool(); err != nil || !active {
		t.Errorf("Bool() = %v, %v", active, err)
	}
	if id, err := filter.Terms[1].Uint(); err != nil || id != 7 {
		t.Errorf("Uint() = %d, %v", id, err)
	}

	bad, _ := ParseFilter(`active eq maybe`, testUserAttrs)
	if _, err := bad.Terms[0].Bool(); !errors.Is(err, ErrInvalidFilter) {
		t.Errorf("Bool(maybe) error = %v, want ErrInvalidFilter", err)
	}
	for _, raw := range []string{`id eq abc`, `id eq -1`, `id eq 18446744073709551616`} {
		bad, _ = ParseFilter(raw, testUserAttrs)
		if _, err := bad.Terms[0].Uint(); !errors.Is(err, ErrInvalidFilter) {
			t.Errorf("Uint(%s) error = %v, want ErrInvalidFilter", raw, err)
		}
	}
}

func TestParsePath(t *testing.T) {
	cases := []struct {
		raw  string
		want PatchPath
	}{
		{raw: "active", want: PatchPath{Attr: "active"}},
		{raw: "name.givenName", want: PatchPath{Attr: "name", SubAttr: "givenname"}},
		{raw: `emails[type eq "work"].value`, want: PatchPath{Attr: "emails", SubAttr: "value", FilterAttr: "type", FilterValue: "work"}},
		{raw: `members[value eq "42"]`, want: PatchPath{Attr: "members", FilterAttr: "value", FilterValue: "42"}},
		{raw: `roles[primary eq true].value`, want: PatchPath{Attr: "roles", SubAttr: "value", FilterAttr: "primary", FilterValue: "true"}},
		{raw: "  ", want: PatchPath{}},
	}
	for _, tc := range cases {
		got, err := ParsePath(tc.raw)
		if err != nil {
			t.Fatalf("ParsePath(%q) error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("ParsePath(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}
	for _, raw := range []string{`emails[type eq "work"`, `name.`, `name.given.name`, `members[value eq 42].x.y`, `bad path!`} {
		if _, err := ParsePath(raw); !errors.Is(err, ErrInvalidPatch) {
			t.Errorf("ParsePath(%q) error = %v, want ErrInvalidPatch", raw, err)
		}
	}
}

func TestParsePatchEnvelope(t *testing.T) {
	patch, err := ParsePatch([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`))
	if err != nil {
		t.Fatalf("ParsePatch: %v", err)
	}
	if len(patch.Operations) != 1 || patch.Operations[0].Path != "active" {
		t.Fatalf("patch = %+v", patch)
	}
	for _, body := range []string{`not json`, `{}`, `{"Operations":[]}`} {
		if _, err := ParsePatch([]byte(body)); !errors.Is(err, ErrInvalidPatch) {
			t.Errorf("ParsePatch(%q) error = %v, want ErrInvalidPatch", body, err)
		}
	}
	tooMany := `{"Operations":[` + strings.Repeat(`{"op":"replace","path":"active","value":true},`, 101) + `{"op":"replace","path":"active","value":true}]}`
	if _, err := ParsePatch([]byte(tooMany)); !errors.Is(err, ErrInvalidPatch) {
		t.Errorf("ParsePatch(101 ops) error = %v, want ErrInvalidPatch", err)
	}
}

func TestPatchValueDecoders(t *testing.T) {
	op := PatchOperation{Value: []byte(`"viewer"`)}
	if v, err := op.StringValue(); err != nil || v != "viewer" {
		t.Errorf("StringValue = %q, %v", v, err)
	}
	op = PatchOperation{Value: []byte(`true`)}
	if v, err := op.BoolValue(); err != nil || !v {
		t.Errorf("BoolValue = %v, %v", v, err)
	}
	op = PatchOperation{Value: []byte(`[{"value":"1"}]`)}
	var members []Member
	if err := op.DecodeValue(&members); err != nil || len(members) != 1 || members[0].Value != "1" {
		t.Errorf("DecodeValue = %+v, %v", members, err)
	}
	op = PatchOperation{}
	if _, err := op.StringValue(); err == nil {
		t.Error("StringValue(empty) succeeded, want error")
	}
}

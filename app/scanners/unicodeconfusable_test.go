package scanners

import (
	"context"
	"encoding/json"
	"math/rand"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/pipeline"
)

func TestUnicodeSkeleton(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"cyrillic a", "\u0430pple.com", "apple.com"},
		{"greek o", "g\u03BF\u03BFgle.com", "google.com"},
		{"classic cyrillic set", "\u0430\u0435\u043E\u0440\u0441\u0445\u0443\u0456\u0455\u0458\u04BB\u0501\u04CF", "aeopcxyisjhdl"},
		{"greek classic", "\u03B1\u03BF\u03C1\u03BD\u03B9\u03BA", "aopvik"},
		{"armenian oh", "\u0585", "o"},
		{"cherokee go", "\u13AA", "a"},
		{"fullwidth", "\uFF21\uFF30\uFF30\uFF2C\uFF25.com", "apple.com"},
		{"fullwidth digits", "\uFF11\uFF12\uFF13", "l23"},
		{"mathematical bold", "\U0001D400\U0001D429\U0001D429\U0001D425\U0001D41E.com", "apple.com"},
		{"default ignorable", "ap\u200Bple\uFEFF.com", "apple.com"},
		{"cyrillic capital be", "\u0411", "6"},
		{"nfd normalization", "\u00E9", "e\u0301"},
		{"clean japanese", "\u65E5\u672C.jp", "\u65E5\u672C.jp"},
		{"plain ascii", "Example.COM", "example.com"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := unicodeSkeleton(tt.in); got != tt.want {
				t.Fatalf("unicodeSkeleton(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestUnicodeSkeletonIdempotent(t *testing.T) {
	for _, in := range []string{"\u0430pple.com", "\uFF21\uFF30\uFF30", "\U0001D400\U0001D429", "\u65E5\u672C", "xn--80ak6aa92e.com", "a\u0301\u200B", "\u0411", "\u00F6\u0344", "\u00F5\u04F0"} {
		once := unicodeSkeleton(in)
		if twice := unicodeSkeleton(once); twice != once {
			t.Errorf("skeleton not idempotent for %q: %q then %q", in, once, twice)
		}
	}
}

func TestMixedScripts(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"latin cyrillic", "\u0430pple", []string{"Cyrillic", "Latin"}},
		{"latin greek", "g\u03BF\u03BFgle", []string{"Latin", "Greek"}},
		{"cyrillic greek", "\u03B1\u0431", []string{"Greek", "Cyrillic"}},
		{"latin armenian is not flagged", "a\u0585", nil},
		{"single cyrillic", "\u043F\u0440\u0438\u043C\u0435\u0440", nil},
		{"japanese mix", "\u65E5\u672C\u8A9E\u307F\u3093\u306A", nil},
		{"korean mix", "\uD55C\u56FD", nil},
		{"latin plus han", "abc\u65E5\u672C", nil},
		{"cyrillic plus japanese", "\u0430\u0431\u0432\u65E5\u672C", []string{"Cyrillic", "Han"}},
		{"punctuation and digits", "123-._", nil},
		{"empty", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mixedScripts(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("mixedScripts(%q) = %v, want %v", tt.in, got, tt.want)
			}
			for i := range tt.want {
				if got[i] != tt.want[i] {
					t.Fatalf("mixedScripts(%q) = %v, want %v", tt.in, got, tt.want)
				}
			}
		})
	}
}

func TestAnalyzeDomain(t *testing.T) {
	tests := []struct {
		name       string
		in         string
		decoded    string
		skeleton   string
		punycode   bool
		mixedLabel bool
	}{
		{"cyrillic homoglyph", "\u0430pple.com", "\u0430pple.com", "apple.com", false, true},
		{"punycode homoglyph", "xn--80ak6aa92e.com", "\u0430\u0440\u0440\u04CF\u0435.com", "apple.com", true, false},
		{"punycode mixed", "xn--pple-43d.com", "\u0430pple.com", "apple.com", true, true},
		{"clean japanese", "\u65E5\u672C.jp", "\u65E5\u672C.jp", "\u65E5\u672C.jp", false, false},
		{"japanese punycode", "xn--wgv71a.jp", "\u65E5\u672C.jp", "\u65E5\u672C.jp", true, false},
		{"latin cyrillic tld", "\u0430pple.\u0441om", "\u0430pple.\u0441om", "apple.com", false, true},
		{"plain ascii", "Example.COM.", "example.com", "example.com", false, false},
		{"invalid punycode control", "xn--a", "xn--a", "xn--a", false, false},
		{"truncated punycode", "xn--", "xn--", "xn--", false, false},
		{"empty", "", "", "", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := analyzeDomain(tt.in)
			if got.decoded != tt.decoded {
				t.Errorf("decoded = %q, want %q", got.decoded, tt.decoded)
			}
			if got.skeleton != tt.skeleton {
				t.Errorf("skeleton = %q, want %q", got.skeleton, tt.skeleton)
			}
			if got.punycode != tt.punycode {
				t.Errorf("punycode = %v, want %v", got.punycode, tt.punycode)
			}
			if mixed := len(got.scripts) > 0; mixed != tt.mixedLabel {
				t.Errorf("mixed = %v (%v), want %v", mixed, got.scripts, tt.mixedLabel)
			}
		})
	}
}

func identitySignals(t *testing.T, r pipeline.ScanResult) []IdentitySignal {
	t.Helper()
	var signals []IdentitySignal
	if len(r.Matches) > 0 {
		if err := json.Unmarshal(r.Matches, &signals); err != nil {
			t.Fatalf("matches are not valid JSON: %v (%s)", err, r.Matches)
		}
	}
	return signals
}

func signalTypes(signals []IdentitySignal) map[string]bool {
	types := make(map[string]bool, len(signals))
	for _, sig := range signals {
		types[sig.Type] = true
	}
	return types
}

func TestIdentityRiskUnicodeDomains(t *testing.T) {
	tests := []struct {
		name      string
		protected []string
		from      string
		wantType  string
		minScore  float64
	}{
		{"cyrillic homoglyph", []string{"apple.com"}, "ceo@\u0430pple.com", "homoglyph_domain", 80},
		{"greek homoglyph", []string{"google.com"}, "ceo@g\u03BF\u03BFgle.com", "homoglyph_domain", 80},
		{"punycode homoglyph", []string{"apple.com"}, "ceo@xn--80ak6aa92e.com", "punycode_lookalike", 90},
		{"mixed script", []string{"example.com"}, "user@\u0430bc.com", "mixed_script_domain", 70},
		{"ascii lookalike", []string{"apple.com"}, "ceo@app1e.com", "lookalike_domain", 65},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewIdentityRisk(tt.protected, nil)
			r := s.Scan(context.Background(), &pipeline.Email{FromAddress: tt.from})
			if r.Verdict != "suspicious" {
				t.Fatalf("verdict = %q, want suspicious (%+v)", r.Verdict, r)
			}
			if r.Score < tt.minScore {
				t.Errorf("score = %v, want >= %v", r.Score, tt.minScore)
			}
			if !signalTypes(identitySignals(t, r))[tt.wantType] {
				t.Errorf("signals = %s, want %q", r.Matches, tt.wantType)
			}
		})
	}
}

func TestIdentityRiskHomoglyphOutranksLookalike(t *testing.T) {
	s := NewIdentityRisk([]string{"apple.com"}, nil)
	homoglyph := s.Scan(context.Background(), &pipeline.Email{FromAddress: "ceo@\u0430pple.com"})
	lookalike := s.Scan(context.Background(), &pipeline.Email{FromAddress: "ceo@app1e.com"})
	if homoglyph.Score <= lookalike.Score {
		t.Fatalf("homoglyph score %v is not above lookalike score %v", homoglyph.Score, lookalike.Score)
	}
}

func TestIdentityRiskCleanIDN(t *testing.T) {
	tests := []struct {
		name      string
		protected []string
		from      string
	}{
		{"japanese idn against unrelated protected domain", []string{"example.com"}, "user@\u65E5\u672C.jp"},
		{"japanese punycode against unrelated protected domain", []string{"example.com"}, "user@xn--wgv71a.jp"},
		{"japanese punycode authorised", []string{"\u65E5\u672C.jp"}, "user@xn--wgv71a.jp"},
		{"cyrillic idn single script", []string{"example.com"}, "user@\u043F\u0440\u0438\u043C\u0435\u0440.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewIdentityRisk(tt.protected, nil)
			r := s.Scan(context.Background(), &pipeline.Email{FromAddress: tt.from})
			if r.Verdict != "clean" || len(r.Matches) != 0 {
				t.Fatalf("unexpected result: %+v (%s)", r, r.Matches)
			}
		})
	}
}

func TestIdentityRiskHomoglyphDisplayName(t *testing.T) {
	s := NewIdentityRisk(nil, []string{"Chief Executive <ceo@example.com>"})
	// U+0415 CYRILLIC CAPITAL LETTER IE in place of the Latin E.
	r := s.Scan(context.Background(), &pipeline.Email{FromAddress: "attacker@evil.test", FromDisplayName: "Chief \u0415xecutive"})
	if r.Verdict != "suspicious" || r.Score < 75 {
		t.Fatalf("unexpected result: %+v", r)
	}
	if !signalTypes(identitySignals(t, r))["homoglyph_display_name"] {
		t.Fatalf("signals = %s, want homoglyph_display_name", r.Matches)
	}
}

func TestIdentityRiskMixedScriptDisplayName(t *testing.T) {
	s := NewIdentityRisk(nil, nil)
	r := s.Scan(context.Background(), &pipeline.Email{FromAddress: "attacker@evil.test", FromDisplayName: "\u0410dmin"})
	if r.Verdict != "suspicious" || r.Score < 75 {
		t.Fatalf("unexpected result: %+v", r)
	}
	if !signalTypes(identitySignals(t, r))["homoglyph_display_name"] {
		t.Fatalf("signals = %s, want homoglyph_display_name", r.Matches)
	}
}

func TestIdentityRiskAuthorisedVIPNotFlagged(t *testing.T) {
	tests := []struct {
		name  string
		vip   string
		email pipeline.Email
	}{
		{
			name:  "mixed-script display name of authorised VIP",
			vip:   "Chief Executive <ceo@example.com>",
			email: pipeline.Email{FromAddress: "ceo@example.com", FromDisplayName: "Chief \u0415xecutive"},
		},
		{
			name:  "genuinely mixed VIP name",
			vip:   "\u0418\u0432\u0430\u043D Ivan <ivan@example.com>",
			email: pipeline.Email{FromAddress: "ivan@example.com", FromDisplayName: "\u0418\u0432\u0430\u043D Ivan"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewIdentityRisk(nil, []string{tt.vip})
			if r := s.Scan(context.Background(), &tt.email); r.Verdict != "clean" {
				t.Fatalf("unexpected result: %+v (%s)", r, r.Matches)
			}
		})
	}
}

func TestIdentityRiskBrandDisplayName(t *testing.T) {
	s := NewIdentityRisk([]string{"apple.com"}, nil)
	// Cyrillic А (U+0410) in place of the Latin A.
	r := s.Scan(context.Background(), &pipeline.Email{FromAddress: "attacker@evil.test", FromDisplayName: "\u0410pple"})
	if r.Verdict != "suspicious" || r.Score < 75 {
		t.Fatalf("unexpected result: %+v", r)
	}
	if !signalTypes(identitySignals(t, r))["homoglyph_display_name"] {
		t.Fatalf("signals = %s, want homoglyph_display_name", r.Matches)
	}
	authorised := s.Scan(context.Background(), &pipeline.Email{FromAddress: "pr@apple.com", FromDisplayName: "Apple"})
	if authorised.Verdict != "clean" {
		t.Fatalf("authorised sender was flagged: %+v (%s)", authorised, authorised.Matches)
	}
}

func TestIdentityRiskReplyToHomoglyph(t *testing.T) {
	s := NewIdentityRisk([]string{"apple.com"}, nil)
	r := s.Scan(context.Background(), &pipeline.Email{FromAddress: "ceo@example.com", ReplyTo: "ceo@\u0430pple.com"})
	types := signalTypes(identitySignals(t, r))
	for _, want := range []string{"reply_to_mismatch", "homoglyph_domain"} {
		if !types[want] {
			t.Errorf("signals = %s, missing %q", r.Matches, want)
		}
	}
}

func TestUnicodeAnalysisMalformedInput(t *testing.T) {
	inputs := []string{
		"", ".", "..", "xn--", "xn--a", "xn--\xff", "xn--80ak6aa92e..com.",
		"\xff\xfe", "\x00\x01", "\u0301\u0301\u200B\uFE0F",
		"a\u0300\u0301\u0302", strings.Repeat("\u0430", 1000),
		"\uFF21" + strings.Repeat("\U0001D400", 100),
		"\uFEFF\u200D\u2060", "\u212C\u1D49\u2113\u2113\u1D52",
	}
	for _, in := range inputs {
		_ = unicodeSkeleton(in)
		_ = mixedScripts(in)
		_ = analyzeDomain(in)
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 500; i++ {
		b := make([]byte, rng.Intn(64))
		rng.Read(b)
		v := string(b)
		_ = unicodeSkeleton(v)
		_ = mixedScripts(v)
		_ = analyzeDomain(v)
	}
}

func FuzzUnicodeAnalysis(f *testing.F) {
	f.Add("\u0430pple.com")
	f.Add("xn--80ak6aa92e.com")
	f.Add("\u65E5\u672C.jp")
	f.Add("\xff\xfe")
	f.Add("")
	// Regression inputs found by fuzzing: case folds and decompositions that
	// only became confusable on a later pass.
	f.Add("\u0411")
	f.Add("\u00F6\u0344")
	f.Add("\u00F5\u04F0")
	f.Fuzz(func(t *testing.T, v string) {
		skeleton := unicodeSkeleton(v)
		if again := unicodeSkeleton(skeleton); again != skeleton {
			t.Fatalf("skeleton not idempotent: %q -> %q -> %q", v, skeleton, again)
		}
		_ = mixedScripts(v)
		_ = analyzeDomain(v)
	})
}

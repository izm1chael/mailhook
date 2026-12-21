package policy

import "testing"

// unicodeIdentityTokens are the structured signal types emitted by the
// identity-risk scanner for Unicode confusable domains and display names.
var unicodeIdentityTokens = []string{
	"homoglyph_domain",
	"mixed_script_domain",
	"punycode_lookalike",
	"homoglyph_display_name",
}

// TestUnicodeIdentitySignalsMatchDefaultPolicy ensures each Unicode identity
// token is covered by a default rule and quarantines as phishing.
func TestUnicodeIdentitySignalsMatchDefaultPolicy(t *testing.T) {
	for _, kind := range unicodeIdentityTokens {
		t.Run(kind, func(t *testing.T) {
			in := Input{
				BaseAction: "pass", BaseVerdict: "CLEAN",
				Findings: []Finding{{
					Scanner: "identityrisk", Verdict: "suspicious", Score: 60,
					Detail: "unicode identity signal", SignalTypes: []string{kind},
				}},
			}
			eval, err := EvaluateDocument(DefaultDocument(), "enforce", in)
			if err != nil {
				t.Fatal(err)
			}
			if eval.Action != "quarantine" || eval.Verdict != "PHISH" {
				t.Fatalf("%s did not quarantine as PHISH: %+v", kind, eval)
			}
		})
	}
}

// TestUnicodeIdentitySignalBelowThresholdDoesNotQuarantine keeps low-risk
// Unicode findings from being treated as confirmed impersonation.
func TestUnicodeIdentitySignalBelowThresholdDoesNotQuarantine(t *testing.T) {
	in := Input{
		BaseAction: "pass", BaseVerdict: "CLEAN",
		Findings: []Finding{{
			Scanner: "identityrisk", Verdict: "suspicious", Score: 30,
			Detail: "unicode identity signal", SignalTypes: []string{"mixed_script_domain"},
		}},
	}
	eval, err := EvaluateDocument(DefaultDocument(), "enforce", in)
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "pass" {
		t.Fatalf("low-risk Unicode signal escalated: %+v", eval)
	}
}

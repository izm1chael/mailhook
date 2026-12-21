package pipeline

import (
	"testing"
)

// TestListCandidates_DisplayName verifies that RFC 5322 display-name addresses
// (as produced by net/mail.Address.String()) yield bare addresses without angle
// brackets, matching how entries are stored in the allow/blocklist tables.
func TestListCandidates_DisplayName(t *testing.T) {
	// Simulate what email.go sets: from[0].String() on a parsed address.
	email := &Email{From: `"Alice Smith" <Alice@Example.COM>`}
	candidates := listCandidates(email)

	if len(candidates) != 2 {
		t.Fatalf("expected exactly 2 candidates, got %d: %v", len(candidates), candidates)
	}
	if candidates[0] != "alice@example.com" {
		t.Errorf("candidates[0] = %q, want %q", candidates[0], "alice@example.com")
	}
	if candidates[1] != "@example.com" {
		t.Errorf("candidates[1] = %q, want %q", candidates[1], "@example.com")
	}
	for _, c := range candidates {
		for _, ch := range c {
			if ch >= 'A' && ch <= 'Z' {
				t.Errorf("candidate %q contains uppercase", c)
			}
		}
	}
}

func TestListCandidates_BareDomain(t *testing.T) {
	email := &Email{From: "sender@example.com"}
	candidates := listCandidates(email)

	if len(candidates) != 2 {
		t.Fatalf("expected exactly 2 candidates, got %d: %v", len(candidates), candidates)
	}
	if candidates[0] != "sender@example.com" {
		t.Errorf("candidates[0] = %q, want %q", candidates[0], "sender@example.com")
	}
	if candidates[1] != "@example.com" {
		t.Errorf("candidates[1] = %q, want %q", candidates[1], "@example.com")
	}
}

// TestListCandidates_AngleBracketOnly verifies angle-bracket-only format is handled.
func TestListCandidates_AngleBracketOnly(t *testing.T) {
	email := &Email{From: "<alice@example.com>"}
	candidates := listCandidates(email)
	if len(candidates) != 2 {
		t.Fatalf("expected 2 candidates, got %d: %v", len(candidates), candidates)
	}
	if candidates[0] != "alice@example.com" {
		t.Errorf("candidates[0] = %q, want %q", candidates[0], "alice@example.com")
	}
}

func TestListCandidates_NoAt(t *testing.T) {
	// Malformed From with no @ should not panic, just return single candidate
	email := &Email{From: "notanemail"}
	candidates := listCandidates(email)
	if len(candidates) == 0 {
		t.Error("expected at least one candidate")
	}
}

func TestSenderAuthAligned_PassPassPass(t *testing.T) {
	email := &Email{SPFResult: "pass", DKIMResult: "pass", DMARCResult: "pass"}
	if !senderAuthAligned(email) {
		t.Error("expected aligned with SPF+DKIM+DMARC pass")
	}
}

func TestSenderAuthAligned_SPFOnlyNotEnough(t *testing.T) {
	// SPF pass alone without DKIM or DMARC is not enough.
	email := &Email{SPFResult: "pass", DKIMResult: "fail", DMARCResult: "fail"}
	if senderAuthAligned(email) {
		t.Error("SPF-only should not be considered aligned (requires DKIM or DMARC too)")
	}
}

func TestSenderAuthAligned_SPFPlusDKIM(t *testing.T) {
	email := &Email{SPFResult: "pass", DKIMResult: "pass", DMARCResult: "none"}
	if !senderAuthAligned(email) {
		t.Error("expected aligned with SPF+DKIM pass")
	}
}

func TestSenderAuthAligned_SPFPlusDMARC(t *testing.T) {
	email := &Email{SPFResult: "pass", DKIMResult: "none", DMARCResult: "pass"}
	if !senderAuthAligned(email) {
		t.Error("expected aligned with SPF+DMARC pass")
	}
}

func TestSenderAuthAligned_Fail(t *testing.T) {
	email := &Email{SPFResult: "fail", DKIMResult: "fail", DMARCResult: "fail"}
	if senderAuthAligned(email) {
		t.Error("expected not aligned with all fail")
	}
}

func TestApplyWhitelistOverride(t *testing.T) {
	aligned := func() *Email {
		return &Email{
			WhitelistEntry: "friend@example.com",
			SPFResult:      "pass", DKIMResult: "pass", DMARCResult: "pass",
		}
	}
	cases := []struct {
		name         string
		email        *Email
		verdict      string
		start        string
		wantApplied  bool
		wantDecision string
	}{
		{"clean aligned", aligned(), "CLEAN", "quarantine", true, "pass"},
		{"spam aligned", aligned(), "SPAM", "quarantine", true, "pass"},
		{"suspicious aligned", aligned(), "SUSPICIOUS", "quarantine", true, "pass"},
		{"malware aligned", aligned(), "MALWARE", "delete", false, "delete"},
		{"phish aligned", aligned(), "PHISH", "quarantine", false, "quarantine"},
		{"clean unauthenticated", &Email{WhitelistEntry: "friend@example.com", SPFResult: "fail"}, "CLEAN", "quarantine", false, "quarantine"},
		{"clean not whitelisted", &Email{SPFResult: "pass", DKIMResult: "pass"}, "CLEAN", "quarantine", false, "quarantine"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vd := VerdictDecision{Decision: tc.start, Verdict: tc.verdict}
			applied := applyWhitelistOverride(tc.email, &vd)
			if applied != tc.wantApplied {
				t.Errorf("applyWhitelistOverride = %v, want %v", applied, tc.wantApplied)
			}
			if vd.Decision != tc.wantDecision {
				t.Errorf("decision = %q, want %q", vd.Decision, tc.wantDecision)
			}
		})
	}
}

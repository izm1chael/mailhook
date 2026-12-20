package policy

import "testing"

// An enforce-mode rule without allow_override must never lower the base action
// (e.g. release confirmed malware or undo a fail-closed quarantine).
func TestEnforcePolicyCannotLowerBaseAction(t *testing.T) {
	doc := Document{SchemaVersion: 1, Rules: []Rule{{
		ID: "release-all", Name: "release everything", Enabled: true,
		Action: "pass", Verdict: "CLEAN", Stop: true,
	}}}
	eval, err := EvaluateDocument(doc, "enforce", Input{BaseAction: "delete", BaseVerdict: "MALWARE", BaseReason: "clamav match"})
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "delete" || eval.Verdict != "MALWARE" || eval.Reason != "clamav match" {
		t.Fatalf("policy lowered a malware verdict without allow_override: %+v", eval)
	}
	if len(eval.Matches) != 1 {
		t.Fatalf("matching rule should still be recorded: %+v", eval.Matches)
	}
}

func TestEnforcePolicyAllowOverrideLowersAction(t *testing.T) {
	doc := Document{SchemaVersion: 1, Rules: []Rule{{
		ID: "explicit-release", Name: "explicit release", Enabled: true,
		Action: "pass", Verdict: "CLEAN", AllowOverride: true, Stop: true,
	}}}
	eval, err := EvaluateDocument(doc, "enforce", Input{BaseAction: "quarantine", BaseVerdict: "SUSPICIOUS"})
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "pass" || eval.Verdict != "CLEAN" {
		t.Fatalf("allow_override rule should lower the action: %+v", eval)
	}
}

func TestEnforcePolicyCanEscalateWithoutOverride(t *testing.T) {
	doc := Document{SchemaVersion: 1, Rules: []Rule{{
		ID: "quarantine-all", Name: "quarantine everything", Enabled: true,
		Action: "quarantine", Verdict: "SUSPICIOUS", Stop: true,
	}}}
	eval, err := EvaluateDocument(doc, "enforce", Input{BaseAction: "pass", BaseVerdict: "CLEAN"})
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "quarantine" || eval.Verdict != "SUSPICIOUS" {
		t.Fatalf("escalation should apply without allow_override: %+v", eval)
	}
}

func TestDefaultActionCannotLowerBaseAction(t *testing.T) {
	doc := Document{SchemaVersion: 1, DefaultAction: "pass"}
	eval, err := EvaluateDocument(doc, "enforce", Input{BaseAction: "delete", BaseVerdict: "MALWARE"})
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "delete" {
		t.Fatalf("default_action lowered the base action: %+v", eval)
	}
}

func TestActionRankOrdering(t *testing.T) {
	order := []string{"pass", "flag", "quarantine", "delete"}
	for i := 1; i < len(order); i++ {
		if actionRank(order[i-1]) >= actionRank(order[i]) {
			t.Fatalf("actionRank(%q) must be below actionRank(%q)", order[i-1], order[i])
		}
	}
}

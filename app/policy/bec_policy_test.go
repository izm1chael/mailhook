package policy

import "testing"

func TestBECPaymentSignalMatchesDefaultPolicy(t *testing.T) {
	in := Input{
		BaseAction: "flag", BaseVerdict: "SUSPICIOUS", BaseReason: "BEC indicators",
		Findings: []Finding{{
			Scanner: "bec", Verdict: "suspicious", Score: 45,
			Detail:      "payment/bank change request",
			SignalTypes: []string{"bec_payment_change"},
		}},
	}
	eval, err := EvaluateDocument(DefaultDocument(), "enforce", in)
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "quarantine" || eval.Verdict != "SUSPICIOUS" {
		t.Fatalf("BEC payment signal did not quarantine: %+v", eval)
	}
	found := false
	for _, signal := range eval.Signals {
		if signal.Type == "bec_payment_change" {
			found = true
		}
	}
	if !found {
		t.Fatalf("bec_payment_change missing from signals: %+v", eval.Signals)
	}
}

func TestBECThreadSignalMatchesDefaultPolicy(t *testing.T) {
	in := Input{
		BaseAction: "pass", BaseVerdict: "CLEAN",
		Findings: []Finding{{
			Scanner: "bec", Verdict: "suspicious", Score: 25,
			Detail:      "reply in a thread the sender never participated in",
			SignalTypes: []string{"thread_reply_to_mismatch"},
		}},
	}
	eval, err := EvaluateDocument(DefaultDocument(), "enforce", in)
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "flag" || eval.Verdict != "SUSPICIOUS" {
		t.Fatalf("BEC thread signal did not flag: %+v", eval)
	}
}

func TestBECSignalAliases(t *testing.T) {
	tests := map[string]string{
		"payment_change":              "bec_payment_change",
		"thread_first_contact":        "bec_thread_first_contact",
		"thread_reply_to_mismatch":    "bec_thread_reply_to_mismatch",
		"thread_subject_mismatch":     "bec_thread_subject_mismatch",
		"thread_fabricated_reference": "bec_thread_fabricated_reference",
		"bec_gift_card":               "bec_gift_card",
	}
	for in, want := range tests {
		if got := canonicalSignalType(in); got != want {
			t.Errorf("canonicalSignalType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBECLegacyDetailClassification(t *testing.T) {
	if got := legacySignalTypes(Finding{Scanner: "bec", Detail: "payment/bank change request"}); len(got) != 1 || got[0] != "bec_payment_change" {
		t.Fatalf("legacy BEC classification = %v", got)
	}
	if got := legacySignalTypes(Finding{Scanner: "bec", Detail: "thread relationship anomaly"}); len(got) != 1 || got[0] != "bec_thread_anomaly" {
		t.Fatalf("legacy thread classification = %v", got)
	}
}

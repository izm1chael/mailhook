package policy

import "testing"

func TestEvaluateDocumentMonitorAndEnforce(t *testing.T) {
	doc := DefaultDocument()
	in := Input{Provider: "microsoft365", Sender: "Chief Executive <ceo@examp1e.com>", SPF: "fail", DKIM: "fail", DMARC: "fail", BaseAction: "pass", BaseVerdict: "CLEAN", BaseReason: "base", Findings: []Finding{{Scanner: "identityrisk", Verdict: "suspicious", Score: 65, Detail: "lookalike sender domain"}}}
	monitor, err := EvaluateDocument(doc, "monitor", in)
	if err != nil {
		t.Fatal(err)
	}
	if monitor.Action != "pass" || len(monitor.Matches) == 0 || monitor.RiskScore < 70 {
		t.Fatalf("unexpected monitor evaluation: %+v", monitor)
	}
	enforce, err := EvaluateDocument(doc, "enforce", in)
	if err != nil {
		t.Fatal(err)
	}
	if enforce.Action != "quarantine" || enforce.Verdict != "PHISH" {
		t.Fatalf("unexpected enforce evaluation: %+v", enforce)
	}
}
func TestValidateDocumentRejectsDuplicateRuleIDs(t *testing.T) {
	doc := DefaultDocument()
	doc.Rules = append(doc.Rules, doc.Rules[0])
	if err := ValidateDocument(doc); err == nil {
		t.Fatal("expected duplicate rule validation error")
	}
}

func TestMissingAuthenticationResultsAreNotExplicitFailures(t *testing.T) {
	mustTrue := true
	doc := Document{SchemaVersion: 1, Rules: []Rule{{ID: "qr-auth", Name: "QR plus failures", Enabled: true, Conditions: Conditions{HasQRCode: &mustTrue, AuthenticationFails: 2}, Action: "quarantine", Verdict: "PHISH", Stop: true}}}
	eval, err := EvaluateDocument(doc, "enforce", Input{HasQRCode: true, BaseAction: "pass", BaseVerdict: "CLEAN"})
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "pass" || len(eval.Matches) != 0 {
		t.Fatalf("missing authentication results must not be treated as explicit failures: %+v", eval)
	}
}

func TestStructuredSignalTypesCarriedThrough(t *testing.T) {
	// Both a Reply-To mismatch and VIP impersonation were detected. Only the
	// first detail is stored on the finding, so prose sniffing would miss the
	// impersonation; structured tokens must drive the default rule.
	in := Input{
		Sender: "Chief Executive <ceo@examp1e.com>", SPF: "pass", DKIM: "pass", DMARC: "pass",
		BaseAction: "pass", BaseVerdict: "CLEAN",
		Findings: []Finding{{
			Scanner: "identityrisk", Verdict: "suspicious", Score: 65,
			Detail:      "Reply-To domain attacker.test differs from From domain example.com",
			SignalTypes: []string{"reply_to_mismatch", "executive_impersonation"},
		}},
	}
	eval, err := EvaluateDocument(DefaultDocument(), "enforce", in)
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "quarantine" || eval.Verdict != "PHISH" {
		t.Fatalf("default impersonation rule did not match structured tokens: %+v", eval)
	}
	if eval.RiskScore != 65 {
		t.Errorf("risk score = %v, want 65 (one finding scored once)", eval.RiskScore)
	}
	var sawReplyTo, sawExec bool
	for _, signal := range eval.Signals {
		switch signal.Type {
		case "reply_to_mismatch":
			sawReplyTo = true
		case "executive_impersonation":
			sawExec = true
		}
	}
	if !sawReplyTo || !sawExec {
		t.Errorf("signals = %+v, want both reply_to_mismatch and executive_impersonation", eval.Signals)
	}
}

func TestLegacyProseFallbackStillClassifies(t *testing.T) {
	in := Input{
		BaseAction: "pass", BaseVerdict: "CLEAN",
		Findings: []Finding{{Scanner: "identityrisk", Verdict: "suspicious", Score: 65, Detail: "executive/VIP display name used by unauthorised sender"}},
	}
	eval, err := EvaluateDocument(DefaultDocument(), "enforce", in)
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "quarantine" || eval.Verdict != "PHISH" {
		t.Fatalf("legacy prose fallback no longer matches the default rule: %+v", eval)
	}
}

func TestSignalTypeAliasesMatchDefaultRules(t *testing.T) {
	in := Input{
		BaseAction: "pass", BaseVerdict: "CLEAN",
		Findings: []Finding{{Scanner: "identityrisk", Verdict: "suspicious", Score: 65, Detail: "detail", SignalTypes: []string{"vip_impersonation"}}},
	}
	eval, err := EvaluateDocument(DefaultDocument(), "enforce", in)
	if err != nil {
		t.Fatal(err)
	}
	if eval.Action != "quarantine" {
		t.Fatalf("vip_impersonation alias did not match the executive impersonation rule: %+v", eval)
	}
}

func TestParseSignalTypes(t *testing.T) {
	raw := []byte(`[{"type":"replyto_mismatch","detail":"a"},{"type":"vip_impersonation","detail":"b"},{"type":"vip_impersonation","detail":"c"}]`)
	got := ParseSignalTypes(raw)
	want := []string{"reply_to_mismatch", "executive_impersonation"}
	if len(got) != len(want) {
		t.Fatalf("ParseSignalTypes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("ParseSignalTypes[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if got := ParseSignalTypes([]byte(`not-json`)); got != nil {
		t.Errorf("malformed payload = %v, want nil", got)
	}
	if got := ParseSignalTypes(nil); got != nil {
		t.Errorf("empty payload = %v, want nil", got)
	}
}

func TestVendorFraudDefaultRules(t *testing.T) {
	doc := DefaultDocument()
	high, err := EvaluateDocument(doc, "enforce", Input{
		BaseAction: "pass", BaseVerdict: "CLEAN",
		Findings: []Finding{{Scanner: "vendorfraud", Verdict: "suspicious", Score: 80,
			SignalTypes: []string{"vendor_bank_change", "vendor_domain_mismatch"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if high.Action != "quarantine" || high.Verdict != "PHISH" {
		t.Fatalf("high-risk vendor fraud = %s/%s, want quarantine/PHISH", high.Action, high.Verdict)
	}
	single, err := EvaluateDocument(doc, "enforce", Input{
		BaseAction: "pass", BaseVerdict: "CLEAN",
		Findings: []Finding{{Scanner: "vendorfraud", Verdict: "suspicious", Score: 35,
			SignalTypes: []string{"vendor_bank_change"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if single.Action != "quarantine" || single.Verdict != "SUSPICIOUS" {
		t.Fatalf("bank change alone = %s/%s, want quarantine/SUSPICIOUS", single.Action, single.Verdict)
	}
}

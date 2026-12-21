package learning

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/policy"
)

func TestTokensExactSetMinimalScan(t *testing.T) {
	scan := db.Scan{Verdict: "CLEAN"}
	got := Tokens(&scan)
	want := sortedUnique([]string{
		"verdict:clean",
		"risk:0-9",
		"conf:0-24",
		"auth:fails:0",
		"vt:band:none",
		"attach:count:0",
		"combo:verdict:clean+risk:0-9",
		"combo:verdict:clean+vt:band:none",
		"combo:risk:0-9+vt:band:none",
	})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tokens mismatch\n got: %v\nwant: %v", got, want)
	}
}

func TestTokensFullEvidence(t *testing.T) {
	symbols, _ := json.Marshal([]db.RspamdSymbol{{Name: "BAYES_SPAM", Score: 5}})
	yara, _ := json.Marshal([]string{"Phish_Kit"})
	urls, _ := json.Marshal([]db.URLHit{
		{URL: "http://evil.example/x", Domain: "evil.example", Feed: "urlhaus", ThreatType: "malware"},
		{URL: "http://evil.example/y", Domain: "evil.example", Feed: "openphish", ThreatType: "phishing"},
	})
	attachments, _ := json.Marshal([]db.AttachmentInfo{
		{Filename: "invoice.pdf.exe", Extension: ".exe", IsDangerous: true, ClamAVResult: "VIRUS:Win.Trojan", YARAMatches: []string{"Suspicious_PE"}, VTPositives: 4},
	})
	vt, _ := json.Marshal([]db.VTResult{{Positives: 12, Total: 70}})
	mb, _ := json.Marshal([]db.MBResult{{Signature: "AgentTesla"}})
	nrd, _ := json.Marshal([]db.NRDHit{{AgeDays: 3}})
	smuggle, _ := json.Marshal([]db.HTMLSmugglingHit{{Source: "body", BlobAPIs: []string{"Blob", "createObjectURL"}}})
	hidden, _ := json.Marshal([]db.HiddenTextHit{{Technique: "zero_font", Count: 2}})
	sandbox, _ := json.Marshal([]db.SandboxResult{{Verdict: "malicious"}})

	scan := db.Scan{
		Verdict: "PHISH", RiskScore: 75, Confidence: 0.9,
		SPFResult: "fail", DKIMResult: "pass", DMARCResult: "pass",
		RspamdAction: "reject", RspamdScore: 12, RspamdSymbols: symbols,
		ClamAVStatus: "CLEAN", YARAMatches: yara, URLHits: urls,
		AttachmentCount: 1, Attachments: attachments,
		VTResults: vt, MBResults: mb, NRDHits: nrd,
		HTMLSmugglingHits: smuggle, HiddenTextHits: hidden, SandboxResults: sandbox,
	}
	scan.DetectionSignals = mustJSON(t, []policy.DetectionSignal{
		{Type: "BEC-Payment-Change", Source: "bec", Severity: "high", Score: 30},
		{Type: "graymail_promotion", Source: "graymail", Severity: "low", Score: 55},
	})
	scan.PolicyMatches = mustJSON(t, []policy.PolicyMatch{{RuleID: "high-risk", Action: "quarantine"}})

	tokens := Tokens(&scan)
	set := map[string]bool{}
	for _, token := range tokens {
		set[token] = true
	}
	for _, want := range []string{
		"verdict:phish", "risk:70-89", "conf:90-100",
		"auth:spf:fail", "auth:dkim:pass", "auth:dmarc:pass", "auth:fails:1",
		"rspamd:action:reject", "rspamd:score:10-15", "rspamd:sym:bayes_spam",
		"clamav:clean", "yara:phish_kit",
		"url:feed:urlhaus", "url:feed:openphish", "url:threat:malware", "url:threat:phishing",
		"attach:count:1", "attach:ext:.exe", "attach:token:dangerous", "attach:token:clamav", "attach:token:yara", "attach:token:vt",
		"vt:band:high", "mb:hit", "nrd:hit", "nrd:age:2-7",
		"smuggle:hit", "smuggle:blob", "smuggle:createobjecturl",
		"hidden:zero_font", "sandbox:malicious",
		"sig:type:bec_payment_change", "sig:source:bec", "sig:sev:high",
		"graymail:hit", "graymail:score:50-74",
		"policy:rule:high-risk",
	} {
		if !set[want] {
			t.Errorf("missing token %q in %v", want, tokens)
		}
	}
	// Filenames are PII: they must never become features.
	for _, token := range tokens {
		if strings.Contains(token, "invoice") {
			t.Errorf("attachment filename leaked into token %q", token)
		}
	}
	if !sortedAndUnique(tokens) {
		t.Errorf("tokens are not sorted and unique")
	}
}

func TestTokensCapAndDeterminism(t *testing.T) {
	yara, _ := json.Marshal(func() []string {
		rules := make([]string, 500)
		for i := range rules {
			rules[i] = "Rule_" + strings.Repeat("x", i%7) + string(rune('A'+i%26)) + "-" + strconv.Itoa(i)
		}
		return rules
	}())
	scan := db.Scan{Verdict: "MALWARE", YARAMatches: yara}
	first := Tokens(&scan)
	second := Tokens(&scan)
	if !reflect.DeepEqual(first, second) {
		t.Fatal("token extraction is not deterministic")
	}
	if len(first) > MaxTokens {
		t.Fatalf("tokens = %d, cap is %d", len(first), MaxTokens)
	}
	yaraCount := 0
	for _, token := range first {
		if strings.HasPrefix(token, "yara:") {
			yaraCount++
		}
	}
	if yaraCount > perSourceCap {
		t.Errorf("yara tokens = %d, per-source cap is %d", yaraCount, perSourceCap)
	}
	if !sortedAndUnique(first) {
		t.Error("tokens are not sorted and unique")
	}
	// The same scan stored in a different field order (JSON round-trip) yields
	// the same token set.
	var roundTripped db.Scan
	raw, err := json.Marshal(scan)
	if err != nil {
		t.Fatalf("marshal scan: %v", err)
	}
	if err := json.Unmarshal(raw, &roundTripped); err != nil {
		t.Fatalf("unmarshal scan: %v", err)
	}
	if !reflect.DeepEqual(first, Tokens(&roundTripped)) {
		t.Error("token extraction depends on JSON field order")
	}
}

func TestTokensNoSenderOrSubject(t *testing.T) {
	scan := db.Scan{Verdict: "CLEAN", Subject: "secret subject", From: "secret@example.com", To: "secret2@example.com"}
	for _, token := range Tokens(&scan) {
		if strings.Contains(token, "secret") {
			t.Fatalf("PII leaked into token %q", token)
		}
	}
}

func TestTokensNilScan(t *testing.T) {
	if got := Tokens(nil); got != nil {
		t.Fatalf("Tokens(nil) = %v, want nil", got)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

func sortedAndUnique(tokens []string) bool {
	for i := 1; i < len(tokens); i++ {
		if tokens[i-1] >= tokens[i] {
			return false
		}
	}
	return true
}

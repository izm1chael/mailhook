package pipeline

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// graymailResult mimics the graymail scanner: a clean verdict carrying a
// 0-100 graymail score and structured tokens.
func graymailResult(score float64, tokens ...string) ScanResult {
	signals := make([]map[string]string, 0, len(tokens))
	for _, token := range tokens {
		signals = append(signals, map[string]string{"type": token, "detail": token})
	}
	raw, _ := json.Marshal(signals)
	return ScanResult{Scanner: "graymail", Verdict: "clean", Score: score, Detail: "graymail indicators", Matches: raw}
}

func graymailAlignedEmail() *Email {
	return &Email{
		FromAddress: "news@example.com",
		FromDomain:  "example.com",
		SPFResult:   "pass",
		DKIMResult:  "pass",
		DMARCResult: "pass",
	}
}

func TestDecideGraymailMitigation(t *testing.T) {
	tests := []struct {
		name        string
		email       *Email
		results     []ScanResult
		want        string
		wantVerdict string
		wantReason  string
		neverClean  bool
	}{
		{
			name:  "authenticated newsletter mitigates rspamd spam score",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				graymailResult(65, "graymail_unsubscribe", "graymail_list_id", "graymail_authenticated"),
			},
			want:        "pass",
			wantVerdict: "CLEAN",
			wantReason:  "graymail:",
		},
		{
			name:  "authenticated newsletter mitigates rspamd reject score",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "reject", Score: 20},
				graymailResult(80, "graymail_unsubscribe", "graymail_list_id", "graymail_authenticated"),
			},
			want:        "pass",
			wantVerdict: "CLEAN",
			wantReason:  "graymail:",
		},
		{
			name:  "graymail without aligned auth does not mitigate",
			email: &Email{FromAddress: "news@example.com", SPFResult: "fail", DKIMResult: "fail", DMARCResult: "fail"},
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				graymailResult(100, "graymail_unsubscribe", "graymail_list_id"),
			},
			want:        "quarantine",
			wantVerdict: "SPAM",
		},
		{
			name:  "graymail with no auth results does not mitigate",
			email: &Email{FromAddress: "news@example.com"},
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				graymailResult(100, "graymail_unsubscribe", "graymail_list_id"),
			},
			want:        "quarantine",
			wantVerdict: "SPAM",
		},
		{
			name:  "graymail below threshold does not mitigate",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				graymailResult(30, "graymail_marketing_body"),
			},
			want:        "quarantine",
			wantVerdict: "SPAM",
		},
		{
			name:  "malware is never mitigated",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				graymailResult(100, "graymail_unsubscribe", "graymail_authenticated"),
				{Scanner: "clamav", Verdict: "malicious", Detail: "EICAR"},
			},
			want:        "delete",
			wantVerdict: "MALWARE",
		},
		{
			name:  "phishing URL is never mitigated",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				graymailResult(100, "graymail_unsubscribe", "graymail_authenticated"),
				{Scanner: "urlcheck", Verdict: "malicious", Detail: "urlhaus: https://evil.example"},
			},
			want:        "quarantine",
			wantVerdict: "PHISH",
		},
		{
			name: "dangerous attachment is never mitigated",
			email: func() *Email {
				e := graymailAlignedEmail()
				e.HasExecutable = true
				e.Attachments = []Attachment{{Filename: "invoice.exe", Extension: ".exe", IsDangerous: true}}
				return e
			}(),
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				graymailResult(100, "graymail_unsubscribe", "graymail_authenticated"),
			},
			neverClean: true,
		},
		{
			name:  "BEC token is never mitigated",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				graymailResult(100, "graymail_unsubscribe", "graymail_authenticated"),
				{Scanner: "bec", Verdict: "suspicious", Score: 40, Detail: "BEC payment change", Matches: []byte(`[{"type":"bec_payment_change"}]`)},
			},
			neverClean: true,
		},
		{
			name: "explicit DMARC failure is never mitigated",
			email: &Email{
				FromAddress: "news@example.com",
				FromDomain:  "example.com",
				SPFResult:   "pass", DKIMResult: "pass", DMARCResult: "pass",
				VerifiedDMARC: "fail",
				DMARCPolicy:   "reject",
			},
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				graymailResult(100, "graymail_unsubscribe", "graymail_authenticated"),
			},
			neverClean: true,
		},
		{
			name:  "critical scanner error stays fail-closed",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				graymailResult(100, "graymail_unsubscribe", "graymail_authenticated"),
				{Scanner: "clamav", Verdict: "error", Detail: "timeout"},
			},
			want:        "quarantine",
			wantVerdict: "SUSPICIOUS",
		},
		{
			name:  "single weak reason is mitigated",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "hiddentextdetect", Verdict: "suspicious", Score: 0.5, Detail: "hidden text: zero-font"},
				graymailResult(60, "graymail_unsubscribe", "graymail_authenticated"),
			},
			want:        "pass",
			wantVerdict: "CLEAN",
			wantReason:  "graymail:",
		},
		{
			name:  "single weak reason still flags without graymail",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "hiddentextdetect", Verdict: "suspicious", Score: 0.5, Detail: "hidden text: zero-font"},
			},
			want:        "flag",
			wantVerdict: "SUSPICIOUS",
		},
		{
			name:  "single weak reason is not mitigated without aligned auth",
			email: &Email{FromAddress: "news@example.com"},
			results: []ScanResult{
				{Scanner: "hiddentextdetect", Verdict: "suspicious", Score: 0.5, Detail: "hidden text: zero-font"},
				graymailResult(60, "graymail_unsubscribe"),
			},
			want:        "flag",
			wantVerdict: "SUSPICIOUS",
		},
		{
			name:  "two weak reasons still quarantine",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "hiddentextdetect", Verdict: "suspicious", Score: 0.5, Detail: "hidden text: zero-font"},
				{Scanner: "nrdcheck", Verdict: "suspicious", Score: 0.6, Detail: "newspam.xyz (2d old)"},
				graymailResult(100, "graymail_unsubscribe", "graymail_authenticated"),
			},
			want:        "quarantine",
			wantVerdict: "SUSPICIOUS",
		},
		{
			name:  "graymail alone is not a threat",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				graymailResult(100, "graymail_unsubscribe", "graymail_list_id", "graymail_authenticated"),
			},
			want:        "pass",
			wantVerdict: "CLEAN",
		},
		{
			name:  "disabled graymail (skip) does not mitigate",
			email: graymailAlignedEmail(),
			results: []ScanResult{
				{Scanner: "rspamd", Verdict: "spam", Score: 8},
				{Scanner: "graymail", Verdict: "skip", Detail: "disabled"},
			},
			want:        "quarantine",
			wantVerdict: "SPAM",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vd := Decide(defaultThresholds, tc.email, tc.results)
			if tc.want != "" && vd.Decision != tc.want {
				t.Fatalf("decision = %q, want %q (reason %q)", vd.Decision, tc.want, vd.Reason)
			}
			if tc.wantVerdict != "" && vd.Verdict != tc.wantVerdict {
				t.Fatalf("verdict = %q, want %q (reason %q)", vd.Verdict, tc.wantVerdict, vd.Reason)
			}
			if tc.wantReason != "" && !strings.HasPrefix(vd.Reason, tc.wantReason) {
				t.Fatalf("reason = %q, want prefix %q", vd.Reason, tc.wantReason)
			}
			if tc.neverClean && (vd.Decision == "pass" || vd.Verdict == "CLEAN") {
				t.Fatalf("graymail must never suppress this threat: %s/%s (%s)", vd.Verdict, vd.Decision, vd.Reason)
			}
		})
	}
}

func TestGraymailTokensStayInResults(t *testing.T) {
	graymail := graymailResult(70, "graymail_unsubscribe", "graymail_authenticated")
	vd := Decide(defaultThresholds, graymailAlignedEmail(), []ScanResult{
		{Scanner: "rspamd", Verdict: "spam", Score: 8},
		graymail,
	})
	if vd.Verdict != "CLEAN" {
		t.Fatalf("verdict = %q, want CLEAN", vd.Verdict)
	}
	for _, result := range vd.Results {
		if result.Scanner != "graymail" {
			continue
		}
		if string(result.Matches) != string(graymail.Matches) {
			t.Fatalf("graymail tokens were not kept: got %s, want %s", result.Matches, graymail.Matches)
		}
		return
	}
	t.Fatal("graymail result missing from VerdictDecision.Results")
}

func TestGraymailCarriesNoPolicyRisk(t *testing.T) {
	// The policy engine must never read graymail as risk, even at full score.
	if got := findingRiskScoreForResult(graymailResult(100, "graymail_unsubscribe")); got != 0 {
		t.Fatalf("graymail policy risk = %v, want 0", got)
	}
}

func TestStageTimeoutIncludesGraymail(t *testing.T) {
	if got := stageTimeouts["graymail"]; got != 150*time.Millisecond {
		t.Errorf("graymail stage timeout = %v, want 150ms", got)
	}
}

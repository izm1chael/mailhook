package pipeline

import (
	"encoding/json"
	"testing"
	"time"
)

func vendorFraudResult(t *testing.T, tokens ...string) ScanResult {
	t.Helper()
	signals := make([]map[string]string, 0, len(tokens))
	for _, token := range tokens {
		signals = append(signals, map[string]string{"type": token, "detail": token})
	}
	raw, err := json.Marshal(signals)
	if err != nil {
		t.Fatalf("marshal vendor fraud signals: %v", err)
	}
	return ScanResult{Scanner: "vendorfraud", Verdict: "suspicious", Score: 55, Detail: "vendor invoice indicators", Matches: raw}
}

func TestDecideVendorFraudDecisionPriority(t *testing.T) {
	tests := []struct {
		name      string
		email     *Email
		results   []ScanResult
		want      string
		wantVer   string
		wantNever string
	}{
		{
			name:      "bank change with domain mismatch quarantines as phish",
			email:     &Email{},
			results:   []ScanResult{vendorFraudResult(t, "vendor_bank_change", "vendor_domain_mismatch")},
			want:      "quarantine",
			wantVer:   "PHISH",
			wantNever: "delete",
		},
		{
			name:      "bank change with display spoof quarantines as phish",
			email:     &Email{},
			results:   []ScanResult{vendorFraudResult(t, "vendor_bank_change", "vendor_display_name_spoof")},
			want:      "quarantine",
			wantVer:   "PHISH",
			wantNever: "delete",
		},
		{
			name:      "bank change alone only flags",
			email:     &Email{},
			results:   []ScanResult{vendorFraudResult(t, "vendor_bank_change")},
			want:      "flag",
			wantNever: "delete",
		},
		{
			name:      "first contact payment alone only flags",
			email:     &Email{},
			results:   []ScanResult{vendorFraudResult(t, "vendor_first_contact_payment")},
			want:      "flag",
			wantNever: "delete",
		},
		{
			name:      "freemail invoice plus first contact quarantines",
			email:     &Email{},
			results:   []ScanResult{vendorFraudResult(t, "vendor_freemail_invoice", "vendor_first_contact_payment")},
			want:      "quarantine",
			wantVer:   "SUSPICIOUS",
			wantNever: "delete",
		},
		{
			name:      "bank change plus first contact quarantines",
			email:     &Email{},
			results:   []ScanResult{vendorFraudResult(t, "vendor_bank_change", "vendor_first_contact_payment")},
			want:      "quarantine",
			wantVer:   "SUSPICIOUS",
			wantNever: "delete",
		},
		{
			name:      "single signal with auth failure quarantines",
			email:     &Email{VerifiedDMARC: "fail"},
			results:   []ScanResult{vendorFraudResult(t, "vendor_first_contact_payment")},
			want:      "quarantine",
			wantNever: "delete",
		},
		{
			name:    "malware outranks vendor fraud",
			email:   &Email{},
			results: []ScanResult{vendorFraudResult(t, "vendor_bank_change", "vendor_domain_mismatch"), {Scanner: "clamav", Verdict: "malicious", Detail: "EICAR"}},
			want:    "delete",
			wantVer: "MALWARE",
		},
		{
			name:    "critical scanner error stays fail-closed",
			email:   &Email{},
			results: []ScanResult{vendorFraudResult(t, "vendor_bank_change"), {Scanner: "clamav", Verdict: "error", Detail: "timeout"}},
			want:    "quarantine",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vd := Decide(defaultThresholds, tc.email, tc.results)
			if vd.Decision != tc.want {
				t.Fatalf("decision = %q, want %q (reason %q)", vd.Decision, tc.want, vd.Reason)
			}
			if tc.wantVer != "" && vd.Verdict != tc.wantVer {
				t.Fatalf("verdict = %q, want %q", vd.Verdict, tc.wantVer)
			}
			if tc.wantNever != "" && vd.Decision == tc.wantNever {
				t.Fatalf("vendor fraud signals must never decide %q", tc.wantNever)
			}
		})
	}
}

func TestStageTimeoutIncludesVendorFraud(t *testing.T) {
	if got := stageTimeouts["vendorfraud"]; got != 200*time.Millisecond {
		t.Errorf("vendorfraud stage timeout = %v, want 200ms", got)
	}
}

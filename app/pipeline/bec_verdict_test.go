package pipeline

import (
	"encoding/json"
	"testing"
)

func becResult(t *testing.T, tokens ...string) ScanResult {
	t.Helper()
	signals := make([]map[string]string, 0, len(tokens))
	for _, token := range tokens {
		signals = append(signals, map[string]string{"type": token, "detail": token})
	}
	raw, err := json.Marshal(signals)
	if err != nil {
		t.Fatalf("marshal BEC signals: %v", err)
	}
	return ScanResult{Scanner: "bec", Verdict: "suspicious", Score: 40, Detail: "BEC indicators", Matches: raw}
}

func TestDecideBECDecisionPriority(t *testing.T) {
	tests := []struct {
		name      string
		email     *Email
		result    ScanResult
		want      string
		wantNever string
	}{
		{
			name:      "single weak signal only flags",
			email:     &Email{},
			result:    becResult(t, "bec_urgency"),
			want:      "flag",
			wantNever: "delete",
		},
		{
			name:      "two signals quarantine",
			email:     &Email{},
			result:    becResult(t, "bec_urgency", "bec_secrecy"),
			want:      "quarantine",
			wantNever: "delete",
		},
		{
			name:      "payment change quarantines alone",
			email:     &Email{},
			result:    becResult(t, "bec_payment_change"),
			want:      "quarantine",
			wantNever: "delete",
		},
		{
			name:      "payment change with auth failure quarantines",
			email:     &Email{VerifiedDMARC: "fail"},
			result:    becResult(t, "bec_payment_change"),
			want:      "quarantine",
			wantNever: "delete",
		},
		{
			name:      "single signal with auth failure quarantines",
			email:     &Email{VerifiedSPF: "fail"},
			result:    becResult(t, "bec_urgency"),
			want:      "quarantine",
			wantNever: "delete",
		},
		{
			name:      "thread pair quarantines",
			email:     &Email{},
			result:    becResult(t, "bec_thread_reply_to_mismatch", "bec_thread_fabricated_reference"),
			want:      "quarantine",
			wantNever: "delete",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vd := Decide(defaultThresholds, tc.email, []ScanResult{tc.result})
			if vd.Decision != tc.want {
				t.Fatalf("decision = %q, want %q (reason %q)", vd.Decision, tc.want, vd.Reason)
			}
			if vd.Decision == tc.wantNever {
				t.Fatalf("BEC signal must never decide %q", tc.wantNever)
			}
		})
	}
}

func TestDecideBECNeverOutranksMalware(t *testing.T) {
	vd := Decide(defaultThresholds, &Email{}, []ScanResult{
		becResult(t, "bec_payment_change", "bec_urgency"),
		{Scanner: "clamav", Verdict: "malicious", Detail: "EICAR"},
	})
	if vd.Decision != "delete" || vd.Verdict != "MALWARE" {
		t.Fatalf("malware priority lost to BEC: %+v", vd)
	}
}

func TestDecideBECKeepsFailClosedScannerError(t *testing.T) {
	vd := Decide(defaultThresholds, &Email{}, []ScanResult{
		becResult(t, "bec_urgency"),
		{Scanner: "clamav", Verdict: "error", Detail: "timeout"},
	})
	if vd.Decision != "quarantine" {
		t.Fatalf("critical scanner error must stay fail-closed, got %+v", vd)
	}
}

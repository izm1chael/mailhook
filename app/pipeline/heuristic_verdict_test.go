package pipeline

import (
	"encoding/json"
	"testing"
	"time"
)

func headerAnomalyResult(tokens ...string) ScanResult {
	signals := make([]map[string]string, 0, len(tokens))
	for _, token := range tokens {
		signals = append(signals, map[string]string{"type": token, "detail": token})
	}
	raw, _ := json.Marshal(signals)
	return ScanResult{Scanner: "headeranomaly", Verdict: "suspicious", Score: 40, Detail: "header anomaly detail", Matches: raw}
}

func urlLexicalResult(tokens ...string) ScanResult {
	signals := make([]map[string]string, 0, len(tokens))
	for _, token := range tokens {
		signals = append(signals, map[string]string{"token": token, "detail": token})
	}
	raw, _ := json.Marshal(signals)
	return ScanResult{Scanner: "urllexical", Verdict: "suspicious", Score: 30, Detail: "URL lexical detail", Matches: raw}
}

func TestDecideHeuristicAnomalyPriority(t *testing.T) {
	tests := []struct {
		name      string
		email     *Email
		results   []ScanResult
		want      string
		wantNever string
	}{
		{
			name:      "single header anomaly only flags",
			email:     &Email{},
			results:   []ScanResult{headerAnomalyResult("header_return_path_mismatch")},
			want:      "flag",
			wantNever: "delete",
		},
		{
			name:      "single url lexical anomaly only flags",
			email:     &Email{},
			results:   []ScanResult{urlLexicalResult("url_ip_literal")},
			want:      "flag",
			wantNever: "delete",
		},
		{
			name:      "header anomaly plus auth failure quarantines",
			email:     &Email{VerifiedSPF: "fail"},
			results:   []ScanResult{headerAnomalyResult("header_return_path_mismatch")},
			want:      "quarantine",
			wantNever: "delete",
		},
		{
			name:      "two header anomalies quarantine",
			email:     &Email{},
			results:   []ScanResult{headerAnomalyResult("header_return_path_mismatch", "header_received_private_ip")},
			want:      "quarantine",
			wantNever: "delete",
		},
		{
			name:      "two url lexical anomalies quarantine",
			email:     &Email{},
			results:   []ScanResult{urlLexicalResult("url_userinfo", "url_brand_lookalike")},
			want:      "quarantine",
			wantNever: "delete",
		},
		{
			name:      "header and url anomalies together quarantine",
			email:     &Email{},
			results:   []ScanResult{headerAnomalyResult("header_return_path_mismatch"), urlLexicalResult("url_userinfo")},
			want:      "quarantine",
			wantNever: "delete",
		},
		{
			name:    "malware outranks header anomalies",
			email:   &Email{},
			results: []ScanResult{headerAnomalyResult("header_return_path_mismatch", "header_received_private_ip"), {Scanner: "clamav", Verdict: "malicious", Detail: "EICAR"}},
			want:    "delete",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vd := Decide(defaultThresholds, tc.email, tc.results)
			if vd.Decision != tc.want {
				t.Fatalf("decision = %q, want %q (reason %q)", vd.Decision, tc.want, vd.Reason)
			}
			if tc.wantNever != "" && vd.Decision == tc.wantNever {
				t.Fatalf("heuristic anomalies must never decide %q", tc.wantNever)
			}
		})
	}
}

func TestStageTimeoutsIncludeHeuristicScanners(t *testing.T) {
	if got := stageTimeouts["urllexical"]; got != 500*time.Millisecond {
		t.Errorf("urllexical stage timeout = %v, want 500ms", got)
	}
	if got := stageTimeouts["headeranomaly"]; got != 200*time.Millisecond {
		t.Errorf("headeranomaly stage timeout = %v, want 200ms", got)
	}
}

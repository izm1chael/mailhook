package pipeline

import (
	"encoding/json"
	"testing"
)

func headlessResult(verdict string, tokens ...string) ScanResult {
	entries := make([]map[string]string, 0, len(tokens))
	for _, token := range tokens {
		entries = append(entries, map[string]string{"token": token, "detail": token})
	}
	raw, _ := json.Marshal(entries)
	return ScanResult{Scanner: "headlessrender", Verdict: verdict, Score: 80, Detail: "headless detail", Matches: raw}
}

func pageAnalysisResult(tokens ...string) ScanResult {
	entries := make([]map[string]string, 0, len(tokens))
	for _, token := range tokens {
		entries = append(entries, map[string]string{"token": token, "detail": token})
	}
	raw, _ := json.Marshal(entries)
	return ScanResult{Scanner: "pageanalysis", Verdict: "suspicious", Score: 55, Detail: "page detail", Matches: raw}
}

func TestDecideHeadlessNeverDeletes(t *testing.T) {
	tests := []struct {
		name    string
		email   *Email
		results []ScanResult
		want    string
	}{
		{
			name:    "single headless token only flags",
			email:   &Email{},
			results: []ScanResult{headlessResult("suspicious", "headless_visible_password")},
			want:    "flag",
		},
		{
			name:    "headless malicious verdict with one token still only flags",
			email:   &Email{},
			results: []ScanResult{headlessResult("malicious", "headless_favicon_brand_match")},
			want:    "flag",
		},
		{
			name:    "headless plus auth failure quarantines",
			email:   &Email{VerifiedSPF: "fail"},
			results: []ScanResult{headlessResult("suspicious", "headless_visible_password")},
			want:    "quarantine",
		},
		{
			name:    "two headless tokens quarantine",
			email:   &Email{},
			results: []ScanResult{headlessResult("suspicious", "headless_visible_password", "headless_private_resource_blocked")},
			want:    "quarantine",
		},
		{
			name:    "headless plus page analysis quarantines",
			email:   &Email{},
			results: []ScanResult{headlessResult("suspicious", "headless_dom_mutated"), pageAnalysisResult("page_password_form")},
			want:    "quarantine",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			decision := Decide(defaultThresholds, tc.email, tc.results)
			if decision.Decision != tc.want {
				t.Fatalf("decision = %q, want %q (reason %q)", decision.Decision, tc.want, decision.Reason)
			}
			if decision.Decision == "delete" {
				t.Fatalf("headless evidence must never delete (reason %q)", decision.Reason)
			}
		})
	}
}

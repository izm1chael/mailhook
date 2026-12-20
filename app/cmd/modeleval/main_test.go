//go:build ai

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/scanners"
)

func TestDomainOf(t *testing.T) {
	cases := map[string]string{
		"https://evil.example.com/path?q=1":   "evil.example.com",
		"http://user:pass@evil.example:8080/": "evil.example",
		"evil.example":                        "evil.example",
		"not-a-url":                           "not-a-url",
	}
	for in, want := range cases {
		if got := domainOf(in); got != want {
			t.Errorf("domainOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteMarkdown(t *testing.T) {
	rec := scanners.ThresholdMetrics{
		Threshold: 0.85, TP: 8, FP: 1, TN: 9, FN: 2,
		Precision: 8.0 / 9, Recall: 0.8, F1: 0.8421, FPR: 0.1, MCC: 0.6,
	}
	fitted := scanners.PlattCalibration{A: 1.2, B: -0.3}
	summary := &scanners.SummaryMetrics{
		AP: 0.8, ROCAUC: 0.9, Brier: 0.12, ECE: 0.05,
		RecallAtFPR0001: 0.4, RecallAtFPR001: 0.7, PrecisionAtRecall09: 0.75,
	}
	bootstrap := &scanners.BootstrapSummary{
		N: 200, Seed: 42,
		AP:     scanners.ConfidenceInterval{Low: 0.7, High: 0.9},
		ROCAUC: scanners.ConfidenceInterval{Low: 0.8, High: 0.95},
	}
	rep := report{
		SamplesFile: "samples.csv",
		Samples:     20,
		FPRCap:      0.1,
		Sweep:       sweepRange{Min: 0.05, Max: 0.95, Step: 0.05},
		Calibration: scanners.IdentityCalibration,
		Bootstrap:   200,
		Models: []modelReport{{
			Model:     string(scanners.EvalKindURL),
			Scored:    20,
			Positives: 10,
			Negatives: 10,
			Rows: []scanners.ThresholdMetrics{
				{Threshold: 0.5, TP: 5, FP: 2, TN: 8, FN: 5, Precision: 0.7143, Recall: 0.5, F1: 0.5882, FPR: 0.2},
				rec,
			},
			Recommended: &rec,
			Fitted:      &fitted,
			Summary:     summary,
			Bootstrap:   bootstrap,
			BaseRate:    &baseRateReport{Prevalence: 0.01, AP: 0.3, Precision: 0.2},
			PerSource:   []sourceReport{{Source: "feed-a", Scored: 10, Positives: 5, AP: 0.7, Brier: 0.1, RecallAtFPR0001: 0.3, FPRAtThreshold: 0.1}},
			EmailLevel: &emailLevelReport{
				URLSamples: 20, Messages: 12, Summary: scanners.SummaryMetrics{AP: 0.75},
				AtThreshold: &scanners.ThresholdMetrics{TP: 6, FP: 1, TN: 4, FN: 1, FPR: 0.2},
			},
			PRCurve: []scanners.CurvePoint{{Threshold: 0.5, TPR: 0.5, Precision: 0.7}},
		}},
	}

	var buf bytes.Buffer
	if err := writeMarkdown(&buf, rep); err != nil {
		t.Fatalf("writeMarkdown: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"# MailHook AI model evaluation",
		"- FPR cap: 0.1",
		"## URL classifier (DistilBERT phishing)",
		"Scored 20 samples: 10 malicious, 10 benign (skipped 0, errors 0)",
		"| threshold | TP | FP | TN | FN | precision | recall | F1 | FPR | MCC |",
		"- AP (PR-AUC): 0.8000",
		"- ROC-AUC: 0.9000",
		"- Brier score: 0.1200",
		"- ECE (10 bins): 0.0500",
		"- Recall @ FPR 0.1%: 0.4000",
		"- Recall @ FPR 1%: 0.7000",
		"- Precision @ recall 90%: 0.7500",
		"Bootstrap 95% CI (n=200, seed=42)",
		"Base rate 0.01: AP 0.3000, precision at recommended threshold 0.2000",
		"**Recommended threshold: 0.85**",
		"max recall under the FPR cap",
		"| source | n | positives | AP | Brier | recall@0.1% FPR | FPR @ threshold |",
		"Email-level (max URL score per message): 12 messages from 20 URL samples",
		"FPR per email 0.2000",
		"Fitted Platt calibration: A=1.2000 B=-0.3000",
		"### PR curve",
		"(identity)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteMarkdown_NoRecommendation(t *testing.T) {
	rep := report{
		SamplesFile: "samples.csv",
		Samples:     1,
		FPRCap:      0.01,
		Sweep:       sweepRange{Min: 0.05, Max: 0.95, Step: 0.05},
		Models: []modelReport{{
			Model:   string(scanners.EvalKindDomain),
			Scored:  1,
			Skipped: 2,
			Rows:    []scanners.ThresholdMetrics{{Threshold: 0.5, FP: 1, TN: 0, FPR: 1}},
		}},
	}
	var buf bytes.Buffer
	if err := writeMarkdown(&buf, rep); err != nil {
		t.Fatalf("writeMarkdown: %v", err)
	}
	if !strings.Contains(buf.String(), "**No threshold satisfies FPR <= 0.01.**") {
		t.Errorf("missing no-recommendation message:\n%s", buf.String())
	}
}

func TestBuildModelReport(t *testing.T) {
	samples := []scanners.ScoredSample{
		{Score: 0.9, Label: true, MessageID: "m1", Source: "feed-a"},
		{Score: 0.8, Label: false, MessageID: "m1", Source: "feed-a"},
		{Score: 0.7, Label: true, MessageID: "m2", Source: "feed-b"},
		{Score: 0.6, Label: true, MessageID: "m2", Source: "feed-b"},
		{Score: 0.5, Label: false, Source: "feed-a"},
	}
	o := options{
		min: 0.05, max: 0.95, step: 0.1, fprCap: 0.5,
		bootstrap: 10, seed: 1, baseRate: 0.01,
		perSource: true, emailLevel: true, pr: true, roc: true, ece: true,
	}
	mr := buildModelReport(scanners.EvalKindURL, samples, o)
	if mr.Scored != 5 || mr.Positives != 3 || mr.Negatives != 2 {
		t.Errorf("counts = %d/%d/%d, want 5/3/2", mr.Scored, mr.Positives, mr.Negatives)
	}
	if mr.Recommended == nil {
		t.Fatalf("no recommendation for cap 0.5: %+v", mr.Rows)
	}
	if mr.Summary == nil || mr.Summary.AP <= 0 || mr.Summary.ROCAUC <= 0 {
		t.Errorf("summary = %+v", mr.Summary)
	}
	if mr.Bootstrap == nil || mr.Bootstrap.N != 10 || mr.Bootstrap.Seed != 1 {
		t.Errorf("bootstrap = %+v", mr.Bootstrap)
	}
	if mr.BaseRate == nil || mr.BaseRate.Prevalence != 0.01 || mr.BaseRate.AP <= 0 {
		t.Errorf("base rate = %+v", mr.BaseRate)
	}
	if len(mr.PerSource) != 2 || mr.PerSource[0].Source != "feed-a" || mr.PerSource[0].Scored != 3 {
		t.Errorf("per source = %+v", mr.PerSource)
	}
	if mr.EmailLevel == nil || mr.EmailLevel.Messages != 3 || mr.EmailLevel.URLSamples != 5 {
		t.Errorf("email level = %+v", mr.EmailLevel)
	}
	if mr.EmailLevel != nil && mr.EmailLevel.AtThreshold == nil {
		t.Errorf("email level has no threshold metrics")
	}
	if len(mr.PRCurve) != 6 || len(mr.ROCCurve) != 6 { // trivial point + 5 distinct scores
		t.Errorf("curve points = %d/%d, want 6/6", len(mr.PRCurve), len(mr.ROCCurve))
	}
	if len(mr.Reliability) != 5 {
		t.Errorf("reliability bins = %d, want 5", len(mr.Reliability))
	}
	if len(mr.Samples) != len(samples) {
		t.Errorf("kept samples = %d, want %d", len(mr.Samples), len(samples))
	}

	// Optional sections stay off when the flags are off.
	plain := buildModelReport(scanners.EvalKindDomain, samples, options{min: 0, max: 1, step: 0.1})
	if plain.Bootstrap != nil || plain.BaseRate != nil || plain.PerSource != nil || plain.EmailLevel != nil ||
		plain.PRCurve != nil || plain.ROCCurve != nil || plain.Reliability != nil {
		t.Errorf("optional sections computed without flags: %+v", plain)
	}
}

func TestCompareReports(t *testing.T) {
	oldRep := report{Models: []modelReport{{
		Model:       "url",
		Recommended: &scanners.ThresholdMetrics{Threshold: 0.5},
		Summary:     &scanners.SummaryMetrics{AP: 0.5},
		Samples:     []scanners.ScoredSample{{Score: 0.9, Label: true}, {Score: 0.1, Label: true}},
	}}}
	newRep := report{Models: []modelReport{{
		Model:       "url",
		Recommended: &scanners.ThresholdMetrics{Threshold: 0.6},
		Summary:     &scanners.SummaryMetrics{AP: 0.7},
		Samples:     []scanners.ScoredSample{{Score: 0.9, Label: true}, {Score: 0.9, Label: true}},
	}}}
	cmp := compareReports("old.json", oldRep, "new.json", newRep)
	if len(cmp.Models) != 1 {
		t.Fatalf("models = %d, want 1", len(cmp.Models))
	}
	m := cmp.Models[0]
	if m.Threshold != 0.6 || m.Paired != 2 || m.McNemar == nil {
		t.Fatalf("comparison = %+v", m)
	}
	if m.McNemar.AOnly != 0 || m.McNemar.BOnly != 1 {
		t.Errorf("discordant = %d/%d, want 0/1", m.McNemar.AOnly, m.McNemar.BOnly)
	}
	if m.OldSummary == nil || m.NewSummary == nil {
		t.Errorf("summaries not carried over: %+v", m)
	}

	// Unpaired sample counts compare the shared prefix.
	newRep.Models[0].Samples = newRep.Models[0].Samples[:1]
	if m := compareReports("old", oldRep, "new", newRep).Models[0]; m.Paired != 1 {
		t.Errorf("paired = %d, want 1", m.Paired)
	}

	// No per-sample scores: the comparison is reported without McNemar.
	oldRep.Models[0].Samples = nil
	if m := compareReports("old", oldRep, "new", newRep).Models[0]; m.McNemar != nil {
		t.Errorf("McNemar should be absent without samples: %+v", m.McNemar)
	}
}

func TestWriteComparisonMarkdown(t *testing.T) {
	cmp := comparisonReport{
		Old: "old.json",
		New: "new.json",
		Models: []modelComparison{{
			Model:      "url",
			Threshold:  0.5,
			Paired:     20,
			McNemar:    &scanners.McNemarResult{AOnly: 3, BOnly: 6, PValue: 0.31, Exact: true},
			OldSummary: &scanners.SummaryMetrics{AP: 0.5, ROCAUC: 0.6},
			NewSummary: &scanners.SummaryMetrics{AP: 0.7, ROCAUC: 0.8},
		}, {
			Model: "domain",
		}},
	}
	var buf bytes.Buffer
	if err := writeComparisonMarkdown(&buf, cmp); err != nil {
		t.Fatalf("writeComparisonMarkdown: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"# Model comparison",
		"- Old: `old.json`",
		"## URL classifier (DistilBERT phishing)",
		"McNemar at threshold 0.50 on 20 paired samples: old-only-correct 3, new-only-correct 6, p=0.3100 (exact binomial)",
		"| AP | 0.5000 | 0.7000 |",
		"## DGA classifier (CNN)",
		"No paired per-sample scores",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestRun_CompareSavedReports(t *testing.T) {
	oldRep := report{Models: []modelReport{{
		Model:       "url",
		Recommended: &scanners.ThresholdMetrics{Threshold: 0.5},
		Samples:     []scanners.ScoredSample{{Score: 0.9, Label: true}, {Score: 0.1, Label: true}},
	}}}
	newRep := report{Models: []modelReport{{
		Model:       "url",
		Recommended: &scanners.ThresholdMetrics{Threshold: 0.5},
		Samples:     []scanners.ScoredSample{{Score: 0.9, Label: true}, {Score: 0.9, Label: true}},
	}}}
	oldPath := writeTempReport(t, "old.json", oldRep)
	newPath := writeTempReport(t, "new.json", newRep)

	var stdout, stderr bytes.Buffer
	if err := run(options{model: "auto", step: 0.05, compare: oldPath, compareNew: newPath}, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v", err)
	}
	out := stdout.String()
	if !strings.Contains(out, "Model comparison") || !strings.Contains(out, "new-only-correct 1") {
		t.Errorf("comparison output:\n%s", out)
	}
}

func writeTempReport(t *testing.T, name string, rep report) string {
	t.Helper()
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write report: %v", err)
	}
	return path
}

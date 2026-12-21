package pipeline

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/learning"
	"github.com/izm1chael/mailhook/policy"
)

// learningTestModel builds a valid artifact with the given token weights.
func learningTestModel(t *testing.T, weights map[string]float64, bias float64) *learning.Model {
	t.Helper()
	model := &learning.Model{
		Schema: learning.ModelSchema, Kind: learning.ModelKind, Version: learning.ModelVersion,
		CreatedAt: time.Unix(0, 0).UTC(), Dim: 1024, Bias: bias, Threshold: 0.5, MaxAdjust: 10, L2: 1e-3,
		Weights: weights, Features: map[string]int{},
	}
	for token := range weights {
		model.Features[token] = learning.Bucket(token, model.Dim)
	}
	sum, err := model.ComputeChecksum()
	if err != nil {
		t.Fatalf("checksum: %v", err)
	}
	model.Checksum = sum
	if err := model.Validate(); err != nil {
		t.Fatalf("test model invalid: %v", err)
	}
	return model
}

// learningSignals decodes the scan's stored detection signals.
func learningSignals(t *testing.T, scan *db.Scan) []policy.DetectionSignal {
	t.Helper()
	if len(scan.DetectionSignals) == 0 {
		return nil
	}
	var signals []policy.DetectionSignal
	if err := json.Unmarshal(scan.DetectionSignals, &signals); err != nil {
		t.Fatalf("decode signals: %v", err)
	}
	return signals
}

func TestApplyLearningNeverOverrides(t *testing.T) {
	model := learningTestModel(t, map[string]float64{"verdict:clean": 10}, 0)
	policyMatches, _ := json.Marshal([]policy.PolicyMatch{{RuleID: "malicious-engine", Action: "delete"}})
	cases := []struct {
		name string
		vd   VerdictDecision
		scan db.Scan
	}{
		{
			name: "malware verdict",
			vd:   VerdictDecision{Decision: "flag", Verdict: db.VerdictMalware},
			scan: db.Scan{Verdict: db.VerdictClean},
		},
		{
			name: "delete decision",
			vd:   VerdictDecision{Decision: "delete", Verdict: db.VerdictSuspicious},
			scan: db.Scan{Verdict: db.VerdictClean},
		},
		{
			name: "phish quarantine",
			vd:   VerdictDecision{Decision: "quarantine", Verdict: db.VerdictPhish},
			scan: db.Scan{Verdict: db.VerdictClean},
		},
		{
			name: "whitelist release",
			vd:   VerdictDecision{Decision: "pass", Verdict: db.VerdictClean, Reason: "whitelisted (scan-and-release): @example.com"},
			scan: db.Scan{Verdict: db.VerdictClean},
		},
		{
			name: "critical scanner error",
			vd: VerdictDecision{Decision: "pass", Verdict: db.VerdictClean, Results: []ScanResult{
				{Scanner: "clamav", Verdict: "error"},
			}},
			scan: db.Scan{Verdict: db.VerdictClean},
		},
		{
			name: "enforce policy match",
			vd:   VerdictDecision{Decision: "pass", Verdict: db.VerdictClean},
			scan: db.Scan{Verdict: db.VerdictClean, PolicyMode: db.PolicyModeEnforce, PolicyMatches: policyMatches},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.vd
			if applyLearning(&tc.vd, &tc.scan, &learning.Runtime{Model: model, Mode: learning.ModeEnforce, MaxAdjust: 10, MinProb: 0.5}) {
				t.Fatalf("learning applied despite the guard: %+v -> %+v", before, tc.vd)
			}
			if tc.vd.Decision != before.Decision || tc.vd.Verdict != before.Verdict {
				t.Fatalf("decision changed: %+v -> %+v", before, tc.vd)
			}
			if len(learningSignals(t, &tc.scan)) != 0 {
				t.Fatal("a blocked decision still recorded a learning signal")
			}
		})
	}
}

func TestApplyLearningOneRankRule(t *testing.T) {
	up := learningTestModel(t, map[string]float64{"verdict:clean": 10}, 0)
	down := learningTestModel(t, map[string]float64{"verdict:spam": -10}, 0)
	enforce := &learning.Runtime{Model: up, Mode: learning.ModeEnforce, MaxAdjust: 10, MinProb: 0.5}

	t.Run("pass escalates to flag", func(t *testing.T) {
		vd := VerdictDecision{Decision: "pass", Verdict: db.VerdictClean}
		scan := db.Scan{Verdict: db.VerdictClean}
		if !applyLearning(&vd, &scan, enforce) {
			t.Fatal("no adjustment applied")
		}
		if vd.Decision != "flag" || vd.Verdict != db.VerdictSuspicious {
			t.Fatalf("vd = %+v, want flag/SUSPICIOUS", vd)
		}
		if vd.Verdict == db.VerdictPhish || vd.Verdict == db.VerdictMalware {
			t.Fatalf("learning emitted a forbidden verdict %s", vd.Verdict)
		}
	})
	t.Run("flag escalates to quarantine", func(t *testing.T) {
		vd := VerdictDecision{Decision: "flag", Verdict: db.VerdictSuspicious}
		scan := db.Scan{Verdict: db.VerdictClean}
		if !applyLearning(&vd, &scan, enforce) {
			t.Fatal("no adjustment applied")
		}
		if vd.Decision != "quarantine" {
			t.Fatalf("decision = %s, want quarantine", vd.Decision)
		}
		if scan.Status != db.StatusQuarantined {
			t.Fatalf("scan status = %q, want QUARANTINED", scan.Status)
		}
	})
	t.Run("quarantine is the ceiling", func(t *testing.T) {
		vd := VerdictDecision{Decision: "quarantine", Verdict: db.VerdictSpam}
		if applyLearning(&vd, &db.Scan{Verdict: db.VerdictClean}, enforce) {
			t.Fatal("escalated beyond quarantine")
		}
		if vd.Decision != "quarantine" {
			t.Fatalf("decision = %s, want quarantine", vd.Decision)
		}
	})
	t.Run("spam quarantine demotes one rank", func(t *testing.T) {
		vd := VerdictDecision{Decision: "quarantine", Verdict: db.VerdictSpam}
		rt := &learning.Runtime{Model: down, Mode: learning.ModeEnforce, MaxAdjust: 10, MinProb: 0.5}
		if !applyLearning(&vd, &db.Scan{Verdict: db.VerdictSpam}, rt) {
			t.Fatal("no demotion applied")
		}
		if vd.Decision != "flag" || vd.Verdict != db.VerdictSpam {
			t.Fatalf("vd = %+v, want flag/SPAM", vd)
		}
	})
	t.Run("suspicious flag demotes to pass", func(t *testing.T) {
		vd := VerdictDecision{Decision: "flag", Verdict: db.VerdictSuspicious}
		rt := &learning.Runtime{Model: learningTestModel(t, map[string]float64{"verdict:suspicious": -10}, 0), Mode: learning.ModeEnforce, MaxAdjust: 10, MinProb: 0.5}
		if !applyLearning(&vd, &db.Scan{Verdict: db.VerdictSuspicious}, rt) {
			t.Fatal("no demotion applied")
		}
		if vd.Decision != "pass" {
			t.Fatalf("decision = %s, want pass", vd.Decision)
		}
	})
	t.Run("phish flag never demotes", func(t *testing.T) {
		vd := VerdictDecision{Decision: "flag", Verdict: db.VerdictPhish}
		rt := &learning.Runtime{Model: down, Mode: learning.ModeEnforce, MaxAdjust: 10, MinProb: 0.5}
		if applyLearning(&vd, &db.Scan{Verdict: db.VerdictSpam}, rt) {
			t.Fatal("PHISH was demoted")
		}
	})
	t.Run("delete is never produced", func(t *testing.T) {
		vd := VerdictDecision{Decision: "quarantine", Verdict: db.VerdictSuspicious}
		_ = applyLearning(&vd, &db.Scan{Verdict: db.VerdictClean}, enforce)
		if vd.Decision == "delete" {
			t.Fatal("learning produced a delete")
		}
	})
}

func TestApplyLearningShadowMode(t *testing.T) {
	model := learningTestModel(t, map[string]float64{"verdict:clean": 10}, 0)
	vd := VerdictDecision{Decision: "pass", Verdict: db.VerdictClean}
	scan := db.Scan{Verdict: db.VerdictClean}
	if applyLearning(&vd, &scan, &learning.Runtime{Model: model, Mode: learning.ModeShadow, MaxAdjust: 10, MinProb: 0.5}) {
		t.Fatal("shadow mode changed the decision")
	}
	if vd.Decision != "pass" || vd.Verdict != db.VerdictClean {
		t.Fatalf("shadow mode mutated vd: %+v", vd)
	}
	signals := learningSignals(t, &scan)
	if len(signals) != 1 || signals[0].Type != LearningSignalShadow {
		t.Fatalf("signals = %+v, want one %s", signals, LearningSignalShadow)
	}
	if signals[0].Score != 0 {
		t.Fatalf("shadow signal score = %v, want 0", signals[0].Score)
	}
}

func TestApplyLearningRecordsZeroScoreSignal(t *testing.T) {
	model := learningTestModel(t, map[string]float64{"verdict:clean": 10}, 0)
	vd := VerdictDecision{Decision: "pass", Verdict: db.VerdictClean}
	scan := db.Scan{Verdict: db.VerdictClean, RiskScore: 0}
	if !applyLearning(&vd, &scan, &learning.Runtime{Model: model, Mode: learning.ModeEnforce, MaxAdjust: 10, MinProb: 0.5}) {
		t.Fatal("no adjustment applied")
	}
	signals := learningSignals(t, &scan)
	if len(signals) != 1 || signals[0].Type != LearningSignalAdjustment {
		t.Fatalf("signals = %+v, want one %s", signals, LearningSignalAdjustment)
	}
	if signals[0].Score != 0 {
		t.Fatalf("adjustment signal score = %v, want 0 (no double counting)", signals[0].Score)
	}
	if scan.Verdict != vd.Verdict || scan.PolicyDecision != vd.Decision {
		t.Fatalf("scan not synchronised with vd: scan %+v vd %+v", scan, vd)
	}
}

func TestApplyLearningMinProbAndMaxAdjust(t *testing.T) {
	model := learningTestModel(t, map[string]float64{"verdict:clean": 5}, 0) // p ~ 0.993
	vd := VerdictDecision{Decision: "pass", Verdict: db.VerdictClean}
	scan := db.Scan{Verdict: db.VerdictClean}
	// A probability below the deployment minimum changes nothing.
	if applyLearning(&vd, &scan, &learning.Runtime{Model: model, Mode: learning.ModeEnforce, MaxAdjust: 10, MinProb: 0.9999}) {
		t.Fatal("applied below MinProb")
	}
	// The deployment cap overrides the artifact cap.
	vd = VerdictDecision{Decision: "pass", Verdict: db.VerdictClean}
	rt := &learning.Runtime{Model: model, Mode: learning.ModeEnforce, MaxAdjust: 2, MinProb: 0.5}
	adjustment := rt.Adjust(learning.Tokens(&scan))
	if adjustment.Delta > 2 {
		t.Fatalf("runtime delta = %v, want <= 2", adjustment.Delta)
	}
}

func TestApplyLearningDisabledAndNilSafe(t *testing.T) {
	vd := VerdictDecision{Decision: "pass", Verdict: db.VerdictClean}
	scan := db.Scan{Verdict: db.VerdictClean}
	if ApplyLearning(nil, &scan, learningTestModel(t, map[string]float64{"x": 1}, 0), learning.ModeEnforce) {
		t.Fatal("nil vd applied")
	}
	if ApplyLearning(&vd, nil, learningTestModel(t, map[string]float64{"x": 1}, 0), learning.ModeEnforce) {
		t.Fatal("nil scan applied")
	}
	if ApplyLearning(&vd, &scan, nil, learning.ModeEnforce) {
		t.Fatal("nil model applied")
	}
	if ApplyLearning(&vd, &scan, learningTestModel(t, map[string]float64{"verdict:clean": 10}, 0), learning.ModeOff) {
		t.Fatal("off mode applied")
	}
	if ApplyConfiguredLearning(&vd, &scan) {
		t.Fatal("unconfigured runtime applied")
	}
}

func TestApplyConfiguredLearning(t *testing.T) {
	model := learningTestModel(t, map[string]float64{"verdict:clean": 10}, 0)
	ConfigureLearning(&learning.Runtime{Model: model, Mode: learning.ModeEnforce, MaxAdjust: 10, MinProb: 0.5})
	defer ConfigureLearning(nil)

	vd := VerdictDecision{Decision: "pass", Verdict: db.VerdictClean}
	scan := db.Scan{Verdict: db.VerdictClean}
	if !ApplyConfiguredLearning(&vd, &scan) {
		t.Fatal("configured learning did not apply")
	}
	if vd.Decision != "flag" {
		t.Fatalf("decision = %s, want flag", vd.Decision)
	}
}

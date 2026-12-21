package learning

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestModelMarshalParseRoundTrip(t *testing.T) {
	model := minimalModel(t)
	raw, err := model.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := ParseModel(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Checksum != model.Checksum || parsed.Dim != model.Dim {
		t.Fatalf("round-trip = %+v, want %+v", parsed, model)
	}
	again, err := parsed.Marshal()
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	if string(again) != string(raw) {
		t.Fatal("artifact serialization is not byte-identical")
	}
}

func TestModelLoadRejects(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(*Model)
		recompute bool
	}{
		{name: "checksum", mutate: func(m *Model) { m.Checksum = strings.Repeat("0", 64) }},
		{name: "weight too large", mutate: func(m *Model) { m.Weights["verdict:clean"] = MaxWeightAbs + 1 }, recompute: true},
		{name: "nan weight", mutate: func(m *Model) { m.Weights["verdict:clean"] = math.NaN() }, recompute: true},
		{name: "infinite bias", mutate: func(m *Model) { m.Bias = math.Inf(1) }, recompute: true},
		{name: "max adjust", mutate: func(m *Model) { m.MaxAdjust = 21 }, recompute: true},
		{name: "threshold", mutate: func(m *Model) { m.Threshold = 1.5 }, recompute: true},
		{name: "dim not power of two", mutate: func(m *Model) { m.Dim = 300; m.Features["verdict:clean"] = 10 }, recompute: true},
		{name: "bucket out of range", mutate: func(m *Model) { m.Features["verdict:clean"] = m.Dim }, recompute: true},
		{name: "weight without feature", mutate: func(m *Model) { m.Weights["orphan"] = 1 }, recompute: true},
		{name: "empty weights", mutate: func(m *Model) { m.Weights = map[string]float64{}; m.Features = map[string]int{} }, recompute: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			model := minimalModel(t)
			tc.mutate(model)
			// For structural rules, recompute the checksum so the targeted rule
			// (not the checksum) is what rejects the artifact.
			if tc.recompute {
				if sum, err := model.ComputeChecksum(); err == nil {
					model.Checksum = sum
				}
			}
			if err := model.Validate(); err == nil {
				t.Fatalf("model with %s passed validation", tc.name)
			}
		})
	}
}

func TestModelLoadRejectsUnknownFieldAndOversize(t *testing.T) {
	model := minimalModel(t)
	raw, err := model.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	withUnknown := strings.Replace(string(raw), `"schema":`, `"bogus": 1, "schema":`, 1)
	if _, err := ParseModel([]byte(withUnknown)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := ParseModel(raw[:len(raw)/2]); err == nil {
		t.Fatal("truncated artifact accepted")
	}

	dir := t.TempDir()
	oversize := filepath.Join(dir, "big.json")
	if err := os.WriteFile(oversize, []byte(strings.Repeat("x", MaxArtifactBytes+1)), 0o600); err != nil {
		t.Fatalf("write oversize: %v", err)
	}
	if _, err := Load(oversize); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversize artifact error = %v, want size limit", err)
	}

	valid := filepath.Join(dir, "model.json")
	if err := os.WriteFile(valid, raw, 0o600); err != nil {
		t.Fatalf("write model: %v", err)
	}
	if _, err := Load(valid); err != nil {
		t.Fatalf("load valid: %v", err)
	}
}

func TestModelAdjustBoundsAndContributions(t *testing.T) {
	model := minimalModel(t)
	model.Weights = map[string]float64{}
	model.Features = map[string]int{}
	for i, token := range []string{"a", "b", "c", "d", "e", "f"} {
		model.Weights[token] = float64(i + 1)
		model.Features[token] = i
	}
	model.Bias = 50
	sum, err := model.ComputeChecksum()
	if err != nil {
		t.Fatalf("checksum: %v", err)
	}
	model.Checksum = sum

	adjustment := model.Adjust([]string{"a", "b", "c", "d", "e", "f"})
	if adjustment.Probability <= 0.99 {
		t.Fatalf("probability = %v, want ~1", adjustment.Probability)
	}
	if adjustment.Delta > model.MaxAdjust || adjustment.Delta < -model.MaxAdjust {
		t.Fatalf("delta = %v outside ±%v", adjustment.Delta, model.MaxAdjust)
	}
	if len(adjustment.Contributions) != 5 {
		t.Fatalf("contributions = %d, want top 5", len(adjustment.Contributions))
	}
	for i := 1; i < len(adjustment.Contributions); i++ {
		if math.Abs(adjustment.Contributions[i].Weight) > math.Abs(adjustment.Contributions[i-1].Weight) {
			t.Fatalf("contributions are not ordered: %+v", adjustment.Contributions)
		}
	}

	// Extreme bias is still clamped.
	model.Bias = -1e9
	if got := model.Adjust([]string{"a"}); got.Delta < -model.MaxAdjust {
		t.Fatalf("negative delta = %v, want >= -%v", got.Delta, model.MaxAdjust)
	}
}

func TestModelAdjustDeduplicatesHashCollisions(t *testing.T) {
	model := minimalModel(t)
	model.Dim = 256
	model.Weights = map[string]float64{"a": 5, "b": 5}
	model.Features = map[string]int{"a": 7, "b": 7} // same bucket
	model.Bias = 0
	sum, err := model.ComputeChecksum()
	if err != nil {
		t.Fatalf("checksum: %v", err)
	}
	model.Checksum = sum
	adjustment := model.Adjust([]string{"a", "b"})
	if want := sigmoid(5); math.Abs(adjustment.Probability-want) > 1e-12 {
		t.Fatalf("probability = %v, want %v (one bucket contribution)", adjustment.Probability, want)
	}
}

func TestModelAdjustEmpty(t *testing.T) {
	model := minimalModel(t)
	model.Bias = 0
	if got := model.Adjust(nil); got.Probability != 0.5 || got.Delta != 0 {
		t.Fatalf("empty adjustment = %+v, want 0.5/0", got)
	}
	var nilModel *Model
	if got := nilModel.Adjust([]string{"a"}); got.Probability != 0 {
		t.Fatalf("nil model adjustment = %+v", got)
	}
}

func TestModelDeltaAtThreshold(t *testing.T) {
	model := minimalModel(t)
	model.Threshold = 0.7
	model.MaxAdjust = 10
	if got := model.delta(0.7); got != 0 {
		t.Fatalf("delta at threshold = %v, want 0", got)
	}
	if got := model.delta(1); math.Abs(got-10) > 1e-9 {
		t.Fatalf("delta at 1 = %v, want 10", got)
	}
	if got := model.delta(0); math.Abs(got+10) > 1e-9 {
		t.Fatalf("delta at 0 = %v, want -10", got)
	}
}

func TestBucketDeterministic(t *testing.T) {
	for _, token := range []string{"a", "verdict:phish", "yara:rule"} {
		first := Bucket(token, 1<<14)
		for i := 0; i < 5; i++ {
			if got := Bucket(token, 1<<14); got != first {
				t.Fatalf("bucket(%q) changed: %d vs %d", token, got, first)
			}
		}
		if first < 0 || first >= 1<<14 {
			t.Fatalf("bucket(%q) = %d outside range", token, first)
		}
	}
}

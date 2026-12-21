package learning

import (
	"bytes"
	"math"
	"testing"
	"time"
)

func TestTrainSeparableDataset(t *testing.T) {
	examples := syntheticExamples(200)
	model, err := Train(examples, TrainOptions{Dim: 1024, Epochs: 300, Now: testNow})
	if err != nil {
		t.Fatalf("train: %v", err)
	}
	if model.Metrics.AP < 0.95 {
		t.Errorf("AP = %v, want ~1 on separable data", model.Metrics.AP)
	}
	if model.Metrics.ROCAUC < 0.95 {
		t.Errorf("ROC-AUC = %v, want ~1 on separable data", model.Metrics.ROCAUC)
	}
	if model.Train.Validation == 0 || model.Train.Test == 0 {
		t.Errorf("split = %+v, want non-empty validation and test", model.Train)
	}
	if model.Train.Samples != len(examples) || model.Train.Positives+model.Train.Negatives != len(examples) {
		t.Errorf("train info = %+v, want %d samples", model.Train, len(examples))
	}
	if model.Threshold < 0 || model.Threshold > 1 {
		t.Errorf("threshold = %v outside [0,1]", model.Threshold)
	}
	if err := model.Validate(); err != nil {
		t.Errorf("trained model invalid: %v", err)
	}
}

func TestTrainDeterministicByteIdentical(t *testing.T) {
	examples := syntheticExamples(120)
	first, err := Train(examples, TrainOptions{Dim: 512, Epochs: 150, Now: testNow})
	if err != nil {
		t.Fatalf("train: %v", err)
	}
	firstRaw, err := first.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Shuffle the input order: training sorts by time and key internally, so
	// the artifact must not change.
	shuffled := append([]Example(nil), examples...)
	for i := 0; i < len(shuffled)/2; i++ {
		j := len(shuffled) - 1 - i
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	}
	second, err := Train(shuffled, TrainOptions{Dim: 512, Epochs: 150, Now: testNow})
	if err != nil {
		t.Fatalf("train shuffled: %v", err)
	}
	secondRaw, err := second.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !bytes.Equal(firstRaw, secondRaw) {
		t.Fatal("training is not deterministic: artifacts differ")
	}
}

func TestTrainClassImbalance(t *testing.T) {
	var examples []Example
	for i := 0; i < 100; i++ {
		label := 0
		tokens := []string{"common", "good"}
		if i%10 == 0 { // 10 positives out of 100
			label = 1
			tokens = []string{"common", "bad"}
		}
		examples = append(examples, Example{
			MessageKey:  "msg:" + itoaHex(i),
			ScanID:      uint(i + 1),
			CreatedAt:   testNow.Add(-time.Duration(100-i) * time.Hour),
			Label:       label,
			LabelSource: LabelSourceAnalyst,
			Weight:      1,
			Tokens:      tokens,
		})
	}
	model, err := Train(examples, TrainOptions{Dim: 512, Epochs: 300, Now: testNow})
	if err != nil {
		t.Fatalf("train: %v", err)
	}
	for token, weight := range model.Weights {
		if math.IsNaN(weight) || math.IsInf(weight, 0) {
			t.Fatalf("weight %q is not finite: %v", token, weight)
		}
		if math.Abs(weight) > MaxWeightAbs {
			t.Fatalf("weight %q = %v exceeds %d", token, weight, MaxWeightAbs)
		}
	}
	if model.Metrics.AP <= 0.5 {
		t.Errorf("AP = %v, want better than chance on an imbalanced separable set", model.Metrics.AP)
	}
	if model.Train.PosWeight > MaxClassWeight || model.Train.NegWeight > MaxClassWeight {
		t.Errorf("class weights = %v/%v, want each <= %v", model.Train.PosWeight, model.Train.NegWeight, MaxClassWeight)
	}
	if model.Train.BiasCorrection == 0 {
		t.Error("no post-training bias correction recorded")
	}
	if model.Metrics.Brier < 0 || model.Metrics.Brier > 1 {
		t.Errorf("brier = %v outside [0,1]", model.Metrics.Brier)
	}
}

func TestSplitExamplesTimeOrder(t *testing.T) {
	examples := []Example{
		{MessageKey: "msg:c", CreatedAt: testNow.Add(-1 * time.Hour)},
		{MessageKey: "msg:a", CreatedAt: testNow.Add(-5 * time.Hour)},
		{MessageKey: "msg:b", CreatedAt: testNow.Add(-3 * time.Hour)},
		{MessageKey: "msg:d", CreatedAt: testNow.Add(-30 * time.Minute)},
		{MessageKey: "msg:e", CreatedAt: testNow.Add(-10 * time.Minute)},
	}
	train, test, err := SplitExamples(examples, 0.6)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if len(train) != 3 || len(test) != 2 {
		t.Fatalf("split = %d/%d, want 3/2", len(train), len(test))
	}
	for _, tr := range train {
		for _, te := range test {
			if tr.CreatedAt.After(te.CreatedAt) {
				t.Fatalf("training example %s is newer than test example %s", tr.MessageKey, te.MessageKey)
			}
		}
	}
	if train[0].MessageKey != "msg:a" || test[1].MessageKey != "msg:e" {
		t.Fatalf("time ordering not preserved: train %v test %v", train, test)
	}
	if _, _, err := SplitExamples(examples[:1], 0.7); err == nil {
		t.Fatal("single-example split accepted")
	}
	if _, _, err := SplitExamples(examples, 0); err == nil {
		t.Fatal("invalid fraction accepted")
	}
}

func TestTrainTooFewExamples(t *testing.T) {
	if _, err := Train(syntheticExamples(MinTrainExamples-1), TrainOptions{Now: testNow}); err == nil {
		t.Fatal("training accepted too few examples")
	}
}

func TestEvaluateMatchesTrainingMetrics(t *testing.T) {
	examples := syntheticExamples(80)
	model, err := Train(examples, TrainOptions{Dim: 512, Epochs: 100, Now: testNow})
	if err != nil {
		t.Fatalf("train: %v", err)
	}
	got := Evaluate(model, examples)
	if got.AP != AveragePrecision(samplesFor(model, examples)) {
		t.Fatalf("Evaluate AP = %v, want the direct helper value", got.AP)
	}
}

// samplesFor is the reference conversion used by the Evaluate assertion.
func samplesFor(model *Model, examples []Example) []ScoredSample {
	out := make([]ScoredSample, len(examples))
	for i, example := range examples {
		adjustment := model.Adjust(example.Tokens)
		out[i] = ScoredSample{Score: adjustment.Probability, Label: example.Label == 1}
	}
	return out
}

// itoaHex formats i as a stable hex suffix.
func itoaHex(i int) string {
	const digits = "0123456789abcdef"
	if i == 0 {
		return "0"
	}
	var out []byte
	for i > 0 {
		out = append([]byte{digits[i%16]}, out...)
		i /= 16
	}
	return string(out)
}

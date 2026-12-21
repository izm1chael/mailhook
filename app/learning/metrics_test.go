package learning

import (
	"math"
	"testing"
)

// TestMetricsHandComputed pins the metric helpers to values computed by hand
// for scores [0.9 pos, 0.8 neg, 0.7 pos, 0.2 neg].
func TestMetricsHandComputed(t *testing.T) {
	samples := []ScoredSample{
		{Score: 0.9, Label: true},
		{Score: 0.8, Label: false},
		{Score: 0.7, Label: true},
		{Score: 0.2, Label: false},
	}
	approx := func(name string, got, want float64) {
		t.Helper()
		if math.Abs(got-want) > 1e-9 {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	// AP: recall 0.5 at precision 1, then 1.0 at precision 2/3.
	approx("AP", AveragePrecision(samples), 0.5+0.5*(2.0/3.0))
	// ROC-AUC: positive ranks 2 and 4 -> (6-3)/4.
	approx("ROC-AUC", ROCAUC(samples), 0.75)
	// Brier: mean of 0.1^2, 0.8^2, 0.3^2, 0.2^2.
	approx("Brier", BrierScore(samples), 0.195)
	// ECE with two bins: bin 0 (0.2, acc 0), bin 1 (mean 0.8, acc 2/3).
	approx("ECE", ECE(samples, 2), 0.25*0.2+0.75*(0.8-2.0/3.0))
	// Recall at 0.1% FPR: only the fp=0 operating point qualifies.
	recall, threshold, ok := RecallAtFPR(samples, 0.001)
	if !ok || recall != 0.5 || threshold != 0.8 {
		t.Errorf("RecallAtFPR = %v at %v (ok %t), want 0.5 at 0.8", recall, threshold, ok)
	}
	// Precision at full recall.
	if precision, ok := PrecisionAtRecall(samples, 1.0); !ok || math.Abs(precision-2.0/3.0) > 1e-9 {
		t.Errorf("PrecisionAtRecall = %v (ok %t), want 2/3", precision, ok)
	}
	// Confusion matrix at 0.5: 0.9/0.8/0.7 are predicted positive, 0.2 is not.
	confusion := ComputeMetrics(samples, 0.5)
	if confusion.TP != 2 || confusion.FP != 1 || confusion.TN != 1 || confusion.FN != 0 {
		t.Errorf("confusion = %+v, want 2/1/1/0", confusion)
	}
	if confusion.Recall != 1 || math.Abs(confusion.Precision-2.0/3.0) > 1e-9 || confusion.FPR != 0.5 {
		t.Errorf("precision/recall/fpr = %v/%v/%v, want 2/3, 1, 0.5", confusion.Precision, confusion.Recall, confusion.FPR)
	}
}

func TestMetricsDegenerate(t *testing.T) {
	if got := AveragePrecision(nil); got != 0 {
		t.Errorf("AP(nil) = %v", got)
	}
	if got := ROCAUC([]ScoredSample{{Score: 0.1, Label: true}}); got != 0 {
		t.Errorf("ROC-AUC without negatives = %v", got)
	}
	if _, _, ok := RecallAtFPR(nil, 0.001); ok {
		t.Error("RecallAtFPR reported ok on empty input")
	}
	if _, _, ok := RecallAtFPR([]ScoredSample{{Score: 0.5, Label: true}}, -1); ok {
		t.Error("RecallAtFPR accepted a negative target")
	}
	if got := ECE(nil, 10); got != 0 {
		t.Errorf("ECE(nil) = %v", got)
	}
	if got := BrierScore(nil); got != 0 {
		t.Errorf("Brier(nil) = %v", got)
	}
}

func TestMetricsPerfectSeparation(t *testing.T) {
	samples := []ScoredSample{
		{Score: 0.99, Label: true}, {Score: 0.8, Label: true},
		{Score: 0.2, Label: false}, {Score: 0.01, Label: false},
	}
	if ap := AveragePrecision(samples); math.Abs(ap-1) > 1e-9 {
		t.Errorf("AP = %v, want 1", ap)
	}
	if auc := ROCAUC(samples); math.Abs(auc-1) > 1e-9 {
		t.Errorf("ROC-AUC = %v, want 1", auc)
	}
}

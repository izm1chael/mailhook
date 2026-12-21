package scanners

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseEvalCSV(t *testing.T) {
	in := `# samples for the URL model
value,label,kind
"https://example.com/a,b?x=1",1,url

evil.example,malicious,domain
plain.example.org,0
`
	got, err := ParseEvalCSV(strings.NewReader(in))
	if err != nil {
		t.Fatalf("ParseEvalCSV: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d samples, want 3: %+v", len(got), got)
	}
	if got[0].Value != "https://example.com/a,b?x=1" || !got[0].Label || got[0].Kind != EvalKindURL {
		t.Errorf("quoted row = %+v", got[0])
	}
	if got[1].Value != "evil.example" || !got[1].Label || got[1].Kind != EvalKindDomain {
		t.Errorf("domain row = %+v", got[1])
	}
	if got[2].Value != "plain.example.org" || got[2].Label || got[2].Kind != EvalKindURL {
		t.Errorf("default-kind row = %+v", got[2])
	}
}

func TestParseEvalCSV_BadRows(t *testing.T) {
	cases := []struct{ name, in, wantErr string }{
		{"missing label", "https://example.com\n", "expected value,label"},
		{"empty label", "https://example.com,\n", "invalid label"},
		{"unknown label", "https://example.com,maybe\n", "invalid label"},
		{"unknown kind", "https://example.com,1,email\n", "invalid kind"},
		{"too many fields", "https://example.com,1,url,2026-01-01,src,camp,sender,m1,extra\n", "expected value,label"},
		{"bad timestamp", "https://example.com,1,url,not-a-time\n", "invalid timestamp"},
		{"empty value", ",1,url\n", "empty value"},
		{"header only", "value,label,kind\n", "no samples found"},
		{"unterminated quote", `"https://example.com,1,url` + "\n", "csv"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseEvalCSV(strings.NewReader(tc.in))
			if err == nil {
				t.Fatalf("expected error for %q", tc.in)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseEvalCSV_LineNumber(t *testing.T) {
	_, err := ParseEvalCSV(strings.NewReader("good.example,1,domain\nbad,label\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("error = %v, want a line 2 error", err)
	}
}

func TestParseEvalJSONL(t *testing.T) {
	in := `# comment
{"value":"https://example.com/login","label":true}
{"value":"dga.example","label":false,"kind":"domain"}
`
	got, err := ParseEvalJSONL(strings.NewReader(in))
	if err != nil {
		t.Fatalf("ParseEvalJSONL: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d samples, want 2", len(got))
	}
	if !got[0].Label || got[0].Kind != EvalKindURL {
		t.Errorf("row 0 = %+v", got[0])
	}
	if got[1].Label || got[1].Kind != EvalKindDomain {
		t.Errorf("row 1 = %+v", got[1])
	}
}

func TestParseEvalJSONL_BadRows(t *testing.T) {
	cases := []struct{ name, in, wantErr string }{
		{"bad json", "{not json}\n", "jsonl line 1"},
		{"missing label", `{"value":"example.com"}` + "\n", "missing label"},
		{"empty value", `{"value":"","label":true}` + "\n", "empty value"},
		{"bad kind", `{"value":"example.com","label":true,"kind":"email"}` + "\n", "invalid kind"},
		{"no rows", "\n# only comments\n", "no samples found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseEvalJSONL(strings.NewReader(tc.in))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestReadEvalSamples_UnsupportedExtension(t *testing.T) {
	if _, err := ReadEvalSamples(filepath.Join("testdata", "ai_eval_samples.txt")); err == nil ||
		!strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("error = %v, want unsupported extension", err)
	}
}

// TestEvalFixture checks the committed fixture is well formed and that the
// benign domain samples really come from the Tranco top-10k greylist.
func TestEvalFixture(t *testing.T) {
	samples, err := ReadEvalSamples(filepath.Join("testdata", "ai_eval_samples.csv"))
	if err != nil {
		t.Fatalf("ReadEvalSamples: %v", err)
	}
	if len(samples) != 100 {
		t.Errorf("fixture has %d samples, want 100", len(samples))
	}

	var urls, domains, malicious, benign int
	seen := make(map[string]struct{}, len(samples))
	for _, s := range samples {
		if _, dup := seen[s.Value]; dup {
			t.Errorf("duplicate fixture value %q", s.Value)
		}
		seen[s.Value] = struct{}{}
		switch s.Kind {
		case EvalKindURL:
			urls++
		case EvalKindDomain:
			domains++
		default:
			t.Errorf("bad kind %q for %q", s.Kind, s.Value)
		}
		if s.Label {
			malicious++
		} else {
			benign++
		}
	}
	if urls == 0 || domains == 0 || malicious == 0 || benign == 0 {
		t.Errorf("fixture must cover both kinds and labels: urls=%d domains=%d malicious=%d benign=%d",
			urls, domains, malicious, benign)
	}

	tranco, err := readTrancoForTest(t)
	if err != nil {
		t.Fatalf("read tranco list: %v", err)
	}
	for _, s := range samples {
		if s.Kind == EvalKindDomain && !s.Label {
			if _, ok := tranco[s.Value]; !ok {
				t.Errorf("benign domain %q is not in the Tranco top-10k list", s.Value)
			}
		}
	}
}

func readTrancoForTest(t *testing.T) (map[string]struct{}, error) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("models", "tranco-top10k.txt"))
	if err != nil {
		return nil, err
	}
	m := make(map[string]struct{})
	for _, line := range strings.Split(string(data), "\n") {
		d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(line, "\r")))
		if d != "" {
			m[d] = struct{}{}
		}
	}
	return m, nil
}

func TestComputeMetrics(t *testing.T) {
	samples := []ScoredSample{
		{Score: 0.9, Label: true},  // TP
		{Score: 0.6, Label: true},  // TP
		{Score: 0.4, Label: true},  // FN
		{Score: 0.8, Label: false}, // FP
		{Score: 0.2, Label: false}, // TN
		{Score: 0.5, Label: false}, // score == threshold is not positive → TN
	}
	m := ComputeMetrics(samples, 0.5)
	if m.TP != 2 || m.FP != 1 || m.TN != 2 || m.FN != 1 {
		t.Fatalf("confusion matrix = %+v, want TP=2 FP=1 TN=2 FN=1", m)
	}
	assertClose(t, "precision", m.Precision, 2.0/3)
	assertClose(t, "recall", m.Recall, 2.0/3)
	assertClose(t, "f1", m.F1, 2.0/3)
	assertClose(t, "fpr", m.FPR, 1.0/3)
}

func TestComputeMetrics_UndefinedRatios(t *testing.T) {
	if m := ComputeMetrics(nil, 0.5); m.Precision != 0 || m.Recall != 0 || m.F1 != 0 || m.FPR != 0 {
		t.Errorf("empty metrics = %+v, want zeroes", m)
	}
	// Only positives: there are no negatives, so FPR is defined as 0.
	m := ComputeMetrics([]ScoredSample{{Score: 0.9, Label: true}}, 0.5)
	if m.TP != 1 || m.FPR != 0 {
		t.Errorf("all-positive metrics = %+v", m)
	}
	// Only negatives: precision and recall are undefined, reported as 0.
	m = ComputeMetrics([]ScoredSample{{Score: 0.1, Label: false}}, 0.5)
	if m.TN != 1 || m.Precision != 0 || m.Recall != 0 {
		t.Errorf("all-negative metrics = %+v", m)
	}
}

func TestSweepThresholds(t *testing.T) {
	samples := []ScoredSample{
		{Score: 0.1, Label: true},
		{Score: 0.55, Label: true},
		{Score: 0.55, Label: false},
		{Score: 0.9, Label: false},
	}
	rows := SweepThresholds(samples, 0.05, 0.95, 0.1)
	if len(rows) != 10 {
		t.Fatalf("got %d rows, want 10", len(rows))
	}
	if rows[0].Threshold != 0.05 || rows[9].Threshold != 0.95 {
		t.Errorf("threshold range = %v..%v, want 0.05..0.95", rows[0].Threshold, rows[9].Threshold)
	}
	for i := 1; i < len(rows); i++ {
		if rows[i].Recall > rows[i-1].Recall {
			t.Errorf("recall increased at threshold %.2f: %v > %v",
				rows[i].Threshold, rows[i].Recall, rows[i-1].Recall)
		}
		if rows[i].FPR > rows[i-1].FPR {
			t.Errorf("FPR increased at threshold %.2f: %v > %v",
				rows[i].Threshold, rows[i].FPR, rows[i-1].FPR)
		}
	}
	if rows[0].TP != 2 || rows[0].FP != 2 {
		t.Errorf("lowest threshold row = %+v, want TP=2 FP=2", rows[0])
	}
	if got := SweepThresholds(samples, 0.05, 0.95, 0); got != nil {
		t.Errorf("step 0 = %v, want nil", got)
	}
	// min > max is normalised.
	rows = SweepThresholds(samples, 0.95, 0.05, 0.1)
	if rows[0].Threshold != 0.05 || rows[len(rows)-1].Threshold != 0.95 {
		t.Errorf("swapped range = %v..%v", rows[0].Threshold, rows[len(rows)-1].Threshold)
	}
}

func TestRecommendThreshold(t *testing.T) {
	rows := []ThresholdMetrics{
		{Threshold: 0.1, Recall: 0.9, FPR: 0.20},
		{Threshold: 0.2, Recall: 0.8, FPR: 0.10},
		{Threshold: 0.3, Recall: 0.8, FPR: 0.05},
		{Threshold: 0.4, Recall: 0.6, FPR: 0.30},
	}
	got, ok := RecommendThreshold(rows, 0.10)
	if !ok || got.Threshold != 0.3 {
		t.Errorf("RecommendThreshold(cap 0.10) = %+v, %v; want threshold 0.3 (max recall, FPR tie-break)", got, ok)
	}
	got, ok = RecommendThreshold(rows, 1)
	if !ok || got.Threshold != 0.1 {
		t.Errorf("RecommendThreshold(cap 1) = %+v, %v; want threshold 0.1 (highest recall)", got, ok)
	}
	if _, ok := RecommendThreshold(rows, 0.01); ok {
		t.Errorf("RecommendThreshold(cap 0.01) should find nothing")
	}
	if _, ok := RecommendThreshold(nil, 1); ok {
		t.Errorf("RecommendThreshold(nil) should find nothing")
	}
	// Equal recall and FPR: prefer the higher threshold.
	tied := []ThresholdMetrics{
		{Threshold: 0.2, Recall: 0.5, FPR: 0.1},
		{Threshold: 0.4, Recall: 0.5, FPR: 0.1},
	}
	if got, _ := RecommendThreshold(tied, 1); got.Threshold != 0.4 {
		t.Errorf("tie-break threshold = %v, want 0.4", got.Threshold)
	}
}

func TestWriteMarkdownTable(t *testing.T) {
	rows := []ThresholdMetrics{{
		Threshold: 0.5, TP: 2, FP: 1, TN: 2, FN: 1,
		Precision: 2.0 / 3, Recall: 2.0 / 3, F1: 2.0 / 3, FPR: 1.0 / 3, MCC: 1.0 / 3,
	}}
	var buf bytes.Buffer
	if err := WriteMarkdownTable(&buf, rows); err != nil {
		t.Fatalf("WriteMarkdownTable: %v", err)
	}
	out := buf.String()
	wantHeader := "| threshold | TP | FP | TN | FN | precision | recall | F1 | FPR | MCC |"
	if !strings.Contains(out, wantHeader) {
		t.Errorf("output missing header:\n%s", out)
	}
	wantRow := "| 0.50 | 2 | 1 | 2 | 1 | 0.6667 | 0.6667 | 0.6667 | 0.3333 | 0.3333 |"
	if !strings.Contains(out, wantRow) {
		t.Errorf("output missing row %q:\n%s", wantRow, out)
	}
}

func assertClose(t *testing.T, name string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 1e-9 {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func assertNear(t *testing.T, name string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s = %v, want %v ± %v", name, got, want, tol)
	}
}

// ── Ranking metrics ─────────────────────────────────────────────────────────

// apFixture has 3 positives and 2 negatives.
func apFixture() []ScoredSample {
	return []ScoredSample{
		{Score: 0.9, Label: true},
		{Score: 0.8, Label: false},
		{Score: 0.7, Label: true},
		{Score: 0.6, Label: true},
		{Score: 0.5, Label: false},
	}
}

func TestAveragePrecision(t *testing.T) {
	// Points: (1/3,1), (1/3,1/2), (2/3,2/3), (1,3/4), (1,3/5)
	// AP = 1/3*1 + 1/3*2/3 + 1/3*3/4 = 29/36.
	assertClose(t, "AP", AveragePrecision(apFixture()), 29.0/36)
	// Equal scores form a single operating point.
	tied := []ScoredSample{{Score: 0.5, Label: true}, {Score: 0.5, Label: false}}
	assertClose(t, "AP tie", AveragePrecision(tied), 0.5)
	if got := AveragePrecision([]ScoredSample{{Score: 0.9, Label: false}}); got != 0 {
		t.Errorf("AP without positives = %v, want 0", got)
	}
	if got := AveragePrecision(nil); got != 0 {
		t.Errorf("AP(nil) = %v, want 0", got)
	}
}

func TestROCAUC(t *testing.T) {
	// 4 of 6 positive/negative pairs are correctly ordered.
	assertClose(t, "ROC-AUC", ROCAUC(apFixture()), 2.0/3)
	assertClose(t, "perfect", ROCAUC([]ScoredSample{{Score: 0.9, Label: true}, {Score: 0.1, Label: false}}), 1)
	assertClose(t, "inverted", ROCAUC([]ScoredSample{{Score: 0.1, Label: true}, {Score: 0.9, Label: false}}), 0)
	assertClose(t, "tie", ROCAUC([]ScoredSample{{Score: 0.5, Label: true}, {Score: 0.5, Label: false}}), 0.5)
	if got := ROCAUC([]ScoredSample{{Score: 0.9, Label: true}}); got != 0 {
		t.Errorf("ROC-AUC with one class = %v, want 0", got)
	}
}

// fprFixture has 3 positives and 4 negatives.
func fprFixture() []ScoredSample {
	return []ScoredSample{
		{Score: 0.99, Label: true},
		{Score: 0.95, Label: false},
		{Score: 0.90, Label: true},
		{Score: 0.80, Label: false},
		{Score: 0.70, Label: true},
		{Score: 0.60, Label: false},
		{Score: 0.50, Label: false},
	}
}

func TestRecallAtFPR(t *testing.T) {
	recall, threshold, ok := RecallAtFPR(fprFixture(), 0.001)
	if !ok || recall != 1.0/3 || threshold != 0.95 {
		t.Errorf("RecallAtFPR(0.1%%) = %v @ %v, %v; want 1/3 @ 0.95", recall, threshold, ok)
	}
	recall, threshold, ok = RecallAtFPR(fprFixture(), 0.25)
	if !ok || recall != 2.0/3 || threshold != 0.80 {
		t.Errorf("RecallAtFPR(25%%) = %v @ %v, %v; want 2/3 @ 0.80", recall, threshold, ok)
	}
	if recall, _, ok := RecallAtFPR(fprFixture(), 0.5); !ok || recall != 1 {
		t.Errorf("RecallAtFPR(50%%) = %v, %v; want 1", recall, ok)
	}
	if _, _, ok := RecallAtFPR([]ScoredSample{{Score: 0.5, Label: true}}, 0.1); ok {
		t.Errorf("RecallAtFPR without negatives should not be measurable")
	}
	if _, _, ok := RecallAtFPR(fprFixture(), -1); ok {
		t.Errorf("RecallAtFPR with a negative target should not be measurable")
	}
}

func TestPrecisionAtRecall(t *testing.T) {
	p, ok := PrecisionAtRecall(fprFixture(), 0.9)
	if !ok {
		t.Fatal("PrecisionAtRecall(0.9) not ok")
	}
	assertClose(t, "precision@recall 0.9", p, 0.6)
	p, ok = PrecisionAtRecall(fprFixture(), 2.0/3)
	if !ok {
		t.Fatal("PrecisionAtRecall(2/3) not ok")
	}
	assertClose(t, "precision@recall 2/3", p, 2.0/3)
	if _, ok := PrecisionAtRecall(fprFixture(), 1.1); ok {
		t.Errorf("PrecisionAtRecall(1.1) should not be reachable")
	}
	if _, ok := PrecisionAtRecall(nil, 0.5); ok {
		t.Errorf("PrecisionAtRecall without positives should not be ok")
	}
}

func TestCurvePoints(t *testing.T) {
	pts := ROCPoints(apFixture()) // trivial point + 5 distinct scores
	if len(pts) != 6 {
		t.Fatalf("ROCPoints = %d points, want 6", len(pts))
	}
	if pts[0].TPR != 0 || pts[0].FPR != 0 {
		t.Errorf("first ROC point = %+v, want (0,0)", pts[0])
	}
	last := pts[len(pts)-1]
	assertClose(t, "final TPR", last.TPR, 1)
	assertClose(t, "final FPR", last.FPR, 1)

	pr := PRPoints(apFixture())
	if len(pr) != 6 {
		t.Fatalf("PRPoints = %d points, want 6", len(pr))
	}
	assertClose(t, "final precision", pr[len(pr)-1].Precision, 0.6)
	if len(ROCPoints(nil)) != 0 {
		t.Errorf("ROCPoints(nil) should be empty")
	}
}

func TestMatthewsCorrelation(t *testing.T) {
	assertClose(t, "mcc", MatthewsCorrelation(2, 1, 2, 1), 1.0/3)
	assertClose(t, "perfect", MatthewsCorrelation(5, 0, 5, 0), 1)
	assertClose(t, "inverted", MatthewsCorrelation(0, 5, 0, 5), -1)
	if got := MatthewsCorrelation(1, 0, 0, 0); got != 0 {
		t.Errorf("degenerate MCC = %v, want 0", got)
	}
}

// ── Calibration metrics ────────────────────────────────────────────────────

func TestBrierScore(t *testing.T) {
	samples := []ScoredSample{
		{Score: 0.9, Label: true},  // 0.01
		{Score: 0.8, Label: false}, // 0.64
		{Score: 0.2, Label: false}, // 0.04
		{Score: 0.6, Label: true},  // 0.16
	}
	assertClose(t, "brier", BrierScore(samples), 0.2125)
	if got := BrierScore(nil); got != 0 {
		t.Errorf("BrierScore(nil) = %v, want 0", got)
	}
}

func TestECEAndReliabilityBins(t *testing.T) {
	samples := []ScoredSample{
		{Score: 0.1, Label: false},
		{Score: 0.2, Label: false},
		{Score: 0.8, Label: true},
		{Score: 0.9, Label: true},
	}
	// Two bins: |0.15-0| * 0.5 + |0.85-1| * 0.5 = 0.15.
	assertClose(t, "ece 2 bins", ECE(samples, 2), 0.15)
	assertClose(t, "ece 10 bins", ECE(samples, 10), 0.15)

	bins := ReliabilityBins(samples, 2)
	if len(bins) != 2 {
		t.Fatalf("ReliabilityBins = %d bins, want 2", len(bins))
	}
	if bins[0].Count != 2 || bins[1].Count != 2 {
		t.Errorf("bin counts = %d, %d; want 2, 2", bins[0].Count, bins[1].Count)
	}
	assertClose(t, "bin0 confidence", bins[0].Confidence, 0.15)
	assertClose(t, "bin0 accuracy", bins[0].Accuracy, 0)
	assertClose(t, "bin1 accuracy", bins[1].Accuracy, 1)
	if got := len(ReliabilityBins(samples, 0)); got != 4 {
		t.Errorf("default bins: %d non-empty, want 4", got)
	}
	if got := ECE(nil, 10); got != 0 {
		t.Errorf("ECE(nil) = %v, want 0", got)
	}
}

func TestComputeSummary(t *testing.T) {
	s := ComputeSummary(apFixture())
	assertClose(t, "AP", s.AP, 29.0/36)
	assertClose(t, "ROC-AUC", s.ROCAUC, 2.0/3)
	assertClose(t, "Brier", s.Brier, 0.23)
	assertClose(t, "ECE", s.ECE, 0.42)
	assertClose(t, "adaptive ECE", s.AdaptiveECE, 0.42)
	assertClose(t, "calibration-in-the-large", s.CalibrationInTheLarge, 0.1)
	// Two negatives: a 0.1%/1% FPR budget allows no false positive at all.
	assertClose(t, "recall@0.1%", s.RecallAtFPR0001, 1.0/3)
	assertClose(t, "recall@1%", s.RecallAtFPR001, 1.0/3)
	assertClose(t, "precision@recall 0.9", s.PrecisionAtRecall09, 0.75)

	empty := ComputeSummary(nil)
	if empty != (SummaryMetrics{}) {
		t.Errorf("ComputeSummary(nil) = %+v, want zero value", empty)
	}
}

// ── Adaptive calibration metrics ──────────────────────────────────────────

func TestAdaptiveECEAndReliabilityBins(t *testing.T) {
	samples := []ScoredSample{
		{Score: 0.1, Label: false},
		{Score: 0.2, Label: false},
		{Score: 0.25, Label: true},
		{Score: 0.9, Label: true},
	}
	// Equal-mass: [0.1 0.2] → gap 0.15; [0.25 0.9] → gap 0.425.
	assertClose(t, "adaptive ece", AdaptiveECE(samples, 2), 0.2875)
	// Equal-width: [0.1 0.2 0.25] → gap 0.15; [0.9] → gap 0.1.
	assertClose(t, "equal-width ece", ECE(samples, 2), 0.1375)

	bins := AdaptiveReliabilityBins(samples, 2)
	if len(bins) != 2 {
		t.Fatalf("adaptive bins = %d, want 2", len(bins))
	}
	if bins[0].Count != 2 || bins[1].Count != 2 {
		t.Errorf("adaptive bin counts = %d/%d, want 2/2", bins[0].Count, bins[1].Count)
	}
	assertClose(t, "bin0 confidence", bins[0].Confidence, 0.15)
	assertClose(t, "bin0 accuracy", bins[0].Accuracy, 0)
	assertClose(t, "bin1 confidence", bins[1].Confidence, 0.575)
	assertClose(t, "bin1 accuracy", bins[1].Accuracy, 1)
	if bins[0].Low != 0.1 || bins[1].High != 0.9 {
		t.Errorf("adaptive bin edges = %v-%v, want 0.1-0.9", bins[0].Low, bins[1].High)
	}
	if got := AdaptiveECE(nil, 10); got != 0 {
		t.Errorf("AdaptiveECE(nil) = %v, want 0", got)
	}
}

func TestCalibrationInTheLarge(t *testing.T) {
	assertClose(t, "over-confident", CalibrationInTheLarge([]ScoredSample{
		{Score: 0.9, Label: true}, {Score: 0.8, Label: true},
		{Score: 0.2, Label: false}, {Score: 0.1, Label: false},
	}), 0)
	assertClose(t, "negative", CalibrationInTheLarge([]ScoredSample{
		{Score: 0.1, Label: false}, {Score: 0.2, Label: false},
		{Score: 0.25, Label: true}, {Score: 0.9, Label: true},
	}), -0.1375)
	if got := CalibrationInTheLarge(nil); got != 0 {
		t.Errorf("CalibrationInTheLarge(nil) = %v, want 0", got)
	}
}

// ── Conformal threshold ───────────────────────────────────────────────────

func conformalFixture() []ScoredSample {
	out := []ScoredSample{
		{Score: 0.95, Label: true},
		{Score: 0.55, Label: true},
	}
	for i := 1; i <= 9; i++ {
		out = append(out, ScoredSample{Score: float64(i) / 10, Label: false})
	}
	return out
}

func TestConformalThreshold(t *testing.T) {
	// 9 benign scores: alpha 0.1 → rank ceil(10*0.9) = 9 → 9th smallest = 0.9.
	res, err := ConformalThreshold(conformalFixture(), 0.1)
	if err != nil {
		t.Fatalf("ConformalThreshold: %v", err)
	}
	if res.N != 9 || res.Rank != 9 || res.Threshold != 0.9 {
		t.Errorf("conformal = %+v, want n=9 rank=9 threshold=0.9", res)
	}
	assertClose(t, "recall", res.Recall, 0.5)
	assertClose(t, "fpr", res.FPR, 0)
	if res.FPRWilson.Low != 0 || res.FPRClopperPearson.Low != 0 {
		t.Errorf("zero-FPR lower bounds = %+v / %+v, want 0", res.FPRWilson, res.FPRClopperPearson)
	}

	// alpha 0.5 → rank 5 → threshold 0.5; 4 of 9 benign exceed it.
	res, err = ConformalThreshold(conformalFixture(), 0.5)
	if err != nil {
		t.Fatalf("ConformalThreshold: %v", err)
	}
	if res.Rank != 5 || res.Threshold != 0.5 {
		t.Errorf("conformal = %+v, want rank=5 threshold=0.5", res)
	}
	assertClose(t, "recall", res.Recall, 1)
	assertClose(t, "fpr", res.FPR, 4.0/9)
	if !(res.FPRClopperPearson.Low <= res.FPR && res.FPR <= res.FPRClopperPearson.High) {
		t.Errorf("FPR %v outside its exact interval %+v", res.FPR, res.FPRClopperPearson)
	}

	// Too few benign samples to certify alpha: rank > n, nothing is flagged.
	tiny := []ScoredSample{
		{Score: 0.3, Label: false}, {Score: 0.2, Label: false}, {Score: 0.1, Label: false},
		{Score: 0.9, Label: true},
	}
	res, err = ConformalThreshold(tiny, 0.1)
	if err != nil {
		t.Fatalf("ConformalThreshold: %v", err)
	}
	if res.Rank != 4 || res.Threshold <= 0.9 {
		t.Errorf("conformal = %+v, want rank 4 and a threshold above every score", res)
	}
	if res.Recall != 0 || res.FPR != 0 {
		t.Errorf("recall/fpr = %v/%v, want 0/0", res.Recall, res.FPR)
	}

	for _, alpha := range []float64{0, 1, -0.1, 1.5, math.NaN()} {
		if _, err := ConformalThreshold(conformalFixture(), alpha); err == nil {
			t.Errorf("alpha %v should be rejected", alpha)
		}
	}
	if _, err := ConformalThreshold([]ScoredSample{{Score: 0.9, Label: true}}, 0.1); err == nil {
		t.Errorf("conformal without benign samples should fail")
	}
}

func TestBinomialIntervals(t *testing.T) {
	// Known 95% intervals for 5/100 (checked to 3 decimal places).
	w := WilsonInterval(5, 100, 0.95)
	assertNear(t, "wilson low", w.Low, 0.0215, 1e-3)
	assertNear(t, "wilson high", w.High, 0.1118, 1e-3)
	cp := ClopperPearsonInterval(5, 100, 0.95)
	assertNear(t, "cp low", cp.Low, 0.0164, 1e-3)
	assertNear(t, "cp high", cp.High, 0.1128, 1e-3)

	// Edge cases: k=0 and k=n stay in [0,1] and contain the estimate.
	for _, k := range []int{0, 1, 99, 100} {
		for _, ci := range []ConfidenceInterval{
			WilsonInterval(k, 100, 0.95),
			ClopperPearsonInterval(k, 100, 0.95),
		} {
			if ci.Low < 0 || ci.High > 1 || ci.Low > ci.High {
				t.Errorf("k=%d interval out of range: %+v", k, ci)
			}
			p := float64(k) / 100
			if p < ci.Low || p > ci.High {
				t.Errorf("k=%d estimate %v outside %+v", k, p, ci)
			}
		}
	}
	// k=0 exact upper bound is 1-(alpha/2)^(1/n).
	assertClose(t, "cp k=0 high", ClopperPearsonInterval(0, 10, 0.95).High, 1-math.Pow(0.025, 0.1))
	if got := WilsonInterval(0, 0, 0.95); got != (ConfidenceInterval{}) {
		t.Errorf("WilsonInterval(0,0) = %+v, want zero", got)
	}

	// The exact interval is wider than the Wilson interval.
	w = WilsonInterval(20, 200, 0.95)
	cp = ClopperPearsonInterval(20, 200, 0.95)
	if !(cp.Low <= w.Low && cp.High >= w.High) {
		t.Errorf("clopper-pearson %+v should contain wilson %+v", cp, w)
	}
}

// ── Bootstrap ──────────────────────────────────────────────────────────────

func TestBootstrapSummaryMetrics_Deterministic(t *testing.T) {
	samples := apFixture()
	a := BootstrapSummaryMetrics(samples, 50, 7)
	b := BootstrapSummaryMetrics(samples, 50, 7)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("same seed produced different intervals:\n%+v\n%+v", a, b)
	}
	if a.N != 50 || a.Seed != 7 {
		t.Errorf("N/Seed = %d/%d, want 50/7", a.N, a.Seed)
	}
	for name, ci := range map[string]ConfidenceInterval{
		"ap": a.AP, "roc_auc": a.ROCAUC, "brier": a.Brier, "ece": a.ECE,
		"recall@0.1%": a.RecallAtFPR0001, "recall@1%": a.RecallAtFPR001, "precision@recall 0.9": a.PrecisionAtRecall09,
	} {
		if ci.Low > ci.High {
			t.Errorf("%s CI inverted: %+v", name, ci)
		}
		if ci.Low < 0 || ci.High > 1 {
			t.Errorf("%s CI outside [0,1]: %+v", name, ci)
		}
	}
	if got := BootstrapSummaryMetrics(samples, 0, 1); got.N != DefaultBootstrapN {
		t.Errorf("N for n<=0 = %d, want %d", got.N, DefaultBootstrapN)
	}
}

// ── McNemar ────────────────────────────────────────────────────────────────

func TestMcNemar(t *testing.T) {
	// One discordant pair in each direction.
	a := []ScoredSample{
		{Score: 0.9, Label: true},
		{Score: 0.1, Label: false},
		{Score: 0.1, Label: true},
		{Score: 0.1, Label: false},
	}
	b := []ScoredSample{
		{Score: 0.9, Label: true},
		{Score: 0.9, Label: false},
		{Score: 0.9, Label: true},
		{Score: 0.1, Label: false},
	}
	got, err := McNemar(a, b, 0.5)
	if err != nil {
		t.Fatalf("McNemar: %v", err)
	}
	if got.AOnly != 1 || got.BOnly != 1 || !got.Exact {
		t.Errorf("McNemar = %+v, want a_only=1 b_only=1 exact", got)
	}
	assertClose(t, "p", got.PValue, 1)

	// Five discordant pairs, all in favour of A: exact two-sided p = 2/32.
	a, b = nil, nil
	for i := 0; i < 5; i++ {
		a = append(a, ScoredSample{Score: 0.9, Label: true})
		b = append(b, ScoredSample{Score: 0.1, Label: true})
	}
	got, _ = McNemar(a, b, 0.5)
	if got.AOnly != 5 || got.BOnly != 0 {
		t.Errorf("counts = %d/%d, want 5/0", got.AOnly, got.BOnly)
	}
	assertClose(t, "exact p", got.PValue, 0.0625)

	// 30 discordant pairs use the chi-square approximation.
	a, b = nil, nil
	for i := 0; i < 30; i++ {
		a = append(a, ScoredSample{Score: 0.9, Label: true})
		b = append(b, ScoredSample{Score: 0.1, Label: true})
	}
	got, _ = McNemar(a, b, 0.5)
	if got.Exact {
		t.Errorf("30 discordant pairs should use the chi-square approximation")
	}
	assertClose(t, "chi2", got.Statistic, 841.0/30)
	if got.PValue > 0.001 {
		t.Errorf("p = %v, want < 0.001", got.PValue)
	}

	if _, err := McNemar(a, b[:3], 0.5); err == nil {
		t.Errorf("McNemar with unpaired lengths should fail")
	}
}

// ── Base-rate reweighting ─────────────────────────────────────────────────

func TestReweightPrecision(t *testing.T) {
	// Balanced sample: precision 0.5 at recall 1 implies FPR 1.
	assertClose(t, "50% to 1%", ReweightPrecision(0.5, 1, 0.5, 0.01), 0.01)
	// 10% prevalence, precision 0.9 at recall 0.8 → FPR 4/405 → 0.45 at 1%.
	assertClose(t, "10% to 1%", ReweightPrecision(0.9, 0.8, 0.1, 0.01), 0.45)

	for _, tc := range []struct{ p, r, src, dst float64 }{
		{0, 1, 0.5, 0.01},
		{0.5, 0, 0.5, 0.01},
		{0.5, 1, 0, 0.01},
		{0.5, 1, 1, 0.01},
		{0.5, 1, 0.5, 0},
		{0.5, 1, 0.5, 1},
	} {
		if got := ReweightPrecision(tc.p, tc.r, tc.src, tc.dst); got != 0 {
			t.Errorf("ReweightPrecision(%v) = %v, want 0", tc, got)
		}
	}
}

func TestAveragePrecisionAtPrevalence(t *testing.T) {
	// Reweighted AP at 50% prevalence for apFixture (sample prevalence 60%):
	// 1/3 + 4/21 + 2/9 = 47/63.
	assertClose(t, "AP at 50%", AveragePrecisionAtPrevalence(apFixture(), 0.5), 47.0/63)
	// At the sample prevalence reweighting is the identity.
	assertClose(t, "AP at sample prevalence", AveragePrecisionAtPrevalence(apFixture(), 0.6), AveragePrecision(apFixture()))
}

// ── Email-level aggregation ───────────────────────────────────────────────

func TestAggregateByEmail(t *testing.T) {
	samples := []ScoredSample{
		{Score: 0.2, Label: false, MessageID: "m1"},
		{Score: 0.9, Label: true, MessageID: "m1"},
		{Score: 0.4, Label: false, MessageID: "m2"},
		{Score: 0.7, Label: false},
		{Score: 0.8, Label: false, MessageID: "m2"},
	}
	got := AggregateByEmail(samples)
	if len(got) != 3 {
		t.Fatalf("AggregateByEmail = %d samples, want 3: %+v", len(got), got)
	}
	if got[0].MessageID != "m1" || got[0].Score != 0.9 || !got[0].Label {
		t.Errorf("m1 = %+v, want max score 0.9 and label true", got[0])
	}
	if got[1].MessageID != "m2" || got[1].Score != 0.8 || got[1].Label {
		t.Errorf("m2 = %+v, want max score 0.8 and label false", got[1])
	}
	if got[2].MessageID != "" || got[2].Score != 0.7 {
		t.Errorf("singleton = %+v, want unchanged sample without message id", got[2])
	}

	// FPR is per email after aggregation, per URL before it.
	email := EmailLevelMetrics(samples, 0.5)
	if email.TP != 1 || email.FP != 2 || email.TN != 0 || email.FN != 0 {
		t.Errorf("email-level matrix = %+v, want TP=1 FP=2", email)
	}
	assertClose(t, "email FPR", email.FPR, 1)
	assertClose(t, "url FPR", ComputeMetrics(samples, 0.5).FPR, 0.5)
}

// ── Splits ─────────────────────────────────────────────────────────────────

func splitFixture() []EvalSample {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return []EvalSample{
		{Value: "a", Timestamp: base, Campaign: "A"},
		{Value: "b", Timestamp: base.AddDate(0, 0, 1), Campaign: "B"},
		{Value: "c", Timestamp: base.AddDate(0, 0, 2), Campaign: "A"},
		{Value: "d", Timestamp: base.AddDate(0, 0, 3), Campaign: "C"},
		{Value: "e", Timestamp: base.AddDate(0, 0, 4), Campaign: "B"},
		{Value: "f", Timestamp: base.AddDate(0, 0, 5), Campaign: "D"},
	}
}

func values(samples []EvalSample) []string {
	out := make([]string, len(samples))
	for i, s := range samples {
		out[i] = s.Value
	}
	return out
}

func TestSplitSamples_Time(t *testing.T) {
	train, test, err := SplitSamples(splitFixture(), SplitTime, 0.5, 1)
	if err != nil {
		t.Fatalf("SplitSamples: %v", err)
	}
	if got := values(train); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("train = %v, want [a b c]", got)
	}
	if got := values(test); !reflect.DeepEqual(got, []string{"d", "e", "f"}) {
		t.Errorf("test = %v, want [d e f]", got)
	}

	// Input order does not matter: a time split always trains on the past.
	rev := append([]EvalSample(nil), splitFixture()...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	train, _, err = SplitSamples(rev, SplitTime, 0.5, 1)
	if err != nil {
		t.Fatalf("SplitSamples reversed: %v", err)
	}
	if got := values(train); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("reversed train = %v, want [a b c]", got)
	}

	bad := splitFixture()
	bad[2].Timestamp = time.Time{}
	if _, _, err := SplitSamples(bad, SplitTime, 0.5, 1); err == nil {
		t.Errorf("time split without timestamps should fail")
	}
}

func TestSplitSamples_Group(t *testing.T) {
	train, test, err := SplitSamples(splitFixture(), SplitGroup, 0.5, 42)
	if err != nil {
		t.Fatalf("SplitSamples: %v", err)
	}
	if len(train) == 0 || len(test) == 0 {
		t.Fatalf("group split must leave both sides non-empty: %d/%d", len(train), len(test))
	}
	trainGroups := make(map[string]bool)
	for _, s := range train {
		trainGroups[s.GroupKey()] = true
	}
	for _, s := range test {
		if trainGroups[s.GroupKey()] {
			t.Errorf("group %q appears in both splits", s.GroupKey())
		}
	}

	// Deterministic for a fixed seed.
	train2, test2, err := SplitSamples(splitFixture(), SplitGroup, 0.5, 42)
	if err != nil {
		t.Fatalf("SplitSamples: %v", err)
	}
	if !reflect.DeepEqual(values(train), values(train2)) || !reflect.DeepEqual(values(test), values(test2)) {
		t.Errorf("group split is not deterministic: %v/%v vs %v/%v", values(train), values(test), values(train2), values(test2))
	}

	same := []EvalSample{{Value: "x", Campaign: "A"}, {Value: "y", Campaign: "A"}}
	if _, _, err := SplitSamples(same, SplitGroup, 0.5, 1); err == nil {
		t.Errorf("group split with one group should fail")
	}
}

func TestSplitSamples_Random(t *testing.T) {
	train1, test1, err := SplitSamples(splitFixture(), SplitRandom, 0.5, 7)
	if err != nil {
		t.Fatalf("SplitSamples: %v", err)
	}
	train2, test2, err := SplitSamples(splitFixture(), SplitRandom, 0.5, 7)
	if err != nil {
		t.Fatalf("SplitSamples: %v", err)
	}
	if !reflect.DeepEqual(values(train1), values(train2)) || !reflect.DeepEqual(values(test1), values(test2)) {
		t.Errorf("random split is not deterministic: %v/%v vs %v/%v", values(train1), values(test1), values(train2), values(test2))
	}
	if len(train1) != 3 || len(test1) != 3 {
		t.Errorf("random split sizes = %d/%d, want 3/3", len(train1), len(test1))
	}
	seen := make(map[string]int)
	for _, s := range append(append([]EvalSample(nil), train1...), test1...) {
		seen[s.Value]++
	}
	for _, s := range splitFixture() {
		if seen[s.Value] != 1 {
			t.Errorf("sample %q appears %d times across the split", s.Value, seen[s.Value])
		}
	}
}

func TestSplitSamples_ErrorsAndNone(t *testing.T) {
	train, test, err := SplitSamples(splitFixture(), SplitNone, 0, 0)
	if err != nil || len(train) != 6 || test != nil {
		t.Errorf("SplitNone = %d/%d, %v; want 6/nil, nil", len(train), len(test), err)
	}
	for _, frac := range []float64{0, 1, -0.5, 1.5} {
		if _, _, err := SplitSamples(splitFixture(), SplitRandom, frac, 1); err == nil {
			t.Errorf("train fraction %v should fail", frac)
		}
	}
	if _, _, err := SplitSamples([]EvalSample{{Value: "a"}}, SplitRandom, 0.5, 1); err == nil {
		t.Errorf("splitting one sample should fail")
	}
	if _, err := ParseSplitMode("bogus"); err == nil {
		t.Errorf("ParseSplitMode(bogus) should fail")
	}
	if m, err := ParseSplitMode(""); err != nil || m != SplitNone {
		t.Errorf("ParseSplitMode(\"\") = %q, %v; want none", m, err)
	}
	if m, err := ParseSplitMode("TIME"); err != nil || m != SplitTime {
		t.Errorf("ParseSplitMode(TIME) = %q, %v; want time", m, err)
	}
}

func TestEvalSampleGroupKey(t *testing.T) {
	cases := []struct {
		s    EvalSample
		want string
	}{
		{EvalSample{Value: "v", Campaign: "c", Sender: "s", Source: "src"}, "campaign:c"},
		{EvalSample{Value: "v", Sender: "s", Source: "src"}, "sender:s"},
		{EvalSample{Value: "v", Source: "src"}, "source:src"},
		{EvalSample{Value: "v"}, "value:v"},
	}
	for _, tc := range cases {
		if got := tc.s.GroupKey(); got != tc.want {
			t.Errorf("GroupKey(%+v) = %q, want %q", tc.s, got, tc.want)
		}
	}
}

// ── Sample metadata parsing ───────────────────────────────────────────────

func TestParseEvalMetadata(t *testing.T) {
	csvIn := "value,label,message_id,source,timestamp,campaign,sender\n" +
		"https://a.example/x,1,m1,feed-a,2026-01-02T03:04:05Z,camp-1,a@b.c\n" +
		"b.example,0,,feed-b,2026-01-03,,x@y.z\n"
	got, err := ParseEvalCSV(strings.NewReader(csvIn))
	if err != nil {
		t.Fatalf("ParseEvalCSV: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d samples, want 2", len(got))
	}
	if got[0].MessageID != "m1" || got[0].Source != "feed-a" || got[0].Campaign != "camp-1" || got[0].Sender != "a@b.c" {
		t.Errorf("row 0 metadata = %+v", got[0])
	}
	if want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC); !got[0].Timestamp.Equal(want) {
		t.Errorf("row 0 timestamp = %v, want %v", got[0].Timestamp, want)
	}
	if got[1].Kind != EvalKindURL || got[1].MessageID != "" || got[1].Timestamp.IsZero() {
		t.Errorf("row 1 = %+v", got[1])
	}

	jsonlIn := `{"value":"a.example","label":false,"kind":"domain","timestamp":"2026-01-02","source":"feed-b","campaign":"c2","sender":"x@y.z","message_id":"m2"}` + "\n"
	got, err = ParseEvalJSONL(strings.NewReader(jsonlIn))
	if err != nil {
		t.Fatalf("ParseEvalJSONL: %v", err)
	}
	if got[0].Source != "feed-b" || got[0].Campaign != "c2" || got[0].Sender != "x@y.z" || got[0].MessageID != "m2" {
		t.Errorf("jsonl metadata = %+v", got[0])
	}
	if want := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC); !got[0].Timestamp.Equal(want) {
		t.Errorf("jsonl timestamp = %v, want %v", got[0].Timestamp, want)
	}

	if _, err := ParseEvalCSV(strings.NewReader("x.example,1,url,not-a-time\n")); err == nil || !strings.Contains(err.Error(), "invalid timestamp") {
		t.Errorf("bad CSV timestamp error = %v", err)
	}
	if _, err := ParseEvalJSONL(strings.NewReader(`{"value":"x","label":true,"timestamp":"nope"}` + "\n")); err == nil || !strings.Contains(err.Error(), "invalid timestamp") {
		t.Errorf("bad JSONL timestamp error = %v", err)
	}
}

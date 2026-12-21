package learning

import (
	"math"
	"sort"
	"time"
)

// This file mirrors the ranking and calibration metrics of the ai_eval
// harness (scanners/ai_eval.go). The scanners package cannot be imported here:
// it depends on the pipeline package, which depends on this one. The algorithms
// below are kept identical to the originals (step-interpolated average
// precision, tie-averaged ROC ranks, equal-width ECE bins) and are covered by
// tests with hand-computed expectations.

// ScoredSample pairs one model score with its ground-truth label.
type ScoredSample struct {
	Score float64 `json:"score"`
	Label bool    `json:"label"`

	Timestamp time.Time `json:"timestamp,omitzero"`
	Source    string    `json:"source,omitempty"`
	MessageID string    `json:"message_id,omitempty"`
}

// ThresholdMetrics is the confusion matrix and derived metrics at one
// decision threshold. A sample is predicted positive when Score > Threshold.
type ThresholdMetrics struct {
	Threshold float64 `json:"threshold"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	TN        int     `json:"tn"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	FPR       float64 `json:"fpr"`
}

// ComputeMetrics builds the confusion matrix at threshold and derives
// precision, recall, F1 and the false-positive rate.
func ComputeMetrics(samples []ScoredSample, threshold float64) ThresholdMetrics {
	m := ThresholdMetrics{Threshold: threshold}
	for _, s := range samples {
		positive := s.Score > threshold
		switch {
		case positive && s.Label:
			m.TP++
		case positive && !s.Label:
			m.FP++
		case !positive && s.Label:
			m.FN++
		default:
			m.TN++
		}
	}
	if m.TP+m.FP > 0 {
		m.Precision = float64(m.TP) / float64(m.TP+m.FP)
	}
	if m.TP+m.FN > 0 {
		m.Recall = float64(m.TP) / float64(m.TP+m.FN)
	}
	if m.Precision+m.Recall > 0 {
		m.F1 = 2 * m.Precision * m.Recall / (m.Precision + m.Recall)
	}
	if m.FP+m.TN > 0 {
		m.FPR = float64(m.FP) / float64(m.FP+m.TN)
	}
	return m
}

// sortedByScoreDesc returns samples ordered by descending score. Ties keep
// their input order so every metric is deterministic.
func sortedByScoreDesc(samples []ScoredSample) []ScoredSample {
	out := append([]ScoredSample(nil), samples...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

// AveragePrecision returns the area under the precision-recall curve using
// step interpolation: each operating point contributes precision * change in
// recall, and equal scores are one threshold. 0 when there are no positives.
func AveragePrecision(samples []ScoredSample) float64 {
	ordered := sortedByScoreDesc(samples)
	positives := 0
	for _, s := range ordered {
		if s.Label {
			positives++
		}
	}
	if positives == 0 {
		return 0
	}
	var ap, prevRecall float64
	var tp, fp int
	for i := 0; i < len(ordered); {
		j := i
		for j < len(ordered) && ordered[j].Score == ordered[i].Score {
			if ordered[j].Label {
				tp++
			} else {
				fp++
			}
			j++
		}
		recall := float64(tp) / float64(positives)
		precision := float64(tp) / float64(tp+fp)
		ap += (recall - prevRecall) * precision
		prevRecall = recall
		i = j
	}
	return ap
}

// ROCAUC returns the area under the ROC curve: the probability that a random
// positive scores above a random negative (ties count 1/2). 0 when either
// class is absent.
func ROCAUC(samples []ScoredSample) float64 {
	var pos, neg int
	for _, s := range samples {
		if s.Label {
			pos++
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		return 0
	}
	ordered := sortedByScoreDesc(samples)
	var rankSum float64
	for i := 0; i < len(ordered); {
		j := i
		for j < len(ordered) && ordered[j].Score == ordered[i].Score {
			j++
		}
		avgRank := float64(2*len(ordered)-i-j+1) / 2
		for k := i; k < j; k++ {
			if ordered[k].Label {
				rankSum += avgRank
			}
		}
		i = j
	}
	return (rankSum - float64(pos*(pos+1))/2) / float64(pos*neg)
}

// BrierScore is the mean squared error between score and label (0/1).
func BrierScore(samples []ScoredSample) float64 {
	if len(samples) == 0 {
		return 0
	}
	var sum float64
	for _, s := range samples {
		y := 0.0
		if s.Label {
			y = 1
		}
		d := s.Score - y
		sum += d * d
	}
	return sum / float64(len(samples))
}

// DefaultECEBins is the number of confidence bins used by ECE.
const DefaultECEBins = 10

// ECE is the expected calibration error over equal-width confidence bins: the
// count-weighted mean gap between confidence and accuracy.
func ECE(samples []ScoredSample, bins int) float64 {
	if len(samples) == 0 {
		return 0
	}
	if bins <= 0 {
		bins = DefaultECEBins
	}
	type bucket struct {
		n    int
		conf float64
		hit  float64
	}
	counts := make([]bucket, bins)
	for _, s := range samples {
		idx := int(s.Score * float64(bins))
		if idx < 0 {
			idx = 0
		}
		if idx >= bins {
			idx = bins - 1
		}
		counts[idx].n++
		counts[idx].conf += s.Score
		if s.Label {
			counts[idx].hit++
		}
	}
	var ece float64
	for _, b := range counts {
		if b.n == 0 {
			continue
		}
		conf := b.conf / float64(b.n)
		acc := b.hit / float64(b.n)
		ece += float64(b.n) / float64(len(samples)) * math.Abs(conf-acc)
	}
	return ece
}

// RecallAtFPR returns the highest recall among operating points whose false
// positive rate is at most targetFPR, plus that point's threshold. Ties go to
// the lower FPR. ok is false when the FPR is not measurable or the target is
// negative.
func RecallAtFPR(samples []ScoredSample, targetFPR float64) (recall, threshold float64, ok bool) {
	if targetFPR < 0 {
		return 0, 0, false
	}
	var pos, neg int
	for _, s := range samples {
		if s.Label {
			pos++
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 {
		return 0, 0, false
	}
	ordered := sortedByScoreDesc(samples)
	bestRecall, bestThreshold := 0.0, ordered[0].Score
	var tp, fp int
	for i := 0; i < len(ordered); {
		j := i
		for j < len(ordered) && ordered[j].Score == ordered[i].Score {
			if ordered[j].Label {
				tp++
			} else {
				fp++
			}
			j++
		}
		threshold := math.Nextafter(ordered[i].Score, math.Inf(-1))
		if j < len(ordered) {
			threshold = ordered[j].Score
		}
		fpr := float64(fp) / float64(neg)
		r := float64(tp) / float64(pos)
		if fpr <= targetFPR && r > bestRecall {
			bestRecall, bestThreshold = r, threshold
		}
		i = j
	}
	return bestRecall, bestThreshold, true
}

// PrecisionAtRecall returns the highest precision among operating points whose
// recall is at least targetRecall. ok is false when no point reaches it.
func PrecisionAtRecall(samples []ScoredSample, targetRecall float64) (precision float64, ok bool) {
	positives := 0
	for _, s := range samples {
		if s.Label {
			positives++
		}
	}
	if positives == 0 {
		return 0, false
	}
	ordered := sortedByScoreDesc(samples)
	var tp, fp int
	for i := 0; i < len(ordered); {
		j := i
		for j < len(ordered) && ordered[j].Score == ordered[i].Score {
			if ordered[j].Label {
				tp++
			} else {
				fp++
			}
			j++
		}
		if float64(tp)/float64(positives) >= targetRecall {
			p := 0.0
			if tp+fp > 0 {
				p = float64(tp) / float64(tp+fp)
			}
			if !ok || p > precision {
				precision, ok = p, true
			}
		}
		i = j
	}
	return precision, ok
}

// SummaryMetrics collects the threshold-independent metrics stored in the
// artifact. Unmeasurable ranking metrics stay 0.
type SummaryMetrics struct {
	AP                  float64 `json:"ap"`
	ROCAUC              float64 `json:"roc_auc"`
	Brier               float64 `json:"brier"`
	ECE                 float64 `json:"ece"`
	RecallAtFPR0001     float64 `json:"recall_at_fpr_0_001"`
	RecallAtFPR001      float64 `json:"recall_at_fpr_0_01"`
	PrecisionAtRecall09 float64 `json:"precision_at_recall_0_9"`
}

// ComputeSummary computes the threshold-independent metrics.
func ComputeSummary(samples []ScoredSample) SummaryMetrics {
	s := SummaryMetrics{
		AP:     AveragePrecision(samples),
		ROCAUC: ROCAUC(samples),
		Brier:  BrierScore(samples),
		ECE:    ECE(samples, DefaultECEBins),
	}
	if r, _, ok := RecallAtFPR(samples, 0.001); ok {
		s.RecallAtFPR0001 = r
	}
	if r, _, ok := RecallAtFPR(samples, 0.01); ok {
		s.RecallAtFPR001 = r
	}
	if p, ok := PrecisionAtRecall(samples, 0.9); ok {
		s.PrecisionAtRecall09 = p
	}
	return s
}

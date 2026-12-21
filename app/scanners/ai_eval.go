package scanners

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// EvalKind selects which ONNX model a labelled sample exercises.
type EvalKind string

const (
	// EvalKindURL runs the DistilBERT phishing-URL classifier.
	EvalKindURL EvalKind = "url"
	// EvalKindDomain runs the DGA CNN on a domain name.
	EvalKindDomain EvalKind = "domain"
)

// ParseEvalKind parses a sample kind. An empty string defaults to "url".
func ParseEvalKind(s string) (EvalKind, error) {
	switch k := EvalKind(strings.ToLower(strings.TrimSpace(s))); k {
	case "", EvalKindURL:
		return EvalKindURL, nil
	case EvalKindDomain:
		return EvalKindDomain, nil
	default:
		return "", fmt.Errorf("invalid kind %q (want url or domain)", s)
	}
}

// EvalSample is one labelled sample for the AI model evaluation harness.
// Only Value, Label and Kind are required; the remaining fields are optional
// metadata used for time/group splits, per-source breakdowns and email-level
// aggregation.
type EvalSample struct {
	Value string
	Label bool // true = malicious (phishing URL / DGA domain), false = benign
	Kind  EvalKind

	Timestamp time.Time // when the sample was observed (time splits)
	Source    string    // corpus or feed the sample came from
	Campaign  string    // phishing campaign / cluster identifier
	Sender    string    // sender address or domain
	MessageID string    // email the sample's URL came from (email-level metrics)
}

// ParseEvalLabel parses a label column. It accepts 1/0, true/false,
// malicious/benign and a few common synonyms, case-insensitively.
func ParseEvalLabel(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "malicious", "phishing", "dga", "bad":
		return true, nil
	case "0", "false", "no", "benign", "clean", "good":
		return false, nil
	default:
		return false, fmt.Errorf("invalid label %q (want 1/0, true/false or malicious/benign)", s)
	}
}

// evalCSVColumnNames is the canonical column order accepted by the CSV
// parser: value,label[,kind[,timestamp[,source[,campaign[,sender[,message_id]]]]]].
var evalCSVColumnNames = []string{"value", "label", "kind", "timestamp", "source", "campaign", "sender", "message_id"}

// ParseEvalCSV parses value,label[,kind[,timestamp[,source[,campaign[,sender[,message_id]]]]]]
// rows. A header row is optional; when present, columns are matched by name
// and may appear in any order. Blank lines and lines starting with '#' are
// ignored, and quoted fields are handled by encoding/csv. Errors carry the
// 1-based line number.
func ParseEvalCSV(r io.Reader) ([]EvalSample, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1 // kind and metadata are optional
	cr.TrimLeadingSpace = true

	var header map[string]int
	var out []EvalSample
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("csv: %w", err)
		}
		if len(rec) == 0 {
			continue
		}
		first := strings.TrimSpace(rec[0])
		if first == "" && len(rec) == 1 {
			continue
		}
		if strings.HasPrefix(first, "#") {
			continue
		}
		if strings.EqualFold(first, "value") && len(rec) >= 2 && strings.EqualFold(strings.TrimSpace(rec[1]), "label") {
			header = csvHeaderIndex(rec)
			continue // header
		}
		if header != nil {
			rec = alignCSVRecord(rec, header)
		}
		s, err := evalSampleFromFields(rec)
		if err != nil {
			line, _ := cr.FieldPos(0)
			return nil, fmt.Errorf("csv line %d: %w", line, err)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no samples found")
	}
	return out, nil
}

// csvHeaderIndex maps lower-cased column names to their position.
func csvHeaderIndex(rec []string) map[string]int {
	idx := make(map[string]int, len(rec))
	for i, name := range rec {
		idx[strings.ToLower(strings.TrimSpace(name))] = i
	}
	return idx
}

// alignCSVRecord reorders a record into the canonical column order, filling
// missing columns with empty strings.
func alignCSVRecord(rec []string, header map[string]int) []string {
	out := make([]string, len(evalCSVColumnNames))
	for i, name := range evalCSVColumnNames {
		if j, ok := header[name]; ok && j < len(rec) {
			out[i] = rec[j]
		}
	}
	return out
}

func evalSampleFromFields(rec []string) (EvalSample, error) {
	if len(rec) < 2 || len(rec) > len(evalCSVColumnNames) {
		return EvalSample{}, fmt.Errorf("expected value,label[,kind[,timestamp[,source[,campaign[,sender[,message_id]]]]]], got %d fields", len(rec))
	}
	value := strings.TrimSpace(rec[0])
	if value == "" {
		return EvalSample{}, fmt.Errorf("empty value")
	}
	label, err := ParseEvalLabel(rec[1])
	if err != nil {
		return EvalSample{}, err
	}
	field := func(i int) string {
		if i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	kind := EvalKindURL
	if field(2) != "" {
		if kind, err = ParseEvalKind(field(2)); err != nil {
			return EvalSample{}, err
		}
	}
	ts, err := parseEvalTimestamp(field(3))
	if err != nil {
		return EvalSample{}, err
	}
	return EvalSample{
		Value:     value,
		Label:     label,
		Kind:      kind,
		Timestamp: ts,
		Source:    field(4),
		Campaign:  field(5),
		Sender:    field(6),
		MessageID: field(7),
	}, nil
}

// parseEvalTimestamp accepts RFC3339 (with optional fractional seconds) or a
// bare YYYY-MM-DD date. Empty means "no timestamp".
func parseEvalTimestamp(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q (want RFC3339 or YYYY-MM-DD)", s)
}

// ParseEvalJSONL parses one JSON object per line:
// {"value":"...","label":true,"kind":"url"}. Optional metadata fields are
// timestamp, source, campaign, sender and message_id. Blank lines and '#'
// comments are ignored; kind defaults to url.
func ParseEvalJSONL(r io.Reader) ([]EvalSample, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	var out []EvalSample
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		var raw struct {
			Value     string `json:"value"`
			Label     *bool  `json:"label"`
			Kind      string `json:"kind"`
			Timestamp string `json:"timestamp"`
			Source    string `json:"source"`
			Campaign  string `json:"campaign"`
			Sender    string `json:"sender"`
			MessageID string `json:"message_id"`
		}
		if err := json.Unmarshal([]byte(text), &raw); err != nil {
			return nil, fmt.Errorf("jsonl line %d: %w", line, err)
		}
		value := strings.TrimSpace(raw.Value)
		if value == "" {
			return nil, fmt.Errorf("jsonl line %d: empty value", line)
		}
		if raw.Label == nil {
			return nil, fmt.Errorf("jsonl line %d: missing label", line)
		}
		kind, err := ParseEvalKind(raw.Kind)
		if err != nil {
			return nil, fmt.Errorf("jsonl line %d: %w", line, err)
		}
		ts, err := parseEvalTimestamp(raw.Timestamp)
		if err != nil {
			return nil, fmt.Errorf("jsonl line %d: %w", line, err)
		}
		out = append(out, EvalSample{
			Value:     value,
			Label:     *raw.Label,
			Kind:      kind,
			Timestamp: ts,
			Source:    strings.TrimSpace(raw.Source),
			Campaign:  strings.TrimSpace(raw.Campaign),
			Sender:    strings.TrimSpace(raw.Sender),
			MessageID: strings.TrimSpace(raw.MessageID),
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no samples found")
	}
	return out, nil
}

// ReadEvalSamples reads a .csv or .jsonl/.json sample file.
func ReadEvalSamples(path string) ([]EvalSample, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".csv" && ext != ".jsonl" && ext != ".json" {
		return nil, fmt.Errorf("unsupported sample file %q: use .csv or .jsonl", path)
	}
	f, err := os.Open(path) // #nosec G304 -- operator-supplied evaluation input
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck

	switch ext {
	case ".csv":
		return ParseEvalCSV(f)
	default:
		return ParseEvalJSONL(f)
	}
}

// ScoredSample pairs one model score with its ground-truth label.
type ScoredSample struct {
	Score float64 `json:"score"`
	Label bool    `json:"label"`

	// Optional metadata carried from EvalSample. MessageID groups URL
	// samples that belong to the same email; Source drives per-source
	// reports and group splits.
	MessageID string    `json:"message_id,omitempty"`
	Timestamp time.Time `json:"timestamp,omitzero"`
	Source    string    `json:"source,omitempty"`
	Campaign  string    `json:"campaign,omitempty"`
	Sender    string    `json:"sender,omitempty"`
}

// ThresholdMetrics is the confusion matrix and derived metrics at one
// decision threshold. A sample is predicted positive when Score > Threshold,
// matching ONNXScanner.Scan.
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
	MCC       float64 `json:"mcc"`
}

// ComputeMetrics builds the confusion matrix at threshold and derives
// precision, recall, F1 and the false-positive rate. Undefined ratios (no
// predicted positives, no actual positives, no negatives) are reported as 0.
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
	m.Precision, m.Recall, m.F1, m.FPR = deriveMetrics(m.TP, m.FP, m.TN, m.FN)
	m.MCC = MatthewsCorrelation(m.TP, m.FP, m.TN, m.FN)
	return m
}

// MatthewsCorrelation returns the Matthews correlation coefficient (phi) for
// a confusion matrix. It is 0 when any of the four margins is empty, which is
// the neutral value for a balanced summary of all four cells.
func MatthewsCorrelation(tp, fp, tn, fn int) float64 {
	denom := math.Sqrt(float64(tp+fp) * float64(tp+fn) * float64(tn+fp) * float64(tn+fn))
	if denom == 0 {
		return 0
	}
	return (float64(tp)*float64(tn) - float64(fp)*float64(fn)) / denom
}

func deriveMetrics(tp, fp, tn, fn int) (precision, recall, f1, fpr float64) {
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}
	if precision+recall > 0 {
		f1 = 2 * precision * recall / (precision + recall)
	}
	if fp+tn > 0 {
		fpr = float64(fp) / float64(fp+tn)
	}
	return precision, recall, f1, fpr
}

// SweepThresholds computes metrics for every threshold from min to max
// (inclusive) in steps of step. Thresholds are rounded to 1e-6 to avoid
// floating-point noise in tables.
func SweepThresholds(samples []ScoredSample, min, max, step float64) []ThresholdMetrics {
	if step <= 0 {
		return nil
	}
	if max < min {
		min, max = max, min
	}
	n := int(math.Floor((max-min)/step + 1e-9))
	rows := make([]ThresholdMetrics, 0, n+1)
	for i := 0; i <= n; i++ {
		t := math.Round((min+float64(i)*step)*1e6) / 1e6
		rows = append(rows, ComputeMetrics(samples, t))
	}
	return rows
}

// RecommendThreshold returns the row with the highest recall among rows whose
// FPR is at most fprCap. Ties go to the lower FPR, then to the higher
// threshold. Maximising recall under an FPR budget is the right objective for
// a security gateway: a missed phishing email costs more than a quarantined
// legitimate one, but every false positive is a user-visible burden.
// ok is false when no row satisfies the cap.
func RecommendThreshold(rows []ThresholdMetrics, fprCap float64) (best ThresholdMetrics, ok bool) {
	for _, row := range rows {
		if row.FPR > fprCap {
			continue
		}
		if !ok || row.Recall > best.Recall ||
			(row.Recall == best.Recall && (row.FPR < best.FPR ||
				(row.FPR == best.FPR && row.Threshold > best.Threshold))) {
			best, ok = row, true
		}
	}
	return best, ok
}

// WriteMarkdownTable renders threshold metrics as a GitHub-flavoured markdown
// table.
func WriteMarkdownTable(w io.Writer, rows []ThresholdMetrics) error {
	bw := bufio.NewWriter(w)
	if _, err := fmt.Fprintln(bw, "| threshold | TP | FP | TN | FN | precision | recall | F1 | FPR | MCC |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(bw, "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"); err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(bw, "| %.2f | %d | %d | %d | %d | %.4f | %.4f | %.4f | %.4f | %.4f |\n",
			r.Threshold, r.TP, r.FP, r.TN, r.FN, r.Precision, r.Recall, r.F1, r.FPR, r.MCC); err != nil {
			return err
		}
	}
	return bw.Flush()
}

// ── Ranking metrics ─────────────────────────────────────────────────────────

// sortedByScoreDesc returns samples ordered by descending score. Ties keep
// their input order so every metric is deterministic.
func sortedByScoreDesc(samples []ScoredSample) []ScoredSample {
	out := append([]ScoredSample(nil), samples...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

// AveragePrecision returns the area under the precision-recall curve (AP),
// using step interpolation: each operating point contributes
// precision * (change in recall). Equal scores are treated as one threshold.
// It returns 0 when there are no positive samples.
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

// ROCAUC returns the area under the ROC curve, equal to the probability that
// a random positive scores above a random negative (a tie counts 1/2). It
// returns 0 when either class is absent.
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
	// Ranks are 1-based from the lowest score; equal scores share the
	// average rank of their group (the Mann-Whitney U formulation).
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

// CurvePoint is one operating point of a PR or ROC curve. Prediction is
// positive when the score is strictly greater than Threshold.
type CurvePoint struct {
	Threshold float64 `json:"threshold"`
	TPR       float64 `json:"tpr"` // recall
	FPR       float64 `json:"fpr"`
	Precision float64 `json:"precision,omitempty"`
}

// ROCPoints returns the ROC operating points, one per distinct score, from
// the trivial point (nothing predicted) to the point where everything is
// predicted.
func ROCPoints(samples []ScoredSample) []CurvePoint { return curvePoints(samples, false) }

// PRPoints returns the precision-recall operating points, one per distinct
// score, from the trivial point to the point where everything is predicted.
func PRPoints(samples []ScoredSample) []CurvePoint { return curvePoints(samples, true) }

func curvePoints(samples []ScoredSample, withPrecision bool) []CurvePoint {
	ordered := sortedByScoreDesc(samples)
	var pos, neg int
	for _, s := range ordered {
		if s.Label {
			pos++
		} else {
			neg++
		}
	}
	points := make([]CurvePoint, 0, len(ordered)+1)
	appendPoint := func(threshold float64, tp, fp int) {
		p := CurvePoint{Threshold: threshold}
		if pos > 0 {
			p.TPR = float64(tp) / float64(pos)
		}
		if neg > 0 {
			p.FPR = float64(fp) / float64(neg)
		}
		if withPrecision {
			p.Precision = 1
			if tp+fp > 0 {
				p.Precision = float64(tp) / float64(tp+fp)
			}
		}
		points = append(points, p)
	}
	if len(ordered) == 0 {
		return points
	}
	appendPoint(ordered[0].Score, 0, 0)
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
		appendPoint(threshold, tp, fp)
		i = j
	}
	return points
}

// RecallAtFPR returns the highest recall among operating points whose false
// positive rate is at most targetFPR, plus the threshold of that point. Ties
// go to the lower FPR. ok is false when the FPR is not measurable (no
// negatives) or the target is negative.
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

// PrecisionAtRecall returns the highest precision among operating points
// whose recall is at least targetRecall. ok is false when no point reaches
// the target (or there are no positives).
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

// ── Calibration metrics ─────────────────────────────────────────────────────

// DefaultECEBins is the number of confidence bins used by ECE.
const DefaultECEBins = 10

// BrierScore is the mean squared error between score and label (0/1). Lower is
// better; it rewards both calibration and discrimination.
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

// CalibrationBin is one confidence bin of a reliability diagram.
type CalibrationBin struct {
	Low        float64 `json:"low"`
	High       float64 `json:"high"`
	Count      int     `json:"count"`
	Confidence float64 `json:"confidence"`
	Accuracy   float64 `json:"accuracy"`
}

// ReliabilityBins bins samples by predicted score into bins equal-width
// intervals over [0,1] and reports mean confidence and accuracy per bin.
// Empty bins are omitted. bins <= 0 means DefaultECEBins.
func ReliabilityBins(samples []ScoredSample, bins int) []CalibrationBin {
	if bins <= 0 {
		bins = DefaultECEBins
	}
	if len(samples) == 0 {
		return nil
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
	width := 1 / float64(bins)
	out := make([]CalibrationBin, 0, bins)
	for i, b := range counts {
		if b.n == 0 {
			continue
		}
		out = append(out, CalibrationBin{
			Low:        float64(i) * width,
			High:       float64(i+1) * width,
			Count:      b.n,
			Confidence: b.conf / float64(b.n),
			Accuracy:   b.hit / float64(b.n),
		})
	}
	return out
}

// ECE is the expected calibration error over bins equal-width confidence
// bins: the count-weighted mean gap between confidence and accuracy.
func ECE(samples []ScoredSample, bins int) float64 {
	if len(samples) == 0 {
		return 0
	}
	var ece float64
	for _, b := range ReliabilityBins(samples, bins) {
		ece += float64(b.Count) / float64(len(samples)) * math.Abs(b.Confidence-b.Accuracy)
	}
	return ece
}

// AdaptiveReliabilityBins bins samples into equal-mass (equal-count) bins:
// every bin holds about len(samples)/bins samples, ordered by score. Unlike
// equal-width bins this keeps bins populated when scores cluster near 0 or 1,
// at the cost of making the bin edges data-dependent. Ties may be split across
// neighbouring bins; the order is deterministic (stable sort by score).
func AdaptiveReliabilityBins(samples []ScoredSample, bins int) []CalibrationBin {
	if bins <= 0 {
		bins = DefaultECEBins
	}
	if len(samples) == 0 {
		return nil
	}
	ordered := append([]ScoredSample(nil), samples...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Score < ordered[j].Score })

	n := len(ordered)
	out := make([]CalibrationBin, 0, bins)
	for i := 0; i < bins; i++ {
		lo := i * n / bins
		hi := (i + 1) * n / bins
		if lo >= hi {
			continue
		}
		chunk := ordered[lo:hi]
		var conf, hit float64
		for _, s := range chunk {
			conf += s.Score
			if s.Label {
				hit++
			}
		}
		out = append(out, CalibrationBin{
			Low:        chunk[0].Score,
			High:       chunk[len(chunk)-1].Score,
			Count:      len(chunk),
			Confidence: conf / float64(len(chunk)),
			Accuracy:   hit / float64(len(chunk)),
		})
	}
	return out
}

// AdaptiveECE is the expected calibration error over equal-mass bins. It is
// less sensitive than ECE to a skewed score distribution and is the preferred
// calibration summary for a rare-positive security corpus.
func AdaptiveECE(samples []ScoredSample, bins int) float64 {
	if len(samples) == 0 {
		return 0
	}
	var ece float64
	for _, b := range AdaptiveReliabilityBins(samples, bins) {
		ece += float64(b.Count) / float64(len(samples)) * math.Abs(b.Confidence-b.Accuracy)
	}
	return ece
}

// CalibrationInTheLarge is the mean predicted score minus the observed
// prevalence (calibration slope fixed at 1). Positive means the model is
// over-confident on average, negative under-confident. It is 0 for an empty
// set.
func CalibrationInTheLarge(samples []ScoredSample) float64 {
	if len(samples) == 0 {
		return 0
	}
	var sum float64
	var positives int
	for _, s := range samples {
		sum += s.Score
		if s.Label {
			positives++
		}
	}
	n := float64(len(samples))
	return sum/n - float64(positives)/n
}

// ── Conformal threshold ────────────────────────────────────────────────────

// ConformalResult is the split-conformal operating point at a target false
// positive rate alpha, with the achieved recall and the empirical FPR plus
// its 95% Wilson and Clopper-Pearson intervals.
type ConformalResult struct {
	Alpha             float64            `json:"alpha"`
	N                 int                `json:"n"`    // benign calibration samples
	Rank              int                `json:"rank"` // ceil((n+1)(1-alpha))
	Threshold         float64            `json:"threshold"`
	Recall            float64            `json:"recall"`
	FPR               float64            `json:"fpr"`
	FPRWilson         ConfidenceInterval `json:"fpr_wilson"`
	FPRClopperPearson ConfidenceInterval `json:"fpr_clopper_pearson"`
}

// ConformalThreshold picks the decision threshold as the
// ceil((n+1)(1-alpha))-th smallest benign score, the split-conformal quantile
// that keeps the false-positive rate at or below alpha with probability
// 1-alpha on exchangeable data. Samples are predicted positive when their
// score is strictly greater than the threshold, matching ONNXScanner.Scan.
// The interval fields describe the measured FPR on the same benign scores.
func ConformalThreshold(samples []ScoredSample, alpha float64) (ConformalResult, error) {
	if !(alpha > 0 && alpha < 1) {
		return ConformalResult{}, fmt.Errorf("conformal alpha must be in (0,1), got %g", alpha)
	}
	var benign []float64
	maxScore := math.Inf(-1)
	for _, s := range samples {
		if s.Score > maxScore {
			maxScore = s.Score
		}
		if !s.Label {
			benign = append(benign, s.Score)
		}
	}
	n := len(benign)
	if n == 0 {
		return ConformalResult{}, fmt.Errorf("conformal threshold needs at least one benign sample")
	}
	sort.Float64s(benign)
	rank := int(math.Ceil(float64(n+1) * (1 - alpha)))
	res := ConformalResult{Alpha: alpha, N: n, Rank: rank}
	if rank > n {
		// Too few benign samples to certify alpha: nothing may be flagged.
		res.Threshold = math.Nextafter(maxScore, math.Inf(1))
	} else {
		res.Threshold = benign[rank-1]
	}

	var tp, positives, falsePositives int
	for _, s := range samples {
		if s.Score <= res.Threshold {
			continue
		}
		if s.Label {
			tp++
		} else {
			falsePositives++
		}
	}
	for _, s := range samples {
		if s.Label {
			positives++
		}
	}
	if positives > 0 {
		res.Recall = float64(tp) / float64(positives)
	}
	res.FPR = float64(falsePositives) / float64(n)
	res.FPRWilson = WilsonInterval(falsePositives, n, 0.95)
	res.FPRClopperPearson = ClopperPearsonInterval(falsePositives, n, 0.95)
	return res, nil
}

// ── Binomial proportion intervals ──────────────────────────────────────────

// WilsonInterval is the Wilson score interval for a binomial proportion at the
// given confidence (for example 0.95). It is well behaved for small n and
// proportions near 0 or 1, where the normal approximation is not.
func WilsonInterval(successes, n int, confidence float64) ConfidenceInterval {
	if n <= 0 {
		return ConfidenceInterval{}
	}
	z := normalQuantile((1 + confidence) / 2)
	p := float64(successes) / float64(n)
	nf := float64(n)
	denom := 1 + z*z/nf
	center := (p + z*z/(2*nf)) / denom
	half := z / denom * math.Sqrt(p*(1-p)/nf+z*z/(4*nf*nf))
	low, high := center-half, center+half
	// The exact endpoints are 0 and 1; the formula leaves rounding noise.
	if successes <= 0 {
		low = 0
	}
	if successes >= n {
		high = 1
	}
	return ConfidenceInterval{Low: clamp01(low), High: clamp01(high)}
}

// ClopperPearsonInterval is the exact (Beta-based) interval for a binomial
// proportion at the given confidence. It is conservative: the coverage is at
// least the requested confidence.
func ClopperPearsonInterval(successes, n int, confidence float64) ConfidenceInterval {
	if n <= 0 {
		return ConfidenceInterval{}
	}
	if successes < 0 {
		successes = 0
	}
	if successes > n {
		successes = n
	}
	alpha := 1 - confidence
	k, nf := float64(successes), float64(n)
	lo, hi := 0.0, 1.0
	if successes > 0 {
		lo = betaQuantile(alpha/2, k, nf-k+1)
	}
	if successes < n {
		hi = betaQuantile(1-alpha/2, k+1, nf-k)
	}
	return ConfidenceInterval{Low: clamp01(lo), High: clamp01(hi)}
}

func clamp01(v float64) float64 {
	switch {
	case v < 0:
		return 0
	case v > 1:
		return 1
	default:
		return v
	}
}

// normalQuantile is the inverse standard normal CDF.
func normalQuantile(p float64) float64 {
	return math.Sqrt2 * math.Erfinv(2*p-1)
}

// betaQuantile inverts the regularized incomplete beta function by bisection.
func betaQuantile(p, a, b float64) float64 {
	lo, hi := 0.0, 1.0
	for i := 0; i < 200; i++ {
		mid := (lo + hi) / 2
		if regularizedIncompleteBeta(mid, a, b) < p {
			lo = mid
		} else {
			hi = mid
		}
	}
	return (lo + hi) / 2
}

// regularizedIncompleteBeta is I_x(a,b), evaluated with the continued-fraction
// expansion (Numerical Recipes, betacf).
func regularizedIncompleteBeta(x, a, b float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	lg, _ := math.Lgamma(a + b)
	lgA, _ := math.Lgamma(a)
	lgB, _ := math.Lgamma(b)
	front := math.Exp(lg - lgA - lgB + a*math.Log(x) + b*math.Log1p(-x))
	if x < (a+1)/(a+b+2) {
		return front * betaContinuedFraction(a, b, x) / a
	}
	return 1 - front*betaContinuedFraction(b, a, 1-x)/b
}

func betaContinuedFraction(a, b, x float64) float64 {
	const (
		maxIter = 200
		eps     = 1e-14
		fpMin   = 1e-300
	)
	qab, qap, qam := a+b, a+1, a-1
	c := 1.0
	d := 1 - qab*x/qap
	if math.Abs(d) < fpMin {
		d = fpMin
	}
	d = 1 / d
	h := d
	for m := 1; m <= maxIter; m++ {
		mf := float64(m)
		m2 := 2 * mf
		aa := mf * (b - mf) * x / ((qam + m2) * (a + m2))
		d = 1 + aa*d
		if math.Abs(d) < fpMin {
			d = fpMin
		}
		c = 1 + aa/c
		if math.Abs(c) < fpMin {
			c = fpMin
		}
		d = 1 / d
		h *= d * c
		aa = -(a + mf) * (qab + mf) * x / ((a + m2) * (qap + m2))
		d = 1 + aa*d
		if math.Abs(d) < fpMin {
			d = fpMin
		}
		c = 1 + aa/c
		if math.Abs(c) < fpMin {
			c = fpMin
		}
		d = 1 / d
		delta := d * c
		h *= delta
		if math.Abs(delta-1) < eps {
			break
		}
	}
	return h
}

// SummaryMetrics collects threshold-independent metrics for one scored set.
// Recall fields are 0 when the metric is not measurable (for example no
// negatives).
type SummaryMetrics struct {
	AP                    float64 `json:"ap"`
	ROCAUC                float64 `json:"roc_auc"`
	Brier                 float64 `json:"brier"`
	ECE                   float64 `json:"ece"`
	AdaptiveECE           float64 `json:"adaptive_ece"`
	CalibrationInTheLarge float64 `json:"calibration_in_the_large"`
	RecallAtFPR0001       float64 `json:"recall_at_fpr_0_001"`
	RecallAtFPR001        float64 `json:"recall_at_fpr_0_01"`
	PrecisionAtRecall09   float64 `json:"precision_at_recall_0_9"`
}

// ComputeSummary computes the threshold-independent metrics used in reports.
func ComputeSummary(samples []ScoredSample) SummaryMetrics {
	s := SummaryMetrics{
		AP:                    AveragePrecision(samples),
		ROCAUC:                ROCAUC(samples),
		Brier:                 BrierScore(samples),
		ECE:                   ECE(samples, DefaultECEBins),
		AdaptiveECE:           AdaptiveECE(samples, DefaultECEBins),
		CalibrationInTheLarge: CalibrationInTheLarge(samples),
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

// ── Bootstrap confidence intervals ──────────────────────────────────────────

// DefaultBootstrapN is the default number of bootstrap resamples.
const DefaultBootstrapN = 200

// ConfidenceInterval is a percentile bootstrap interval.
type ConfidenceInterval struct {
	Low  float64 `json:"low"`
	High float64 `json:"high"`
}

// BootstrapSummary holds 95% percentile bootstrap intervals for the summary
// metrics.
type BootstrapSummary struct {
	N                   int                `json:"n"`
	Seed                int64              `json:"seed"`
	AP                  ConfidenceInterval `json:"ap"`
	ROCAUC              ConfidenceInterval `json:"roc_auc"`
	Brier               ConfidenceInterval `json:"brier"`
	ECE                 ConfidenceInterval `json:"ece"`
	RecallAtFPR0001     ConfidenceInterval `json:"recall_at_fpr_0_001"`
	RecallAtFPR001      ConfidenceInterval `json:"recall_at_fpr_0_01"`
	PrecisionAtRecall09 ConfidenceInterval `json:"precision_at_recall_0_9"`
}

// BootstrapSummaryMetrics computes percentile 95% confidence intervals for the
// summary metrics with n resamples drawn from a PRNG seeded with seed. The
// same inputs always produce the same intervals. n <= 0 means
// DefaultBootstrapN.
func BootstrapSummaryMetrics(samples []ScoredSample, n int, seed int64) BootstrapSummary {
	if n <= 0 {
		n = DefaultBootstrapN
	}
	out := BootstrapSummary{N: n, Seed: seed}
	if len(samples) == 0 {
		return out
	}
	rng := rand.New(rand.NewSource(seed)) // #nosec G404 -- non-security use: deterministic bootstrap resampling seeded for reproducibility
	resample := make([]ScoredSample, len(samples))
	const stats = 7
	values := make([][]float64, stats)
	for i := range values {
		values[i] = make([]float64, 0, n)
	}
	for b := 0; b < n; b++ {
		for i := range resample {
			resample[i] = samples[rng.Intn(len(samples))]
		}
		values[0] = append(values[0], AveragePrecision(resample))
		values[1] = append(values[1], ROCAUC(resample))
		values[2] = append(values[2], BrierScore(resample))
		values[3] = append(values[3], ECE(resample, DefaultECEBins))
		r0001, _, _ := RecallAtFPR(resample, 0.001)
		values[4] = append(values[4], r0001)
		r001, _, _ := RecallAtFPR(resample, 0.01)
		values[5] = append(values[5], r001)
		p09, _ := PrecisionAtRecall(resample, 0.9)
		values[6] = append(values[6], p09)
	}
	out.AP = percentileCI(values[0])
	out.ROCAUC = percentileCI(values[1])
	out.Brier = percentileCI(values[2])
	out.ECE = percentileCI(values[3])
	out.RecallAtFPR0001 = percentileCI(values[4])
	out.RecallAtFPR001 = percentileCI(values[5])
	out.PrecisionAtRecall09 = percentileCI(values[6])
	return out
}

// percentileCI returns the 2.5th and 97.5th percentiles (linear
// interpolation) of values.
func percentileCI(values []float64) ConfidenceInterval {
	if len(values) == 0 {
		return ConfidenceInterval{}
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	return ConfidenceInterval{Low: quantile(sorted, 0.025), High: quantile(sorted, 0.975)}
}

func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if q <= 0 {
		return sorted[0]
	}
	if q >= 1 {
		return sorted[len(sorted)-1]
	}
	pos := q * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	if lo+1 >= len(sorted) {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo]*(1-frac) + sorted[lo+1]*frac
}

// ── Paired comparison ───────────────────────────────────────────────────────

// McNemarResult is the outcome of a paired McNemar test between two
// classifiers evaluated on the same samples at the same threshold.
type McNemarResult struct {
	AOnly     int     `json:"a_only"` // A correct, B wrong
	BOnly     int     `json:"b_only"` // B correct, A wrong
	Statistic float64 `json:"statistic"`
	PValue    float64 `json:"p_value"`
	Exact     bool    `json:"exact"`
}

// McNemar compares two result sets sample-by-sample at threshold. The inputs
// must be aligned (same sample order) and the same length. The exact binomial
// test is used for fewer than 25 discordant pairs, the chi-square
// approximation with continuity correction otherwise.
func McNemar(a, b []ScoredSample, threshold float64) (McNemarResult, error) {
	if len(a) != len(b) {
		return McNemarResult{}, fmt.Errorf("mcnemar: %d vs %d samples (result sets must be paired)", len(a), len(b))
	}
	var res McNemarResult
	for i := range a {
		aCorrect := (a[i].Score > threshold) == a[i].Label
		bCorrect := (b[i].Score > threshold) == b[i].Label
		switch {
		case aCorrect && !bCorrect:
			res.AOnly++
		case !aCorrect && bCorrect:
			res.BOnly++
		}
	}
	discordant := res.AOnly + res.BOnly
	if discordant == 0 {
		res.PValue = 1
		return res, nil
	}
	if discordant < 25 {
		res.Exact = true
		res.PValue = binomialTwoSided(res.AOnly, discordant)
		return res, nil
	}
	diff := math.Abs(float64(res.AOnly-res.BOnly)) - 1 // continuity correction
	res.Statistic = diff * diff / float64(discordant)
	// For 1 degree of freedom the chi-square survival function is
	// erfc(sqrt(stat/2)).
	res.PValue = math.Erfc(math.Sqrt(res.Statistic / 2))
	return res, nil
}

// binomialTwoSided is the two-sided exact binomial p-value for k successes out
// of n with p=0.5.
func binomialTwoSided(k, n int) float64 {
	if n <= 0 {
		return 1
	}
	if k > n-k {
		k = n - k
	}
	lgN, _ := math.Lgamma(float64(n + 1))
	var tail float64
	for i := 0; i <= k; i++ {
		lgI, _ := math.Lgamma(float64(i + 1))
		lgNI, _ := math.Lgamma(float64(n - i + 1))
		tail += math.Exp(lgN - lgI - lgNI - float64(n)*math.Ln2)
	}
	if tail > 0.5 {
		tail = 0.5
	}
	return 2 * tail
}

// ── Base-rate reweighting ───────────────────────────────────────────────────

// ReweightPrecision converts precision measured on a sample set with
// prevalence sourcePrevalence to the precision expected when the same
// classifier operates at targetPrevalence, holding recall fixed. It returns 0
// when the inputs are degenerate (outside (0,1), or no recall/precision).
func ReweightPrecision(precision, recall, sourcePrevalence, targetPrevalence float64) float64 {
	if precision <= 0 || recall <= 0 || sourcePrevalence <= 0 || sourcePrevalence >= 1 ||
		targetPrevalence <= 0 || targetPrevalence >= 1 {
		return 0
	}
	// FPR implied by the measured precision/recall at the source prevalence.
	fpr := recall * sourcePrevalence * (1 - precision) / (precision * (1 - sourcePrevalence))
	denom := targetPrevalence*recall + (1-targetPrevalence)*fpr
	if denom <= 0 {
		return 0
	}
	return targetPrevalence * recall / denom
}

// AveragePrecisionAtPrevalence recomputes AP after reweighting every
// operating point from the sample prevalence to targetPrevalence.
func AveragePrecisionAtPrevalence(samples []ScoredSample, targetPrevalence float64) float64 {
	positives := 0
	for _, s := range samples {
		if s.Label {
			positives++
		}
	}
	if positives == 0 || len(samples) == 0 {
		return 0
	}
	source := float64(positives) / float64(len(samples))
	if source <= 0 || source >= 1 {
		return 0
	}
	ordered := sortedByScoreDesc(samples)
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
		precision := 0.0
		if tp+fp > 0 {
			precision = float64(tp) / float64(tp+fp)
		}
		ap += (recall - prevRecall) * ReweightPrecision(precision, recall, source, targetPrevalence)
		prevRecall = recall
		i = j
	}
	return ap
}

// ── Email-level aggregation ────────────────────────────────────────────────

// AggregateByEmail collapses URL-level samples into one sample per message:
// the message score is the maximum URL score and the label is the OR of the
// URL labels (a message is malicious if any of its URLs is). Samples without a
// message id are kept as separate singletons. The first sample of each message
// supplies the metadata.
func AggregateByEmail(samples []ScoredSample) []ScoredSample {
	index := make(map[string]int)
	out := make([]ScoredSample, 0, len(samples))
	for _, s := range samples {
		if s.MessageID == "" {
			out = append(out, s)
			continue
		}
		if at, ok := index[s.MessageID]; ok {
			if s.Score > out[at].Score {
				out[at].Score = s.Score
			}
			out[at].Label = out[at].Label || s.Label
			continue
		}
		index[s.MessageID] = len(out)
		out = append(out, s)
	}
	return out
}

// EmailLevelMetrics computes threshold metrics after aggregating URL samples
// per email, so the false-positive rate is measured per message rather than
// per URL.
func EmailLevelMetrics(samples []ScoredSample, threshold float64) ThresholdMetrics {
	return ComputeMetrics(AggregateByEmail(samples), threshold)
}

// ── Splits ──────────────────────────────────────────────────────────────────

// SplitMode selects how labelled samples are partitioned into train and test.
type SplitMode string

const (
	SplitNone   SplitMode = "none"
	SplitRandom SplitMode = "random"
	SplitTime   SplitMode = "time"
	SplitGroup  SplitMode = "group"
)

// ParseSplitMode parses a split mode. An empty string defaults to none.
func ParseSplitMode(s string) (SplitMode, error) {
	switch m := SplitMode(strings.ToLower(strings.TrimSpace(s))); m {
	case "", SplitNone:
		return SplitNone, nil
	case SplitRandom, SplitTime, SplitGroup:
		return m, nil
	default:
		return "", fmt.Errorf("invalid split %q (want none, random, time or group)", s)
	}
}

// GroupKey returns the key used by group splits: campaign, then sender, then
// source, then the sample value. Keeping every sample of a group on one side
// avoids leakage between near-duplicate samples of the same campaign/sender.
func (s EvalSample) GroupKey() string {
	switch {
	case s.Campaign != "":
		return "campaign:" + s.Campaign
	case s.Sender != "":
		return "sender:" + s.Sender
	case s.Source != "":
		return "source:" + s.Source
	default:
		return "value:" + s.Value
	}
}

// SplitSamples partitions samples into a train and a test set. SplitNone
// returns all samples as train and an empty test set. A time split trains on
// the earliest fraction and tests on the latest (every sample needs a
// timestamp); a group split keeps every sample sharing a GroupKey on one side;
// a random split shuffles deterministically from seed. trainFraction must be
// in (0,1), and both sides are non-empty when there are at least two samples.
func SplitSamples(samples []EvalSample, mode SplitMode, trainFraction float64, seed int64) (train, test []EvalSample, err error) {
	if mode == "" || mode == SplitNone {
		return append([]EvalSample(nil), samples...), nil, nil
	}
	if trainFraction <= 0 || trainFraction >= 1 {
		return nil, nil, fmt.Errorf("train fraction must be between 0 and 1, got %g", trainFraction)
	}
	if len(samples) < 2 {
		return nil, nil, fmt.Errorf("need at least 2 samples to split, got %d", len(samples))
	}
	switch mode {
	case SplitRandom:
		idx := make([]int, len(samples))
		for i := range idx {
			idx[i] = i
		}
		rng := rand.New(rand.NewSource(seed)) // #nosec G404 -- non-security use: deterministic bootstrap resampling seeded for reproducibility
		rng.Shuffle(len(idx), func(i, j int) { idx[i], idx[j] = idx[j], idx[i] })
		cut := clampCut(int(math.Round(trainFraction*float64(len(samples)))), len(samples))
		trainIdx, testIdx := append([]int(nil), idx[:cut]...), append([]int(nil), idx[cut:]...)
		sort.Ints(trainIdx)
		sort.Ints(testIdx)
		for _, i := range trainIdx {
			train = append(train, samples[i])
		}
		for _, i := range testIdx {
			test = append(test, samples[i])
		}
	case SplitTime:
		for _, s := range samples {
			if s.Timestamp.IsZero() {
				return nil, nil, fmt.Errorf("time split requires a timestamp on every sample (missing for %q)", s.Value)
			}
		}
		ordered := append([]EvalSample(nil), samples...)
		sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Timestamp.Before(ordered[j].Timestamp) })
		cut := clampCut(int(math.Round(trainFraction*float64(len(ordered)))), len(ordered))
		train, test = ordered[:cut], ordered[cut:]
	case SplitGroup:
		groups := make(map[string][]EvalSample)
		var keys []string
		for _, s := range samples {
			k := s.GroupKey()
			if _, ok := groups[k]; !ok {
				keys = append(keys, k)
			}
			groups[k] = append(groups[k], s)
		}
		if len(keys) < 2 {
			return nil, nil, fmt.Errorf("group split needs at least 2 distinct groups, got %d", len(keys))
		}
		sort.Strings(keys)
		rng := rand.New(rand.NewSource(seed)) // #nosec G404 -- non-security use: deterministic bootstrap resampling seeded for reproducibility
		rng.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
		target := int(math.Round(trainFraction * float64(len(samples))))
		for gi, k := range keys {
			remaining := len(keys) - gi
			if len(train) < target && (len(test) > 0 || remaining > 1) {
				train = append(train, groups[k]...)
			} else {
				test = append(test, groups[k]...)
			}
		}
	default:
		return nil, nil, fmt.Errorf("invalid split %q", mode)
	}
	return train, test, nil
}

// clampCut keeps a train/test cut inside [1, n-1] so neither side is empty.
func clampCut(cut, n int) int {
	if cut < 1 {
		return 1
	}
	if cut > n-1 {
		return n - 1
	}
	return cut
}

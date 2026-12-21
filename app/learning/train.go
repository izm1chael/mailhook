package learning

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Training defaults.
const (
	// DefaultDim is the FNV-1a hashing dimension.
	DefaultDim = 1 << 14
	// DefaultL2 is the L2 penalty on the weights.
	DefaultL2 = 1e-3
	// DefaultSeed seeds every stochastic choice (there is none today, but the
	// seed is recorded in the artifact so a future sampler stays reproducible).
	DefaultSeed = 42
	// DefaultTrainFraction trains on the earliest 70% and tests on the rest,
	// matching the ai_eval time-split semantics.
	DefaultTrainFraction = 0.7
	// MaxClassWeight caps the inverse-frequency class weight. Without the cap
	// a handful of positives would dominate the gradient.
	MaxClassWeight = 50.0
	// DefaultEpochs is the full-batch gradient-descent budget.
	DefaultEpochs = 400
	// DefaultLearningRate is the gradient step size.
	DefaultLearningRate = 0.5
	// DefaultPatience stops training after this many epochs without a
	// validation-AP improvement.
	DefaultPatience = 20
	// validationFraction of the whole dataset is carved from the end of the
	// training window for early stopping.
	validationFraction = 0.15
	// MinTrainExamples is the smallest dataset that can be split into fit,
	// validation and test.
	MinTrainExamples = 10
	// minWeightAbs is the coefficient magnitude below which a token is not
	// stored in the artifact (it would contribute nothing).
	minWeightAbs = 1e-6
)

// TrainOptions configures one deterministic training run. Zero values take the
// documented defaults.
type TrainOptions struct {
	Dim           int
	L2            float64
	Seed          int64
	TrainFraction float64
	Epochs        int
	LearningRate  float64
	Patience      int
	MaxAdjust     float64
	Now           time.Time
}

func (o TrainOptions) withDefaults() TrainOptions {
	if o.Dim <= 0 {
		o.Dim = DefaultDim
	}
	if o.L2 <= 0 {
		o.L2 = DefaultL2
	}
	if o.TrainFraction <= 0 || o.TrainFraction >= 1 {
		o.TrainFraction = DefaultTrainFraction
	}
	if o.Epochs <= 0 {
		o.Epochs = DefaultEpochs
	}
	if o.LearningRate <= 0 {
		o.LearningRate = DefaultLearningRate
	}
	if o.Patience <= 0 {
		o.Patience = DefaultPatience
	}
	if o.MaxAdjust < 0 {
		o.MaxAdjust = 0
	}
	if o.MaxAdjust > 20 {
		o.MaxAdjust = 20
	}
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	return o
}

// SplitExamples partitions examples by time exactly like the ai_eval time
// split: stable sort on the timestamp, cut at round(fraction*n) clamped so both
// sides are non-empty. The earliest examples train.
func SplitExamples(examples []Example, fraction float64) (train, test []Example, err error) {
	if fraction <= 0 || fraction >= 1 {
		return nil, nil, fmt.Errorf("learning: train fraction must be between 0 and 1, got %g", fraction)
	}
	if len(examples) < 2 {
		return nil, nil, fmt.Errorf("learning: need at least 2 examples to split, got %d", len(examples))
	}
	ordered := append([]Example(nil), examples...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if !ordered[i].CreatedAt.Equal(ordered[j].CreatedAt) {
			return ordered[i].CreatedAt.Before(ordered[j].CreatedAt)
		}
		return ordered[i].MessageKey < ordered[j].MessageKey
	})
	cut := int(math.Round(fraction * float64(len(ordered))))
	if cut < 1 {
		cut = 1
	}
	if cut > len(ordered)-1 {
		cut = len(ordered) - 1
	}
	return ordered[:cut], ordered[cut:], nil
}

// Train fits the logistic-regression artifact. It is fully deterministic: the
// examples are ordered by (timestamp, message key), the hashed feature vector
// is accumulated in that order, and no map iteration participates in a float
// sum.
func Train(examples []Example, opts TrainOptions) (*Model, error) {
	opts = opts.withDefaults()
	if len(examples) < MinTrainExamples {
		return nil, fmt.Errorf("learning: need at least %d examples to train, got %d", MinTrainExamples, len(examples))
	}
	ordered := append([]Example(nil), examples...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if !ordered[i].CreatedAt.Equal(ordered[j].CreatedAt) {
			return ordered[i].CreatedAt.Before(ordered[j].CreatedAt)
		}
		return ordered[i].MessageKey < ordered[j].MessageKey
	})

	trainAll, test, err := SplitExamples(ordered, opts.TrainFraction)
	if err != nil {
		return nil, err
	}
	// Carve the validation slice from the end of the training window: the
	// latest labelled messages are the best proxy for what comes next.
	valSize := int(math.Round(validationFraction * float64(len(ordered))))
	if valSize < 1 {
		valSize = 1
	}
	if valSize >= len(trainAll) {
		valSize = len(trainAll) - 1
	}
	fit := trainAll
	var validation []Example
	if valSize > 0 {
		fit = trainAll[:len(trainAll)-valSize]
		validation = trainAll[len(trainAll)-valSize:]
	}

	hasher := newExampleHasher(opts.Dim)
	fitVecs := hasher.vectorize(fit)
	valVecs := hasher.vectorize(validation)
	// A separate hasher keeps test-only tokens out of the exported vocabulary;
	// the bucket value itself is stateless and therefore identical.
	testVecs := newExampleHasher(opts.Dim).vectorize(test)

	// Class weights capped at MaxClassWeight.
	positives, negatives := 0, 0
	for _, example := range fit {
		if example.Label == 1 {
			positives++
		} else {
			negatives++
		}
	}
	if positives == 0 || negatives == 0 {
		return nil, fmt.Errorf("learning: training slice needs both classes, got %d malicious and %d benign", positives, negatives)
	}
	nFit := float64(len(fit))
	posWeight, negWeight := 1.0, 1.0
	if positives > 0 {
		posWeight = math.Min(MaxClassWeight, nFit/(2*float64(positives)))
	}
	if negatives > 0 {
		negWeight = math.Min(MaxClassWeight, nFit/(2*float64(negatives)))
	}
	totalWeight := float64(positives)*posWeight + float64(negatives)*negWeight
	if totalWeight <= 0 {
		return nil, fmt.Errorf("learning: training set has no weighted examples")
	}

	weights := make([]float64, opts.Dim)
	bias := 0.0
	bestAP := -1.0
	bestWeights := make([]float64, opts.Dim)
	bestBias := 0.0
	bestEpoch := 1
	stale := 0
	epochsRun := 0
	earlyStopped := false

	gradient := make([]float64, opts.Dim)
	for epoch := 1; epoch <= opts.Epochs; epoch++ {
		epochsRun = epoch
		for i := range gradient {
			gradient[i] = 0
		}
		gradBias := 0.0
		for i, vec := range fitVecs {
			p := sigmoid(dot(weights, vec.buckets) + bias)
			sampleWeight := negWeight
			if fit[i].Label == 1 {
				sampleWeight = posWeight
			}
			g := (p - float64(fit[i].Label)) * sampleWeight
			for _, bucket := range vec.buckets {
				gradient[bucket] += g
			}
			gradBias += g
		}
		for j := range weights {
			weights[j] -= opts.LearningRate * (gradient[j]/totalWeight + opts.L2*weights[j])
		}
		bias -= opts.LearningRate * gradBias / totalWeight

		ap := 0.0
		if len(valVecs) > 0 {
			ap = AveragePrecision(scoreSamples(valVecs, validation, weights, bias))
		}
		if ap > bestAP+1e-12 {
			bestAP = ap
			copy(bestWeights, weights)
			bestBias = bias
			bestEpoch = epoch
			stale = 0
			continue
		}
		stale++
		if stale >= opts.Patience {
			earlyStopped = true
			break
		}
	}
	weights, bias = bestWeights, bestBias

	// Post-training bias correction: the class weights trained a balanced
	// posterior, so shift the intercept back to the observed prevalence. It is
	// monotone and therefore leaves AP/ROC unchanged; it fixes Brier and ECE.
	correction := 0.0
	if positives > 0 && negatives > 0 {
		var meanPred float64
		for _, vec := range fitVecs {
			meanPred += sigmoid(dot(weights, vec.buckets) + bias)
		}
		meanPred /= float64(len(fitVecs))
		prior := float64(positives) / nFit
		correction = logit(prior) - logit(meanPred)
		bias += correction
	}

	// Threshold from recall at 0.1% FPR on validation (never on test).
	threshold := 0.5
	if len(valVecs) > 0 {
		if _, t, ok := RecallAtFPR(scoreSamples(valVecs, validation, weights, bias), 0.001); ok {
			threshold = t
		}
	}

	model := &Model{
		Schema:    ModelSchema,
		Kind:      ModelKind,
		Version:   ModelVersion,
		CreatedAt: opts.Now.UTC(),
		Hash:      datasetHash(ordered),
		Dim:       opts.Dim,
		Bias:      bias,
		Threshold: threshold,
		MaxAdjust: opts.MaxAdjust,
		L2:        opts.L2,
		Metrics:   computeMetrics(scoreSamples(testVecs, test, weights, bias), threshold),
		Train: TrainInfo{
			Samples: len(ordered), Positives: countPositives(ordered), Negatives: countNegatives(ordered),
			Train: len(fit), Validation: len(validation), Test: len(test),
			Epochs: epochsRun, BestEpoch: bestEpoch, EarlyStopped: earlyStopped,
			Seed: opts.Seed, Split: "time", TrainFraction: opts.TrainFraction,
			PosWeight: posWeight, NegWeight: negWeight, BiasCorrection: correction,
			Since: ordered[0].CreatedAt.UTC(), Until: ordered[len(ordered)-1].CreatedAt.UTC(),
		},
	}
	model.Weights, model.Features = exportWeights(weights, hasher)
	sum, err := model.ComputeChecksum()
	if err != nil {
		return nil, err
	}
	model.Checksum = sum
	if err := model.Validate(); err != nil {
		return nil, err
	}
	return model, nil
}

// exampleVector is one example's deduplicated hashed bucket list. Tokens are
// sorted by the feature extractor, so the list order is stable.
type exampleVector struct {
	buckets []int
}

// exampleHasher turns token sets into hashed bucket lists.
type exampleHasher struct {
	dim  int
	seen map[string]int
}

func newExampleHasher(dim int) *exampleHasher {
	return &exampleHasher{dim: dim, seen: map[string]int{}}
}

func (h *exampleHasher) bucket(token string) int {
	if bucket, ok := h.seen[token]; ok {
		return bucket
	}
	bucket := Bucket(token, h.dim)
	h.seen[token] = bucket
	return bucket
}

// vectorize maps examples to bucket lists, deduplicating collisions.
func (h *exampleHasher) vectorize(examples []Example) []exampleVector {
	out := make([]exampleVector, len(examples))
	for i, example := range examples {
		seen := make(map[int]struct{}, len(example.Tokens))
		buckets := make([]int, 0, len(example.Tokens))
		for _, token := range example.Tokens {
			bucket := h.bucket(token)
			if _, dup := seen[bucket]; dup {
				continue
			}
			seen[bucket] = struct{}{}
			buckets = append(buckets, bucket)
		}
		out[i] = exampleVector{buckets: buckets}
	}
	return out
}

// vocabulary returns every token seen, sorted.
func (h *exampleHasher) vocabulary() []string {
	tokens := make([]string, 0, len(h.seen))
	for token := range h.seen {
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	return tokens
}

// exportWeights stores the learned coefficients keyed by token. Tokens whose
// magnitude is negligible are omitted, and the map is capped at MaxWeights by
// descending magnitude so a pathological vocabulary cannot grow the artifact
// without bound.
func exportWeights(weights []float64, hasher *exampleHasher) (map[string]float64, map[string]int) {
	type entry struct {
		token  string
		bucket int
		weight float64
	}
	entries := make([]entry, 0, len(hasher.seen))
	for _, token := range hasher.vocabulary() {
		bucket := hasher.seen[token]
		w := weights[bucket]
		if math.Abs(w) < minWeightAbs {
			continue
		}
		entries = append(entries, entry{token: token, bucket: bucket, weight: w})
	}
	sort.Slice(entries, func(i, j int) bool {
		ai, aj := math.Abs(entries[i].weight), math.Abs(entries[j].weight)
		if ai != aj {
			return ai > aj
		}
		return entries[i].token < entries[j].token
	})
	if len(entries) > MaxWeights {
		entries = entries[:MaxWeights]
	}
	if len(entries) == 0 && len(hasher.seen) > 0 {
		// Keep at least one coefficient so the artifact is loadable.
		token := hasher.vocabulary()[0]
		entries = append(entries, entry{token: token, bucket: hasher.seen[token], weight: weights[hasher.seen[token]]})
	}
	// Store in token order for a readable artifact; JSON sorts keys anyway.
	sort.Slice(entries, func(i, j int) bool { return entries[i].token < entries[j].token })
	weightMap := make(map[string]float64, len(entries))
	featureMap := make(map[string]int, len(entries))
	for _, e := range entries {
		weightMap[e.token] = e.weight
		featureMap[e.token] = e.bucket
	}
	return weightMap, featureMap
}

// scoreSamples converts model scores to the shared ScoredSample shape used by
// the ai_eval metric helpers.
func scoreSamples(vecs []exampleVector, examples []Example, weights []float64, bias float64) []ScoredSample {
	out := make([]ScoredSample, len(vecs))
	for i, vec := range vecs {
		out[i] = ScoredSample{
			Score:     sigmoid(dot(weights, vec.buckets) + bias),
			Label:     examples[i].Label == 1,
			Timestamp: examples[i].CreatedAt,
			Source:    string(examples[i].LabelSource),
			MessageID: examples[i].MessageKey,
		}
	}
	return out
}

// computeMetrics fills the artifact's evaluation summary from the shared
// ai_eval helpers.
func computeMetrics(samples []ScoredSample, threshold float64) Metrics {
	summary := ComputeSummary(samples)
	confusion := ComputeMetrics(samples, threshold)
	return Metrics{
		AP: summary.AP, ROCAUC: summary.ROCAUC, Brier: summary.Brier, ECE: summary.ECE,
		RecallAtFPR0001: summary.RecallAtFPR0001, RecallAtFPR001: summary.RecallAtFPR001,
		PrecisionAtRecall09: summary.PrecisionAtRecall09,
		Threshold:           threshold,
		Precision:           confusion.Precision, Recall: confusion.Recall, FPR: confusion.FPR,
		TP: confusion.TP, FP: confusion.FP, TN: confusion.TN, FN: confusion.FN,
	}
}

// Evaluate scores examples with an existing model and returns the summary at
// the model's threshold.
func Evaluate(model *Model, examples []Example) Metrics {
	if model == nil {
		return Metrics{}
	}
	samples := make([]ScoredSample, len(examples))
	for i, example := range examples {
		adjustment := model.Adjust(example.Tokens)
		samples[i] = ScoredSample{
			Score: adjustment.Probability, Label: example.Label == 1,
			Timestamp: example.CreatedAt, Source: string(example.LabelSource), MessageID: example.MessageKey,
		}
	}
	return computeMetrics(samples, model.Threshold)
}

// datasetHash identifies the training rows: sorted message keys with their
// labels and weights. Path and clock changes therefore do not affect it.
func datasetHash(examples []Example) string {
	lines := make([]string, len(examples))
	for i, example := range examples {
		lines[i] = fmt.Sprintf("%s|%d|%.4f|%s", example.MessageKey, example.Label, example.Weight, example.LabelSource)
	}
	sort.Strings(lines)
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// dot is the sparse dot product over deduplicated buckets.
func dot(weights []float64, buckets []int) float64 {
	var sum float64
	for _, bucket := range buckets {
		sum += weights[bucket]
	}
	return sum
}

func countPositives(examples []Example) int {
	n := 0
	for _, example := range examples {
		if example.Label == 1 {
			n++
		}
	}
	return n
}

func countNegatives(examples []Example) int {
	n := 0
	for _, example := range examples {
		if example.Label == 0 {
			n++
		}
	}
	return n
}

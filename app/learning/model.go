package learning

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"time"
)

// Model artifact contract.
const (
	// ModelSchema identifies the artifact document.
	ModelSchema = "mailhook.learning.model"
	// ModelKind is the only supported learner.
	ModelKind = "logistic_regression"
	// ModelVersion is the artifact version accepted by this build.
	ModelVersion = 1

	// MaxArtifactBytes caps an artifact file. A model is a few hundred KiB;
	// 8 MiB leaves room for a large vocabulary but bounds memory on load.
	MaxArtifactBytes = 8 << 20
	// MaxWeightAbs is the largest accepted absolute coefficient.
	MaxWeightAbs = 100
	// MaxWeights bounds the number of stored coefficients.
	MaxWeights = 1 << 20
	// MinDim and MaxDim bound the hashing dimension.
	MinDim = 256
	MaxDim = 1 << 20
)

// Metrics is the evaluation summary stored in the artifact and printed by the
// CLI. Threshold metrics are measured at Threshold.
type Metrics struct {
	AP                  float64 `json:"ap"`
	ROCAUC              float64 `json:"roc_auc"`
	Brier               float64 `json:"brier"`
	ECE                 float64 `json:"ece"`
	RecallAtFPR0001     float64 `json:"recall_at_fpr_0_001"`
	RecallAtFPR001      float64 `json:"recall_at_fpr_0_01"`
	PrecisionAtRecall09 float64 `json:"precision_at_recall_0_9"`

	Threshold float64 `json:"threshold"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	FPR       float64 `json:"fpr"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	TN        int     `json:"tn"`
	FN        int     `json:"fn"`
}

// TrainInfo records how the artifact was produced. It carries no duration or
// host data, so two identical training runs serialize identically.
type TrainInfo struct {
	Samples       int     `json:"samples"`
	Positives     int     `json:"positives"`
	Negatives     int     `json:"negatives"`
	Train         int     `json:"train"`
	Validation    int     `json:"validation"`
	Test          int     `json:"test"`
	Epochs        int     `json:"epochs"`
	BestEpoch     int     `json:"best_epoch"`
	EarlyStopped  bool    `json:"early_stopped"`
	Seed          int64   `json:"seed"`
	Split         string  `json:"split"`
	TrainFraction float64 `json:"train_fraction"`
	// Class weighting and the intercept shift applied after training.
	PosWeight      float64   `json:"pos_weight"`
	NegWeight      float64   `json:"neg_weight"`
	BiasCorrection float64   `json:"bias_correction"`
	Since          time.Time `json:"since"`
	Until          time.Time `json:"until"`
}

// Model is the serialized logistic-regression artifact. Weights are keyed by
// feature token (the value is the hashed bucket's coefficient); Features maps
// each token to its bucket so collisions are detectable and explainable.
type Model struct {
	Schema    string             `json:"schema"`
	Kind      string             `json:"kind"`
	Version   int                `json:"version"`
	CreatedAt time.Time          `json:"created_at"`
	Hash      string             `json:"hash,omitempty"`
	Dim       int                `json:"dim"`
	Bias      float64            `json:"bias"`
	Threshold float64            `json:"threshold"`
	MaxAdjust float64            `json:"max_adjust"`
	L2        float64            `json:"l2"`
	Weights   map[string]float64 `json:"weights"`
	Features  map[string]int     `json:"features"`
	Metrics   Metrics            `json:"metrics"`
	Train     TrainInfo          `json:"train"`
	Checksum  string             `json:"checksum"`
}

// Contribution is one feature's share of a model score, for analyst display.
type Contribution struct {
	Token  string  `json:"token"`
	Weight float64 `json:"weight"`
}

// Adjustment is the runtime output for one message.
type Adjustment struct {
	Probability   float64        `json:"probability"`
	Delta         float64        `json:"delta"`
	Contributions []Contribution `json:"contributions"`
}

// ComputeChecksum hashes the canonical JSON of the artifact with the checksum
// field cleared. encoding/json sorts map keys, so the digest is stable across
// processes and map insertion orders.
func (m *Model) ComputeChecksum() (string, error) {
	if m == nil {
		return "", fmt.Errorf("learning: nil model")
	}
	copied := *m
	copied.Checksum = ""
	raw, err := json.Marshal(&copied)
	if err != nil {
		return "", fmt.Errorf("learning: checksum marshal: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Validate enforces the artifact contract. It is deliberately strict: an
// artifact is untrusted input from an operator's disk, and a malformed weight
// must never reach the scoring path.
func (m *Model) Validate() error {
	if m == nil {
		return fmt.Errorf("learning: nil model")
	}
	if m.Schema != ModelSchema {
		return fmt.Errorf("learning: schema %q, want %q", m.Schema, ModelSchema)
	}
	if m.Kind != ModelKind {
		return fmt.Errorf("learning: kind %q, want %q", m.Kind, ModelKind)
	}
	if m.Version != ModelVersion {
		return fmt.Errorf("learning: version %d, want %d", m.Version, ModelVersion)
	}
	if m.Dim < MinDim || m.Dim > MaxDim || m.Dim&(m.Dim-1) != 0 {
		return fmt.Errorf("learning: dim %d must be a power of two in [%d, %d]", m.Dim, MinDim, MaxDim)
	}
	if !finite(m.Bias) || math.Abs(m.Bias) > MaxWeightAbs {
		return fmt.Errorf("learning: bias %v is not finite or exceeds %d", m.Bias, MaxWeightAbs)
	}
	if !finite(m.Threshold) || m.Threshold < 0 || m.Threshold > 1 {
		return fmt.Errorf("learning: threshold %v must be in [0,1]", m.Threshold)
	}
	if !finite(m.MaxAdjust) || m.MaxAdjust < 0 || m.MaxAdjust > 20 {
		return fmt.Errorf("learning: max_adjust %v must be in [0,20]", m.MaxAdjust)
	}
	if !finite(m.L2) || m.L2 < 0 || m.L2 > 1 {
		return fmt.Errorf("learning: l2 %v must be in [0,1]", m.L2)
	}
	if m.Hash != "" {
		if raw, err := hex.DecodeString(m.Hash); err != nil || len(raw) != sha256.Size {
			return fmt.Errorf("learning: hash must be a sha256 hex digest")
		}
	}
	if len(m.Weights) == 0 || len(m.Weights) > MaxWeights {
		return fmt.Errorf("learning: weights must contain 1..%d entries, got %d", MaxWeights, len(m.Weights))
	}
	if len(m.Features) < len(m.Weights) {
		return fmt.Errorf("learning: features map (%d) is smaller than weights (%d)", len(m.Features), len(m.Weights))
	}
	for token, weight := range m.Weights {
		if token == "" {
			return fmt.Errorf("learning: empty weight token")
		}
		if !finite(weight) || math.Abs(weight) > MaxWeightAbs {
			return fmt.Errorf("learning: weight for %q is not finite or exceeds %d", token, MaxWeightAbs)
		}
		idx, ok := m.Features[token]
		if !ok {
			return fmt.Errorf("learning: weight token %q has no feature bucket", token)
		}
		if idx < 0 || idx >= m.Dim {
			return fmt.Errorf("learning: feature %q bucket %d outside [0,%d)", token, idx, m.Dim)
		}
	}
	for token, idx := range m.Features {
		if token == "" {
			return fmt.Errorf("learning: empty feature token")
		}
		if idx < 0 || idx >= m.Dim {
			return fmt.Errorf("learning: feature %q bucket %d outside [0,%d)", token, idx, m.Dim)
		}
	}
	for name, v := range map[string]float64{
		"ap": m.Metrics.AP, "roc_auc": m.Metrics.ROCAUC, "brier": m.Metrics.Brier, "ece": m.Metrics.ECE,
		"recall_at_fpr_0_001": m.Metrics.RecallAtFPR0001, "recall_at_fpr_0_01": m.Metrics.RecallAtFPR001,
		"precision_at_recall_0_9": m.Metrics.PrecisionAtRecall09,
		"precision":               m.Metrics.Precision, "recall": m.Metrics.Recall, "fpr": m.Metrics.FPR,
	} {
		if !finite(v) || v < 0 || v > 1 {
			return fmt.Errorf("learning: metric %s=%v must be finite and in [0,1]", name, v)
		}
	}
	sum, err := m.ComputeChecksum()
	if err != nil {
		return err
	}
	if m.Checksum != sum {
		return fmt.Errorf("learning: checksum mismatch (artifact %q, computed %q)", m.Checksum, sum)
	}
	return nil
}

// Marshal validates and serializes the artifact with its checksum filled in.
// The output is deterministic: sorted map keys, fixed indentation, trailing
// newline.
func (m *Model) Marshal() ([]byte, error) {
	sum, err := m.ComputeChecksum()
	if err != nil {
		return nil, err
	}
	copied := *m
	copied.Checksum = sum
	if err := copied.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(&copied, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Load reads and validates one artifact file. The size cap is enforced before
// parsing, and unknown fields are rejected so a typo in a hand-edited artifact
// cannot be silently ignored.
func Load(path string) (*Model, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied model artifact
	if err != nil {
		return nil, fmt.Errorf("learning: open model: %w", err)
	}
	defer f.Close() //nolint:errcheck
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("learning: stat model: %w", err)
	}
	if info.Size() > MaxArtifactBytes {
		return nil, fmt.Errorf("learning: model artifact is %d bytes, limit is %d", info.Size(), MaxArtifactBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxArtifactBytes+1))
	if err != nil {
		return nil, fmt.Errorf("learning: read model: %w", err)
	}
	return ParseModel(raw)
}

// ParseModel decodes and validates an artifact from bytes.
func ParseModel(raw []byte) (*Model, error) {
	if len(raw) > MaxArtifactBytes {
		return nil, fmt.Errorf("learning: model artifact is %d bytes, limit is %d", len(raw), MaxArtifactBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var model Model
	if err := dec.Decode(&model); err != nil {
		return nil, fmt.Errorf("learning: decode model: %w", err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("learning: trailing data after model artifact")
	}
	if err := model.Validate(); err != nil {
		return nil, err
	}
	return &model, nil
}

// Adjust scores one token set: the probability, the bounded delta the pipeline
// may apply, and the five strongest contributions. Tokens mapping to the same
// hashed bucket contribute once, exactly as during training.
func (m *Model) Adjust(tokens []string) Adjustment {
	if m == nil {
		return Adjustment{}
	}
	z := m.Bias
	seen := make(map[int]struct{}, len(tokens))
	contributions := make([]Contribution, 0, len(tokens))
	for _, token := range tokens {
		weight, ok := m.Weights[token]
		if !ok {
			continue
		}
		bucket := m.Features[token]
		if _, dup := seen[bucket]; dup {
			continue
		}
		seen[bucket] = struct{}{}
		z += weight
		contributions = append(contributions, Contribution{Token: token, Weight: weight})
	}
	sort.Slice(contributions, func(i, j int) bool {
		ai, aj := math.Abs(contributions[i].Weight), math.Abs(contributions[j].Weight)
		if ai != aj {
			return ai > aj
		}
		return contributions[i].Token < contributions[j].Token
	})
	if len(contributions) > 5 {
		contributions = contributions[:5]
	}
	probability := sigmoid(z)
	return Adjustment{Probability: probability, Delta: m.delta(probability), Contributions: contributions}
}

// delta maps a probability to a bounded adjustment. It is 0 exactly at the
// model threshold and reaches ±MaxAdjust at the extremes, so a confident model
// can move at most one configured step.
func (m *Model) delta(p float64) float64 {
	limit := m.MaxAdjust
	if limit < 0 {
		limit = 0
	}
	t := m.Threshold
	if t <= 0 {
		t = 0.5
	}
	if t >= 1 {
		t = 0.999999
	}
	var d float64
	if p >= t {
		d = limit * (p - t) / (1 - t)
	} else {
		d = limit * (p - t) / t
	}
	return clampFloat(d, -limit, limit)
}

// sigmoid is the logistic link, overflow-safe.
func sigmoid(z float64) float64 {
	if z >= 0 {
		return 1 / (1 + math.Exp(-z))
	}
	e := math.Exp(z)
	return e / (1 + e)
}

// logit is the inverse of sigmoid, clamped away from the infinities.
func logit(p float64) float64 {
	p = clampFloat(p, 1e-9, 1-1e-9)
	return math.Log(p / (1 - p))
}

// finite reports whether v is neither NaN nor an infinity.
func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// FNV1a is the 64-bit FNV-1a hash used for feature bucketing. It is exported so
// the CLI and tests can reproduce a bucket without the model artifact.
func FNV1a(s string) uint64 {
	const (
		offset = 14695981039346656037
		prime  = 1099511628211
	)
	h := uint64(offset)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime
	}
	return h
}

// Bucket maps a token to its hashing bucket.
func Bucket(token string, dim int) int {
	if dim <= 0 {
		return 0
	}
	// The modulo result is strictly below dim, and dim is a positive int, so
	// the conversion cannot overflow.
	return int(FNV1a(token) % uint64(dim)) // #nosec G115 -- remainder is bounded by dim, a positive int
}

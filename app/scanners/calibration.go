package scanners

import (
	"fmt"
	"math"
	"strings"
)

// PlattCalibration rescales a raw model probability so that it behaves like a
// calibrated probability. It is the classic two-parameter Platt scaling:
//
//	p' = sigmoid(A*logit(p) + B)
//
// A == 1, B == 0 is the identity. The zero value is also treated as the
// identity (A == 0), so an unconfigured calibration never changes a score.
// A is expected to be positive; a negative A means the model's scores are
// anti-correlated with the labels and should not be trusted.
type PlattCalibration struct {
	A float64 `json:"a"`
	B float64 `json:"b"`
}

// IdentityCalibration leaves scores unchanged.
var IdentityCalibration = PlattCalibration{A: 1}

// IsIdentity reports whether the calibration is a no-op.
func (c PlattCalibration) IsIdentity() bool {
	return c.A == 0 || (c.A == 1 && c.B == 0)
}

// Validate reports whether the calibration can be applied safely. The zero
// value ({}) is the identity and is valid. A non-zero calibration needs a
// finite, strictly positive A: a negative A inverts the score ranking, so
// benign URLs would be flagged and malicious ones cleared, and A == 0 with a
// non-zero B maps every score to the same constant.
func (c PlattCalibration) Validate() error {
	return ValidateCalibration(c)
}

// ValidateCalibration validates a Platt calibration. See
// PlattCalibration.Validate.
func ValidateCalibration(c PlattCalibration) error {
	if math.IsNaN(c.A) || math.IsInf(c.A, 0) || math.IsNaN(c.B) || math.IsInf(c.B, 0) {
		return fmt.Errorf("calibration A=%v B=%v: parameters must be finite", c.A, c.B)
	}
	if c.A == 0 && c.B == 0 {
		return nil // zero value: identity
	}
	if c.A <= 0 {
		return fmt.Errorf("calibration A=%v: A must be > 0 (a non-positive A inverts or flattens the ranking)", c.A)
	}
	return nil
}

// normalizeAIScannerName maps the accepted sub-scanner names onto "url"/"dga".
// It is shared by the ai scanner and the non-ai stub so both builds accept the
// same names.
func normalizeAIScannerName(name string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "url", "bert":
		return "url", true
	case "dga", "domain":
		return "dga", true
	default:
		return "", false
	}
}

// validateThreshold validates one decision threshold. It is shared by the ai
// scanner and the non-ai stub.
func validateThreshold(name string, v float64) error {
	if !(v > 0 && v < 1) {
		return fmt.Errorf("%s threshold must be in (0,1), got %g", name, v)
	}
	// The scanner stores float32: a value that rounds to 0 or 1 would disable
	// (or always fire) the detector even though the float64 input looked valid.
	if f := float32(v); f <= 0 || f >= 1 {
		return fmt.Errorf("%s threshold %g is not representable in (0,1)", name, v)
	}
	return nil
}

// Apply maps a raw probability through the calibration. Values outside [0,1]
// are clamped and the result is kept strictly inside (0,1); NaN is returned
// unchanged.
func (c PlattCalibration) Apply(p float64) float64 {
	if c.IsIdentity() || math.IsNaN(p) {
		return p
	}
	f := logit(clampProbability(p))
	return clampProbability(sigmoid(c.A*f + c.B))
}

// Inverse undoes Apply. It is mainly useful for tests and for recovering the
// raw score from a calibrated one. A == 0 is the identity and is returned as-is.
func (c PlattCalibration) Inverse(p float64) float64 {
	if c.IsIdentity() || c.A == 0 || math.IsNaN(p) {
		return p
	}
	f := logit(clampProbability(p))
	return sigmoid((f - c.B) / c.A)
}

// FitPlatt estimates Platt parameters from labelled scores with Newton's
// method, using Platt's smoothed targets. It returns IdentityCalibration when
// the samples are degenerate (no positives, no negatives or no spread).
func FitPlatt(samples []ScoredSample) PlattCalibration {
	var pos, neg int
	for _, s := range samples {
		if s.Label {
			pos++
		} else {
			neg++
		}
	}
	if pos == 0 || neg == 0 || len(samples) < 2 {
		return IdentityCalibration
	}

	// Smoothed targets (Platt 1999) avoid overfitting on small sample sets.
	tPos := float64(pos+1) / float64(pos+2)
	tNeg := 1.0 / float64(neg+2)

	a, b := 1.0, 0.0
	for iter := 0; iter < 100; iter++ {
		var g0, g1, h00, h01, h11 float64
		for _, s := range samples {
			f := logit(clampProbability(s.Score))
			q := sigmoid(a*f + b)
			t := tNeg
			if s.Label {
				t = tPos
			}
			d := q - t
			w := q * (1 - q)
			g0 += d * f
			g1 += d
			h00 += w * f * f
			h01 += w * f
			h11 += w
		}
		det := h00*h11 - h01*h01
		if math.Abs(det) < 1e-12 {
			break
		}
		dA := (h11*g0 - h01*g1) / det
		dB := (h00*g1 - h01*g0) / det
		a -= dA
		b -= dB
		if math.Abs(dA)+math.Abs(dB) < 1e-9 {
			break
		}
	}
	if math.IsNaN(a) || math.IsNaN(b) || math.IsInf(a, 0) || math.IsInf(b, 0) {
		return IdentityCalibration
	}
	return PlattCalibration{A: a, B: b}
}

func clampProbability(p float64) float64 {
	const eps = 1e-6
	switch {
	case p < eps:
		return eps
	case p > 1-eps:
		return 1 - eps
	default:
		return p
	}
}

func logit(p float64) float64 {
	return math.Log(p / (1 - p))
}

func sigmoid(x float64) float64 {
	return 1 / (1 + math.Exp(-x))
}

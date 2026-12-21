package scanners

import (
	"math"
	"math/rand"
	"testing"
)

func TestPlattCalibration_Identity(t *testing.T) {
	for _, c := range []PlattCalibration{{}, {A: 1}, IdentityCalibration} {
		if !c.IsIdentity() {
			t.Errorf("%+v should be the identity", c)
		}
		for _, p := range []float64{0, 0.25, 0.5, 0.999, 1} {
			if got := c.Apply(p); got != p {
				t.Errorf("%+v.Apply(%v) = %v, want unchanged", c, p, got)
			}
		}
	}
}

func TestPlattCalibration_Apply(t *testing.T) {
	// A=2 squares the odds: p=0.75 (odds 3) → odds 9 → 0.9.
	c := PlattCalibration{A: 2}
	if got := c.Apply(0.75); math.Abs(got-0.9) > 1e-9 {
		t.Errorf("Apply(0.75) = %v, want 0.9", got)
	}
	// A=1, B=1 shifts the logit: p=0.5 (logit 0) → sigmoid(1).
	c = PlattCalibration{A: 1, B: 1}
	if got, want := c.Apply(0.5), 1/(1+math.Exp(-1)); math.Abs(got-want) > 1e-9 {
		t.Errorf("Apply(0.5) = %v, want %v", got, want)
	}
}

func TestPlattCalibration_ClampsAndMonotonic(t *testing.T) {
	c := PlattCalibration{A: 5, B: -2}
	if got := c.Apply(0); got <= 0 || got >= 0.01 {
		t.Errorf("Apply(0) = %v, want a small positive probability", got)
	}
	if got := c.Apply(1); got >= 1 || got <= 0.99 {
		t.Errorf("Apply(1) = %v, want a probability below 1", got)
	}
	prev := -1.0
	for p := 0.0; p <= 1.0; p += 0.05 {
		got := c.Apply(p)
		if got < prev {
			t.Errorf("Apply is not monotonic at %v: %v < %v", p, got, prev)
		}
		prev = got
	}
}

func TestPlattCalibration_RoundTrip(t *testing.T) {
	c := PlattCalibration{A: 1.7, B: -0.4}
	for _, p := range []float64{0.01, 0.2, 0.5, 0.8, 0.99} {
		got := c.Inverse(c.Apply(p))
		if math.Abs(got-p) > 1e-6 {
			t.Errorf("Inverse(Apply(%v)) = %v, want %v", p, got, p)
		}
	}
}

func TestFitPlatt_RecoversKnownParameters(t *testing.T) {
	truth := PlattCalibration{A: 2, B: -0.5}
	rnd := rand.New(rand.NewSource(1))
	var samples []ScoredSample
	for i := 0; i < 2000; i++ {
		p := 0.02 + 0.96*float64(i)/1999
		samples = append(samples, ScoredSample{
			Score: p,
			Label: rnd.Float64() < truth.Apply(p),
		})
	}
	got := FitPlatt(samples)
	if math.Abs(got.A-truth.A) > 0.3 || math.Abs(got.B-truth.B) > 0.3 {
		t.Errorf("FitPlatt = %+v, want ≈ %+v", got, truth)
	}
}

func TestFitPlatt_Degenerate(t *testing.T) {
	allPositive := []ScoredSample{{Score: 0.9, Label: true}, {Score: 0.5, Label: true}}
	if got := FitPlatt(allPositive); !got.IsIdentity() {
		t.Errorf("FitPlatt(one class) = %+v, want identity", got)
	}
	if got := FitPlatt(nil); !got.IsIdentity() {
		t.Errorf("FitPlatt(nil) = %+v, want identity", got)
	}
}

func TestValidateThreshold(t *testing.T) {
	for _, v := range []float64{0.5, 0.92, 0.0001} {
		if err := validateThreshold("url", v); err != nil {
			t.Errorf("validateThreshold(%v) = %v, want nil", v, err)
		}
	}
	for _, v := range []float64{0, 1, -0.1, 1.1, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if err := validateThreshold("url", v); err == nil {
			t.Errorf("validateThreshold(%v) = nil, want an error", v)
		}
	}
	// float32 rounding must not turn a valid float64 into 1.
	if err := validateThreshold("url", 0.9999999999); err == nil {
		t.Errorf("validateThreshold(0.9999999999) = nil, want a representability error")
	}
}

func TestValidateCalibration(t *testing.T) {
	valid := []PlattCalibration{
		{}, {A: 1}, IdentityCalibration, {A: 2, B: -1}, {A: 0.5, B: 3},
	}
	for _, c := range valid {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v.Validate() = %v, want nil", c, err)
		}
	}
	invalid := []PlattCalibration{
		{A: -1},               // inverts the ranking
		{A: 0, B: 2},          // constant score
		{A: math.NaN()},       // non-finite
		{A: 1, B: math.NaN()}, // non-finite
		{A: math.Inf(1)},
		{A: 1, B: math.Inf(-1)},
	}
	for _, c := range invalid {
		if err := c.Validate(); err == nil {
			t.Errorf("%+v.Validate() = nil, want an error", c)
		}
	}
}

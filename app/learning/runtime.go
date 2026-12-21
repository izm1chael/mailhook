package learning

import (
	"fmt"
	"strings"
)

// Mode is how the learning model participates in a verdict.
type Mode string

const (
	// ModeOff disables the model entirely.
	ModeOff Mode = "off"
	// ModeShadow scores and records the would-be adjustment but never changes
	// the verdict.
	ModeShadow Mode = "shadow"
	// ModeEnforce lets a bounded adjustment move the action.
	ModeEnforce Mode = "enforce"
)

// ParseMode parses MAILHOOK_LEARNING_MODE. An empty value means off.
func ParseMode(raw string) (Mode, error) {
	switch mode := Mode(strings.ToLower(strings.TrimSpace(raw))); mode {
	case "", ModeOff:
		return ModeOff, nil
	case ModeShadow, ModeEnforce:
		return mode, nil
	default:
		return "", fmt.Errorf("learning: invalid mode %q (want off, shadow or enforce)", raw)
	}
}

// Runtime is the loaded model plus the deployment's operating limits. It is
// immutable after construction, so it is safe to share across pipeline
// goroutines.
type Runtime struct {
	Model     *Model
	Mode      Mode
	MaxAdjust float64
	MinProb   float64
}

// Enabled reports whether the runtime can score at all.
func (r *Runtime) Enabled() bool {
	return r != nil && r.Model != nil && r.Mode != ModeOff && r.Mode != ""
}

// Limit is the effective adjustment cap: the deployment setting, never above
// the artifact's own cap.
func (r *Runtime) Limit() float64 {
	if r == nil || r.Model == nil {
		return 0
	}
	limit := r.MaxAdjust
	if limit < 0 {
		limit = 0
	}
	if limit > r.Model.MaxAdjust {
		limit = r.Model.MaxAdjust
	}
	return limit
}

// Adjust scores tokens and clamps the delta to the effective limit.
func (r *Runtime) Adjust(tokens []string) Adjustment {
	if r == nil || r.Model == nil {
		return Adjustment{}
	}
	adjustment := r.Model.Adjust(tokens)
	limit := r.Limit()
	adjustment.Delta = clampFloat(adjustment.Delta, -limit, limit)
	return adjustment
}

// Confident reports whether a probability clears the deployment's minimum.
func (r *Runtime) Confident(probability float64) bool {
	return r != nil && probability >= r.MinProb
}

// RuntimeOptions configures LoadRuntime.
type RuntimeOptions struct {
	// DataDir locates the artifact store when ModelPath is empty.
	DataDir string
	// ModelPath is an explicit artifact file (MAILHOOK_LEARNING_MODEL).
	ModelPath string
	Mode      Mode
	MaxAdjust float64
	MinProb   float64
}

// LoadRuntime loads and validates the configured artifact. A missing active
// pointer is an error: enabling learning without promoting a model is a
// configuration mistake the operator must see (the caller logs and disables
// learning rather than stopping mail processing).
func LoadRuntime(opts RuntimeOptions) (*Runtime, error) {
	var (
		model *Model
		err   error
	)
	if opts.ModelPath != "" {
		model, err = Load(opts.ModelPath)
	} else {
		if strings.TrimSpace(opts.DataDir) == "" {
			return nil, fmt.Errorf("learning: no model path and no data directory")
		}
		model, _, err = NewStore(opts.DataDir).ActiveModel()
	}
	if err != nil {
		return nil, err
	}
	mode := opts.Mode
	if mode == "" {
		mode = ModeOff
	}
	return &Runtime{Model: model, Mode: mode, MaxAdjust: opts.MaxAdjust, MinProb: opts.MinProb}, nil
}

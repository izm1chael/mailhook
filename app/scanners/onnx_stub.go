//go:build !ai

package scanners

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

// ONNXScanner is a no-op stub compiled when the 'ai' build tag is absent.
// It satisfies the pipeline.Scanner interface so main.go can unconditionally
// include it in the scanner slice.
type ONNXScanner struct{}

func NewONNXScanner(_ *config.Config, _ *slog.Logger) (*ONNXScanner, error) {
	return &ONNXScanner{}, nil
}

func (o *ONNXScanner) Name() string { return "onnx" }

func (o *ONNXScanner) Scan(_ context.Context, _ *pipeline.Email) pipeline.ScanResult {
	return pipeline.ScanResult{Scanner: "onnx", Verdict: "skip", Detail: "ai build tag not set"}
}

func (o *ONNXScanner) Close() {}

func (o *ONNXScanner) SetEnabled(_ bool) {}

func (o *ONNXScanner) IsEnabled() bool { return false }

// SetCalibration mirrors the ai build's API; without models there is nothing
// to calibrate.
func (o *ONNXScanner) SetCalibration(_ PlattCalibration) {}

// SetCalibrationFor mirrors the ai build's API.
func (o *ONNXScanner) SetCalibrationFor(scanner string, c PlattCalibration) error {
	if _, ok := normalizeAIScannerName(scanner); !ok {
		return fmt.Errorf("unknown AI sub-scanner %q (want url or dga)", scanner)
	}
	return ValidateCalibration(c)
}

// CalibrationFor mirrors the ai build's API.
func (o *ONNXScanner) CalibrationFor(_ string) (PlattCalibration, error) {
	return PlattCalibration{}, nil
}

// Calibration mirrors the ai build's API.
func (o *ONNXScanner) Calibration() PlattCalibration { return PlattCalibration{} }

// SetThresholds mirrors the ai build's API.
func (o *ONNXScanner) SetThresholds(bert, dga float64) error {
	if err := validateThreshold("url", bert); err != nil {
		return err
	}
	return validateThreshold("dga", dga)
}

// Thresholds mirrors the ai build's API.
func (o *ONNXScanner) Thresholds() (bert, dga float64) { return 0, 0 }

// SetRequireModels mirrors the ai build's API; the stub never loads models.
func (o *ONNXScanner) SetRequireModels(_ bool) {}

// RequireModels mirrors the ai build's API.
func (o *ONNXScanner) RequireModels() bool { return false }

// ONNXStats mirrors the ai build's counter snapshot.
type ONNXStats struct {
	TruncatedURLs   int64 `json:"truncated_urls"`
	IDNURLs         int64 `json:"idn_urls"`
	Greylisted      int64 `json:"greylisted"`
	InferenceErrors int64 `json:"inference_errors"`
}

// Stats mirrors the ai build's API.
func (o *ONNXScanner) Stats() ONNXStats { return ONNXStats{} }

// ModelChecksums mirrors the ai build's API.
func (o *ONNXScanner) ModelChecksums() map[string]string { return nil }

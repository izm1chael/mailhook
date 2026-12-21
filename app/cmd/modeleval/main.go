//go:build ai

// Command modeleval evaluates the embedded ONNX models against a labelled
// sample file and sweeps decision thresholds.
//
// Usage (run from the app/ directory):
//
//	go run -tags ai ./cmd/modeleval
//	go run -tags ai ./cmd/modeleval -samples my_samples.jsonl -json -pr -roc -ece
//	go run -tags ai ./cmd/modeleval -split time -bootstrap 500 -base-rate 0.01
//	go run -tags ai ./cmd/modeleval -per-source -email-level
//	go run -tags ai ./cmd/modeleval -compare old.json new.json
//
// Sample file formats (kind and metadata are optional; kind defaults to url):
//
//	CSV:   value,label[,kind[,timestamp[,source[,campaign[,sender[,message_id]]]]]]
//	JSONL: {"value":"...","label":true,"kind":"url","timestamp":"...","source":"...",
//	        "campaign":"...","sender":"...","message_id":"..."}
//
// A CSV header row makes columns order-independent. label accepts 1/0,
// true/false or malicious/benign (case-insensitive); kind is url or domain.
//
// When the ONNX models or libonnxruntime are unavailable the command prints a
// clear message and exits successfully (a skip, not a failure). Bad input and
// unusable flags exit with status 1.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/scanners"
)

const (
	defaultSamplesFile = "scanners/testdata/ai_eval_samples.csv"
	defaultSeed        = 42
)

type options struct {
	samples   string
	model     string
	modelsDir string
	fprCap    float64
	min       float64
	max       float64
	step      float64
	plattA    float64
	plattB    float64
	fit       bool
	json      bool

	split      string
	seed       int64
	trainFrac  float64
	bootstrap  int
	baseRate   float64
	roc        bool
	pr         bool
	ece        bool
	perSource  bool
	emailLevel bool
	compare    string
	compareNew string

	conformal     bool
	alpha         float64
	requireModels bool
	golden        string
	tolerance     float64
}

type modelReport struct {
	Model       string                      `json:"model"`
	Scored      int                         `json:"scored"`
	Positives   int                         `json:"positives"`
	Negatives   int                         `json:"negatives"`
	Skipped     int                         `json:"skipped"`
	Errors      int                         `json:"errors"`
	Rows        []scanners.ThresholdMetrics `json:"rows"`
	Recommended *scanners.ThresholdMetrics  `json:"recommended,omitempty"`
	Fitted      *scanners.PlattCalibration  `json:"fitted_calibration,omitempty"`
	Summary     *scanners.SummaryMetrics    `json:"summary,omitempty"`
	Bootstrap   *scanners.BootstrapSummary  `json:"bootstrap,omitempty"`
	BaseRate    *baseRateReport             `json:"base_rate,omitempty"`
	PerSource   []sourceReport              `json:"per_source,omitempty"`
	EmailLevel  *emailLevelReport           `json:"email_level,omitempty"`
	PRCurve     []scanners.CurvePoint       `json:"pr_curve,omitempty"`
	ROCCurve    []scanners.CurvePoint       `json:"roc_curve,omitempty"`
	Reliability []scanners.CalibrationBin   `json:"reliability,omitempty"`
	// AdaptiveReliability uses equal-mass bins; Conformal is the threshold
	// chosen at the target FPR instead of the sweep.
	AdaptiveReliability []scanners.CalibrationBin `json:"adaptive_reliability,omitempty"`
	Conformal           *scanners.ConformalResult `json:"conformal,omitempty"`
	ConformalError      string                    `json:"conformal_error,omitempty"`
	// Samples are kept in the JSON report so a later run can be compared
	// with -compare (paired McNemar needs the per-sample outcomes) and with
	// -golden (per-sample score regression).
	Samples []scanners.ScoredSample `json:"samples,omitempty"`
}

// baseRateReport is the evaluation reweighted to a target prevalence.
type baseRateReport struct {
	Prevalence float64 `json:"prevalence"`
	AP         float64 `json:"ap"`
	Precision  float64 `json:"precision"` // at the recommended threshold
}

// sourceReport is one row of the -per-source breakdown.
type sourceReport struct {
	Source          string  `json:"source"`
	Scored          int     `json:"scored"`
	Positives       int     `json:"positives"`
	AP              float64 `json:"ap"`
	Brier           float64 `json:"brier"`
	RecallAtFPR0001 float64 `json:"recall_at_fpr_0_001"`
	FPRAtThreshold  float64 `json:"fpr_at_threshold"`
}

// emailLevelReport aggregates URL samples per message before scoring.
type emailLevelReport struct {
	URLSamples  int                        `json:"url_samples"`
	Messages    int                        `json:"messages"`
	Summary     scanners.SummaryMetrics    `json:"summary"`
	AtThreshold *scanners.ThresholdMetrics `json:"at_threshold,omitempty"`
}

type splitReport struct {
	Mode  string `json:"mode"`
	Seed  int64  `json:"seed"`
	Train int    `json:"train"`
	Test  int    `json:"test"`
}

type report struct {
	// Schema identifies the report/golden format.
	Schema string `json:"schema"`
	// ModelChecksums are the SHA-256 digests of the loaded model files
	// (url_model, url_tokenizer, dga_model). A golden comparison rejects a
	// report scored with different weights.
	ModelChecksums map[string]string `json:"model_checksums,omitempty"`
	// CorpusDigest is the SHA-256 of the sample file, so a golden report is
	// tied to the corpus it was produced from.
	CorpusDigest string                    `json:"corpus_digest,omitempty"`
	SamplesFile  string                    `json:"samples_file"`
	Samples      int                       `json:"samples"`
	FPRCap       float64                   `json:"fpr_cap"`
	Sweep        sweepRange                `json:"sweep"`
	Calibration  scanners.PlattCalibration `json:"calibration"`
	Split        *splitReport              `json:"split,omitempty"`
	BaseRate     float64                   `json:"base_rate,omitempty"`
	Bootstrap    int                       `json:"bootstrap"`
	Models       []modelReport             `json:"models"`
	Comparison   *comparisonReport         `json:"comparison,omitempty"`
}

// aiEvalSchema is the version of the modeleval report and golden format.
const aiEvalSchema = "mailhook.ai.eval/v1"

type sweepRange struct {
	Min  float64 `json:"min"`
	Max  float64 `json:"max"`
	Step float64 `json:"step"`
}

// comparisonReport is the output of -compare.
type comparisonReport struct {
	Old    string            `json:"old"`
	New    string            `json:"new"`
	Models []modelComparison `json:"models"`
}

type modelComparison struct {
	Model      string                   `json:"model"`
	Threshold  float64                  `json:"threshold"`
	Paired     int                      `json:"paired"`
	McNemar    *scanners.McNemarResult  `json:"mcnemar,omitempty"`
	OldSummary *scanners.SummaryMetrics `json:"old_summary,omitempty"`
	NewSummary *scanners.SummaryMetrics `json:"new_summary,omitempty"`
}

func main() {
	var o options
	flag.StringVar(&o.samples, "samples", defaultSamplesFile, "labelled samples (.csv or .jsonl)")
	flag.StringVar(&o.model, "model", "auto", "which model to run: auto (per sample kind), url or dga")
	flag.StringVar(&o.modelsDir, "models-dir", "", "model directory fallback when models are not embedded (MAILHOOK_ONNX_MODELS_DIR)")
	flag.Float64Var(&o.fprCap, "fpr-cap", 0.001, "maximum false-positive rate for the recommended threshold")
	flag.Float64Var(&o.min, "min", 0.05, "lowest threshold in the sweep")
	flag.Float64Var(&o.max, "max", 0.95, "highest threshold in the sweep")
	flag.Float64Var(&o.step, "step", 0.05, "threshold sweep step")
	flag.Float64Var(&o.plattA, "platt-a", 0, "Platt slope A (0 = identity)")
	flag.Float64Var(&o.plattB, "platt-b", 0, "Platt intercept B")
	flag.BoolVar(&o.fit, "fit", false, "also fit and print Platt calibration parameters")
	flag.BoolVar(&o.json, "json", false, "emit JSON instead of markdown")

	flag.StringVar(&o.split, "split", "none", "held-out split evaluated as test: none, random, time or group")
	flag.Int64Var(&o.seed, "seed", defaultSeed, "seed for splits and bootstrap (deterministic)")
	flag.Float64Var(&o.trainFrac, "train-fraction", 0.5, "fraction of samples used for training when -split is set")
	flag.IntVar(&o.bootstrap, "bootstrap", scanners.DefaultBootstrapN, "bootstrap resamples for confidence intervals (0 disables)")
	flag.Float64Var(&o.baseRate, "base-rate", 0, "target positive prevalence for base-rate reweighting (0 disables)")
	flag.BoolVar(&o.roc, "roc", false, "print the ROC curve")
	flag.BoolVar(&o.pr, "pr", false, "print the precision-recall curve")
	flag.BoolVar(&o.ece, "ece", false, "print the calibration (reliability) bins")
	flag.BoolVar(&o.perSource, "per-source", false, "break metrics down by sample source")
	flag.BoolVar(&o.emailLevel, "email-level", false, "aggregate URL samples per email (message id) before metrics")
	flag.StringVar(&o.compare, "compare", "", "compare a previous JSON report: -compare old.json [new.json]")
	flag.BoolVar(&o.conformal, "conformal", false, "choose the threshold by split-conformal calibration instead of the sweep")
	flag.Float64Var(&o.alpha, "alpha", 0.05, "target false-positive rate for -conformal")
	flag.BoolVar(&o.requireModels, "require-models", false, "fail (exit non-zero) when ONNX Runtime or the models are unavailable instead of skipping")
	flag.StringVar(&o.golden, "golden", "", "compare this run against a golden JSON report")
	flag.Float64Var(&o.tolerance, "tolerance", 1e-6, "per-sample score tolerance for -golden")
	flag.Parse()

	if o.compare != "" {
		switch flag.NArg() {
		case 0:
		case 1:
			o.compareNew = flag.Arg(0)
		default:
			fmt.Fprintln(os.Stderr, "modeleval: -compare takes at most two files: -compare old.json [new.json]")
			os.Exit(1)
		}
	} else if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "modeleval: unexpected arguments: %v\n", flag.Args())
		os.Exit(1)
	}

	if err := run(o, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "modeleval: %v\n", err)
		os.Exit(1)
	}
}

func run(o options, stdout, stderr io.Writer) error {
	switch o.model {
	case "auto", "url", "dga":
	default:
		return fmt.Errorf("invalid -model %q (want auto, url or dga)", o.model)
	}
	if o.step <= 0 {
		return fmt.Errorf("-step must be positive")
	}
	if o.fprCap < 0 || o.fprCap > 1 {
		return fmt.Errorf("-fpr-cap must be between 0 and 1")
	}
	if o.baseRate < 0 || o.baseRate >= 1 {
		return fmt.Errorf("-base-rate must be in [0,1)")
	}
	if o.bootstrap < 0 {
		return fmt.Errorf("-bootstrap must be >= 0")
	}
	if o.tolerance < 0 {
		return fmt.Errorf("-tolerance must be >= 0")
	}
	if o.conformal && !(o.alpha > 0 && o.alpha < 1) {
		return fmt.Errorf("-alpha must be in (0,1) when -conformal is set")
	}
	split, err := scanners.ParseSplitMode(o.split)
	if err != nil {
		return err
	}

	// Two saved reports compare offline: no models or samples needed.
	if o.compare != "" && o.compareNew != "" {
		oldRep, err := readReport(o.compare)
		if err != nil {
			return err
		}
		newRep, err := readReport(o.compareNew)
		if err != nil {
			return err
		}
		cmp := compareReports(o.compare, oldRep, o.compareNew, newRep)
		if o.json {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(cmp)
		}
		return writeComparisonMarkdown(stdout, cmp)
	}

	samples, err := scanners.ReadEvalSamples(o.samples)
	if err != nil {
		return fmt.Errorf("read samples: %w", err)
	}

	// With a split, Platt calibration is fitted on train and every reported
	// metric is computed on the held-out test window.
	train := samples
	var splitInfo *splitReport
	if split != scanners.SplitNone {
		train, samples, err = scanners.SplitSamples(samples, split, o.trainFrac, o.seed)
		if err != nil {
			return fmt.Errorf("split samples: %w", err)
		}
		splitInfo = &splitReport{Mode: string(split), Seed: o.seed, Train: len(train), Test: len(samples)}
	}

	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	cfg := &config.Config{ONNXModelsDir: o.modelsDir}
	scanner, err := scanners.NewONNXScannerWithOptions(cfg, log, scanners.WithRequireModels(o.requireModels))
	if err != nil {
		if o.requireModels {
			return fmt.Errorf("models required but unavailable: %w", err)
		}
		fmt.Fprintf(stderr, "modeleval: skipped: ONNX Runtime unavailable: %v\n", err)
		fmt.Fprintln(stderr, "modeleval: install onnxruntime or set ONNXRUNTIME_LIB_PATH, then retry")
		return nil
	}
	defer scanner.Close()

	if !scanner.HasURLModel() && !scanner.HasDGAModel() {
		if o.requireModels {
			return fmt.Errorf("models required but no ONNX models loaded (run 'make models-bert models-dga' or set MAILHOOK_ONNX_MODELS_DIR)")
		}
		fmt.Fprintln(stderr, "modeleval: skipped: no ONNX models loaded (run 'make models-bert models-dga' or set MAILHOOK_ONNX_MODELS_DIR)")
		return nil
	}

	requested := scanners.PlattCalibration{A: o.plattA, B: o.plattB}
	if err := scanners.ValidateCalibration(requested); err != nil {
		return err
	}

	trainRuns := scoreEvalSamples(train, o, scanner, stderr)
	testRuns := trainRuns
	if split != scanners.SplitNone {
		testRuns = scoreEvalSamples(samples, o, scanner, stderr)
	}

	rep := report{
		Schema:         aiEvalSchema,
		ModelChecksums: scanner.ModelChecksums(),
		CorpusDigest:   fileSHA256(o.samples),
		SamplesFile:    o.samples,
		Samples:        len(samples),
		FPRCap:         o.fprCap,
		Sweep:          sweepRange{Min: o.min, Max: o.max, Step: o.step},
		Calibration:    requested,
		Split:          splitInfo,
		BaseRate:       o.baseRate,
		Bootstrap:      o.bootstrap,
	}
	for _, kind := range []scanners.EvalKind{scanners.EvalKindURL, scanners.EvalKindDomain} {
		r := testRuns[kind]
		if r == nil || (len(r.scored) == 0 && r.skipped == 0 && r.failures == 0) {
			continue // no samples of this kind in the file
		}
		applied, err := applyCalibration(trainScores(trainRuns, kind), r.scored, requested, o.fit)
		if err != nil {
			return err
		}
		mr := buildModelReport(kind, r.scored, o)
		mr.Skipped = r.skipped
		mr.Errors = r.failures
		if o.fit {
			fitted := applied
			mr.Fitted = &fitted
		}
		rep.Models = append(rep.Models, mr)
	}
	if o.compare != "" {
		oldRep, err := readReport(o.compare)
		if err != nil {
			return err
		}
		cmp := compareReports(o.compare, oldRep, "current run", rep)
		rep.Comparison = &cmp
	}

	if o.golden != "" {
		golden, err := readReport(o.golden)
		if err != nil {
			return err
		}
		if err := compareGoldenReport(golden, rep, o.tolerance); err != nil {
			return fmt.Errorf("golden %s: %w", o.golden, err)
		}
		fmt.Fprintf(stdout, "golden %s: OK (%d models, tolerance %g)\n", o.golden, len(rep.Models), o.tolerance)
	}

	if o.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	return writeMarkdown(stdout, rep)
}

// fileSHA256 returns the hex SHA-256 of a file, or "" when it cannot be read.
func fileSHA256(path string) string {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied evaluation input
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

// compareGoldenReport checks a fresh report against a golden one: the model
// checksums must match, per-sample scores must be within tolerance and the
// aggregate metrics must be exactly equal. A golden report with no models is
// rejected so a placeholder can never make CI pass silently.
func compareGoldenReport(golden, current report, tolerance float64) error {
	if tolerance < 0 {
		return fmt.Errorf("tolerance must be >= 0, got %g", tolerance)
	}
	if golden.Schema != "" && golden.Schema != current.Schema {
		return fmt.Errorf("schema mismatch: golden %q, current %q", golden.Schema, current.Schema)
	}
	for role, want := range golden.ModelChecksums {
		if got := current.ModelChecksums[role]; got != want {
			return fmt.Errorf("model checksum mismatch for %s: golden %s, current %s", role, want, got)
		}
	}
	if golden.CorpusDigest != "" && current.CorpusDigest != "" && golden.CorpusDigest != current.CorpusDigest {
		return fmt.Errorf("corpus digest mismatch: golden %s, current %s", golden.CorpusDigest, current.CorpusDigest)
	}
	if len(golden.Models) == 0 {
		return fmt.Errorf("golden report has no models")
	}
	currentModels := make(map[string]modelReport, len(current.Models))
	for _, m := range current.Models {
		currentModels[m.Model] = m
	}
	for _, g := range golden.Models {
		c, ok := currentModels[g.Model]
		if !ok {
			return fmt.Errorf("model %q missing from current report", g.Model)
		}
		if len(g.Samples) != len(c.Samples) {
			return fmt.Errorf("model %q: %d samples, golden has %d", g.Model, len(c.Samples), len(g.Samples))
		}
		for i := range g.Samples {
			gs, cs := g.Samples[i], c.Samples[i]
			if gs.Label != cs.Label {
				return fmt.Errorf("model %q sample %d: label %v, golden %v", g.Model, i, cs.Label, gs.Label)
			}
			if d := math.Abs(gs.Score - cs.Score); d > tolerance {
				return fmt.Errorf("model %q sample %d: score %.12g, golden %.12g (diff %.3g > tolerance %g)",
					g.Model, i, cs.Score, gs.Score, d, tolerance)
			}
		}
		if g.Summary != nil {
			if c.Summary == nil {
				return fmt.Errorf("model %q: summary missing from current report", g.Model)
			}
			if *g.Summary != *c.Summary {
				return fmt.Errorf("model %q: aggregate metrics changed: current %+v, golden %+v", g.Model, *c.Summary, *g.Summary)
			}
		}
		if g.Recommended != nil {
			if c.Recommended == nil || c.Recommended.Threshold != g.Recommended.Threshold {
				return fmt.Errorf("model %q: recommended threshold changed", g.Model)
			}
		}
	}
	return nil
}

// scoreEvalSamples runs the models over samples and returns raw (uncalibrated)
// scores per sub-scanner. Calibration is applied by the caller so a split can
// fit on train and evaluate on test.
func scoreEvalSamples(samples []scanners.EvalSample, o options, scanner *scanners.ONNXScanner, stderr io.Writer) map[scanners.EvalKind]*scoredRun {
	runs := map[scanners.EvalKind]*scoredRun{
		scanners.EvalKindURL:    {kind: scanners.EvalKindURL},
		scanners.EvalKindDomain: {kind: scanners.EvalKindDomain},
	}
	for _, sample := range samples {
		kind := sample.Kind
		switch o.model {
		case "url":
			kind = scanners.EvalKindURL
		case "dga":
			kind = scanners.EvalKindDomain
		}
		run := runs[kind]
		if run == nil {
			continue
		}

		var score float64
		var err error
		switch kind {
		case scanners.EvalKindURL:
			if !scanner.HasURLModel() {
				run.skipped++
				continue
			}
			score, err = scanner.ScoreURL(sample.Value)
		case scanners.EvalKindDomain:
			if !scanner.HasDGAModel() {
				run.skipped++
				continue
			}
			score, err = scanner.ScoreDomain(domainOf(sample.Value))
		}
		if err != nil {
			run.failures++
			fmt.Fprintf(stderr, "modeleval: %s sample %q: %v\n", kind, sample.Value, err)
			continue
		}
		run.scored = append(run.scored, scanners.ScoredSample{
			Score:     score,
			Label:     sample.Label,
			MessageID: sample.MessageID,
			Timestamp: sample.Timestamp,
			Source:    sample.Source,
			Campaign:  sample.Campaign,
			Sender:    sample.Sender,
		})
	}
	return runs
}

// trainScores returns the raw training scores of one model.
func trainScores(runs map[scanners.EvalKind]*scoredRun, kind scanners.EvalKind) []scanners.ScoredSample {
	if r := runs[kind]; r != nil {
		return r.scored
	}
	return nil
}

// applyCalibration picks the calibration for one model and applies it to the
// reported (test) scores in place. With fit it estimates Platt parameters on
// the training scores (never on the test window); otherwise it uses the
// requested calibration. The training slice is not modified.
func applyCalibration(train, test []scanners.ScoredSample, requested scanners.PlattCalibration, fit bool) (scanners.PlattCalibration, error) {
	applied := requested
	if fit {
		applied = scanners.FitPlatt(train)
	}
	if err := scanners.ValidateCalibration(applied); err != nil {
		return applied, err
	}
	for i := range test {
		test[i].Score = applied.Apply(test[i].Score)
	}
	return applied, nil
}

type scoredRun struct {
	kind     scanners.EvalKind
	scored   []scanners.ScoredSample
	skipped  int
	failures int
}

// buildModelReport computes every requested view of one model's scored
// samples. It is pure so it can be tested without ONNX Runtime.
func buildModelReport(kind scanners.EvalKind, scored []scanners.ScoredSample, o options) modelReport {
	mr := modelReport{Model: string(kind), Scored: len(scored)}
	for _, s := range scored {
		if s.Label {
			mr.Positives++
		} else {
			mr.Negatives++
		}
	}
	mr.Rows = scanners.SweepThresholds(scored, o.min, o.max, o.step)
	if rec, ok := scanners.RecommendThreshold(mr.Rows, o.fprCap); ok {
		mr.Recommended = &rec
	}
	summary := scanners.ComputeSummary(scored)
	mr.Summary = &summary
	if o.bootstrap > 0 {
		bs := scanners.BootstrapSummaryMetrics(scored, o.bootstrap, o.seed)
		mr.Bootstrap = &bs
	}
	if o.baseRate > 0 {
		br := &baseRateReport{
			Prevalence: o.baseRate,
			AP:         scanners.AveragePrecisionAtPrevalence(scored, o.baseRate),
		}
		if mr.Recommended != nil && mr.Scored > 0 {
			br.Precision = scanners.ReweightPrecision(mr.Recommended.Precision, mr.Recommended.Recall,
				float64(mr.Positives)/float64(mr.Scored), o.baseRate)
		}
		mr.BaseRate = br
	}
	if o.perSource {
		mr.PerSource = perSourceReports(scored, mr.Recommended)
	}
	if o.emailLevel && kind == scanners.EvalKindURL {
		agg := scanners.AggregateByEmail(scored)
		el := &emailLevelReport{URLSamples: len(scored), Messages: len(agg), Summary: scanners.ComputeSummary(agg)}
		if mr.Recommended != nil {
			m := scanners.ComputeMetrics(agg, mr.Recommended.Threshold)
			el.AtThreshold = &m
		}
		mr.EmailLevel = el
	}
	if o.pr {
		mr.PRCurve = scanners.PRPoints(scored)
	}
	if o.roc {
		mr.ROCCurve = scanners.ROCPoints(scored)
	}
	if o.ece {
		mr.Reliability = scanners.ReliabilityBins(scored, scanners.DefaultECEBins)
		mr.AdaptiveReliability = scanners.AdaptiveReliabilityBins(scored, scanners.DefaultECEBins)
	}
	if o.conformal {
		res, err := scanners.ConformalThreshold(scored, o.alpha)
		if err != nil {
			mr.ConformalError = err.Error()
		} else {
			mr.Conformal = &res
		}
	}
	mr.Samples = scored
	return mr
}

// perSourceReports breaks metrics down by sample source.
func perSourceReports(scored []scanners.ScoredSample, rec *scanners.ThresholdMetrics) []sourceReport {
	groups := make(map[string][]scanners.ScoredSample)
	var keys []string
	for _, s := range scored {
		k := s.Source
		if k == "" {
			k = "(unspecified)"
		}
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], s)
	}
	sort.Strings(keys)
	out := make([]sourceReport, 0, len(keys))
	for _, k := range keys {
		g := groups[k]
		r := sourceReport{
			Source: k,
			Scored: len(g),
			AP:     scanners.AveragePrecision(g),
			Brier:  scanners.BrierScore(g),
		}
		for _, s := range g {
			if s.Label {
				r.Positives++
			}
		}
		if v, _, ok := scanners.RecallAtFPR(g, 0.001); ok {
			r.RecallAtFPR0001 = v
		}
		if rec != nil {
			r.FPRAtThreshold = scanners.ComputeMetrics(g, rec.Threshold).FPR
		}
		out = append(out, r)
	}
	return out
}

// domainOf turns a URL into its hostname; a bare domain is returned as-is.
func domainOf(value string) string {
	if !strings.Contains(value, "://") {
		return value
	}
	if u, err := url.Parse(value); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return value
}

// readReport loads a JSON report written by an earlier run.
func readReport(path string) (report, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied evaluation input
	if err != nil {
		return report{}, fmt.Errorf("read report %s: %w", path, err)
	}
	defer f.Close() //nolint:errcheck
	var rep report
	if err := json.NewDecoder(f).Decode(&rep); err != nil {
		return report{}, fmt.Errorf("read report %s: %w", path, err)
	}
	return rep, nil
}

// compareReports pairs the per-sample scores of matching models and runs a
// McNemar test at the new report's recommended threshold (falling back to the
// old recommendation, then 0.5).
func compareReports(oldName string, oldRep report, newName string, newRep report) comparisonReport {
	cmp := comparisonReport{Old: oldName, New: newName}
	newModels := make(map[string]modelReport, len(newRep.Models))
	for _, m := range newRep.Models {
		newModels[m.Model] = m
	}
	for _, old := range oldRep.Models {
		nw, ok := newModels[old.Model]
		if !ok {
			continue
		}
		mc := modelComparison{
			Model:      old.Model,
			Threshold:  0.5,
			OldSummary: old.Summary,
			NewSummary: nw.Summary,
		}
		switch {
		case nw.Recommended != nil:
			mc.Threshold = nw.Recommended.Threshold
		case old.Recommended != nil:
			mc.Threshold = old.Recommended.Threshold
		}
		paired := len(old.Samples)
		if len(nw.Samples) < paired {
			paired = len(nw.Samples)
		}
		mc.Paired = paired
		if paired > 0 {
			if res, err := scanners.McNemar(old.Samples[:paired], nw.Samples[:paired], mc.Threshold); err == nil {
				mc.McNemar = &res
			}
		}
		cmp.Models = append(cmp.Models, mc)
	}
	sort.SliceStable(cmp.Models, func(i, j int) bool { return cmp.Models[i].Model < cmp.Models[j].Model })
	return cmp
}

func writeMarkdown(w io.Writer, rep report) error {
	if _, err := fmt.Fprintf(w, "# MailHook AI model evaluation\n\n"); err != nil {
		return err
	}
	if rep.Schema != "" {
		if _, err := fmt.Fprintf(w, "- Schema: `%s`\n", rep.Schema); err != nil {
			return err
		}
	}
	for _, role := range sortedKeys(rep.ModelChecksums) {
		if _, err := fmt.Fprintf(w, "- Model %s: `sha256:%s`\n", role, rep.ModelChecksums[role]); err != nil {
			return err
		}
	}
	if rep.CorpusDigest != "" {
		if _, err := fmt.Fprintf(w, "- Corpus: `sha256:%s`\n", rep.CorpusDigest); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "- Samples: `%s` (%d)\n", rep.SamplesFile, rep.Samples); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- Calibration: A=%g B=%g%s\n", rep.Calibration.A, rep.Calibration.B,
		identityNote(rep.Calibration)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- FPR cap: %g\n", rep.FPRCap); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "- Sweep: %.2f..%.2f step %.2f\n", rep.Sweep.Min, rep.Sweep.Max, rep.Sweep.Step); err != nil {
		return err
	}
	if rep.Split != nil {
		if _, err := fmt.Fprintf(w, "- Split: %s (seed %d), %d train / %d test (metrics on test)\n",
			rep.Split.Mode, rep.Split.Seed, rep.Split.Train, rep.Split.Test); err != nil {
			return err
		}
		if hasFittedCalibration(rep.Models) {
			if _, err := fmt.Fprintln(w, "- Platt calibration fitted on the training window and applied to the test window"); err != nil {
				return err
			}
		}
	}
	if rep.BaseRate > 0 {
		if _, err := fmt.Fprintf(w, "- Base rate: %g\n", rep.BaseRate); err != nil {
			return err
		}
	}
	if rep.Bootstrap > 0 {
		if _, err := fmt.Fprintf(w, "- Bootstrap: %d resamples\n", rep.Bootstrap); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	for _, m := range rep.Models {
		if err := writeModelMarkdown(w, m, rep.FPRCap); err != nil {
			return err
		}
	}
	if rep.Comparison != nil {
		return writeComparisonMarkdown(w, *rep.Comparison)
	}
	return nil
}

func writeModelMarkdown(w io.Writer, m modelReport, fprCap float64) error {
	if _, err := fmt.Fprintf(w, "## %s\n\n", modelTitle(m.Model)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Scored %d samples: %d malicious, %d benign (skipped %d, errors %d)\n\n",
		m.Scored, m.Positives, m.Negatives, m.Skipped, m.Errors); err != nil {
		return err
	}
	if m.Scored == 0 {
		if _, err := fmt.Fprintln(w, "No scored samples."); err != nil {
			return err
		}
		_, err := fmt.Fprintln(w)
		return err
	}
	if err := scanners.WriteMarkdownTable(w, m.Rows); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if m.Summary != nil {
		s := m.Summary
		for _, line := range []string{
			fmt.Sprintf("- AP (PR-AUC): %.4f", s.AP),
			fmt.Sprintf("- ROC-AUC: %.4f", s.ROCAUC),
			fmt.Sprintf("- Brier score: %.4f", s.Brier),
			fmt.Sprintf("- ECE (%d bins): %.4f", scanners.DefaultECEBins, s.ECE),
			fmt.Sprintf("- Adaptive ECE (%d equal-mass bins): %.4f", scanners.DefaultECEBins, s.AdaptiveECE),
			fmt.Sprintf("- Calibration-in-the-large: %+.4f", s.CalibrationInTheLarge),
			fmt.Sprintf("- Recall @ FPR 0.1%%: %.4f", s.RecallAtFPR0001),
			fmt.Sprintf("- Recall @ FPR 1%%: %.4f", s.RecallAtFPR001),
			fmt.Sprintf("- Precision @ recall 90%%: %.4f", s.PrecisionAtRecall09),
		} {
			if _, err := fmt.Fprintln(w, line); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	if m.Bootstrap != nil {
		b := m.Bootstrap
		if _, err := fmt.Fprintf(w,
			"Bootstrap 95%% CI (n=%d, seed=%d): AP [%.4f, %.4f], ROC-AUC [%.4f, %.4f], Brier [%.4f, %.4f], ECE [%.4f, %.4f], recall@0.1%% FPR [%.4f, %.4f], recall@1%% FPR [%.4f, %.4f]\n\n",
			b.N, b.Seed,
			b.AP.Low, b.AP.High, b.ROCAUC.Low, b.ROCAUC.High, b.Brier.Low, b.Brier.High, b.ECE.Low, b.ECE.High,
			b.RecallAtFPR0001.Low, b.RecallAtFPR0001.High, b.RecallAtFPR001.Low, b.RecallAtFPR001.High); err != nil {
			return err
		}
	}
	if m.BaseRate != nil {
		if _, err := fmt.Fprintf(w, "Base rate %g: AP %.4f, precision at recommended threshold %.4f\n\n",
			m.BaseRate.Prevalence, m.BaseRate.AP, m.BaseRate.Precision); err != nil {
			return err
		}
	}
	if m.Recommended != nil {
		r := m.Recommended
		if _, err := fmt.Fprintf(w,
			"**Recommended threshold: %.2f** (max recall under the FPR cap; recall %.4f, precision %.4f, FPR %.4f, MCC %.4f)\n\n",
			r.Threshold, r.Recall, r.Precision, r.FPR, r.MCC); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "**No threshold satisfies FPR <= %g.**\n\n", fprCap); err != nil {
			return err
		}
	}
	if len(m.PerSource) > 0 {
		if err := writeSourceTable(w, m.PerSource); err != nil {
			return err
		}
	}
	if m.EmailLevel != nil {
		e := m.EmailLevel
		if _, err := fmt.Fprintf(w, "Email-level (max URL score per message): %d messages from %d URL samples\n\n",
			e.Messages, e.URLSamples); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "- AP %.4f, ROC-AUC %.4f, Brier %.4f, ECE %.4f\n",
			e.Summary.AP, e.Summary.ROCAUC, e.Summary.Brier, e.Summary.ECE); err != nil {
			return err
		}
		if e.AtThreshold != nil {
			if _, err := fmt.Fprintf(w,
				"- At recommended threshold: TP %d, FP %d, TN %d, FN %d, FPR per email %.4f\n\n",
				e.AtThreshold.TP, e.AtThreshold.FP, e.AtThreshold.TN, e.AtThreshold.FN, e.AtThreshold.FPR); err != nil {
				return err
			}
		} else if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	if m.Fitted != nil {
		if _, err := fmt.Fprintf(w, "Fitted Platt calibration: A=%.4f B=%.4f (identity is A=1, B=0), applied to the reported scores\n\n",
			m.Fitted.A, m.Fitted.B); err != nil {
			return err
		}
	}
	if m.ConformalError != "" {
		if _, err := fmt.Fprintf(w, "**Conformal threshold unavailable:** %s\n\n", m.ConformalError); err != nil {
			return err
		}
	} else if m.Conformal != nil {
		c := m.Conformal
		if _, err := fmt.Fprintf(w,
			"**Conformal threshold (alpha %.3f): %.4f** on %d benign samples (rank %d): recall %.4f, FPR %.4f (Wilson 95%% [%.4f, %.4f], Clopper-Pearson 95%% [%.4f, %.4f])\n\n",
			c.Alpha, c.Threshold, c.N, c.Rank, c.Recall, c.FPR,
			c.FPRWilson.Low, c.FPRWilson.High, c.FPRClopperPearson.Low, c.FPRClopperPearson.High); err != nil {
			return err
		}
	}
	if len(m.PRCurve) > 0 {
		if err := writeCurveTable(w, "PR curve", m.PRCurve, true); err != nil {
			return err
		}
	}
	if len(m.ROCCurve) > 0 {
		if err := writeCurveTable(w, "ROC curve", m.ROCCurve, false); err != nil {
			return err
		}
	}
	if len(m.Reliability) > 0 {
		if err := writeReliabilityTable(w, "Calibration (reliability) bins", m.Reliability); err != nil {
			return err
		}
	}
	if len(m.AdaptiveReliability) > 0 {
		if err := writeReliabilityTable(w, "Calibration (adaptive, equal-mass) bins", m.AdaptiveReliability); err != nil {
			return err
		}
	}
	return nil
}

func writeSourceTable(w io.Writer, rows []sourceReport) error {
	if _, err := fmt.Fprintln(w, "| source | n | positives | AP | Brier | recall@0.1% FPR | FPR @ threshold |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "|---|---:|---:|---:|---:|---:|---:|"); err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(w, "| %s | %d | %d | %.4f | %.4f | %.4f | %.4f |\n",
			r.Source, r.Scored, r.Positives, r.AP, r.Brier, r.RecallAtFPR0001, r.FPRAtThreshold); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

// writeCurveTable prints at most 20 rows of a curve, evenly spaced, so a long
// sweep stays readable.
func writeCurveTable(w io.Writer, title string, points []scanners.CurvePoint, precision bool) error {
	if _, err := fmt.Fprintf(w, "### %s\n\n", title); err != nil {
		return err
	}
	if precision {
		if _, err := fmt.Fprintln(w, "| threshold | recall | precision |"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "|---:|---:|---:|"); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(w, "| threshold | TPR | FPR |"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "|---:|---:|---:|"); err != nil {
			return err
		}
	}
	stride := (len(points) + 19) / 20
	if stride < 1 {
		stride = 1
	}
	for i := 0; i < len(points); i += stride {
		p := points[i]
		var err error
		if precision {
			_, err = fmt.Fprintf(w, "| %.4f | %.4f | %.4f |\n", p.Threshold, p.TPR, p.Precision)
		} else {
			_, err = fmt.Fprintf(w, "| %.4f | %.4f | %.4f |\n", p.Threshold, p.TPR, p.FPR)
		}
		if err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

func writeReliabilityTable(w io.Writer, title string, bins []scanners.CalibrationBin) error {
	if _, err := fmt.Fprintf(w, "### %s\n\n", title); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| bin | n | confidence | accuracy | gap |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "|---|---:|---:|---:|---:|"); err != nil {
		return err
	}
	for _, b := range bins {
		if _, err := fmt.Fprintf(w, "| %.1f-%.1f | %d | %.4f | %.4f | %.4f |\n",
			b.Low, b.High, b.Count, b.Confidence, b.Accuracy, b.Confidence-b.Accuracy); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

func writeComparisonMarkdown(w io.Writer, c comparisonReport) error {
	if _, err := fmt.Fprintf(w, "# Model comparison\n\n- Old: `%s`\n- New: `%s`\n\n", c.Old, c.New); err != nil {
		return err
	}
	if len(c.Models) == 0 {
		_, err := fmt.Fprintln(w, "No models in common between the reports.")
		return err
	}
	for _, m := range c.Models {
		if _, err := fmt.Fprintf(w, "## %s\n\n", modelTitle(m.Model)); err != nil {
			return err
		}
		if m.McNemar == nil {
			if _, err := fmt.Fprintln(w, "No paired per-sample scores; regenerate both reports with this harness version."); err != nil {
				return err
			}
		} else {
			r := m.McNemar
			test := "chi-square"
			if r.Exact {
				test = "exact binomial"
			}
			if _, err := fmt.Fprintf(w,
				"McNemar at threshold %.2f on %d paired samples: old-only-correct %d, new-only-correct %d, p=%.4f (%s)\n",
				m.Threshold, m.Paired, r.AOnly, r.BOnly, r.PValue, test); err != nil {
				return err
			}
		}
		if m.OldSummary != nil && m.NewSummary != nil {
			o, n := m.OldSummary, m.NewSummary
			if _, err := fmt.Fprintf(w,
				"\n| metric | old | new |\n|---|---:|---:|\n| AP | %.4f | %.4f |\n| ROC-AUC | %.4f | %.4f |\n| Brier | %.4f | %.4f |\n| ECE | %.4f | %.4f |\n| recall@0.1%% FPR | %.4f | %.4f |\n| recall@1%% FPR | %.4f | %.4f |\n",
				o.AP, n.AP, o.ROCAUC, n.ROCAUC, o.Brier, n.Brier, o.ECE, n.ECE,
				o.RecallAtFPR0001, n.RecallAtFPR0001, o.RecallAtFPR001, n.RecallAtFPR001); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
	}
	return nil
}

func identityNote(c scanners.PlattCalibration) string {
	if c.IsIdentity() {
		return " (identity)"
	}
	return ""
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func hasFittedCalibration(models []modelReport) bool {
	for _, m := range models {
		if m.Fitted != nil {
			return true
		}
	}
	return false
}

func modelTitle(model string) string {
	switch model {
	case string(scanners.EvalKindURL):
		return "URL classifier (DistilBERT phishing)"
	case string(scanners.EvalKindDomain):
		return "DGA classifier (CNN)"
	default:
		return model
	}
}

//go:build ai

package scanners

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	tokenizerpkg "github.com/sugarme/tokenizer"
	"github.com/sugarme/tokenizer/pretrained"
	ort "github.com/yalue/onnxruntime_go"
	"golang.org/x/net/publicsuffix"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/metrics"
	"github.com/izm1chael/mailhook/pipeline"
)

// models/ is the embedded model directory. At build time it must contain at
// least tranco-top10k.txt (populated by 'make models-dl'). The ONNX model
// files (model.onnx, tokenizer.json) are large and not committed to git;
// run 'make models-bert' and provide a DGA model before 'make build-ai'.
//
//go:embed models
var embeddedModels embed.FS

const (
	bertMaxTokens        = 512
	dgaMaxDomainLen      = 75 // matches MAXLEN in Reynier/dga-cnn model.py
	defaultBERTThreshold = 0.92
	defaultDGAThreshold  = 0.80
)

// ONNX Runtime may be initialised at most once per process, but a failed
// initialisation must be retryable, so this is a flag guarded by a mutex
// rather than a sync.Once.
var (
	onnxInitMu      sync.Mutex
	onnxInitialized bool
)

// ONNXScanner runs DistilBERT (phishing URL classification) and a DGA CNN (domain analysis).
// Models are embedded in the binary at build time via //go:embed — no separate
// model directory is required at runtime. Each model is independently optional;
// a missing model is logged and that sub-scanner is skipped, unless the scanner
// was built with RequireModels, in which case NewONNXScannerWithOptions fails.
type ONNXScanner struct {
	mu sync.RWMutex

	bertSession   *ort.DynamicAdvancedSession
	bertTokenizer *tokenizerpkg.Tokenizer
	bertThreshold float32
	bertClasses   int // output class count read from the model metadata

	dgaSession   *ort.DynamicAdvancedSession
	dgaThreshold float32
	dgaClasses   int // output class count read from the model metadata

	// Calibration rescales raw model probabilities before thresholding. The
	// two sub-scanners are calibrated independently because they are distinct
	// models with distinct score distributions; the zero value is the
	// identity. See PlattCalibration.
	urlCalibration PlattCalibration
	dgaCalibration PlattCalibration

	// requireModels makes a missing or unusable model a construction error
	// instead of a warning-disabled tier (fail closed).
	requireModels bool

	// Counters exposed through Stats and the mailhook_ai_* metrics.
	truncatedURLs   int64
	idnURLs         int64
	greylisted      int64
	inferenceErrors int64

	// SHA-256 of the loaded model files, used by the lock file and golden
	// report headers. Empty when the file was not loaded.
	urlModelSHA     string
	urlTokenizerSHA string
	dgaModelSHA     string

	tranco  map[string]struct{}
	enabled bool

	log *slog.Logger
}

// ONNXStats is a snapshot of the scanner's operational counters.
type ONNXStats struct {
	TruncatedURLs   int64 `json:"truncated_urls"`
	IDNURLs         int64 `json:"idn_urls"`
	Greylisted      int64 `json:"greylisted"`
	InferenceErrors int64 `json:"inference_errors"`
}

// ONNXOption configures NewONNXScannerWithOptions.
type ONNXOption func(*onnxOptions)

type onnxOptions struct {
	requireModels bool
}

// WithRequireModels makes missing or unusable ONNX models a constructor error
// (fail closed) instead of a warning-disabled sub-scanner. Wire it from
// MAILHOOK_AI_REQUIRE_MODELS in config/main.
func WithRequireModels(require bool) ONNXOption {
	return func(o *onnxOptions) { o.requireModels = require }
}

// NewONNXScanner initialises ONNX Runtime and loads embedded models.
// Model load failures are non-fatal — each sub-scanner logs a warning and
// returns skip results. ONNX Runtime init failure is fatal.
func NewONNXScanner(cfg *config.Config, log *slog.Logger) (*ONNXScanner, error) {
	return NewONNXScannerWithOptions(cfg, log)
}

// NewONNXScannerWithOptions is NewONNXScanner with explicit options, such as
// WithRequireModels for a fail-closed AI tier.
func NewONNXScannerWithOptions(cfg *config.Config, log *slog.Logger, opts ...ONNXOption) (*ONNXScanner, error) {
	var options onnxOptions
	for _, opt := range opts {
		opt(&options)
	}
	s := &ONNXScanner{
		log:            log,
		bertThreshold:  float32(cfg.ONNXBERTThreshold),
		dgaThreshold:   float32(cfg.ONNXDGAThreshold),
		urlCalibration: IdentityCalibration,
		dgaCalibration: IdentityCalibration,
		requireModels:  options.requireModels,
		tranco:         make(map[string]struct{}),
		enabled:        true,
	}
	if s.bertThreshold == 0 {
		s.bertThreshold = defaultBERTThreshold
	}
	if s.dgaThreshold == 0 {
		s.dgaThreshold = defaultDGAThreshold
	}

	// Allow the ONNX RT shared library path to be overridden via env.
	if rtPath := os.Getenv("ONNXRUNTIME_LIB_PATH"); rtPath != "" {
		ort.SetSharedLibraryPath(rtPath)
	}

	onnxInitMu.Lock()
	if !onnxInitialized {
		if err := ort.InitializeEnvironment(); err != nil {
			onnxInitMu.Unlock()
			return nil, fmt.Errorf("onnx runtime init: %w", err)
		}
		onnxInitialized = true
	}
	onnxInitMu.Unlock()

	var modelErrs []error

	// Tranco greylist — embedded; fall back to cfg.ONNXModelsDir if absent.
	// It is data, not a model: a missing list widens DGA scanning but does not
	// disable a tier, so it never fails the RequireModels check.
	if err := s.loadTrancoEmbedded(); err != nil {
		if cfg.ONNXModelsDir != "" {
			if err2 := s.loadTrancoFile(cfg.ONNXModelsDir + "/tranco-top10k.txt"); err2 != nil {
				log.Warn("onnx: tranco load failed — DGA will run on all domains", "err", err2)
			}
		} else {
			log.Warn("onnx: tranco not embedded — DGA will run on all domains", "err", err)
		}
	}

	// DistilBERT — embedded first, disk fallback.
	if err := s.loadBERTEmbedded(); err != nil {
		if cfg.ONNXModelsDir != "" {
			if err2 := s.loadBERTDir(cfg.ONNXModelsDir + "/distilbert-phishing"); err2 != nil {
				log.Warn("onnx: distilbert load failed — BEC detection disabled", "err", err2)
				modelErrs = append(modelErrs, fmt.Errorf("distilbert-phishing: %w", err2))
			}
		} else {
			log.Warn("onnx: distilbert not embedded — BEC detection disabled", "err", err)
			modelErrs = append(modelErrs, fmt.Errorf("distilbert-phishing: %w", err))
		}
	}

	// DGA CNN — embedded first, disk fallback.
	if err := s.loadDGAEmbedded(); err != nil {
		if cfg.ONNXModelsDir != "" {
			if err2 := s.loadDGAFile(cfg.ONNXModelsDir + "/dga-cnn/model.onnx"); err2 != nil {
				log.Warn("onnx: dga-cnn load failed — DGA detection disabled", "err", err2)
				modelErrs = append(modelErrs, fmt.Errorf("dga-cnn: %w", err2))
			}
		} else {
			log.Warn("onnx: dga-cnn not embedded — DGA detection disabled", "err", err)
			modelErrs = append(modelErrs, fmt.Errorf("dga-cnn: %w", err))
		}
	}

	if s.requireModels && len(modelErrs) > 0 {
		s.Close()
		return nil, fmt.Errorf("required ONNX models unavailable: %w", errors.Join(modelErrs...))
	}
	return s, nil
}

func (o *ONNXScanner) Name() string { return "onnx" }

func (o *ONNXScanner) SetEnabled(v bool) {
	o.mu.Lock()
	o.enabled = v
	o.mu.Unlock()
}

func (o *ONNXScanner) IsEnabled() bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.enabled
}

// SetThresholds overrides the phishing-URL and DGA decision thresholds. Both
// values must be in (0,1); an out-of-range value is an error and leaves the
// current thresholds unchanged. It is safe to call while scans are running;
// Scan snapshots the values.
func (o *ONNXScanner) SetThresholds(bert, dga float64) error {
	if err := validateThreshold("url", bert); err != nil {
		return err
	}
	if err := validateThreshold("dga", dga); err != nil {
		return err
	}
	o.mu.Lock()
	o.bertThreshold = float32(bert)
	o.dgaThreshold = float32(dga)
	o.mu.Unlock()
	return nil
}

// Thresholds returns the active phishing-URL and DGA decision thresholds.
func (o *ONNXScanner) Thresholds() (bert, dga float64) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return float64(o.bertThreshold), float64(o.dgaThreshold)
}

// SetCalibration sets the Platt calibration for both sub-scanners (the
// both-scanners default). An invalid calibration is logged and ignored; use
// SetCalibrationFor to receive the error. The zero value is the identity.
func (o *ONNXScanner) SetCalibration(c PlattCalibration) {
	if err := ValidateCalibration(c); err != nil {
		if o.log != nil {
			o.log.Warn("onnx: ignoring invalid calibration", "err", err)
		}
		return
	}
	o.mu.Lock()
	o.urlCalibration = c
	o.dgaCalibration = c
	o.mu.Unlock()
}

// SetCalibrationFor sets the Platt calibration of one sub-scanner: "url"
// (aliases "bert") or "dga" (alias "domain"). It rejects unknown scanner names
// and invalid calibrations (A <= 0 or non-finite parameters).
//
// Per-scanner config keys to wire in config.go/main.go (not part of this
// change): MAILHOOK_ONNX_PLATT_A_URL / MAILHOOK_ONNX_PLATT_B_URL and
// MAILHOOK_ONNX_PLATT_A_DGA / MAILHOOK_ONNX_PLATT_B_DGA. MAILHOOK_AI_REQUIRE_MODELS
// enables WithRequireModels.
func (o *ONNXScanner) SetCalibrationFor(scanner string, c PlattCalibration) error {
	key, ok := normalizeAIScannerName(scanner)
	if !ok {
		return fmt.Errorf("unknown AI sub-scanner %q (want url or dga)", scanner)
	}
	if err := ValidateCalibration(c); err != nil {
		return err
	}
	o.mu.Lock()
	if key == "url" {
		o.urlCalibration = c
	} else {
		o.dgaCalibration = c
	}
	o.mu.Unlock()
	return nil
}

// Calibration returns the URL sub-scanner's calibration. It is kept for
// backwards compatibility; use CalibrationFor for explicit access.
func (o *ONNXScanner) Calibration() PlattCalibration {
	c, _ := o.CalibrationFor("url")
	return c
}

// CalibrationFor returns the calibration of one sub-scanner ("url" or "dga").
func (o *ONNXScanner) CalibrationFor(scanner string) (PlattCalibration, error) {
	key, ok := normalizeAIScannerName(scanner)
	if !ok {
		return PlattCalibration{}, fmt.Errorf("unknown AI sub-scanner %q (want url or dga)", scanner)
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if key == "url" {
		return o.urlCalibration, nil
	}
	return o.dgaCalibration, nil
}

// SetRequireModels toggles fail-closed model loading for future reloads. The
// constructor option WithRequireModels is the usual way to set it.
func (o *ONNXScanner) SetRequireModels(require bool) {
	o.mu.Lock()
	o.requireModels = require
	o.mu.Unlock()
}

// RequireModels reports whether missing models are treated as an error.
func (o *ONNXScanner) RequireModels() bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.requireModels
}

// Stats returns a snapshot of the scanner's operational counters.
func (o *ONNXScanner) Stats() ONNXStats {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return ONNXStats{
		TruncatedURLs:   o.truncatedURLs,
		IDNURLs:         o.idnURLs,
		Greylisted:      o.greylisted,
		InferenceErrors: o.inferenceErrors,
	}
}

// ModelChecksums returns the SHA-256 hex digests of the loaded model files,
// keyed by role (url_model, url_tokenizer, dga_model). Missing models are
// omitted. The lock file and golden report headers use the same keys.
func (o *ONNXScanner) ModelChecksums() map[string]string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	out := make(map[string]string, 3)
	for k, v := range map[string]string{
		"url_model":     o.urlModelSHA,
		"url_tokenizer": o.urlTokenizerSHA,
		"dga_model":     o.dgaModelSHA,
	} {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

// HasURLModel reports whether the DistilBERT phishing-URL model is loaded.
func (o *ONNXScanner) HasURLModel() bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.bertSession != nil && o.bertTokenizer != nil
}

// HasDGAModel reports whether the DGA CNN model is loaded.
func (o *ONNXScanner) HasDGAModel() bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.dgaSession != nil
}

// ScoreURL returns the raw, uncalibrated DistilBERT phishing probability for a
// URL. It runs the same inference path as Scan and is used by the modeleval
// harness; apply Calibration before comparing against a threshold.
func (o *ONNXScanner) ScoreURL(rawURL string) (float64, error) {
	if !o.HasURLModel() {
		return 0, fmt.Errorf("distilbert phishing model not loaded")
	}
	score, err := o.runBERT(rawURL)
	return float64(score), err
}

// ScoreDomain returns the raw, uncalibrated DGA probability for a domain. It
// scores the registrable domain (eTLD+1), the same input Scan uses.
func (o *ONNXScanner) ScoreDomain(domain string) (float64, error) {
	if !o.HasDGAModel() {
		return 0, fmt.Errorf("dga model not loaded")
	}
	score, err := o.runDGA(RegistrableDomain(domain))
	return float64(score), err
}

// Close releases ONNX sessions. Call on shutdown.
func (o *ONNXScanner) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.bertSession != nil {
		o.bertSession.Destroy() //nolint:errcheck
		o.bertSession = nil
	}
	if o.dgaSession != nil {
		o.dgaSession.Destroy() //nolint:errcheck
		o.dgaSession = nil
	}
}

// Reasons attached to mailhook_ai_skipped_total{scanner,reason}. Keep this set
// small: metric label values must stay bounded.
const (
	aiSkipDisabled         = "disabled"
	aiSkipNoModel          = "no_model"
	aiSkipContextCancelled = "context_cancelled"
)

// Scan runs both models and returns the highest-priority result.
func (o *ONNXScanner) Scan(ctx context.Context, email *pipeline.Email) pipeline.ScanResult {
	o.mu.RLock()
	enabled := o.enabled
	bertOK := o.bertSession != nil && o.bertTokenizer != nil
	dgaOK := o.dgaSession != nil
	bertThreshold := o.bertThreshold
	dgaThreshold := o.dgaThreshold
	urlCalibration := o.urlCalibration
	dgaCalibration := o.dgaCalibration
	o.mu.RUnlock()

	if !enabled {
		metrics.AISkippedTotal.WithLabelValues("url", aiSkipDisabled).Inc()
		metrics.AISkippedTotal.WithLabelValues("dga", aiSkipDisabled).Inc()
		return pipeline.ScanResult{Scanner: o.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if !bertOK && !dgaOK {
		metrics.AISkippedTotal.WithLabelValues("url", aiSkipNoModel).Inc()
		metrics.AISkippedTotal.WithLabelValues("dga", aiSkipNoModel).Inc()
		return pipeline.ScanResult{Scanner: o.Name(), Verdict: "skip", Detail: "no models loaded"}
	}
	if ctx.Err() != nil {
		metrics.AISkippedTotal.WithLabelValues("url", aiSkipContextCancelled).Inc()
		metrics.AISkippedTotal.WithLabelValues("dga", aiSkipContextCancelled).Inc()
		return pipeline.ScanResult{Scanner: o.Name(), Verdict: "skip", Detail: "context cancelled"}
	}

	var bertScore, dgaScore float32
	var bertDetail, dgaDetail string

	// ── DistilBERT: phishing URL detection ────────────────────────────────────
	// cybersectony/phishing-email-detection-distilbert_v2.4.1 is a 4-class
	// URL classifier (not an email-body prose model):
	//   label 0 = legitimate_email, 1 = phishing_url,
	//   label 2 = legitimate_url,   3 = phishing_url_alt
	// We run it per-URL and take the max phish score across all URLs.
	if bertOK && len(email.URLs) > 0 {
		for _, rawURL := range email.URLs {
			if ctx.Err() != nil {
				break
			}
			o.countIDN(rawURL)
			if domain := extractDomain(rawURL); o.isTrancoGreylisted(domain) {
				o.countGreylisted()
				continue
			}
			start := time.Now()
			score, err := o.ScoreURL(rawURL)
			metrics.AIInferenceSeconds.WithLabelValues("url").Observe(time.Since(start).Seconds())
			if err != nil {
				o.countInferenceError("url")
				o.log.Debug("onnx bert inference error", "url", rawURL, "err", err)
				continue
			}
			calibrated := float32(urlCalibration.Apply(float64(score)))
			o.log.Debug("onnx bert score", "url", rawURL, "raw", score, "score", calibrated, "threshold", bertThreshold)
			if calibrated > bertScore {
				bertScore = calibrated
				bertDetail = fmt.Sprintf("bert_phish=%.3f url=%s", calibrated, rawURL)
			}
		}
		metrics.AIScore.WithLabelValues("url").Set(float64(bertScore))
	}

	// ── DGA CNN: algorithmically generated domains ────────────────────────────
	if dgaOK && len(email.URLs) > 0 {
		for _, domain := range extractDGADomains(email.URLs) {
			if ctx.Err() != nil {
				break
			}
			if o.isTrancoGreylisted(domain) {
				o.countGreylisted()
				continue
			}
			start := time.Now()
			score, err := o.ScoreDomain(domain)
			metrics.AIInferenceSeconds.WithLabelValues("dga").Observe(time.Since(start).Seconds())
			if err != nil {
				o.countInferenceError("dga")
				o.log.Debug("onnx dga inference error", "domain", domain, "err", err)
				continue
			}
			calibrated := float32(dgaCalibration.Apply(float64(score)))
			if calibrated > dgaScore {
				dgaScore = calibrated
				dgaDetail = fmt.Sprintf("dga_score=%.3f domain=%s", calibrated, domain)
			}
		}
		metrics.AIScore.WithLabelValues("dga").Set(float64(dgaScore))
	}

	// ── Verdict ───────────────────────────────────────────────────────────────
	// A scan cut short by cancellation has no trustworthy "clean" result.
	if ctx.Err() != nil && bertScore <= bertThreshold && dgaScore <= dgaThreshold {
		return pipeline.ScanResult{Scanner: o.Name(), Verdict: "skip", Detail: "context cancelled"}
	}
	if bertScore > bertThreshold {
		return pipeline.ScanResult{
			Scanner: o.Name(),
			Verdict: "malicious",
			Score:   float64(bertScore),
			Detail:  "DistilBERT phishing URL: " + bertDetail,
		}
	}
	if dgaScore > dgaThreshold {
		return pipeline.ScanResult{
			Scanner: o.Name(),
			Verdict: "suspicious",
			Score:   float64(dgaScore),
			Detail:  "DGA domain detected: " + dgaDetail,
		}
	}

	parts := []string{}
	if bertDetail != "" {
		parts = append(parts, bertDetail)
	}
	if dgaDetail != "" {
		parts = append(parts, dgaDetail)
	}
	detail := "clean"
	if len(parts) > 0 {
		detail = strings.Join(parts, " ")
	}
	return pipeline.ScanResult{
		Scanner: o.Name(),
		Verdict: "clean",
		Score:   float64(max32(bertScore, dgaScore)),
		Detail:  detail,
	}
}

// ── DistilBERT ────────────────────────────────────────────────────────────────

func (o *ONNXScanner) loadBERTEmbedded() error {
	modelData, err := embeddedModels.ReadFile("models/distilbert-phishing/model.onnx")
	if err != nil {
		return err
	}
	tokData, err := embeddedModels.ReadFile("models/distilbert-phishing/tokenizer.json")
	if err != nil {
		return err
	}
	return o.initBERT(modelData, tokData)
}

func (o *ONNXScanner) loadBERTDir(dir string) error {
	modelData, err := os.ReadFile(dir + "/model.onnx") // #nosec G304 -- dir is the operator-configured model directory, not request input
	if err != nil {
		return err
	}
	tokData, err := os.ReadFile(dir + "/tokenizer.json") // #nosec G304 -- dir is the operator-configured model directory, not request input
	if err != nil {
		return err
	}
	return o.initBERT(modelData, tokData)
}

func (o *ONNXScanner) initBERT(modelData, tokData []byte) error {
	// Verify tensor names against your export with:
	//   python3 -c "import onnx; m=onnx.load('model.onnx'); print([i.name for i in m.graph.input])"
	inputNames := []string{"input_ids", "attention_mask"}
	outputNames := []string{"logits"}

	session, err := ort.NewDynamicAdvancedSessionWithONNXData(modelData, inputNames, outputNames, nil)
	if err != nil {
		return fmt.Errorf("bert session: %w", err)
	}

	tk, err := pretrained.FromReader(bytes.NewReader(tokData))
	if err != nil {
		session.Destroy() //nolint:errcheck
		return fmt.Errorf("tokenizer: %w", err)
	}

	classes := outputClassCount(modelData, 4)
	if classes < 2 {
		session.Destroy() //nolint:errcheck
		return fmt.Errorf("bert model has %d output classes, want at least 2", classes)
	}
	o.mu.Lock()
	o.bertSession = session
	o.bertTokenizer = tk
	o.bertClasses = classes
	o.urlModelSHA = sha256Hex(modelData)
	o.urlTokenizerSHA = sha256Hex(tokData)
	o.mu.Unlock()
	return nil
}

// outputClassCount reads the class count from the model's output shape,
// falling back to a known default when the shape is dynamic or unavailable.
func outputClassCount(modelData []byte, fallback int) int {
	_, outputs, err := ort.GetInputOutputInfoWithONNXData(modelData)
	if err != nil || len(outputs) == 0 {
		return fallback
	}
	dims := outputs[0].Dimensions
	if len(dims) == 0 {
		return fallback
	}
	last := dims[len(dims)-1]
	if last <= 0 || last > 1<<20 {
		return fallback
	}
	return int(last)
}

func (o *ONNXScanner) runBERT(text string) (float32, error) {
	o.mu.RLock()
	session := o.bertSession
	tk := o.bertTokenizer
	classes := o.bertClasses
	o.mu.RUnlock()
	if session == nil || tk == nil {
		return 0, fmt.Errorf("distilbert phishing model not loaded")
	}
	if classes <= 0 {
		classes = 4
	}

	if len(text) > 4000 {
		text = text[:4000]
	}

	encoding, err := tk.EncodeSingle(text, true)
	if err != nil {
		return 0, fmt.Errorf("tokenize: %w", err)
	}
	if len(encoding.Ids) > bertMaxTokens {
		o.countTruncatedURL()
		if o.log != nil {
			o.log.Debug("onnx: url truncated to the model maximum",
				"tokens", len(encoding.Ids), "max", bertMaxTokens)
		}
	}

	inputIDs, attMask := bertInputs(encoding.Ids, encoding.AttentionMask)
	seqLen := len(inputIDs)
	shape := ort.NewShape(1, int64(seqLen))

	idsT, err := ort.NewTensor(shape, inputIDs)
	if err != nil {
		return 0, err
	}
	defer idsT.Destroy() //nolint:errcheck

	maskT, err := ort.NewTensor(shape, attMask)
	if err != nil {
		return 0, err
	}
	defer maskT.Destroy() //nolint:errcheck

	// The class count comes from the model's output metadata; the deployed
	// cybersectony distilbert v2.4.1 model has 4 classes.
	outShape := ort.NewShape(1, int64(classes))
	outT, err := ort.NewEmptyTensor[float32](outShape)
	if err != nil {
		return 0, err
	}
	defer outT.Destroy() //nolint:errcheck

	// DynamicAdvancedSession.Run takes []ort.Value; *ort.Tensor[T] implements Value.
	if err := session.Run(
		[]ort.Value{idsT, maskT},
		[]ort.Value{outT},
	); err != nil {
		return 0, err
	}

	logits := outT.GetData()
	if len(logits) != classes {
		return 0, fmt.Errorf("unexpected bert output size: got %d, want %d", len(logits), classes)
	}
	switch {
	case classes == 2:
		return softmax2(logits[0], logits[1]), nil
	case classes >= 4:
		// 4-class model: labels 1 (phishing_url) + 3 (phishing_url_alt) are phish.
		return softmaxPhish(logits, 1, 3), nil
	default:
		return softmaxPhish(logits, 1), nil
	}
}

// ── DGA CNN ───────────────────────────────────────────────────────────────────

func (o *ONNXScanner) loadDGAEmbedded() error {
	data, err := embeddedModels.ReadFile("models/dga-cnn/model.onnx")
	if err != nil {
		return err
	}
	return o.initDGA(data)
}

func (o *ONNXScanner) loadDGAFile(path string) error {
	data, err := os.ReadFile(path) // #nosec G304 -- path is an operator-configured model/data file, not request input
	if err != nil {
		return err
	}
	return o.initDGA(data)
}

func (o *ONNXScanner) initDGA(data []byte) error {
	session, err := ort.NewDynamicAdvancedSessionWithONNXData(
		data,
		[]string{"domain_chars"},
		[]string{"logits"},
		nil,
	)
	if err != nil {
		return fmt.Errorf("dga session: %w", err)
	}
	classes := outputClassCount(data, 2)
	if classes < 2 {
		session.Destroy() //nolint:errcheck
		return fmt.Errorf("dga model has %d output classes, want at least 2", classes)
	}
	o.mu.Lock()
	o.dgaSession = session
	o.dgaClasses = classes
	o.dgaModelSHA = sha256Hex(data)
	o.mu.Unlock()
	return nil
}

func (o *ONNXScanner) runDGA(domain string) (float32, error) {
	o.mu.RLock()
	session := o.dgaSession
	classes := o.dgaClasses
	o.mu.RUnlock()
	if session == nil {
		return 0, fmt.Errorf("dga model not loaded")
	}
	if classes <= 0 {
		classes = 2
	}

	encoded := encodeDomainChars(domain, dgaMaxDomainLen)
	shape := ort.NewShape(1, int64(dgaMaxDomainLen))

	inputT, err := ort.NewTensor(shape, encoded)
	if err != nil {
		return 0, err
	}
	defer inputT.Destroy() //nolint:errcheck

	outShape := ort.NewShape(1, int64(classes))
	outT, err := ort.NewEmptyTensor[float32](outShape)
	if err != nil {
		return 0, err
	}
	defer outT.Destroy() //nolint:errcheck

	if err := session.Run(
		[]ort.Value{inputT},
		[]ort.Value{outT},
	); err != nil {
		return 0, err
	}

	logits := outT.GetData()
	if len(logits) != classes {
		return 0, fmt.Errorf("unexpected dga output size: got %d, want %d", len(logits), classes)
	}
	if classes == 2 {
		return softmax2(logits[0], logits[1]), nil
	}
	return softmaxPhish(logits, 1), nil
}

// ── Tranco greylist ───────────────────────────────────────────────────────────

func (o *ONNXScanner) loadTrancoEmbedded() error {
	data, err := embeddedModels.ReadFile("models/tranco-top10k.txt")
	if err != nil {
		return err
	}
	o.parseTranco(data)
	return nil
}

func (o *ONNXScanner) loadTrancoFile(path string) error {
	data, err := os.ReadFile(path) // #nosec G304 -- path is an operator-configured model/data file, not request input
	if err != nil {
		return err
	}
	o.parseTranco(data)
	return nil
}

func (o *ONNXScanner) parseTranco(data []byte) {
	lines := strings.Split(string(data), "\n")
	m := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		d := strings.ToLower(strings.TrimSpace(line))
		if d != "" {
			m[d] = struct{}{}
		}
	}
	o.mu.Lock()
	o.tranco = m
	o.mu.Unlock()
}

// isTrancoGreylisted reports whether domain or its registrable domain
// (public-suffix eTLD+1) appears in the Tranco top-10k list. Using eTLD+1
// instead of walking every parent label avoids greylisting every tenant of a
// shared public suffix (foo.github.io must not inherit github.io's popularity).
func (o *ONNXScanner) isTrancoGreylisted(domain string) bool {
	d := normalizeHost(domain)
	if d == "" {
		return false
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if _, ok := o.tranco[d]; ok {
		return true
	}
	reg := RegistrableDomain(d)
	if reg == d {
		return false
	}
	_, ok := o.tranco[reg]
	return ok
}

// RegistrableDomain returns the eTLD+1 of host using the public suffix list
// (for example a.b.example.co.uk → example.co.uk and x.github.io → x.github.io).
// IP addresses, the empty string and hosts without a registrable domain are
// returned unchanged (lowercased, without a trailing dot).
func RegistrableDomain(host string) string {
	h := normalizeHost(host)
	if h == "" || net.ParseIP(h) != nil {
		return h
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return h
	}
	return reg
}

// normalizeHost lowercases a hostname and strips whitespace and the trailing
// root dot.
func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// ── Utilities ─────────────────────────────────────────────────────────────────

// countTruncatedURL records a URL whose token sequence exceeded the model
// maximum. The input was still scored (first 511 tokens + final [SEP]).
func (o *ONNXScanner) countTruncatedURL() {
	o.mu.Lock()
	o.truncatedURLs++
	o.mu.Unlock()
	metrics.AITruncatedURLsTotal.Inc()
}

// countIDN records an IDN or punycode URL host.
func (o *ONNXScanner) countIDN(rawURL string) {
	if !isIDNURL(rawURL) {
		return
	}
	o.mu.Lock()
	o.idnURLs++
	o.mu.Unlock()
	metrics.AIIDNURLsTotal.Inc()
}

// countGreylisted records a URL/domain skipped via the Tranco list.
func (o *ONNXScanner) countGreylisted() {
	o.mu.Lock()
	o.greylisted++
	o.mu.Unlock()
	metrics.AIGreylistedTotal.Inc()
}

// countInferenceError records a failed inference for scanner ("url"/"dga").
func (o *ONNXScanner) countInferenceError(scanner string) {
	o.mu.Lock()
	o.inferenceErrors++
	o.mu.Unlock()
	metrics.AIInferenceErrorsTotal.WithLabelValues(scanner).Inc()
}

// isIDNURL reports whether the URL host is an internationalised domain name,
// either Unicode ("日本語.jp") or already punycoded ("xn--...").
func isIDNURL(rawURL string) bool {
	host := extractDomain(rawURL)
	if host == "" {
		return false
	}
	for _, r := range host {
		if r > 127 {
			return true
		}
	}
	for _, label := range strings.Split(host, ".") {
		if strings.HasPrefix(label, "xn--") {
			return true
		}
	}
	return false
}

// sha256Hex returns the lowercase hex SHA-256 of data.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

// encodeDomainChars maps domain characters to integer indices for the DGA CNN.
// Matches CHARS/CHAR2IDX in Reynier/dga-cnn model.py:
//
//	a-z → 1-26, 0-9 → 27-36, '-' → 37, '.' → 38, '_' → 39, unknown → 0 (padding)
func encodeDomainChars(domain string, maxLen int) []int64 {
	out := make([]int64, maxLen)
	// pos is the character position in the tensor. `range` yields byte offsets,
	// which would misalign every character after a multi-byte rune.
	pos := 0
	for _, ch := range strings.ToLower(domain) {
		if pos >= maxLen {
			break
		}
		switch {
		case ch >= 'a' && ch <= 'z':
			out[pos] = int64(ch-'a') + 1
		case ch >= '0' && ch <= '9':
			out[pos] = int64(ch-'0') + 27
		case ch == '-':
			out[pos] = 37
		case ch == '.':
			out[pos] = 38
		case ch == '_':
			out[pos] = 39
		}
		pos++
	}
	return out
}

// extractDomains returns deduplicated hostnames from a list of URLs.
func extractDomains(urls []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, u := range urls {
		host := extractDomain(u)
		if host == "" {
			continue
		}
		if _, ok := seen[host]; !ok {
			seen[host] = struct{}{}
			out = append(out, host)
		}
	}
	return out
}

// extractDGADomains returns the deduplicated registrable domains (eTLD+1) of
// the URLs. The DGA CNN was trained on domain names, so feeding it the full
// subdomain chain (a.b.example.com) is out-of-distribution input.
func extractDGADomains(urls []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, host := range extractDomains(urls) {
		d := RegistrableDomain(host)
		if d == "" {
			continue
		}
		if _, ok := seen[d]; !ok {
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	return out
}

// bertSequenceLength returns the padded sequence length for one inference
// batch: the longest token sequence, capped at the model maximum and never
// zero. Padding every input to 512 wastes compute on short URLs.
func bertSequenceLength(tokenCounts ...int) int {
	longest := 0
	for _, n := range tokenCounts {
		if n > longest {
			longest = n
		}
	}
	if longest <= 0 {
		return 1
	}
	if longest > bertMaxTokens {
		return bertMaxTokens
	}
	return longest
}

// bertInputs builds int64 input_ids and attention_mask tensors, padded or
// truncated to the batch's longest sequence. Padded positions have mask 0.
func bertInputs(ids, mask []int) (inputIDs, attMask []int64) {
	seqLen := bertSequenceLength(len(ids), len(mask))
	ids = padOrTruncateInt(ids, seqLen, 0)
	mask = padOrTruncateInt(mask, seqLen, 0)
	inputIDs = make([]int64, seqLen)
	attMask = make([]int64, seqLen)
	for i := range ids {
		inputIDs[i] = int64(ids[i])
		attMask[i] = int64(mask[i])
	}
	return inputIDs, attMask
}

func softmax2(logit0, logit1 float32) float32 {
	// Subtract the max logit before exponentiating: exp(large) overflows to
	// +Inf and the ratio becomes NaN, which would be treated as a clean score.
	maxL := logit0
	if logit1 > maxL {
		maxL = logit1
	}
	e0 := math.Exp(float64(logit0 - maxL))
	e1 := math.Exp(float64(logit1 - maxL))
	return float32(e1 / (e0 + e1))
}

// softmaxPhish computes the combined probability of the given phish class
// indices out of an N-class logit vector. Uses numerically stable softmax.
func softmaxPhish(logits []float32, phishIndices ...int) float32 {
	maxL := logits[0]
	for _, l := range logits {
		if l > maxL {
			maxL = l
		}
	}
	var sum, phish float32
	phishSet := make(map[int]struct{}, len(phishIndices))
	for _, i := range phishIndices {
		phishSet[i] = struct{}{}
	}
	for i, l := range logits {
		e := float32(math.Exp(float64(l - maxL)))
		sum += e
		if _, ok := phishSet[i]; ok {
			phish += e
		}
	}
	if sum == 0 {
		return 0
	}
	return phish / sum
}

// extractDomain returns the hostname from a single URL string. net/url strips
// userinfo and ports correctly; a manual split would read
// http://google.com:80@evil.com/ as google.com.
func extractDomain(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// padOrTruncateInt fits s into exactly targetLen elements. Truncation keeps the
// first targetLen-1 tokens plus the final token (the tokenizer's [SEP]) so the
// model still sees a well-formed sequence.
func padOrTruncateInt(s []int, targetLen, padVal int) []int {
	out := make([]int, targetLen)
	for i := range out {
		out[i] = padVal
	}
	if targetLen == 0 {
		return out
	}
	if len(s) <= targetLen {
		copy(out, s)
		return out
	}
	copy(out, s[:targetLen-1])
	out[targetLen-1] = s[len(s)-1]
	return out
}

func max32(a, b float32) float32 {
	if a > b {
		return a
	}
	return b
}

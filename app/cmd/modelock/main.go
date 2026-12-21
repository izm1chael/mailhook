// Command modelock generates and verifies models.lock.json, the supply-chain
// lock file for the AI tier.
//
// Usage (run from the app/ directory):
//
//	go run ./cmd/modelock -gen -models-dir scanners/models -lock models.lock.json
//	go run ./cmd/modelock -verify -models-dir scanners/models -lock models.lock.json
//	go run ./cmd/modelock -verify -lock models.lock.json -opset 15   # must fail
//
// The lock pins the harness revision, ONNX Runtime version/opset/IR, the
// upstream model repositories and revisions, every model file's SHA-256 and
// size, the preprocessing/postprocessing contract, evaluation digests and the
// Tranco snapshot. Verification fails on a checksum, revision or opset
// mismatch.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// LockSchema is the models.lock.json format identifier.
const LockSchema = "mailhook.ai.lock/v1"

// Lock is the on-disk models.lock.json document.
type Lock struct {
	Schema      string                 `json:"schema"`
	GeneratedAt string                 `json:"generated_at,omitempty"`
	Harness     HarnessLock            `json:"harness"`
	Runtime     RuntimeLock            `json:"runtime"`
	Scanners    map[string]ScannerLock `json:"scanners"`
	Eval        EvalLock               `json:"eval"`
	Tranco      TrancoLock             `json:"tranco"`
	Learning    LearningLock           `json:"learning"`
}

// HarnessLock pins the code that produced the models and the evaluation.
type HarnessLock struct {
	GitSHA    string `json:"git_sha"`
	GoVersion string `json:"go_version,omitempty"`
}

// RuntimeLock pins the ONNX Runtime and the model interchange formats.
type RuntimeLock struct {
	Name      string `json:"name"` // onnxruntime
	Version   string `json:"version"`
	Opset     int    `json:"opset"`
	IRVersion int    `json:"ir_version"`
}

// ScannerLock pins one sub-scanner (url or dga).
type ScannerLock struct {
	Upstream    UpstreamLock    `json:"upstream"`
	License     string          `json:"license"`
	Files       []FileLock      `json:"files"`
	Preprocess  PreprocessLock  `json:"preprocess"`
	Postprocess PostprocessLock `json:"postprocess"`
}

// UpstreamLock pins the upstream model repository at a 40-hex revision.
type UpstreamLock struct {
	Repo     string `json:"repo"`
	Revision string `json:"revision"`
}

// FileLock pins one model file.
type FileLock struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// PreprocessLock documents the input contract that must match the model.
type PreprocessLock struct {
	MaxChars     int               `json:"max_chars,omitempty"`
	MaxTokens    int               `json:"max_tokens,omitempty"`
	MaxDomainLen int               `json:"max_domain_len,omitempty"`
	Truncation   string            `json:"truncation,omitempty"`
	Classes      int               `json:"classes"`
	ClassMapping map[string]string `json:"class_mapping,omitempty"`
}

// PostprocessLock documents the score space and decision rule.
type PostprocessLock struct {
	ScoreSpace string  `json:"score_space"`
	PlattA     float64 `json:"platt_a"`
	PlattB     float64 `json:"platt_b"`
	Threshold  float64 `json:"threshold"`
}

// EvalLock ties the lock to an evaluation report and corpus.
type EvalLock struct {
	ReportSHA256 string             `json:"report_sha256,omitempty"`
	CorpusSHA256 string             `json:"corpus_sha256,omitempty"`
	Metrics      map[string]float64 `json:"metrics,omitempty"`
}

// TrancoLock pins the greylist snapshot.
type TrancoLock struct {
	Snapshot string `json:"snapshot,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

// LearningLock pins the analyst-feedback artifact and its bounds. The values
// are omitted when no artifact is pinned.
type LearningLock struct {
	ArtifactSHA256 string  `json:"artifact_sha256,omitempty"`
	Threshold      float64 `json:"threshold,omitempty"`
	MaxAdjust      float64 `json:"max_adjust,omitempty"`
}

// GenerateOptions are the inputs of a lock generation.
type GenerateOptions struct {
	ModelsDir  string
	GitSHA     string
	ORTVersion string
	Opset      int
	IRVersion  int

	URLRepo     string
	URLRevision string
	DGARepo     string
	DGARevision string

	URLThreshold  float64
	DGAThreshold  float64
	URLPlattA     float64
	URLPlattB     float64
	DGAPlattA     float64
	DGAPlattB     float64
	EvalReport    string
	Corpus        string
	Tranco        string
	LearningFile  string
	LearningThres float64
	LearningMax   float64
}

// VerifyOptions narrows what a verification checks against expected values.
type VerifyOptions struct {
	ModelsDir     string
	ExpectedOpset int
	ORTVersion    string
	URLRevision   string
	DGARevision   string
	Corpus        string
}

var revisionRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Generate builds a Lock from the files and constants available on disk.
// Missing model files are simply omitted; verification then has nothing to
// check for them (the upstream revision and preprocessing contract stay
// pinned).
func Generate(opts GenerateOptions) (Lock, error) {
	lock := Lock{
		Schema: LockSchema,
		Harness: HarnessLock{
			GitSHA:    opts.GitSHA,
			GoVersion: runtime.Version(),
		},
		Runtime: RuntimeLock{
			Name:      "onnxruntime",
			Version:   opts.ORTVersion,
			Opset:     opts.Opset,
			IRVersion: opts.IRVersion,
		},
		Scanners: map[string]ScannerLock{
			"url": {
				Upstream: UpstreamLock{Repo: opts.URLRepo, Revision: opts.URLRevision},
				License:  "apache-2.0",
				Preprocess: PreprocessLock{
					MaxChars:   4000,
					MaxTokens:  512,
					Truncation: "keep_first_511_plus_final_token",
					Classes:    4,
					ClassMapping: map[string]string{
						"0": "legitimate_email",
						"1": "phishing_url",
						"2": "legitimate_url",
						"3": "phishing_url_alt",
					},
				},
				Postprocess: PostprocessLock{
					ScoreSpace: "probability_phish_sum_classes_1_3",
					PlattA:     opts.URLPlattA,
					PlattB:     opts.URLPlattB,
					Threshold:  opts.URLThreshold,
				},
			},
			"dga": {
				Upstream: UpstreamLock{Repo: opts.DGARepo, Revision: opts.DGARevision},
				License:  "mit",
				Preprocess: PreprocessLock{
					MaxDomainLen: 75,
					Classes:      2,
					ClassMapping: map[string]string{"0": "legitimate", "1": "dga"},
				},
				Postprocess: PostprocessLock{
					ScoreSpace: "softmax_probability_dga",
					PlattA:     opts.DGAPlattA,
					PlattB:     opts.DGAPlattB,
					Threshold:  opts.DGAThreshold,
				},
			},
		},
	}

	var err error
	if lock.Scanners["url"], err = fillFiles(lock.Scanners["url"], opts.ModelsDir, map[string]string{
		"url_model":     "distilbert-phishing/model.onnx",
		"url_tokenizer": "distilbert-phishing/tokenizer.json",
	}); err != nil {
		return Lock{}, err
	}
	if lock.Scanners["dga"], err = fillFiles(lock.Scanners["dga"], opts.ModelsDir, map[string]string{
		"dga_model": "dga-cnn/model.onnx",
	}); err != nil {
		return Lock{}, err
	}

	trancoPath := opts.Tranco
	if trancoPath == "" {
		trancoPath = filepath.Join(opts.ModelsDir, "tranco-top10k.txt")
	}
	if _, statErr := os.Stat(trancoPath); statErr == nil {
		sum, _, err := hashFile(trancoPath)
		if err != nil {
			return Lock{}, err
		}
		lock.Tranco = TrancoLock{Snapshot: "tranco-top10k", SHA256: sum}
	}

	if opts.Corpus != "" {
		sum, _, err := hashFile(opts.Corpus)
		if err != nil {
			return Lock{}, err
		}
		lock.Eval.CorpusSHA256 = sum
	}
	if opts.EvalReport != "" {
		sum, _, err := hashFile(opts.EvalReport)
		if err != nil {
			return Lock{}, err
		}
		lock.Eval.ReportSHA256 = sum
		metrics, err := evalMetrics(opts.EvalReport)
		if err != nil {
			return Lock{}, err
		}
		lock.Eval.Metrics = metrics
	}
	lock.Learning = LearningLock{Threshold: opts.LearningThres, MaxAdjust: opts.LearningMax}
	if opts.LearningFile != "" {
		data, err := os.ReadFile(opts.LearningFile) // #nosec G304 -- operator-supplied artifact
		if err != nil {
			return Lock{}, err
		}
		sum := sha256.Sum256(data)
		lock.Learning.ArtifactSHA256 = fmt.Sprintf("%x", sum)
		var artifact struct {
			Threshold float64 `json:"threshold"`
			MaxAdjust float64 `json:"max_adjust"`
		}
		if err := json.Unmarshal(data, &artifact); err != nil {
			return Lock{}, fmt.Errorf("parse learning artifact %s: %w", opts.LearningFile, err)
		}
		if artifact.Threshold != 0 {
			lock.Learning.Threshold = artifact.Threshold
		}
		if artifact.MaxAdjust != 0 {
			lock.Learning.MaxAdjust = artifact.MaxAdjust
		}
	}
	return lock, nil
}

// fillFiles hashes the known files of one scanner that exist under dir.
func fillFiles(s ScannerLock, dir string, known map[string]string) (ScannerLock, error) {
	roles := make([]string, 0, len(known))
	for role := range known {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	s.Files = make([]FileLock, 0, len(roles))
	for _, role := range roles {
		rel := known[role]
		path := filepath.Join(dir, rel)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		sum, size, err := hashFile(path)
		if err != nil {
			return ScannerLock{}, err
		}
		s.Files = append(s.Files, FileLock{Path: rel, SHA256: sum, Bytes: size})
	}
	return s, nil
}

func hashFile(path string) (string, int64, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied model directory
	if err != nil {
		return "", 0, err
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum), int64(len(data)), nil
}

// evalMetrics extracts per-model summary metrics from a modeleval JSON report.
func evalMetrics(path string) (map[string]float64, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied report
	if err != nil {
		return nil, err
	}
	var rep struct {
		Models []struct {
			Model   string             `json:"model"`
			Summary map[string]float64 `json:"summary"`
		} `json:"models"`
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse eval report %s: %w", path, err)
	}
	out := make(map[string]float64)
	for _, m := range rep.Models {
		for k, v := range m.Summary {
			out[m.Model+"."+k] = v
		}
	}
	return out, nil
}

// Verify checks a lock against the files on disk and any expected values.
func Verify(lock Lock, opts VerifyOptions) error {
	if lock.Schema != LockSchema {
		return fmt.Errorf("unsupported lock schema %q (want %q)", lock.Schema, LockSchema)
	}
	if lock.Runtime.Name != "" && lock.Runtime.Name != "onnxruntime" {
		return fmt.Errorf("unsupported runtime %q", lock.Runtime.Name)
	}
	if lock.Runtime.Opset <= 0 {
		return fmt.Errorf("runtime.opset must be positive, got %d", lock.Runtime.Opset)
	}
	if opts.ExpectedOpset > 0 && lock.Runtime.Opset != opts.ExpectedOpset {
		return fmt.Errorf("opset mismatch: lock has %d, expected %d", lock.Runtime.Opset, opts.ExpectedOpset)
	}
	if opts.ORTVersion != "" && lock.Runtime.Version != opts.ORTVersion {
		return fmt.Errorf("onnxruntime version mismatch: lock has %q, expected %q", lock.Runtime.Version, opts.ORTVersion)
	}
	if len(lock.Scanners) == 0 {
		return fmt.Errorf("lock has no scanners")
	}
	for _, name := range []string{"url", "dga"} {
		s, ok := lock.Scanners[name]
		if !ok {
			return fmt.Errorf("scanner %q missing from lock", name)
		}
		if err := verifyUpstream(name, s.Upstream, opts); err != nil {
			return err
		}
		for _, f := range s.Files {
			if err := verifyFile(opts.ModelsDir, f); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		if s.Postprocess.Threshold <= 0 || s.Postprocess.Threshold >= 1 {
			return fmt.Errorf("%s: threshold %v outside (0,1)", name, s.Postprocess.Threshold)
		}
		if s.Postprocess.PlattA < 0 {
			return fmt.Errorf("%s: negative Platt A %v inverts the ranking", name, s.Postprocess.PlattA)
		}
	}
	if lock.Tranco.SHA256 != "" {
		path := filepath.Join(opts.ModelsDir, "tranco-top10k.txt")
		if _, err := os.Stat(path); err == nil {
			sum, _, err := hashFile(path)
			if err != nil {
				return err
			}
			if sum != lock.Tranco.SHA256 {
				return fmt.Errorf("tranco checksum mismatch: lock %s, file %s", lock.Tranco.SHA256, sum)
			}
		}
	}
	if opts.Corpus != "" && lock.Eval.CorpusSHA256 != "" {
		sum, _, err := hashFile(opts.Corpus)
		if err != nil {
			return err
		}
		if sum != lock.Eval.CorpusSHA256 {
			return fmt.Errorf("eval corpus checksum mismatch: lock %s, file %s", lock.Eval.CorpusSHA256, sum)
		}
	}
	return nil
}

func verifyUpstream(name string, u UpstreamLock, opts VerifyOptions) error {
	if u.Repo == "" {
		return fmt.Errorf("%s: upstream repo is not pinned", name)
	}
	if u.Revision != "" && !revisionRe.MatchString(u.Revision) {
		return fmt.Errorf("%s: upstream revision %q is not a 40-hex commit", name, u.Revision)
	}
	expected := ""
	switch name {
	case "url":
		expected = opts.URLRevision
	case "dga":
		expected = opts.DGARevision
	}
	if expected != "" && u.Revision != expected {
		return fmt.Errorf("%s: upstream revision mismatch: lock %q, expected %q", name, u.Revision, expected)
	}
	return nil
}

func verifyFile(dir string, f FileLock) error {
	if f.Path == "" || f.SHA256 == "" {
		return fmt.Errorf("file entry without path or checksum: %+v", f)
	}
	path := filepath.Join(dir, f.Path)
	sum, size, err := hashFile(path)
	if err != nil {
		return fmt.Errorf("model file %s: %w", f.Path, err)
	}
	if sum != f.SHA256 {
		return fmt.Errorf("checksum mismatch for %s: lock %s, file %s", f.Path, f.SHA256, sum)
	}
	if f.Bytes != 0 && size != f.Bytes {
		return fmt.Errorf("size mismatch for %s: lock %d, file %d", f.Path, f.Bytes, size)
	}
	return nil
}

func main() {
	var (
		gen     = flag.Bool("gen", false, "generate a lock file")
		verify  = flag.Bool("verify", false, "verify a lock file")
		lockOut = flag.String("lock", "models.lock.json", "lock file path")
		out     = flag.String("out", "", "output path for -gen (default: -lock)")

		modelsDir  = flag.String("models-dir", "scanners/models", "model directory")
		gitSHA     = flag.String("git-sha", "", "harness git sha (default: git rev-parse HEAD)")
		ortVersion = flag.String("ort-version", "", "ONNX Runtime version to pin")
		opset      = flag.Int("opset", 14, "ONNX opset to pin")
		irVersion  = flag.Int("ir-version", 0, "ONNX IR version to pin")

		urlRepo     = flag.String("url-repo", "cybersectony/phishing-email-detection-distilbert_v2.4.1", "URL model upstream repo")
		urlRevision = flag.String("url-revision", "6724dec17360ab1f6450553f1d950404f66a5dde", "URL model upstream revision")
		dgaRepo     = flag.String("dga-repo", "Reynier/dga-cnn", "DGA model upstream repo")
		dgaRevision = flag.String("dga-revision", "193cedd510dcac8a1af196198d8c89a656b3c79c", "DGA model upstream revision")

		urlThreshold = flag.Float64("url-threshold", 0.92, "URL decision threshold")
		dgaThreshold = flag.Float64("dga-threshold", 0.80, "DGA decision threshold")
		urlPlattA    = flag.Float64("url-platt-a", 1, "URL Platt A")
		urlPlattB    = flag.Float64("url-platt-b", 0, "URL Platt B")
		dgaPlattA    = flag.Float64("dga-platt-a", 1, "DGA Platt A")
		dgaPlattB    = flag.Float64("dga-platt-b", 0, "DGA Platt B")

		evalReport    = flag.String("eval-report", "", "modeleval JSON report to pin")
		corpus        = flag.String("corpus", "", "evaluation corpus to pin")
		tranco        = flag.String("tranco", "", "Tranco file (default: <models-dir>/tranco-top10k.txt)")
		learningFile  = flag.String("learning", "", "learning artifact to pin")
		learningThres = flag.Float64("learning-threshold", 0, "learning artifact threshold (default: from -learning)")
		learningMax   = flag.Float64("learning-max-adjust", 0, "maximum learning score adjustment (default: from -learning)")
	)
	flag.Parse()

	if *gen == *verify {
		fmt.Fprintln(os.Stderr, "modelock: exactly one of -gen or -verify is required")
		flag.Usage()
		os.Exit(2)
	}

	switch {
	case *gen:
		sha := *gitSHA
		if sha == "" {
			sha = currentGitSHA()
		}
		lock, err := Generate(GenerateOptions{
			ModelsDir: *modelsDir, GitSHA: sha, ORTVersion: *ortVersion, Opset: *opset, IRVersion: *irVersion,
			URLRepo: *urlRepo, URLRevision: *urlRevision, DGARepo: *dgaRepo, DGARevision: *dgaRevision,
			URLThreshold: *urlThreshold, DGAThreshold: *dgaThreshold,
			URLPlattA: *urlPlattA, URLPlattB: *urlPlattB, DGAPlattA: *dgaPlattA, DGAPlattB: *dgaPlattB,
			EvalReport: *evalReport, Corpus: *corpus, Tranco: *tranco,
			LearningFile: *learningFile, LearningThres: *learningThres, LearningMax: *learningMax,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "modelock: %v\n", err)
			os.Exit(1)
		}
		lock.GeneratedAt = "" // keep the lock deterministic: no timestamp
		path := *out
		if path == "" {
			path = *lockOut
		}
		data, err := json.MarshalIndent(lock, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "modelock: %v\n", err)
			os.Exit(1)
		}
		data = append(data, '\n')
		if err := os.WriteFile(path, data, 0o644); err != nil { // #nosec G306 -- lock file is not secret
			fmt.Fprintf(os.Stderr, "modelock: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("wrote %s (%d scanners)\n", path, len(lock.Scanners))
	case *verify:
		data, err := os.ReadFile(*lockOut) // #nosec G304 -- operator-supplied lock file
		if err != nil {
			fmt.Fprintf(os.Stderr, "modelock: %v\n", err)
			os.Exit(1)
		}
		var lock Lock
		if err := json.Unmarshal(data, &lock); err != nil {
			fmt.Fprintf(os.Stderr, "modelock: parse %s: %v\n", *lockOut, err)
			os.Exit(1)
		}
		err = Verify(lock, VerifyOptions{
			ModelsDir:     *modelsDir,
			ExpectedOpset: *opset,
			ORTVersion:    *ortVersion,
			URLRevision:   *urlRevision,
			DGARevision:   *dgaRevision,
			Corpus:        *corpus,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "modelock: %s: %v\n", *lockOut, err)
			os.Exit(1)
		}
		fmt.Printf("%s: OK (%d scanners, %d files)\n", *lockOut, len(lock.Scanners), countFiles(lock))
	}
}

func countFiles(lock Lock) int {
	n := 0
	names := make([]string, 0, len(lock.Scanners))
	for name := range lock.Scanners {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		n += len(lock.Scanners[name].Files)
	}
	return n
}

// currentGitSHA returns the HEAD commit of the enclosing repository, or "".
func currentGitSHA() string {
	out, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

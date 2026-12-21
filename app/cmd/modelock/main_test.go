package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeModelTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"distilbert-phishing/model.onnx":     "bert-model-bytes",
		"distilbert-phishing/tokenizer.json": `{"tokenizer":true}`,
		"dga-cnn/model.onnx":                 "dga-model-bytes",
		"tranco-top10k.txt":                  "example.com\n",
	}
	for rel, content := range files {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	return dir
}

func generateTestLock(t *testing.T, dir string) Lock {
	t.Helper()
	lock, err := Generate(GenerateOptions{
		ModelsDir:     dir,
		GitSHA:        strings.Repeat("a", 40),
		ORTVersion:    "1.20.1",
		Opset:         14,
		IRVersion:     8,
		URLRepo:       "cybersectony/phishing-email-detection-distilbert_v2.4.1",
		URLRevision:   strings.Repeat("b", 40),
		DGARepo:       "Reynier/dga-cnn",
		DGARevision:   strings.Repeat("c", 40),
		URLThreshold:  0.92,
		DGAThreshold:  0.80,
		URLPlattA:     1,
		DGAPlattA:     1,
		LearningThres: 0.5,
		LearningMax:   0.1,
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return lock
}

func TestGenerateAndVerify(t *testing.T) {
	dir := writeModelTree(t)
	lock := generateTestLock(t, dir)

	if lock.Schema != LockSchema {
		t.Errorf("schema = %q, want %q", lock.Schema, LockSchema)
	}
	if got := len(lock.Scanners["url"].Files) + len(lock.Scanners["dga"].Files); got != 3 {
		t.Errorf("pinned model files = %d, want 3", got)
	}
	if lock.Tranco.SHA256 == "" || lock.Tranco.Snapshot != "tranco-top10k" {
		t.Errorf("tranco = %+v, want a pinned snapshot", lock.Tranco)
	}
	if lock.Runtime.Opset != 14 || lock.Runtime.IRVersion != 8 || lock.Runtime.Name != "onnxruntime" {
		t.Errorf("runtime = %+v", lock.Runtime)
	}

	if err := Verify(lock, VerifyOptions{ModelsDir: dir, ExpectedOpset: 14, ORTVersion: "1.20.1"}); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// JSON round-trip keeps the lock verifiable.
	data, err := json.Marshal(lock)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded Lock
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := Verify(decoded, VerifyOptions{ModelsDir: dir}); err != nil {
		t.Errorf("Verify after round-trip: %v", err)
	}
}

func TestVerify_TamperedChecksum(t *testing.T) {
	dir := writeModelTree(t)
	lock := generateTestLock(t, dir)

	if err := os.WriteFile(filepath.Join(dir, "dga-cnn/model.onnx"), []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	err := Verify(lock, VerifyOptions{ModelsDir: dir})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("Verify = %v, want a checksum mismatch", err)
	}
}

func TestVerify_WrongRevision(t *testing.T) {
	dir := writeModelTree(t)
	lock := generateTestLock(t, dir)
	want := lock.Scanners["url"].Upstream.Revision

	// A different (still valid) revision than expected fails.
	sc := lock.Scanners["url"]
	sc.Upstream.Revision = strings.Repeat("d", 40)
	lock.Scanners["url"] = sc
	err := Verify(lock, VerifyOptions{ModelsDir: dir, URLRevision: want})
	if err == nil || !strings.Contains(err.Error(), "revision mismatch") {
		t.Fatalf("Verify = %v, want a revision mismatch", err)
	}

	// A non-40-hex revision is rejected outright.
	sc.Upstream.Revision = "main"
	lock.Scanners["url"] = sc
	err = Verify(lock, VerifyOptions{ModelsDir: dir})
	if err == nil || !strings.Contains(err.Error(), "40-hex") {
		t.Fatalf("Verify = %v, want a 40-hex revision error", err)
	}
}

func TestVerify_OpsetMismatch(t *testing.T) {
	dir := writeModelTree(t)
	lock := generateTestLock(t, dir)

	err := Verify(lock, VerifyOptions{ModelsDir: dir, ExpectedOpset: 15})
	if err == nil || !strings.Contains(err.Error(), "opset mismatch") {
		t.Fatalf("Verify = %v, want an opset mismatch", err)
	}

	err = Verify(lock, VerifyOptions{ModelsDir: dir, ORTVersion: "9.9.9"})
	if err == nil || !strings.Contains(err.Error(), "onnxruntime version mismatch") {
		t.Fatalf("Verify = %v, want a runtime version mismatch", err)
	}
}

func TestVerify_CorpusMismatch(t *testing.T) {
	dir := writeModelTree(t)
	corpus := filepath.Join(t.TempDir(), "samples.csv")
	if err := os.WriteFile(corpus, []byte("a,1\nb,0\n"), 0o600); err != nil {
		t.Fatalf("write corpus: %v", err)
	}
	lock, err := Generate(GenerateOptions{
		ModelsDir:    dir,
		GitSHA:       strings.Repeat("a", 40),
		Opset:        14,
		URLRepo:      "x/y",
		URLRevision:  strings.Repeat("b", 40),
		DGARepo:      "p/q",
		DGARevision:  strings.Repeat("c", 40),
		URLThreshold: 0.92,
		DGAThreshold: 0.8,
		URLPlattA:    1,
		DGAPlattA:    1,
		Corpus:       corpus,
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := Verify(lock, VerifyOptions{ModelsDir: dir, Corpus: corpus}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if err := os.WriteFile(corpus, []byte("a,1\n"), 0o600); err != nil {
		t.Fatalf("rewrite corpus: %v", err)
	}
	if err := Verify(lock, VerifyOptions{ModelsDir: dir, Corpus: corpus}); err == nil ||
		!strings.Contains(err.Error(), "corpus checksum mismatch") {
		t.Fatalf("Verify = %v, want a corpus checksum mismatch", err)
	}
}

func TestCommittedLockVerifies(t *testing.T) {
	lockPath := filepath.Join("..", "..", "models.lock.json")
	data, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read %s: %v", lockPath, err)
	}
	var lock Lock
	if err := json.Unmarshal(data, &lock); err != nil {
		t.Fatalf("parse %s: %v", lockPath, err)
	}
	modelsDir := filepath.Join("..", "..", "scanners", "models")
	if err := Verify(lock, VerifyOptions{ModelsDir: modelsDir, ExpectedOpset: 14}); err != nil {
		t.Fatalf("committed lock does not verify: %v", err)
	}
	// Both upstream revisions must be pinned to a 40-hex commit.
	for name, s := range lock.Scanners {
		if !revisionRe.MatchString(s.Upstream.Revision) {
			t.Errorf("%s upstream revision %q is not a 40-hex commit", name, s.Upstream.Revision)
		}
	}
}

func TestVerify_MissingFile(t *testing.T) {
	dir := writeModelTree(t)
	lock := generateTestLock(t, dir)
	if err := os.Remove(filepath.Join(dir, "distilbert-phishing/tokenizer.json")); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := Verify(lock, VerifyOptions{ModelsDir: dir}); err == nil {
		t.Fatalf("Verify = nil, want an error for a missing model file")
	}
}

func TestVerify_SchemaAndThreshold(t *testing.T) {
	dir := writeModelTree(t)
	lock := generateTestLock(t, dir)

	lock.Schema = "mailhook.ai.lock/v0"
	if err := Verify(lock, VerifyOptions{ModelsDir: dir}); err == nil ||
		!strings.Contains(err.Error(), "unsupported lock schema") {
		t.Fatalf("Verify = %v, want a schema error", err)
	}

	lock = generateTestLock(t, dir)
	sc := lock.Scanners["url"]
	sc.Postprocess.Threshold = 1.5
	lock.Scanners["url"] = sc
	if err := Verify(lock, VerifyOptions{ModelsDir: dir}); err == nil ||
		!strings.Contains(err.Error(), "outside (0,1)") {
		t.Fatalf("Verify = %v, want a threshold error", err)
	}
}

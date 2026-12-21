package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/learning"
	"github.com/izm1chael/mailhook/testdb"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRunUsageAndExitCodes(t *testing.T) {
	if code, _, _ := runCLI(t); code != 1 {
		t.Fatalf("no arguments exit = %d, want 1", code)
	}
	if code, _, _ := runCLI(t, "help"); code != 0 {
		t.Fatalf("help exit = %d, want 0", code)
	}
	if code, _, _ := runCLI(t, "bogus"); code != 1 {
		t.Fatalf("unknown command exit = %d, want 1", code)
	}
	if code, _, _ := runCLI(t, "export"); code != 1 {
		t.Fatalf("export without flags exit = %d, want 1", code)
	}
	if code, _, _ := runCLI(t, "train", "-h"); code != 1 && code != 0 {
		t.Fatalf("flag help exit = %d", code)
	}
}

// seedLearningDB creates a database with alternating labelled scans.
func seedLearningDB(t *testing.T) (string, *db.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mailhook.db")
	target, gdb, err := testdb.OpenPathWithTarget(t, path)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	now := time.Now().UTC()
	for i := 0; i < 40; i++ {
		verdict, disposition := db.VerdictClean, "benign"
		if i%2 == 1 {
			verdict, disposition = db.VerdictPhish, "true_positive"
		}
		scan := db.Scan{
			OrganizationID: org.ID, Provider: "imap", AccountName: "primary",
			AccountUID: fmt.Sprintf("acct:%d", i), IMAPUID: uint32(i + 1),
			MessageID: fmt.Sprintf("<%d@example.test>", i),
			Verdict:   verdict, Status: db.StatusInbox,
			CreatedAt: now.Add(-time.Duration(i+1) * time.Hour),
		}
		if err := gdb.Create(&scan).Error; err != nil {
			t.Fatalf("scan: %v", err)
		}
		feedback := db.DetectionFeedback{
			OrganizationID: org.ID, ScanID: scan.ID, Disposition: disposition,
			Status: db.FeedbackStatusConfirmed, Source: db.FeedbackSourceAnalyst,
			ConfirmedBy: "reviewer", Weight: 1, CreatedAt: scan.CreatedAt,
		}
		if err := gdb.Create(&feedback).Error; err != nil {
			t.Fatalf("feedback: %v", err)
		}
	}
	return target, gdb
}

func TestExportTrainEvalFixtureAndStore(t *testing.T) {
	dbPath, _ := seedLearningDB(t)
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "dataset.csv")

	since := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	code, _, stderr := runCLI(t, "export", "-db", dbPath, "-since", since, "-out", csvPath, "-stats")
	if code != 0 {
		t.Fatalf("export exit = %d: %s", code, stderr)
	}
	examples, err := readDataset(csvPath)
	if err != nil {
		t.Fatalf("read exported dataset: %v", err)
	}
	if len(examples) != 40 {
		t.Fatalf("exported examples = %d, want 40", len(examples))
	}

	modelPath := filepath.Join(dir, "model.json")
	createdAt := "2026-06-01T00:00:00Z"
	code, stdout, stderr := runCLI(t, "train", "-in", csvPath, "-out", modelPath, "-created-at", createdAt, "-epochs", "120", "-dim", "512")
	if code != 0 {
		t.Fatalf("train exit = %d: %s", code, stderr)
	}
	if stdout == "" {
		t.Fatal("train printed no summary")
	}
	model, err := learning.Load(modelPath)
	if err != nil {
		t.Fatalf("load trained model: %v", err)
	}
	if model.Train.Samples != 40 {
		t.Fatalf("trained on %d samples, want 40", model.Train.Samples)
	}

	code, stdout, stderr = runCLI(t, "eval", "-model", modelPath, "-in", csvPath, "-json")
	if code != 0 {
		t.Fatalf("eval exit = %d: %s", code, stderr)
	}
	var metrics learning.Metrics
	if err := json.Unmarshal([]byte(stdout), &metrics); err != nil {
		t.Fatalf("eval output is not metrics JSON: %v (%q)", err, stdout)
	}
	if metrics.AP <= 0 {
		t.Fatalf("eval AP = %v, want > 0", metrics.AP)
	}

	code, stdout, stderr = runCLI(t, "shadow-report", "-model", modelPath, "-in", csvPath, "-json")
	if code != 0 {
		t.Fatalf("shadow-report exit = %d: %s", code, stderr)
	}
	var shadow map[string]any
	if err := json.Unmarshal([]byte(stdout), &shadow); err != nil {
		t.Fatalf("shadow report is not JSON: %v", err)
	}
	if shadow["examples"] != float64(40) {
		t.Fatalf("shadow examples = %v, want 40", shadow["examples"])
	}

	// Train twice into the artifact store, promote both, roll back.
	dataDir := filepath.Join(dir, "data")
	store := learning.NewStore(dataDir)
	var names []string
	for i, l2 := range []string{"0.001", "0.002"} {
		code, _, stderr := runCLI(t, "train", "-in", csvPath, "-data-dir", dataDir,
			"-created-at", fmt.Sprintf("2026-06-0%dT00:00:00Z", i+1), "-l2", l2, "-epochs", "80", "-dim", "512")
		if code != 0 {
			t.Fatalf("train %d exit = %d: %s", i, code, stderr)
		}
	}
	names, err = store.List()
	if err != nil || len(names) != 2 {
		t.Fatalf("artifacts = %v (%v), want 2", names, err)
	}
	for _, name := range names {
		if code, _, stderr := runCLI(t, "promote", "-data-dir", dataDir, "-model", name); code != 0 {
			t.Fatalf("promote %s exit = %d: %s", name, code, stderr)
		}
	}
	pointer, err := store.Pointer()
	if err != nil || pointer.Active == "" || pointer.Previous == "" {
		t.Fatalf("pointer = %+v (%v), want active and previous", pointer, err)
	}
	if code, _, stderr := runCLI(t, "rollback", "-data-dir", dataDir); code != 0 {
		t.Fatalf("rollback exit = %d: %s", code, stderr)
	}
	rolled, err := store.Pointer()
	if err != nil || rolled.Active != pointer.Previous {
		t.Fatalf("rolled pointer = %+v (%v), want active %s", rolled, err, pointer.Previous)
	}
}

func TestExportJSONAndAudit(t *testing.T) {
	dbPath, gdb := seedLearningDB(t)
	out := filepath.Join(t.TempDir(), "dataset.json")
	since := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	code, _, stderr := runCLI(t, "export", "-db", dbPath, "-since", since, "-out", out, "-format", "json",
		"-actor", "user:tester")
	if code != 0 {
		t.Fatalf("export exit = %d: %s", code, stderr)
	}
	raw := readFileBytes(t, out)
	var doc struct {
		Examples []learning.Example    `json:"examples"`
		Stats    learning.DatasetStats `json:"stats"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode json export: %v", err)
	}
	if len(doc.Examples) != 40 || doc.Stats.Examples != 40 {
		t.Fatalf("json export = %d examples / stats %d, want 40", len(doc.Examples), doc.Stats.Examples)
	}
	var audits int64
	if err := gdb.Model(&db.EnterpriseAuditLog{}).Where("action = ?", db.ActionLearningExport).Count(&audits).Error; err != nil {
		t.Fatalf("audit count: %v", err)
	}
	if audits != 1 {
		t.Fatalf("export audit rows = %d, want 1", audits)
	}
}

func TestCSVHeaderFromCLI(t *testing.T) {
	dbPath, _ := seedLearningDB(t)
	out := filepath.Join(t.TempDir(), "dataset.csv")
	since := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	if code, _, stderr := runCLI(t, "export", "-db", dbPath, "-since", since, "-out", out); code != 0 {
		t.Fatalf("export exit = %d: %s", code, stderr)
	}
	reader := csv.NewReader(bytes.NewReader(readFileBytes(t, out)))
	header, err := reader.Read()
	if err != nil {
		t.Fatalf("read header: %v", err)
	}
	if len(header) != len(learning.CSVHeader) {
		t.Fatalf("header = %v, want %v", header, learning.CSVHeader)
	}
	for i, name := range learning.CSVHeader {
		if header[i] != name {
			t.Fatalf("header[%d] = %q, want %q", i, header[i], name)
		}
	}
}

func readFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

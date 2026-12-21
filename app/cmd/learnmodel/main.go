// Command learnmodel exports analyst-feedback datasets, trains and evaluates
// the learning model, and manages the artifact store.
//
// Usage (run from the app/ directory):
//
//	go run ./cmd/learnmodel export -db /data/mailhook.db -since 2026-01-01 -out dataset.csv
//	go run ./cmd/learnmodel train -in dataset.csv -data-dir /data -json
//	go run ./cmd/learnmodel eval -model /data/learning/models/model-abc.json -in dataset.csv
//	go run ./cmd/learnmodel promote -data-dir /data -model model-abc.json -db /data/mailhook.db
//	go run ./cmd/learnmodel rollback -data-dir /data -db /data/mailhook.db
//	go run ./cmd/learnmodel shadow-report -model model-abc.json -in dataset.csv
//
// Exit codes match cmd/modeleval: 0 for success (including an intentional
// skip), 1 for bad flags, unusable input or a failed operation.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/learning"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const defaultActor = "system:learnmodel"

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 1
	}
	command, rest := args[0], args[1:]
	var err error
	switch command {
	case "export":
		err = runExport(rest, stdout, stderr)
	case "train":
		err = runTrain(rest, stdout, stderr)
	case "eval":
		err = runEval(rest, stdout, stderr)
	case "promote":
		err = runPromote(rest, stdout, stderr)
	case "rollback":
		err = runRollback(rest, stdout, stderr)
	case "shadow-report":
		err = runShadowReport(rest, stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "learnmodel: unknown command %q\n\n", command)
		usage(stderr)
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "learnmodel %s: %v\n", command, err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprint(w, `learnmodel - analyst-feedback learning model tooling

Commands:
  export         build the labelled dataset from the database and write CSV
  train          train a model artifact from a CSV dataset
  eval           score a CSV dataset with an existing artifact
  promote        make an artifact the active model (atomic pointer)
  rollback       swap back to the previous active artifact
  shadow-report  report what the model would do without enforcing it

Run "learnmodel <command> -h" for the flags of one command.
`)
}

// ── export ──────────────────────────────────────────────────────────────────

func runExport(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "SQLite/Postgres-backed MailHook database file (required)")
	orgID := fs.Uint("org", 0, "organization id (0 = all organizations)")
	since := fs.String("since", "", "window start (YYYY-MM-DD or RFC3339, required)")
	until := fs.String("until", "", "window end (default: now)")
	out := fs.String("out", "", "output file (default: stdout)")
	format := fs.String("format", "csv", "output format: csv or json")
	maxRows := fs.Int("max-rows", 100000, "maximum rows to export (hard cap 1000000)")
	stats := fs.Bool("stats", false, "print dataset statistics as JSON to stderr")
	actor := fs.String("actor", defaultActor, "audit actor")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dbPath == "" {
		return errors.New("-db is required")
	}
	if *since == "" {
		return errors.New("-since is required (the learning query has no unbounded form)")
	}
	if *maxRows <= 0 || *maxRows > db.LearningMaxRows {
		return fmt.Errorf("-max-rows must be in 1..%d", db.LearningMaxRows)
	}
	if *format != "csv" && *format != "json" {
		return fmt.Errorf("-format must be csv or json")
	}
	now := time.Now().UTC()
	sinceTime, err := parseTimeFlag(*since, now)
	if err != nil {
		return fmt.Errorf("-since: %w", err)
	}
	untilTime := now
	if *until != "" {
		if untilTime, err = parseTimeFlag(*until, now); err != nil {
			return fmt.Errorf("-until: %w", err)
		}
	}
	gdb, err := openDatabase(*dbPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer gdb.Close() //nolint:errcheck

	inputs, err := gatherInputs(gdb, uint(*orgID), sinceTime, untilTime, *maxRows)
	if err != nil {
		return err
	}
	examples, datasetStats, err := learning.BuildDataset(inputs, learning.BuildOptions{Now: now})
	if err != nil {
		return err
	}
	w, closeFn, err := outputWriter(*out)
	if err != nil {
		return err
	}
	switch *format {
	case "csv":
		err = learning.WriteCSV(w, examples)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		err = enc.Encode(struct {
			Examples []learning.Example    `json:"examples"`
			Stats    learning.DatasetStats `json:"stats"`
		}{examples, datasetStats})
	}
	if closeErr := closeFn(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if *stats {
		enc := json.NewEncoder(stderr)
		enc.SetIndent("", "  ")
		if err := enc.Encode(datasetStats); err != nil {
			return err
		}
	}
	return auditIfDatabase(gdb, uint(*orgID), *actor, db.ActionLearningExport, "learning_dataset", "", map[string]any{
		"examples": len(examples), "since": sinceTime, "until": untilTime,
	})
}

// gatherInputs pages the bounded query until the window is exhausted.
func gatherInputs(gdb *db.DB, orgID uint, since, until time.Time, maxRows int) ([]db.LearningInput, error) {
	var all []db.LearningInput
	for offset := 0; ; {
		page, err := gdb.LearningInputs(db.LearningQuery{
			OrganizationID: orgID, Since: since, Until: until,
			Limit: db.LearningBatchSize, Offset: offset,
		})
		if err != nil {
			return nil, err
		}
		remaining := maxRows - len(all)
		if len(page) > remaining {
			page = page[:remaining]
		}
		all = append(all, page...)
		if len(page) < db.LearningBatchSize || len(all) >= maxRows {
			return all, nil
		}
		offset += len(page)
	}
}

// ── train ──────────────────────────────────────────────────────────────────

func runTrain(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("train", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "CSV dataset written by export (required)")
	out := fs.String("out", "", "artifact output file")
	dataDir := fs.String("data-dir", "", "artifact store directory (alternative to -out)")
	dim := fs.Int("dim", learning.DefaultDim, "hashing dimension (power of two)")
	l2 := fs.Float64("l2", learning.DefaultL2, "L2 penalty")
	seed := fs.Int64("seed", learning.DefaultSeed, "random seed recorded in the artifact")
	epochs := fs.Int("epochs", learning.DefaultEpochs, "maximum full-batch epochs")
	learningRate := fs.Float64("learning-rate", learning.DefaultLearningRate, "gradient step size")
	trainFraction := fs.Float64("train-fraction", learning.DefaultTrainFraction, "earliest fraction used for training")
	patience := fs.Int("patience", learning.DefaultPatience, "early-stopping patience on validation AP")
	maxAdjust := fs.Float64("max-adjust", 10, "maximum runtime adjustment stored in the artifact (0-20)")
	createdAt := fs.String("created-at", "", "artifact timestamp (RFC3339, default now; set it for byte-identical reruns)")
	jsonOut := fs.Bool("json", false, "print the artifact JSON instead of a summary")
	dbPath := fs.String("db", "", "optional database for the LEARNING_TRAIN audit entry")
	orgID := fs.Uint("org", 0, "organization id for the audit entry")
	actor := fs.String("actor", defaultActor, "audit actor")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		return errors.New("-in is required")
	}
	if *out == "" && *dataDir == "" && !*jsonOut {
		return errors.New("one of -out, -data-dir or -json is required")
	}
	examples, err := readDataset(*in)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if *createdAt != "" {
		if now, err = parseTimeFlag(*createdAt, now); err != nil {
			return fmt.Errorf("-created-at: %w", err)
		}
	}
	model, err := learning.Train(examples, learning.TrainOptions{
		Dim: *dim, L2: *l2, Seed: *seed, TrainFraction: *trainFraction,
		Epochs: *epochs, LearningRate: *learningRate, Patience: *patience,
		MaxAdjust: *maxAdjust, Now: now,
	})
	if err != nil {
		return err
	}

	var artifactName string
	if *dataDir != "" {
		artifactName, err = learning.NewStore(*dataDir).Save(model)
		if err != nil {
			return err
		}
	}
	if *out != "" {
		raw, err := model.Marshal()
		if err != nil {
			return err
		}
		if err := os.WriteFile(*out, raw, 0o600); err != nil {
			return err
		}
	}
	if *jsonOut {
		raw, err := model.Marshal()
		if err != nil {
			return err
		}
		if _, err := stdout.Write(raw); err != nil {
			return err
		}
	} else if err := writeTrainSummary(stdout, model, artifactName); err != nil {
		return err
	}
	if *dbPath != "" {
		gdb, err := openDatabase(*dbPath)
		if err != nil {
			return fmt.Errorf("open database: %w", err)
		}
		defer gdb.Close() //nolint:errcheck
		if err := auditIfDatabase(gdb, uint(*orgID), *actor, db.ActionLearningTrain, "learning_model", artifactName, map[string]any{
			"examples": model.Train.Samples, "threshold": model.Threshold, "checksum": model.Checksum,
		}); err != nil {
			return err
		}
	}
	return nil
}

func writeTrainSummary(w io.Writer, model *learning.Model, artifactName string) error {
	if _, err := fmt.Fprintf(w, "# Learning model trained\n\n"); err != nil {
		return err
	}
	rows := []struct {
		name  string
		value string
	}{
		{"Examples", fmt.Sprintf("%d (%d malicious, %d benign)", model.Train.Samples, model.Train.Positives, model.Train.Negatives)},
		{"Split", fmt.Sprintf("time %.0f%%: %d fit, %d validation, %d test", model.Train.TrainFraction*100, model.Train.Train, model.Train.Validation, model.Train.Test)},
		{"Hashing", fmt.Sprintf("dim %d, L2 %g", model.Dim, model.L2)},
		{"Epochs", fmt.Sprintf("%d (best %d, early stopped %t)", model.Train.Epochs, model.Train.BestEpoch, model.Train.EarlyStopped)},
		{"Threshold", fmt.Sprintf("%.4f (recall@0.1%% FPR on validation)", model.Threshold)},
		{"AP", fmt.Sprintf("%.4f", model.Metrics.AP)},
		{"ROC-AUC", fmt.Sprintf("%.4f", model.Metrics.ROCAUC)},
		{"Brier", fmt.Sprintf("%.4f", model.Metrics.Brier)},
		{"ECE", fmt.Sprintf("%.4f", model.Metrics.ECE)},
		{"Recall@0.1% FPR", fmt.Sprintf("%.4f", model.Metrics.RecallAtFPR0001)},
		{"Recall@1% FPR", fmt.Sprintf("%.4f", model.Metrics.RecallAtFPR001)},
		{"Precision@90% recall", fmt.Sprintf("%.4f", model.Metrics.PrecisionAtRecall09)},
		{"Checksum", model.Checksum},
	}
	if artifactName != "" {
		rows = append(rows, struct {
			name  string
			value string
		}{"Artifact", artifactName})
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(w, "- %s: `%s`\n", row.name, row.value); err != nil {
			return err
		}
	}
	return nil
}

// ── eval ───────────────────────────────────────────────────────────────────

func runEval(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	modelPath := fs.String("model", "", "artifact file (required)")
	in := fs.String("in", "", "CSV dataset (required)")
	jsonOut := fs.Bool("json", false, "print JSON instead of markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *modelPath == "" || *in == "" {
		return errors.New("-model and -in are required")
	}
	model, err := learning.Load(*modelPath)
	if err != nil {
		return err
	}
	examples, err := readDataset(*in)
	if err != nil {
		return err
	}
	metrics := learning.Evaluate(model, examples)
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(metrics)
	}
	return writeMetricsMarkdown(stdout, metrics)
}

func writeMetricsMarkdown(w io.Writer, m learning.Metrics) error {
	rows := []struct{ name, value string }{
		{"AP", fmt.Sprintf("%.4f", m.AP)},
		{"ROC-AUC", fmt.Sprintf("%.4f", m.ROCAUC)},
		{"Brier", fmt.Sprintf("%.4f", m.Brier)},
		{"ECE", fmt.Sprintf("%.4f", m.ECE)},
		{"Recall@0.1% FPR", fmt.Sprintf("%.4f", m.RecallAtFPR0001)},
		{"Recall@1% FPR", fmt.Sprintf("%.4f", m.RecallAtFPR001)},
		{"Precision@90% recall", fmt.Sprintf("%.4f", m.PrecisionAtRecall09)},
		{"Threshold", fmt.Sprintf("%.4f", m.Threshold)},
		{"Confusion", fmt.Sprintf("TP %d, FP %d, TN %d, FN %d", m.TP, m.FP, m.TN, m.FN)},
		{"Precision / recall / FPR", fmt.Sprintf("%.4f / %.4f / %.4f", m.Precision, m.Recall, m.FPR)},
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(w, "- %s: `%s`\n", row.name, row.value); err != nil {
			return err
		}
	}
	return nil
}

// ── promote / rollback ─────────────────────────────────────────────────────

func runPromote(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("promote", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "data directory containing learning/models (required)")
	modelName := fs.String("model", "", "artifact name to promote (required)")
	dbPath := fs.String("db", "", "optional database for the audit entry")
	orgID := fs.Uint("org", 0, "organization id for the audit entry")
	actor := fs.String("actor", defaultActor, "audit actor")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dataDir == "" || *modelName == "" {
		return errors.New("-data-dir and -model are required")
	}
	store := learning.NewStore(*dataDir)
	pointer, err := store.Promote(*modelName)
	if err != nil {
		if gdb, openErr := openOptionalDatabase(*dbPath); openErr == nil && gdb != nil {
			_ = auditIfDatabase(gdb, uint(*orgID), *actor, db.ActionLearningModelReject, "learning_model", *modelName, map[string]any{"error": err.Error()})
			gdb.Close() //nolint:errcheck
		}
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(pointer); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(stdout, "promoted %s (previous %q)\n", pointer.Active, pointer.Previous); err != nil {
		return err
	}
	if gdb, err := openOptionalDatabase(*dbPath); err != nil {
		return err
	} else if gdb != nil {
		defer gdb.Close() //nolint:errcheck
		return auditIfDatabase(gdb, uint(*orgID), *actor, db.ActionLearningModelPromote, "learning_model", pointer.Active, map[string]any{
			"previous": pointer.Previous,
		})
	}
	return nil
}

func runRollback(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "data directory containing learning/models (required)")
	dbPath := fs.String("db", "", "optional database for the audit entry")
	orgID := fs.Uint("org", 0, "organization id for the audit entry")
	actor := fs.String("actor", defaultActor, "audit actor")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dataDir == "" {
		return errors.New("-data-dir is required")
	}
	pointer, err := learning.NewStore(*dataDir).Rollback()
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(pointer); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(stdout, "rolled back to %s (previous %q)\n", pointer.Active, pointer.Previous); err != nil {
		return err
	}
	if gdb, err := openOptionalDatabase(*dbPath); err != nil {
		return err
	} else if gdb != nil {
		defer gdb.Close() //nolint:errcheck
		return auditIfDatabase(gdb, uint(*orgID), *actor, db.ActionLearningModelRollback, "learning_model", pointer.Active, map[string]any{
			"previous": pointer.Previous,
		})
	}
	return nil
}

// ── shadow-report ─────────────────────────────────────────────────────────

// shadowReport summarises what an enforce rollout would have done. Without the
// live pipeline decision it is measured against the dataset labels: an
// escalation is useful when the label is malicious, a demotion when it is benign.
type shadowReport struct {
	Model      string  `json:"model"`
	Examples   int     `json:"examples"`
	MinProb    float64 `json:"min_prob"`
	Threshold  float64 `json:"threshold"`
	Positives  int     `json:"positives"`
	Negatives  int     `json:"negatives"`
	Escalate   int     `json:"would_escalate"`
	Demote     int     `json:"would_demote"`
	EscalateTP int     `json:"escalate_malicious"`
	DemoteTN   int     `json:"demote_benign"`
	MeanProbP  float64 `json:"mean_probability_positives"`
	MeanProbN  float64 `json:"mean_probability_negatives"`
}

func runShadowReport(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("shadow-report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	modelPath := fs.String("model", "", "artifact file (required)")
	in := fs.String("in", "", "CSV dataset (required)")
	minProb := fs.Float64("min-prob", 0.5, "minimum probability (MAILHOOK_LEARNING_MIN_PROB)")
	jsonOut := fs.Bool("json", false, "print JSON instead of markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *modelPath == "" || *in == "" {
		return errors.New("-model and -in are required")
	}
	model, err := learning.Load(*modelPath)
	if err != nil {
		return err
	}
	examples, err := readDataset(*in)
	if err != nil {
		return err
	}
	rep := shadowReport{Model: *modelPath, Examples: len(examples), MinProb: *minProb, Threshold: model.Threshold}
	var sumP, sumN float64
	for _, example := range examples {
		adjustment := model.Adjust(example.Tokens)
		if example.Label == 1 {
			rep.Positives++
			sumP += adjustment.Probability
		} else {
			rep.Negatives++
			sumN += adjustment.Probability
		}
		if adjustment.Probability < *minProb {
			continue
		}
		switch {
		case adjustment.Delta > 0:
			rep.Escalate++
			if example.Label == 1 {
				rep.EscalateTP++
			}
		case adjustment.Delta < 0:
			rep.Demote++
			if example.Label == 0 {
				rep.DemoteTN++
			}
		}
	}
	if rep.Positives > 0 {
		rep.MeanProbP = sumP / float64(rep.Positives)
	}
	if rep.Negatives > 0 {
		rep.MeanProbN = sumN / float64(rep.Negatives)
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	escalationPrecision := 0.0
	if rep.Escalate > 0 {
		escalationPrecision = float64(rep.EscalateTP) / float64(rep.Escalate)
	}
	demotionSafety := 0.0
	if rep.Demote > 0 {
		demotionSafety = float64(rep.DemoteTN) / float64(rep.Demote)
	}
	for _, line := range []string{
		"# Learning shadow report",
		"",
		fmt.Sprintf("- Model: `%s` (threshold %.4f, min probability %g)", rep.Model, rep.Threshold, rep.MinProb),
		fmt.Sprintf("- Examples: %d (%d malicious, %d benign)", rep.Examples, rep.Positives, rep.Negatives),
		fmt.Sprintf("- Would escalate: %d (%.2f%% of which are malicious)", rep.Escalate, escalationPrecision*100),
		fmt.Sprintf("- Would demote: %d (%.2f%% of which are benign)", rep.Demote, demotionSafety*100),
		fmt.Sprintf("- Mean probability: %.4f malicious / %.4f benign", rep.MeanProbP, rep.MeanProbN),
	} {
		if _, err := fmt.Fprintln(stdout, line); err != nil {
			return err
		}
	}
	return nil
}

// ── shared helpers ────────────────────────────────────────────────────────

// readDataset accepts the CSV export format.
func readDataset(path string) ([]learning.Example, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied dataset
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck
	examples, err := learning.ReadCSV(f)
	if err != nil {
		return nil, err
	}
	if len(examples) == 0 {
		return nil, fmt.Errorf("dataset %s has no examples", path)
	}
	return examples, nil
}

// parseTimeFlag accepts RFC3339 or a bare date.
func parseTimeFlag(raw string, now time.Time) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid time %q (want RFC3339 or YYYY-MM-DD)", raw)
}

// outputWriter returns stdout for an empty path, or a 0600 file plus its
// close function.
func outputWriter(path string) (io.Writer, func() error, error) {
	if path == "" {
		return os.Stdout, func() error { return nil }, nil
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return f, f.Close, nil
}

// openOptionalDatabase opens path when it is set and returns nil otherwise.
func openOptionalDatabase(path string) (*db.DB, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	return openDatabase(path)
}

// openDatabase opens a MailHook database from a SQLite file path or a
// Postgres DSN (postgres:// or postgresql://), matching app/db's dialect seam.
func openDatabase(target string) (*db.DB, error) {
	if strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://") {
		return db.OpenConfig(db.DBConfig{Driver: db.PostgresDriver, DSN: target})
	}
	return db.Open(target)
}

// auditIfDatabase records the enterprise audit entry when a database is open.
func auditIfDatabase(gdb *db.DB, orgID uint, actor, action, resourceType, resourceID string, details map[string]any) error {
	if gdb == nil {
		return nil
	}
	if actor == "" {
		actor = defaultActor
	}
	entry := &db.EnterpriseAuditLog{
		OrganizationID: orgID, Actor: actor, Action: action,
		ResourceType: resourceType, ResourceID: resourceID, CreatedAt: time.Now().UTC(),
	}
	if details != nil {
		entry.Details = db.AuditDetails(details)
	}
	return gdb.AuditEnterprise(entry)
}

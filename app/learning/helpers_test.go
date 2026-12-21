package learning

import (
	"encoding/json"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/policy"
	"gorm.io/datatypes"
)

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// testScan builds a minimal persisted scan with a stable identity.
func testScan(id uint, createdAt time.Time) db.Scan {
	return db.Scan{
		ID:             id,
		CreatedAt:      createdAt,
		OrganizationID: 1,
		Provider:       "imap",
		AccountName:    "primary",
		AccountUID:     fmt.Sprintf("acct:%d", id),
		MessageID:      fmt.Sprintf("<%d@example.test>", id),
		Verdict:        db.VerdictClean,
		Status:         db.StatusInbox,
	}
}

// confirmedFeedback builds one confirmed analyst disposition.
func confirmedFeedback(disposition string, userID uint, author string) db.LearningFeedbackLabel {
	return db.LearningFeedbackLabel{
		ID:          userID + 100,
		UserID:      userID,
		Author:      author,
		Disposition: disposition,
		Status:      db.FeedbackStatusConfirmed,
		Source:      db.FeedbackSourceAnalyst,
		Weight:      1,
		ConfirmedBy: "reviewer",
		CreatedAt:   testNow.Add(-time.Hour),
	}
}

// sortedUnique returns the sorted unique form of tokens.
func sortedUnique(tokens []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if _, ok := seen[token]; ok {
			continue
		}
		seen[token] = struct{}{}
		out = append(out, token)
	}
	sort.Strings(out)
	return out
}

// syntheticExamples builds a separable dataset: malicious examples carry
// bad_token, benign ones good_token, and every example shares common_token.
func syntheticExamples(n int) []Example {
	examples := make([]Example, n)
	for i := 0; i < n; i++ {
		label := i % 2
		tokens := []string{"common_token"}
		if label == 1 {
			tokens = append(tokens, "bad_token")
		} else {
			tokens = append(tokens, "good_token")
		}
		examples[i] = Example{
			MessageKey:  fmt.Sprintf("msg:%016x", i),
			ScanID:      uint(i + 1),
			CreatedAt:   testNow.Add(-time.Duration(n-i) * time.Hour),
			LabeledAt:   testNow.Add(-time.Duration(n-i) * time.Hour),
			Label:       label,
			LabelSource: LabelSourceAnalyst,
			Weight:      1,
			Tokens:      tokens,
		}
	}
	return examples
}

// minimalModel is a valid single-feature artifact for runtime and load tests.
func minimalModel(t *testing.T) *Model {
	t.Helper()
	model := &Model{
		Schema: ModelSchema, Kind: ModelKind, Version: ModelVersion, CreatedAt: testNow,
		Dim: 256, Bias: 0, Threshold: 0.5, MaxAdjust: 10, L2: 1e-3,
		Weights: map[string]float64{"verdict:clean": 1},
		Features: map[string]int{
			"verdict:clean": Bucket("verdict:clean", 256),
		},
	}
	sum, err := model.ComputeChecksum()
	if err != nil {
		t.Fatalf("checksum: %v", err)
	}
	model.Checksum = sum
	if err := model.Validate(); err != nil {
		t.Fatalf("minimal model invalid: %v", err)
	}
	return model
}

// scanWithSignals builds a scan carrying policy signals and matches.
func scanWithSignals(t *testing.T, id uint, signals []policy.DetectionSignal, matches []policy.PolicyMatch) db.Scan {
	t.Helper()
	scan := testScan(id, testNow.Add(-time.Hour))
	rawSignals, err := json.Marshal(signals)
	if err != nil {
		t.Fatalf("marshal signals: %v", err)
	}
	rawMatches, err := json.Marshal(matches)
	if err != nil {
		t.Fatalf("marshal matches: %v", err)
	}
	scan.DetectionSignals = datatypes.JSON(rawSignals)
	scan.PolicyMatches = datatypes.JSON(rawMatches)
	return scan
}

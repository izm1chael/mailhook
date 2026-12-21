package learning

import (
	"fmt"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
)

func TestBuildDatasetLabelPrecedence(t *testing.T) {
	scan := testScan(1, testNow.Add(-time.Hour))
	input := db.LearningInput{
		Scan: scan,
		Feedback: []db.LearningFeedbackLabel{
			confirmedFeedback("benign", 7, "alice"),
		},
		Reports: []db.LearningReportLabel{
			{ID: 1, ScanID: 1, Status: db.ReportStatusConfirmed, ReportedAt: testNow.Add(-2 * time.Hour)},
		},
	}
	examples, stats, err := BuildDataset([]db.LearningInput{input}, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 1 {
		t.Fatalf("examples = %d, want 1", len(examples))
	}
	// The analyst said benign; the report said malicious. Analyst wins.
	if examples[0].Label != 0 || examples[0].LabelSource != LabelSourceAnalyst {
		t.Fatalf("label = %d from %s, want benign analyst", examples[0].Label, examples[0].LabelSource)
	}
	if examples[0].Weight != 1.0 {
		t.Errorf("analyst weight = %g, want 1", examples[0].Weight)
	}
	if stats.Positives != 0 || stats.Negatives != 1 {
		t.Errorf("stats = %+v, want one negative", stats)
	}
}

func TestBuildDatasetReportAndReleasePrecedence(t *testing.T) {
	scan := testScan(1, testNow.Add(-time.Hour))
	scan.Status = db.StatusReleased
	input := db.LearningInput{
		Scan: scan,
		Reports: []db.LearningReportLabel{
			{ID: 1, ScanID: 1, Status: db.ReportStatusConfirmed, ReportedAt: testNow.Add(-2 * time.Hour)},
		},
		Releases: []db.LearningReleaseLabel{
			{ID: 2, ScanID: 1, Status: db.ReleaseRequestApproved, CreatedAt: testNow.Add(-3 * time.Hour)},
		},
	}
	examples, _, err := BuildDataset([]db.LearningInput{input}, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 1 || examples[0].LabelSource != LabelSourceReport || examples[0].Label != 1 {
		t.Fatalf("examples = %+v, want one malicious report label", examples)
	}
	if examples[0].Weight != 0.8 {
		t.Errorf("report weight = %g, want 0.8", examples[0].Weight)
	}
}

func TestBuildDatasetConflictDropped(t *testing.T) {
	input := db.LearningInput{
		Scan: testScan(1, testNow.Add(-time.Hour)),
		Feedback: []db.LearningFeedbackLabel{
			confirmedFeedback("true_positive", 7, "alice"),
			confirmedFeedback("false_positive", 8, "bob"),
		},
	}
	examples, stats, err := BuildDataset([]db.LearningInput{input}, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 0 {
		t.Fatalf("examples = %d, want 0 (conflict)", len(examples))
	}
	if stats.Conflicts != 1 {
		t.Errorf("conflicts = %d, want 1", stats.Conflicts)
	}
}

func TestBuildDatasetUnconfirmedIgnored(t *testing.T) {
	feedback := confirmedFeedback("true_positive", 7, "alice")
	feedback.Status = db.FeedbackStatusPending
	input := db.LearningInput{Scan: testScan(1, testNow.Add(-time.Hour)), Feedback: []db.LearningFeedbackLabel{feedback}}
	examples, stats, err := BuildDataset([]db.LearningInput{input}, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 0 {
		t.Fatalf("examples = %d, want 0 (unconfirmed)", len(examples))
	}
	if stats.Unconfirmed != 1 {
		t.Errorf("unconfirmed = %d, want 1", stats.Unconfirmed)
	}
}

func TestBuildDatasetDedupByOriginIdentity(t *testing.T) {
	first := testScan(1, testNow.Add(-2*time.Hour))
	first.OriginAccountUID = "origin:shared"
	second := testScan(2, testNow.Add(-time.Hour))
	second.OriginAccountUID = "origin:shared"
	// The later scan carries the stronger label; dedup keeps it.
	examples, stats, err := BuildDataset([]db.LearningInput{
		{Scan: first, Feedback: []db.LearningFeedbackLabel{confirmedFeedback("true_positive", 7, "alice")}},
		{Scan: second, Releases: []db.LearningReleaseLabel{{ID: 1, ScanID: 2, Status: db.ReleaseRequestApproved}}},
	}, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 1 {
		t.Fatalf("examples = %d, want 1 after dedup", len(examples))
	}
	if stats.Duplicates != 1 {
		t.Errorf("duplicates = %d, want 1", stats.Duplicates)
	}
	if examples[0].Label != 1 || examples[0].ScanID != 1 {
		t.Errorf("kept %+v, want the higher-weight analyst label from scan 1", examples[0])
	}
}

func TestMessageKeyOriginPrecedence(t *testing.T) {
	base := db.Scan{ID: 9, AccountUID: "acct", MessageID: "<m@example>"}
	base.OriginAccountUID = "origin"
	withOrigin := MessageKey(base)
	withoutOrigin := MessageKey(db.Scan{ID: 9, AccountUID: "acct", MessageID: "<m@example>"})
	if withOrigin == withoutOrigin {
		t.Fatal("origin identity must take precedence over the current account uid")
	}
	if len(withOrigin) != len("msg:")+16 || withOrigin[:4] != "msg:" {
		t.Fatalf("message key %q is not msg:<16 hex>", withOrigin)
	}
	// Same immutable identity always hashes to the same key.
	if MessageKey(base) != withOrigin {
		t.Fatal("message key is not stable")
	}
	// A scan id is the last resort.
	if got := MessageKey(db.Scan{ID: 42}); got != MessageKey(db.Scan{ID: 42}) || got == MessageKey(db.Scan{ID: 43}) {
		t.Fatal("scan id fallback is not deterministic")
	}
}

func TestBuildDatasetWindow(t *testing.T) {
	old := testScan(1, testNow.Add(-181*24*time.Hour))
	examples, stats, err := BuildDataset([]db.LearningInput{
		{Scan: old, Releases: []db.LearningReleaseLabel{{ID: 1, ScanID: 1, Status: db.ReleaseRequestApproved}}},
	}, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 0 || stats.OutsideWindow != 1 {
		t.Fatalf("examples=%d outside=%d, want 0/1", len(examples), stats.OutsideWindow)
	}
}

func TestBuildDatasetMalwareConflictDropped(t *testing.T) {
	scan := testScan(1, testNow.Add(-time.Hour))
	scan.Verdict = db.VerdictMalware
	examples, stats, err := BuildDataset([]db.LearningInput{{
		Scan:     scan,
		Feedback: []db.LearningFeedbackLabel{confirmedFeedback("benign", 7, "alice")},
	}}, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 0 || stats.MalwareConflict != 1 {
		t.Fatalf("examples=%d malware_conflict=%d, want 0/1", len(examples), stats.MalwareConflict)
	}
}

func TestBuildDatasetTwoPersonNegative(t *testing.T) {
	feedback := confirmedFeedback("benign", 7, "alice")
	feedback.ConfirmedBy = "alice" // the author confirmed their own negative label
	examples, stats, err := BuildDataset([]db.LearningInput{{
		Scan:     testScan(1, testNow.Add(-time.Hour)),
		Feedback: []db.LearningFeedbackLabel{feedback},
	}}, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 0 || stats.TwoPersonRequired != 1 {
		t.Fatalf("examples=%d two_person=%d, want 0/1", len(examples), stats.TwoPersonRequired)
	}

	// A positive label needs only one person.
	positive := confirmedFeedback("true_positive", 7, "alice")
	positive.ConfirmedBy = "alice"
	examples, _, err = BuildDataset([]db.LearningInput{{
		Scan:     testScan(2, testNow.Add(-time.Hour)),
		Feedback: []db.LearningFeedbackLabel{positive},
	}}, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 1 {
		t.Fatalf("positive examples = %d, want 1", len(examples))
	}
}

func TestBuildDatasetPerUserDayCap(t *testing.T) {
	var inputs []db.LearningInput
	for i := 0; i < 5; i++ {
		scan := testScan(uint(i+1), testNow.Add(-time.Duration(i)*time.Minute))
		inputs = append(inputs, db.LearningInput{
			Scan:     scan,
			Feedback: []db.LearningFeedbackLabel{confirmedFeedback("true_positive", 7, "alice")},
		})
	}
	examples, stats, err := BuildDataset(inputs, BuildOptions{Now: testNow, PerUserDayCap: 2})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 2 {
		t.Fatalf("examples = %d, want 2 (per-user/day cap)", len(examples))
	}
	if stats.UserDayCap != 3 {
		t.Errorf("user_day_cap = %d, want 3", stats.UserDayCap)
	}
}

func TestBuildDatasetOutlierRejected(t *testing.T) {
	var inputs []db.LearningInput
	for i := 0; i < 6; i++ {
		scan := testScan(uint(i+1), testNow.Add(-time.Duration(i)*time.Minute))
		scan.Verdict = db.VerdictSuspicious
		inputs = append(inputs, db.LearningInput{
			Scan:     scan,
			Feedback: []db.LearningFeedbackLabel{confirmedFeedback("true_positive", uint(i+1), fmt.Sprintf("u%d", i))},
		})
	}
	// A poisoned message with a long tail of unique tokens.
	poisoned := testScan(99, testNow.Add(-time.Minute))
	poisoned.Verdict = db.VerdictSuspicious
	var poisonTokens []string
	for i := 0; i < 400; i++ {
		poisonTokens = append(poisonTokens, fmt.Sprintf("poison:%d", i))
	}
	examples, _, err := BuildDataset(inputs, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(examples) != 6 {
		t.Fatalf("examples = %d, want 6 before poison", len(examples))
	}

	// Inject the poisoned example directly through the guard stage.
	poisonedExample := Example{MessageKey: "msg:poison", ScanID: 99, CreatedAt: poisoned.CreatedAt, Label: 1, LabelSource: LabelSourceAnalyst, Weight: 1, Tokens: poisonTokens}
	var guardStats DatasetStats
	kept := dropOutliers(append(examples, poisonedExample), &guardStats)
	if guardStats.Outliers != 1 {
		t.Fatalf("outliers = %d, want 1", guardStats.Outliers)
	}
	for _, example := range kept {
		if example.MessageKey == "msg:poison" {
			t.Fatal("poisoned outlier survived")
		}
	}
}

func TestBuildDatasetUserShare(t *testing.T) {
	// 220 examples: user 1 submits 120, ten other users submit 10 each.
	var inputs []db.LearningInput
	id := uint(1)
	add := func(user uint, n int) {
		for i := 0; i < n; i++ {
			scan := testScan(id, testNow.Add(-time.Duration(id)*time.Second))
			inputs = append(inputs, db.LearningInput{
				Scan:     scan,
				Feedback: []db.LearningFeedbackLabel{confirmedFeedback("true_positive", user, fmt.Sprintf("analyst-%d", user))},
			})
			id++
		}
	}
	add(1, 120)
	for user := uint(2); user <= 11; user++ {
		add(user, 10)
	}
	examples, stats, err := BuildDataset(inputs, BuildOptions{Now: testNow, PerUserDayCap: 1000})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	// 5% of 220 is 11: the dominant user keeps at most 11.
	if got := countExamplesFromUser(examples, 1); got != 11 {
		t.Fatalf("user 1 kept %d examples, want 11", got)
	}
	if stats.UserShare == 0 {
		t.Fatal("user share guard did not drop anything")
	}
	if len(examples) != 11+100 {
		t.Fatalf("examples = %d, want %d", len(examples), 111)
	}
}

func countExamplesFromUser(examples []Example, user uint) int {
	n := 0
	for _, example := range examples {
		if example.UserID == user {
			n++
		}
	}
	return n
}

func TestBuildDatasetDeterministic(t *testing.T) {
	var inputs []db.LearningInput
	for i := 0; i < 20; i++ {
		scan := testScan(uint(i+1), testNow.Add(-time.Duration(i)*time.Hour))
		scan.OriginAccountUID = fmt.Sprintf("origin:%d", i%5) // force dedup
		inputs = append(inputs, db.LearningInput{
			Scan:     scan,
			Feedback: []db.LearningFeedbackLabel{confirmedFeedback("true_positive", uint(i%3+1), "alice")},
		})
	}
	first, _, err := BuildDataset(inputs, BuildOptions{Now: testNow})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	for i := 0; i < 5; i++ {
		next, _, err := BuildDataset(inputs, BuildOptions{Now: testNow})
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if len(next) != len(first) {
			t.Fatalf("run %d: %d examples, want %d", i, len(next), len(first))
		}
		for j := range first {
			if first[j].MessageKey != next[j].MessageKey || first[j].Label != next[j].Label {
				t.Fatalf("run %d example %d differs: %+v vs %+v", i, j, first[j], next[j])
			}
		}
	}
}

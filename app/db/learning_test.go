package db

import (
	"strings"
	"testing"
	"time"
)

// learningTestScan persists a scan with a unique identity and returns it.
func learningTestScan(t *testing.T, gdb *DB, orgID uint, created time.Time, status string) Scan {
	t.Helper()
	scan := Scan{
		OrganizationID: orgID,
		Provider:       "imap",
		AccountName:    "primary",
		AccountUID:     "acct:" + created.Format(time.RFC3339Nano),
		IMAPUID:        uint32(created.UnixNano()),
		MessageID:      "<" + created.Format(time.RFC3339Nano) + "@example.test>",
		Verdict:        VerdictSuspicious,
		Status:         status,
		CreatedAt:      created,
	}
	if err := gdb.Create(&scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func TestLearningInputsRequiresWindow(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	if _, err := gdb.LearningInputs(LearningQuery{}); err == nil {
		t.Fatal("query without a window succeeded")
	}
	if _, err := gdb.LearningInputs(LearningQuery{Since: time.Now(), Until: time.Now().Add(-time.Hour)}); err == nil {
		t.Fatal("inverted window succeeded")
	}
	if _, err := gdb.LearningInputs(LearningQuery{
		Since: time.Now().Add(-2 * time.Hour), Until: time.Now(), Offset: LearningMaxRows,
	}); err == nil {
		t.Fatal("page beyond the row maximum succeeded")
	}
	// Zero limit uses the batch size and a huge limit is clamped, not rejected.
	inputs, err := gdb.LearningInputs(LearningQuery{Since: time.Now().Add(-2 * time.Hour), Until: time.Now(), Limit: 1 << 30})
	if err != nil {
		t.Fatalf("clamped limit: %v", err)
	}
	if len(inputs) != 0 {
		t.Fatalf("inputs = %d, want 0", len(inputs))
	}
}

func TestLearningInputsJoinsLabelSources(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	window := LearningQuery{OrganizationID: org.ID, Since: now.Add(-48 * time.Hour), Until: now.Add(time.Hour)}

	user := User{OrganizationID: org.ID, Username: "analyst", PasswordHash: "x", Role: RoleAnalyst}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("user: %v", err)
	}

	// One scan per label source, plus one with no label at all.
	feedbackScan := learningTestScan(t, gdb, org.ID, now.Add(-5*time.Hour), StatusInbox)
	reportScan := learningTestScan(t, gdb, org.ID, now.Add(-4*time.Hour), StatusInbox)
	releaseScan := learningTestScan(t, gdb, org.ID, now.Add(-3*time.Hour), StatusQuarantined)
	statusScan := learningTestScan(t, gdb, org.ID, now.Add(-2*time.Hour), StatusLearnedSpam)
	unlabelled := learningTestScan(t, gdb, org.ID, now.Add(-time.Hour), StatusInbox)
	oldScan := learningTestScan(t, gdb, org.ID, now.Add(-400*24*time.Hour), StatusLearnedHam)

	confirmed := DetectionFeedback{OrganizationID: org.ID, ScanID: feedbackScan.ID, UserID: user.ID, Disposition: "true_positive", Status: FeedbackStatusConfirmed}
	pending := DetectionFeedback{OrganizationID: org.ID, ScanID: unlabelled.ID, UserID: user.ID, Disposition: "false_positive", Status: FeedbackStatusPending}
	if err := gdb.Create(&confirmed).Error; err != nil {
		t.Fatalf("feedback: %v", err)
	}
	if err := gdb.Create(&pending).Error; err != nil {
		t.Fatalf("pending feedback: %v", err)
	}
	report := UserReport{OrganizationID: org.ID, ScanID: &reportScan.ID, Source: "api", Status: ReportStatusConfirmed, ReportedAt: now}
	if err := gdb.Create(&report).Error; err != nil {
		t.Fatalf("report: %v", err)
	}
	release := ReleaseRequest{OrganizationID: org.ID, ScanID: releaseScan.ID, Status: ReleaseRequestApproved, DecidedBy: "user:analyst", CreatedAt: now, UpdatedAt: now}
	if err := gdb.Create(&release).Error; err != nil {
		t.Fatalf("release: %v", err)
	}

	inputs, err := gdb.LearningInputs(window)
	if err != nil {
		t.Fatalf("learning inputs: %v", err)
	}
	byID := map[uint]LearningInput{}
	for _, input := range inputs {
		byID[input.Scan.ID] = input
	}
	if len(inputs) != 4 {
		t.Fatalf("inputs = %d, want 4 (feedback, report, release, learned status; not unlabelled or old)", len(inputs))
	}
	if len(byID[feedbackScan.ID].Feedback) != 1 || byID[feedbackScan.ID].Feedback[0].Author != "analyst" {
		t.Errorf("feedback join = %+v", byID[feedbackScan.ID].Feedback)
	}
	if len(byID[reportScan.ID].Reports) != 1 {
		t.Errorf("report join = %+v", byID[reportScan.ID].Reports)
	}
	if len(byID[releaseScan.ID].Releases) != 1 {
		t.Errorf("release join = %+v", byID[releaseScan.ID].Releases)
	}
	if _, ok := byID[statusScan.ID]; !ok {
		t.Errorf("learned scan missing from the page")
	}
	if _, ok := byID[unlabelled.ID]; ok {
		t.Errorf("pending feedback made an unlabelled scan eligible")
	}
	if _, ok := byID[oldScan.ID]; ok {
		t.Errorf("scan outside the window was returned")
	}
	// Stable ordering by created_at.
	for i := 1; i < len(inputs); i++ {
		if inputs[i-1].Scan.CreatedAt.After(inputs[i].Scan.CreatedAt) {
			t.Fatalf("inputs are not ordered by created_at")
		}
	}

	// Paging with an offset walks the same order.
	first, err := gdb.LearningInputs(LearningQuery{OrganizationID: org.ID, Since: window.Since, Until: window.Until, Limit: 2})
	if err != nil {
		t.Fatalf("page 1: %v", err)
	}
	second, err := gdb.LearningInputs(LearningQuery{OrganizationID: org.ID, Since: window.Since, Until: window.Until, Limit: 2, Offset: 2})
	if err != nil {
		t.Fatalf("page 2: %v", err)
	}
	if len(first) != 2 || len(second) != 2 || first[0].Scan.ID != inputs[0].Scan.ID || second[0].Scan.ID != inputs[2].Scan.ID {
		t.Fatalf("paging mismatch: %v %v", first, second)
	}
}

func TestDecideDetectionFeedbackCAS(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	entry := DetectionFeedback{OrganizationID: org.ID, ScanID: 1, Disposition: "true_positive", Status: FeedbackStatusPending}
	if err := gdb.Create(&entry).Error; err != nil {
		t.Fatalf("feedback: %v", err)
	}
	now := time.Now().UTC()
	decided, err := gdb.DecideDetectionFeedback(org.ID, entry.ID, FeedbackStatusConfirmed, "user:reviewer", now)
	if err != nil || !decided {
		t.Fatalf("first decision = %t, %v; want true", decided, err)
	}
	decided, err = gdb.DecideDetectionFeedback(org.ID, entry.ID, FeedbackStatusRejected, "user:other", now)
	if err != nil {
		t.Fatalf("second decision: %v", err)
	}
	if decided {
		t.Fatal("second reviewer decided an already-decided row")
	}
	if _, err := gdb.DecideDetectionFeedback(org.ID, entry.ID, "bogus", "user:other", now); err == nil {
		t.Fatal("invalid decision accepted")
	}
	// A foreign organization cannot see or decide the row.
	other, err := gdb.EnsureOrganization("other", "Other")
	if err != nil {
		t.Fatalf("other organization: %v", err)
	}
	if decided, err := gdb.DecideDetectionFeedback(other.ID, entry.ID, FeedbackStatusRejected, "user:other", now); err != nil || decided {
		t.Fatalf("foreign decision = %t, %v; want false", decided, err)
	}
	var got DetectionFeedback
	if err := gdb.First(&got, entry.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.Status != FeedbackStatusConfirmed || got.ConfirmedBy != "user:reviewer" || got.ConfirmedAt == nil {
		t.Fatalf("feedback = %+v, want confirmed by reviewer", got)
	}
}

func TestFeedbackCounts(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	org, err := gdb.EnsureOrganization("acme", "Acme")
	if err != nil {
		t.Fatalf("organization: %v", err)
	}
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		if err := gdb.Create(&DetectionFeedback{OrganizationID: org.ID, ScanID: uint(i + 1), UserID: 7, Disposition: "benign", CreatedAt: now}).Error; err != nil {
			t.Fatalf("feedback: %v", err)
		}
	}
	count, err := gdb.CountFeedbackCreatedByUser(org.ID, 7, now.Add(-time.Hour))
	if err != nil || count != 3 {
		t.Fatalf("created count = %d, %v; want 3", count, err)
	}
	if count, _ := gdb.CountFeedbackCreatedByUser(org.ID, 7, now.Add(time.Hour)); count != 0 {
		t.Fatalf("future cutoff count = %d, want 0", count)
	}
	if _, err := gdb.DecideDetectionFeedback(org.ID, 1, FeedbackStatusConfirmed, "user:rev", now); err != nil {
		t.Fatalf("decide: %v", err)
	}
	reviewed, err := gdb.CountFeedbackReviewedByUser(org.ID, "user:rev", now.Add(-time.Hour))
	if err != nil || reviewed != 1 {
		t.Fatalf("reviewed count = %d, %v; want 1", reviewed, err)
	}
}

func TestMigrateV33ConfirmsLegacyFeedback(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	// newTestDB already migrated, so insert a row that looks pre-v33 (empty
	// lifecycle columns) and run the migration body directly.
	legacy := DetectionFeedback{OrganizationID: 1, ScanID: 1, Disposition: "true_positive"}
	if err := gdb.Exec(`INSERT INTO detection_feedbacks (organization_id, scan_id, disposition, created_at, source, status, weight)
		VALUES (?, ?, ?, ?, '', '', 0)`, legacy.OrganizationID, legacy.ScanID, legacy.Disposition, time.Now()).Error; err != nil {
		t.Fatalf("insert legacy: %v", err)
	}
	if err := gdb.Write(migrateV33LearningFeedback); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var got DetectionFeedback
	if err := gdb.Order("id DESC").First(&got).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.Status != FeedbackStatusConfirmed || got.Source != FeedbackSourceAnalyst || got.Weight != 1 || got.ConfirmedAt == nil {
		t.Fatalf("legacy feedback = %+v, want confirmed analyst label", got)
	}
	if !strings.HasPrefix(got.ConfirmedBy, "migration:") {
		t.Errorf("confirmed_by = %q, want migration marker", got.ConfirmedBy)
	}
}

package db

import (
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// Learning dataset query bounds. One call returns at most one batch; a full
// export pages through the window and is refused beyond the hard maximum.
const (
	// LearningBatchSize is the fixed page size of LearningInputs.
	LearningBatchSize = 1000
	// LearningMaxRows is the hard ceiling for Offset+Limit across an export.
	LearningMaxRows = 1_000_000
)

// LearningQuery selects one bounded page of scans that carry at least one
// learning label. Since and Until are required: an unbounded scan of the whole
// history is exactly what this query exists to prevent. OrganizationID 0 means
// every organization (the offline CLI); HTTP callers always pass the session's
// organization.
type LearningQuery struct {
	OrganizationID uint
	Since          time.Time // inclusive
	Until          time.Time // exclusive
	Limit          int       // 0 = LearningBatchSize, capped at LearningBatchSize
	Offset         int
}

// normalize validates the window and clamps paging to the documented bounds.
func (q LearningQuery) normalize() (LearningQuery, error) {
	if q.Since.IsZero() || q.Until.IsZero() {
		return q, errors.New("learning query requires a time window (since and until)")
	}
	if !q.Since.Before(q.Until) {
		return q, fmt.Errorf("learning window is empty: since %s is not before until %s", q.Since, q.Until)
	}
	if q.Offset < 0 {
		return q, errors.New("learning offset must be >= 0")
	}
	if q.Limit <= 0 {
		q.Limit = LearningBatchSize
	}
	if q.Limit > LearningBatchSize {
		q.Limit = LearningBatchSize
	}
	if q.Offset+q.Limit > LearningMaxRows {
		return q, fmt.Errorf("learning page %d+%d exceeds the %d row maximum", q.Offset, q.Limit, LearningMaxRows)
	}
	return q, nil
}

// LearningFeedbackLabel is one confirmed analyst disposition attached to a
// scan. Author is the username of the feedback's creator (empty when the user
// row is gone), which the two-person guard compares with ConfirmedBy. ScanID
// is internal grouping metadata and never part of the exported dataset.
type LearningFeedbackLabel struct {
	ID          uint       `json:"id"`
	ScanID      uint       `json:"-"`
	UserID      uint       `json:"user_id"`
	Author      string     `json:"author"`
	Disposition string     `json:"disposition"`
	Status      string     `json:"status"`
	Source      string     `json:"source"`
	Weight      float64    `json:"weight"`
	ConfirmedBy string     `json:"confirmed_by"`
	ConfirmedAt *time.Time `json:"confirmed_at"`
	CreatedAt   time.Time  `json:"created_at"`
	Note        string     `json:"note"`
}

// LearningReportLabel is one triaged user report attached to a scan.
type LearningReportLabel struct {
	ID                uint      `json:"id"`
	ScanID            uint      `json:"-"`
	Status            string    `json:"status"`
	Source            string    `json:"source"`
	ReporterEmail     string    `json:"reporter_email"`
	MessageID         string    `json:"message_id"`
	ProviderMessageID string    `json:"provider_message_id"`
	ReportedAt        time.Time `json:"reported_at"`
	HandledBy         string    `json:"handled_by"`
}

// LearningReleaseLabel is one decided end-user release request attached to a
// scan.
type LearningReleaseLabel struct {
	ID          uint       `json:"id"`
	ScanID      uint       `json:"-"`
	Status      string     `json:"status"`
	RequestedBy string     `json:"requested_by"`
	DecidedBy   string     `json:"decided_by"`
	DecidedAt   *time.Time `json:"decided_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

// LearningInput is one scan joined with every label source that can apply to
// it. Label precedence is resolved by the learning package, not here: the
// database only reports what was recorded. The scan is never serialized: it
// carries the message subject, sender and recipients.
type LearningInput struct {
	Scan     Scan                    `json:"-"`
	Feedback []LearningFeedbackLabel `json:"feedback,omitempty"`
	Reports  []LearningReportLabel   `json:"reports,omitempty"`
	Releases []LearningReleaseLabel  `json:"releases,omitempty"`
}

// LearningInputs returns one bounded page of scans in the window that have at
// least one label source: a confirmed analyst feedback, a triaged user report,
// a decided release request, or a learning/release mailbox status. Rows are
// ordered by (created_at, id) so paging is stable and dedup downstream is
// deterministic.
func (d *DB) LearningInputs(q LearningQuery) ([]LearningInput, error) {
	q, err := q.normalize()
	if err != nil {
		return nil, err
	}

	var ids []uint
	query := d.Model(&Scan{}).
		Where("created_at >= ? AND created_at < ?", q.Since, q.Until).
		Where(`status IN ? OR EXISTS (SELECT 1 FROM detection_feedbacks f WHERE f.scan_id = scans.id AND f.status = ?)
			OR EXISTS (SELECT 1 FROM user_reports r WHERE r.scan_id = scans.id AND r.status IN ?)
			OR EXISTS (SELECT 1 FROM release_requests rr WHERE rr.scan_id = scans.id AND rr.status IN ?)`,
			[]string{StatusLearnedHam, StatusLearnedSpam, StatusReleased, StatusDeleted},
			FeedbackStatusConfirmed,
			[]string{ReportStatusConfirmed, ReportStatusFalsePositive},
			[]string{ReleaseRequestApproved, ReleaseRequestDenied})
	if q.OrganizationID != 0 {
		query = query.Where("organization_id = ?", q.OrganizationID)
	}
	if err := query.Order("created_at ASC, id ASC").Limit(q.Limit).Offset(q.Offset).Pluck("id", &ids).Error; err != nil {
		return nil, fmt.Errorf("select learning scans: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}

	var scans []Scan
	if err := d.Where("id IN ?", ids).Find(&scans).Error; err != nil {
		return nil, fmt.Errorf("load learning scans: %w", err)
	}
	scanByID := make(map[uint]Scan, len(scans))
	for _, scan := range scans {
		scanByID[scan.ID] = scan
	}
	out := make([]LearningInput, 0, len(ids))
	pos := make(map[uint]int, len(ids))
	for _, id := range ids {
		scan, ok := scanByID[id]
		if !ok {
			continue // deleted between the id page and the row load
		}
		pos[id] = len(out)
		out = append(out, LearningInput{Scan: scan})
	}

	var feedback []LearningFeedbackLabel
	if err := d.Table("detection_feedbacks").
		Select("detection_feedbacks.id, detection_feedbacks.scan_id, detection_feedbacks.user_id, "+
			"COALESCE(users.username, '') AS author, detection_feedbacks.disposition, detection_feedbacks.status, "+
			"detection_feedbacks.source, detection_feedbacks.weight, detection_feedbacks.confirmed_by, "+
			"detection_feedbacks.confirmed_at, detection_feedbacks.created_at, detection_feedbacks.note").
		Joins("LEFT JOIN users ON users.id = detection_feedbacks.user_id").
		Where("detection_feedbacks.scan_id IN ? AND detection_feedbacks.status = ?", ids, FeedbackStatusConfirmed).
		Order("detection_feedbacks.id ASC").Scan(&feedback).Error; err != nil {
		return nil, fmt.Errorf("load learning feedback: %w", err)
	}
	for _, label := range feedback {
		if i, ok := pos[label.ScanID]; ok {
			out[i].Feedback = append(out[i].Feedback, label)
		}
	}

	var reports []LearningReportLabel
	if err := d.Table("user_reports").
		Select("id, scan_id, status, source, reporter_email, message_id, provider_message_id, reported_at, handled_by").
		Where("scan_id IN ? AND status IN ?", ids, []string{ReportStatusConfirmed, ReportStatusFalsePositive}).
		Order("id ASC").Scan(&reports).Error; err != nil {
		return nil, fmt.Errorf("load learning reports: %w", err)
	}
	for _, label := range reports {
		if i, ok := pos[label.ScanID]; ok {
			out[i].Reports = append(out[i].Reports, label)
		}
	}

	var releases []LearningReleaseLabel
	if err := d.Table("release_requests").
		Select("id, scan_id, status, requested_by, decided_by, decided_at, created_at").
		Where("scan_id IN ? AND status IN ?", ids, []string{ReleaseRequestApproved, ReleaseRequestDenied}).
		Order("id ASC").Scan(&releases).Error; err != nil {
		return nil, fmt.Errorf("load learning releases: %w", err)
	}
	for _, label := range releases {
		if i, ok := pos[label.ScanID]; ok {
			out[i].Releases = append(out[i].Releases, label)
		}
	}
	return out, nil
}

// FeedbackReviewDailyCap bounds how many feedback reviews one user may record
// per day. Together with the HTTP rate limit it keeps a compromised analyst
// account from mass-labelling the dataset.
const FeedbackReviewDailyCap = 100

// FeedbackCreateDailyCap bounds how many feedback rows one user may create per
// day before review.
const FeedbackCreateDailyCap = 200

// CountFeedbackCreatedByUser counts feedback rows a user created since a
// cutoff (the per-user/day poisoning cap).
func (d *DB) CountFeedbackCreatedByUser(orgID, userID uint, since time.Time) (int64, error) {
	var count int64
	q := d.Model(&DetectionFeedback{}).Where("created_at >= ?", since)
	if orgID != 0 {
		q = q.Where("organization_id = ?", orgID)
	}
	if userID != 0 {
		q = q.Where("user_id = ?", userID)
	}
	return count, q.Count(&count).Error
}

// CountFeedbackReviewedByUser counts review decisions one user recorded since a
// cutoff.
func (d *DB) CountFeedbackReviewedByUser(orgID uint, reviewer string, since time.Time) (int64, error) {
	var count int64
	q := d.Model(&DetectionFeedback{}).Where("confirmed_at >= ? AND confirmed_by = ?", since, reviewer)
	if orgID != 0 {
		q = q.Where("organization_id = ?", orgID)
	}
	return count, q.Count(&count).Error
}

// DecideDetectionFeedback moves one pending feedback row to confirmed or
// rejected with a compare-and-set on its status, so two reviewers can never
// decide the same row. It reports whether this caller won the race.
func (d *DB) DecideDetectionFeedback(orgID, feedbackID uint, status, reviewer string, now time.Time) (bool, error) {
	if status != FeedbackStatusConfirmed && status != FeedbackStatusRejected {
		return false, fmt.Errorf("invalid feedback decision %q", status)
	}
	var decided bool
	err := d.Write(func(tx *gorm.DB) error {
		res := tx.Model(&DetectionFeedback{}).
			Where("id = ? AND organization_id = ? AND status = ?", feedbackID, orgID, FeedbackStatusPending).
			Updates(map[string]any{"status": status, "confirmed_by": reviewer, "confirmed_at": now})
		decided = res.RowsAffected == 1
		return res.Error
	})
	return decided, err
}

// migrateV33LearningFeedback turns pre-existing analyst dispositions into
// confirmed labels. AutoMigrate adds the lifecycle columns with their
// defaults, so without this every historical row would silently become
// "pending" and the dataset would lose all older labels. Rows created after
// this version are unaffected because the migration runs exactly once.
func migrateV33LearningFeedback(tx *gorm.DB) error {
	return tx.Model(&DetectionFeedback{}).
		Where("confirmed_at IS NULL").
		Updates(map[string]any{
			"source":       FeedbackSourceAnalyst,
			"status":       FeedbackStatusConfirmed,
			"weight":       1.0,
			"confirmed_by": "migration:v33",
			"confirmed_at": gorm.Expr("created_at"),
		}).Error
}

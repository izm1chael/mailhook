package db

import (
	"context"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// EMLUpload is one EML object waiting to be uploaded to the object store after
// a failed write. The spool file on disk holds the message; this row holds the
// retry state so uploads survive restarts and are shared across replicas.
type EMLUpload struct {
	Key         string    `gorm:"primaryKey;size:255"`
	Attempts    int       `gorm:"not null;default:0"`
	NextAttempt time.Time `gorm:"index;not null"`
	LastError   string
	CreatedAt   time.Time
}

// TableName keeps the documented queue table name.
func (EMLUpload) TableName() string { return "eml_upload_queue" }

// EMLUploadQueue persists the degraded-mode upload queue. It satisfies the
// storage.UploadQueue interface structurally (the interface lives in package
// storage to keep the dependency direction one-way).
type EMLUploadQueue struct {
	gdb *DB
}

// NewEMLUploadQueue returns a queue backed by the given database.
func NewEMLUploadQueue(gdb *DB) *EMLUploadQueue {
	return &EMLUploadQueue{gdb: gdb}
}

// Enqueue records key as due now. A repeated enqueue resets the retry state:
// the same identity was spooled again, so a previously dead-lettered row must
// become uploadable again.
func (q *EMLUploadQueue) Enqueue(ctx context.Context, key string) error {
	now := time.Now()
	row := EMLUpload{Key: key, NextAttempt: now, CreatedAt: now}
	return q.gdb.Write(func(tx *gorm.DB) error {
		return tx.WithContext(ctx).Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "key"}},
			DoUpdates: clause.Assignments(map[string]interface{}{
				"attempts":     0,
				"next_attempt": now,
				"last_error":   "",
			}),
		}).Create(&row).Error
	})
}

// Next claims one due job and leases it for five minutes so a second replica
// skips it. Postgres uses SKIP LOCKED; SQLite serializes writers.
func (q *EMLUploadQueue) Next(ctx context.Context, now time.Time) (string, int, bool, error) {
	var job EMLUpload
	err := q.gdb.Write(func(tx *gorm.DB) error {
		tx = tx.WithContext(ctx)
		query := tx.Where("next_attempt <= ?", now).Order("next_attempt ASC").Limit(1)
		if IsPostgres(tx) {
			query = query.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"})
		}
		if err := query.Find(&job).Error; err != nil {
			return err
		}
		if job.Key == "" {
			return nil
		}
		return tx.Model(&EMLUpload{}).Where("key = ?", job.Key).
			Update("next_attempt", now.Add(5*time.Minute)).Error
	})
	if err != nil {
		return "", 0, false, err
	}
	if job.Key == "" {
		return "", 0, false, nil
	}
	return job.Key, job.Attempts, true, nil
}

// Complete removes a successfully uploaded job.
func (q *EMLUploadQueue) Complete(ctx context.Context, key string) error {
	return q.gdb.Write(func(tx *gorm.DB) error {
		return tx.WithContext(ctx).Where("key = ?", key).Delete(&EMLUpload{}).Error
	})
}

// Retry reschedules a failed job with its new attempt count and backoff time.
func (q *EMLUploadQueue) Retry(ctx context.Context, key string, attempts int, next time.Time, lastErr string) error {
	return q.gdb.Write(func(tx *gorm.DB) error {
		return tx.WithContext(ctx).Model(&EMLUpload{}).Where("key = ?", key).
			Updates(map[string]interface{}{"attempts": attempts, "next_attempt": next, "last_error": lastErr}).Error
	})
}

// DeadLetter parks a job that exhausted its attempts: the row is kept (with a
// far-future next attempt) so the failure stays visible to operators.
func (q *EMLUploadQueue) DeadLetter(ctx context.Context, key, lastErr string) error {
	return q.gdb.Write(func(tx *gorm.DB) error {
		return tx.WithContext(ctx).Model(&EMLUpload{}).Where("key = ?", key).
			Updates(map[string]interface{}{
				"next_attempt": time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
				"last_error":   "dead-letter: " + lastErr,
			}).Error
	})
}

// Pending returns the number of rows still waiting (including dead letters, so
// an operator alert does not disappear on its own).
func (q *EMLUploadQueue) Pending(ctx context.Context) (int64, error) {
	var n int64
	err := q.gdb.WithContext(ctx).Model(&EMLUpload{}).Count(&n).Error
	return n, err
}

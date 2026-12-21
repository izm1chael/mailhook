package db

import (
	"database/sql"
	"time"

	"gorm.io/gorm"
)

// rateLimitRetention is how long a finished window is kept before the hourly
// sweep removes it. It is longer than any lockout so a row is never dropped
// while it can still deny an attempt.
const rateLimitRetention = time.Hour

// ReserveRateLimit atomically reserves one attempt for bucket. It returns
// allowed=false with the remaining lockout when the bucket is exhausted.
//
// The reserve is a single upsert: INSERT ... ON CONFLICT DO UPDATE SET
// count = count + 1 WHERE count < limit RETURNING count. Exactly limit
// concurrent callers (across every replica) receive a row; the rest get no row
// and are denied, so parallel password guesses cannot overshoot the budget the
// way a read-then-write check would.
//
// Windows are fixed: window_start is now truncated to window, so every replica
// computes the same key without a prior read. Once a window's budget is spent
// a lockout is recorded on that row (and re-checked across all of the bucket's
// rows), so the 15-minute lockout outlives the 5-minute window.
func (d *DB) ReserveRateLimit(bucket string, limit int, window, lockout time.Duration, now time.Time) (bool, time.Duration, error) {
	now = now.UTC()
	if limit < 1 {
		return false, lockout, nil
	}
	windowStart := now.Truncate(window)

	var allowed bool
	var retryAfter time.Duration
	err := d.Write(func(tx *gorm.DB) error {
		lockedUntil, err := maxLockedUntil(tx, bucket)
		if err != nil {
			return err
		}
		if lockedUntil.Valid && lockedUntil.Time.After(now) {
			retryAfter = lockedUntil.Time.Sub(now)
			return nil
		}

		var count int
		if err := tx.Raw(`INSERT INTO rate_limit_buckets (bucket, window_start, "count")
			VALUES (?, ?, 1)
			ON CONFLICT (bucket, window_start) DO UPDATE SET "count" = rate_limit_buckets."count" + 1
			WHERE rate_limit_buckets."count" < ?
			RETURNING "count"`, bucket, windowStart, limit).Scan(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			allowed = true
			return nil
		}

		// The window's budget is spent: record (or refresh an expired) lockout.
		// Only one of N racing callers actually writes it; the others read the
		// value back below.
		until := now.Add(lockout)
		if err := tx.Exec(`UPDATE rate_limit_buckets SET locked_until = ?
			WHERE bucket = ? AND window_start = ?
			  AND "count" >= ? AND (locked_until IS NULL OR locked_until < ?)`,
			until, bucket, windowStart, limit, now).Error; err != nil {
			return err
		}
		lockedUntil, err = maxLockedUntil(tx, bucket)
		if err != nil {
			return err
		}
		retryAfter = lockout
		if lockedUntil.Valid && lockedUntil.Time.After(now) {
			retryAfter = lockedUntil.Time.Sub(now)
		}
		return nil
	})
	return allowed, retryAfter, err
}

// maxLockedUntil returns the latest lockout recorded for any window of bucket.
// It reads a plain column (not MAX) so the SQLite driver can convert the
// declared DATETIME value to time.Time; the aggregate's untyped result would
// come back as a raw string.
func maxLockedUntil(tx *gorm.DB, bucket string) (sql.NullTime, error) {
	var locked sql.NullTime
	err := tx.Raw(`SELECT locked_until FROM rate_limit_buckets
		WHERE bucket = ? AND locked_until IS NOT NULL
		ORDER BY locked_until DESC LIMIT 1`, bucket).Scan(&locked).Error
	return locked, err
}

// ResetRateLimit forgets every window of bucket, e.g. after a successful login.
func (d *DB) ResetRateLimit(bucket string) (int64, error) {
	var removed int64
	err := d.Write(func(tx *gorm.DB) error {
		res := tx.Where("bucket = ?", bucket).Delete(&RateLimitBucket{})
		removed = res.RowsAffected
		return res.Error
	})
	return removed, err
}

// SweepRateLimits removes windows that are past their retention and whose
// lockout has expired. Active rows are kept, so a sweep from any replica (they
// all run it) never weakens a live limit.
func (d *DB) SweepRateLimits(now time.Time) (int64, error) {
	now = now.UTC()
	cutoff := now.Add(-rateLimitRetention)
	var removed int64
	err := d.Write(func(tx *gorm.DB) error {
		res := tx.Where("window_start < ? AND (locked_until IS NULL OR locked_until <= ?)", cutoff, now).
			Delete(&RateLimitBucket{})
		removed = res.RowsAffected
		return res.Error
	})
	return removed, err
}

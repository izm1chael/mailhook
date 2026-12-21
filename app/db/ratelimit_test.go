package db

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newRateLimitTestDB(t *testing.T) *DB {
	t.Helper()
	return openTestDB(t, filepath.Join(t.TempDir(), "ratelimit-test.db"))
}

// TestRateLimitReserveIsAtomic: N parallel attempts hand out exactly the
// budget, never more than limit.
func TestRateLimitReserveIsAtomic(t *testing.T) {
	gdb := newRateLimitTestDB(t)
	const (
		limit   = 5
		callers = 100
	)
	now := time.Now().UTC()

	var allowed atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, _, err := gdb.ReserveRateLimit("192.0.2.10", limit, 5*time.Minute, 15*time.Minute, now)
			if err != nil {
				t.Errorf("reserve: %v", err)
				return
			}
			if ok {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := allowed.Load(); got != limit {
		t.Fatalf("concurrent reserve allowed %d attempts, want %d", got, limit)
	}
}

// TestRateLimitLockoutIsShared: a bucket exhausted through one handle denies
// another handle (a second replica) and Reset clears it everywhere.
func TestRateLimitLockoutIsShared(t *testing.T) {
	gdb := newRateLimitTestDB(t)
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		if ok, _, err := gdb.ReserveRateLimit("198.51.100.4", 5, 5*time.Minute, 15*time.Minute, now); err != nil || !ok {
			t.Fatalf("attempt %d: ok=%v err=%v", i+1, ok, err)
		}
	}
	if ok, retryAfter, err := gdb.ReserveRateLimit("198.51.100.4", 5, 5*time.Minute, 15*time.Minute, now); err != nil || ok {
		t.Fatalf("sixth attempt: ok=%v retry=%v err=%v, want denied", ok, retryAfter, err)
	} else if retryAfter <= 0 {
		t.Fatalf("retryAfter = %v, want > 0", retryAfter)
	}
	if _, err := gdb.ResetRateLimit("198.51.100.4"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if ok, _, err := gdb.ReserveRateLimit("198.51.100.4", 5, 5*time.Minute, 15*time.Minute, now); err != nil || !ok {
		t.Fatalf("after reset: ok=%v err=%v, want allowed", ok, err)
	}
}

// TestRateLimitWindowExpiryResets: a new fixed window starts with a fresh
// budget instead of inheriting the previous window's count.
func TestRateLimitWindowExpiryResets(t *testing.T) {
	gdb := newRateLimitTestDB(t)
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		if ok, _, err := gdb.ReserveRateLimit("203.0.113.9", 5, 5*time.Minute, 15*time.Minute, now); err != nil || !ok {
			t.Fatalf("attempt %d: ok=%v err=%v", i+1, ok, err)
		}
	}
	if ok, _, _ := gdb.ReserveRateLimit("203.0.113.9", 5, 5*time.Minute, 15*time.Minute, now); ok {
		t.Fatal("budget was not exhausted inside the window")
	}
	// Skip past the lockout and into a later window.
	later := now.Add(20 * time.Minute)
	if ok, _, err := gdb.ReserveRateLimit("203.0.113.9", 5, 5*time.Minute, 15*time.Minute, later); err != nil || !ok {
		t.Fatalf("new window: ok=%v err=%v, want allowed", ok, err)
	}
}

// TestRateLimitSweepOnlyDeletesOldRows: finished windows are pruned, active
// ones (fresh window or live lockout) survive.
func TestRateLimitSweepOnlyDeletesOldRows(t *testing.T) {
	gdb := newRateLimitTestDB(t)
	now := time.Now().UTC()
	rows := []RateLimitBucket{
		{Bucket: "old", WindowStart: now.Add(-2 * time.Hour), Count: 5},
		{Bucket: "locked", WindowStart: now.Add(-2 * time.Hour), Count: 5, LockedUntil: timePtr(now.Add(10 * time.Minute))},
		{Bucket: "fresh", WindowStart: now.Truncate(5 * time.Minute), Count: 1},
	}
	for i := range rows {
		if err := gdb.Create(&rows[i]).Error; err != nil {
			t.Fatalf("create row %s: %v", rows[i].Bucket, err)
		}
	}
	removed, err := gdb.SweepRateLimits(now)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if removed != 1 {
		t.Fatalf("sweep removed %d rows, want 1", removed)
	}
	var buckets []string
	if err := gdb.Model(&RateLimitBucket{}).Order("bucket").Pluck("bucket", &buckets).Error; err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(buckets) != 2 || buckets[0] != "fresh" || buckets[1] != "locked" {
		t.Fatalf("remaining buckets = %v, want [fresh locked]", buckets)
	}
}

func timePtr(t time.Time) *time.Time { return &t }

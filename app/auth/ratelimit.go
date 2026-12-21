package auth

import (
	"sync"
	"time"

	"github.com/izm1chael/mailhook/db"
)

// Login throttling policy: 5 attempts per 5 minutes, then a 15-minute lockout.
// The same budget covers the login form, failed API-token attempts
// ("api-token:<ip>") and failed SCIM provisioning attempts ("scim:<ip>"), each
// under its own bucket so one cannot lock out another.
const (
	loginAttemptLimit = 5
	loginWindow       = 5 * time.Minute
	loginLockout      = 15 * time.Minute
)

// LoginRateLimiter enforces per-IP login attempt limits.
// Policy: 5 attempts per 5 minutes → 15-minute lockout.
//
// With a database attached the counters live in rate_limit_buckets, so the
// limit is shared by every replica instead of being enforced N times (once per
// process). Without one it is the original in-memory limiter, which is what
// tests and embedders use.
type LoginRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	db      *db.DB
}

type bucket struct {
	count       int
	windowStart time.Time
	lockedUntil time.Time
}

// NewLoginRateLimiter creates a rate limiter.
func NewLoginRateLimiter() *LoginRateLimiter {
	return &LoginRateLimiter{buckets: make(map[string]*bucket)}
}

// AttachDB switches the limiter to shared database counters. Pass nil to go
// back to process-local accounting.
func (l *LoginRateLimiter) AttachDB(gdb *db.DB) {
	l.mu.Lock()
	l.db = gdb
	l.mu.Unlock()
}

// Allow returns (true, 0) if the IP is allowed to attempt login, reserving one
// attempt slot atomically. Returns (false, retryAfter) if the IP is locked out.
// Reserving atomically is what caps parallel guesses: without it every
// concurrent request would observe the same pre-increment count and pass.
func (l *LoginRateLimiter) Allow(ip string) (bool, time.Duration) {
	l.mu.Lock()
	gdb := l.db
	l.mu.Unlock()
	if gdb != nil {
		allowed, retryAfter, err := gdb.ReserveRateLimit(ip, loginAttemptLimit, loginWindow, loginLockout, time.Now())
		if err == nil {
			return allowed, retryAfter
		}
		// Database unavailable: keep enforcing the policy locally rather than
		// failing open. Requests needing the database will fail on their own.
	}
	return l.allowLocal(ip)
}

func (l *LoginRateLimiter) allowLocal(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[ip]
	if !ok {
		l.buckets[ip] = &bucket{count: 1, windowStart: time.Now()}
		return true, 0
	}

	// Active lockout
	if !b.lockedUntil.IsZero() && time.Now().Before(b.lockedUntil) {
		return false, time.Until(b.lockedUntil)
	}

	// Reset window if 5 minutes have passed since first attempt
	if time.Since(b.windowStart) > loginWindow {
		b.count = 0
		b.windowStart = time.Now()
		b.lockedUntil = time.Time{}
	}

	if b.count >= loginAttemptLimit {
		b.lockedUntil = time.Now().Add(loginLockout)
		return false, loginLockout
	}

	b.count++
	return true, 0
}

// Record is retained for callers that report a failed attempt. Allow already
// reserved the attempt, so there is nothing left to increment.
//
// Deprecated: call Reset after a successful login instead.
func (l *LoginRateLimiter) Record(ip string) {}

// Reset clears the attempt history for an IP, e.g. after a successful login.
func (l *LoginRateLimiter) Reset(ip string) {
	l.mu.Lock()
	gdb := l.db
	delete(l.buckets, ip)
	l.mu.Unlock()
	if gdb != nil {
		_, _ = gdb.ResetRateLimit(ip)
	}
}

// Sweep removes old in-memory buckets that are no longer relevant. Database
// windows are swept separately (db.SweepRateLimits) so every replica can prune
// them without depending on local state.
func (l *LoginRateLimiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, b := range l.buckets {
		expired := b.lockedUntil.IsZero() && time.Since(b.windowStart) > 30*time.Minute
		lockExpired := !b.lockedUntil.IsZero() && time.Now().After(b.lockedUntil.Add(30*time.Minute))
		if expired || lockExpired {
			delete(l.buckets, ip)
		}
	}
}

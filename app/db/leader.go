package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// Leader election constants. The advisory session lock is authoritative: a
// lease is lost when its dedicated connection dies. The heartbeat detects that
// within one ping interval, and the database-side expires_at is informational
// (it lets operators see who holds a lease and when it went stale).
const (
	leaderPingInterval = 5 * time.Second
	leaderPingTimeout  = 3 * time.Second
	defaultLeaderTTL   = 30 * time.Second
)

// LeaderLock is one held cluster-wide singleton lease. Exactly one process per
// database schema can hold a given key: it is backed by a session advisory
// lock on a dedicated connection, outside the main pool, so a long-lived
// leader never starves ordinary queries.
//
// Epoch is a fencing token persisted in cluster_leases and incremented on
// every successful acquisition. A worker that lost its lock must compare its
// epoch before trusting side effects it started earlier.
type LeaderLock struct {
	key   string
	epoch int64

	// conn is the dedicated session holding pg_try_advisory_lock. It is nil
	// for the SQLite no-op lock.
	conn  *sql.Conn
	sqlDB *sql.DB

	// ctx is cancelled when the lock is lost (Lost closes first) or released.
	ctx    context.Context
	cancel context.CancelFunc
	lost   chan struct{}

	stopCh chan struct{}
	done   chan struct{}

	mu       sync.Mutex
	leader   bool
	released bool
	lostOnce sync.Once
}

// AcquireLeader tries to become the single leader for key. It returns a held
// lock and true on success, (nil, false, nil) when another process is leader,
// and an error only for real failures. ttl bounds how long the lease row is
// considered fresh without a heartbeat; the advisory lock itself is held until
// Release or the connection dies.
//
// On SQLite leadership is always granted: one embedded file is owned by one
// process (see sqliteDialect.AcquireLeader).
func (d *DB) AcquireLeader(ctx context.Context, key string, ttl time.Duration) (*LeaderLock, bool, error) {
	return d.dialect.AcquireLeader(ctx, d.DB, key, ttl)
}

// Lost is closed when the lease is lost (its connection failed a heartbeat).
// It is never closed by Release.
func (l *LeaderLock) Lost() <-chan struct{} { return l.lost }

// Context is cancelled when the lease is lost or the lock is released. Derive
// long-running leader work from it so a lost lease aborts that work.
func (l *LeaderLock) Context() context.Context { return l.ctx }

// Epoch returns the fencing token assigned to this acquisition.
func (l *LeaderLock) Epoch() int64 { return l.epoch }

// IsLeader reports whether the lease is still held.
func (l *LeaderLock) IsLeader() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.leader
}

// Release stops the heartbeat and unlocks the session. It is idempotent and
// also cancels Context, so derived work stops even on a clean release.
func (l *LeaderLock) Release() error {
	l.mu.Lock()
	if l.released {
		l.mu.Unlock()
		return nil
	}
	l.released = true
	held := l.leader
	l.leader = false
	close(l.stopCh)
	l.mu.Unlock()

	<-l.done

	var err error
	if held && l.conn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), leaderPingTimeout)
		var unlocked bool
		if uerr := l.conn.QueryRowContext(ctx,
			`SELECT pg_advisory_unlock(`+advisoryLockExpr("$1")+`)`, l.key).Scan(&unlocked); uerr != nil {
			err = uerr
		} else if !unlocked {
			err = fmt.Errorf("leader lock %q was not held", l.key)
		}
		cancel()
	}
	if cerr := l.close(); err == nil {
		err = cerr
	}
	l.cancel()
	return err
}

// close releases the dedicated connection (which also drops the advisory lock
// server-side) and its one-connection pool. Only Release calls it.
func (l *LeaderLock) close() error {
	var err error
	if l.conn != nil {
		if cerr := l.conn.Close(); cerr != nil && !errors.Is(cerr, sql.ErrConnDone) {
			err = cerr
		}
		l.conn = nil
	}
	if l.sqlDB != nil {
		if cerr := l.sqlDB.Close(); err == nil {
			err = cerr
		}
		l.sqlDB = nil
	}
	return err
}

// markLost flips the lock to lost and cancels derived work exactly once.
func (l *LeaderLock) markLost() {
	l.mu.Lock()
	l.leader = false
	l.mu.Unlock()
	l.lostOnce.Do(func() {
		close(l.lost)
		l.cancel()
	})
}

// heartbeatLoop pings the lock connection until Release or the first failure.
// A failed ping means this process can no longer prove it owns the lease, so
// it steps down instead of risking two leaders.
func (l *LeaderLock) heartbeatLoop(ttl time.Duration) {
	defer close(l.done)
	ticker := time.NewTicker(leaderPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-l.stopCh:
			return
		case <-ticker.C:
			if err := l.heartbeat(ttl); err != nil {
				l.markLost()
				return
			}
		}
	}
}

// heartbeat proves the session is alive and refreshes the informational lease
// expiry with the database clock.
func (l *LeaderLock) heartbeat(ttl time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), leaderPingTimeout)
	defer cancel()
	var one int
	if err := l.conn.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		return err
	}
	_, err := l.conn.ExecContext(ctx,
		`UPDATE cluster_leases SET expires_at = CURRENT_TIMESTAMP + ($2::double precision * INTERVAL '1 second')
		 WHERE "key" = $1`, l.key, ttl.Seconds())
	return err
}

// newNoopLeaderLock is the SQLite lock: always held, never lost, until Release.
func newNoopLeaderLock() *LeaderLock {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	close(done)
	return &LeaderLock{
		ctx:    ctx,
		cancel: cancel,
		lost:   make(chan struct{}),
		stopCh: make(chan struct{}),
		done:   done,
		leader: true,
	}
}

// bumpLeaseEpoch increments and returns the fencing token for key. It runs on
// the connection that holds the advisory lock, so only the current leader can
// bump it. The row is inserted on first use.
func bumpLeaseEpoch(ctx context.Context, conn *sql.Conn, key string, ttl time.Duration) (int64, error) {
	holder := leaseHolder()
	var epoch int64
	err := conn.QueryRowContext(ctx,
		`UPDATE cluster_leases SET epoch = epoch + 1, holder = $1,
			expires_at = CURRENT_TIMESTAMP + ($2::double precision * INTERVAL '1 second')
		 WHERE "key" = $3 RETURNING epoch`,
		holder, ttl.Seconds(), key).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		err = conn.QueryRowContext(ctx,
			`INSERT INTO cluster_leases ("key", epoch, holder, expires_at)
			 VALUES ($1, 1, $2, CURRENT_TIMESTAMP + ($3::double precision * INTERVAL '1 second'))
			 RETURNING epoch`,
			key, holder, ttl.Seconds()).Scan(&epoch)
	}
	if err != nil {
		return 0, fmt.Errorf("acquire lease %q: %w", key, err)
	}
	return epoch, nil
}

// leaseHolder identifies this process in cluster_leases for operators.
func leaseHolder() string {
	host, err := os.Hostname()
	if err != nil {
		host = "unknown"
	}
	return fmt.Sprintf("%s:%d", host, os.Getpid())
}

package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"gorm.io/gorm"
)

// Work lease defaults. A lease is valid for TTL without a heartbeat and is
// renewed every heartbeat interval, so a killed process loses ownership after
// at most TTL while a live one keeps it indefinitely.
const (
	WorkLeaseTTL       = 30 * time.Second
	WorkLeaseHeartbeat = 10 * time.Second
)

// workLeaseOwner is this process's lease identity: host, pid and a random
// suffix (two replicas on the same host must never share an owner string).
var workLeaseOwner struct {
	once sync.Once
	id   string
}

// WorkLeaseOwner returns the stable lease identity of this process.
func WorkLeaseOwner() string {
	workLeaseOwner.once.Do(func() {
		host, err := os.Hostname()
		if err != nil {
			host = "unknown"
		}
		var suffix [6]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			workLeaseOwner.id = fmt.Sprintf("%s:%d", host, os.Getpid())
			return
		}
		workLeaseOwner.id = fmt.Sprintf("%s:%d:%s", host, os.Getpid(), hex.EncodeToString(suffix[:]))
	})
	return workLeaseOwner.id
}

// ClaimWorkLease tries to take name for owner for ttl. It returns the fencing
// token and true on success, (0, false, nil) while another owner's unexpired
// lease is held, and an error only for real database failures.
//
// Expiry is evaluated with the database clock on Postgres (the lease is
// written and compared in SQL), never with the caller's clock, so replicas with
// skewed clocks agree on who owns a name.
//
// On SQLite every claim is granted: one embedded database file is owned by one
// process (HA is not supported there), so there is no second replica to
// exclude. The fence still increments so stale-owner checks keep working.
func (d *DB) ClaimWorkLease(ctx context.Context, name, owner string, ttl time.Duration) (int64, bool, error) {
	if name == "" {
		return 0, false, errors.New("work lease name is required")
	}
	if owner == "" {
		owner = WorkLeaseOwner()
	}
	if ttl <= 0 {
		ttl = WorkLeaseTTL
	}
	var (
		fence int64
		held  bool
	)
	err := d.Write(func(tx *gorm.DB) error {
		var row *sql.Row
		if d.dialect.Name() == PostgresDriver {
			row = tx.Raw(`INSERT INTO work_leases (name, owner, fence, acquired_at, heartbeat_at, expires_at)
				VALUES (?, ?, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP + (?::double precision * INTERVAL '1 second'))
				ON CONFLICT (name) DO UPDATE SET
					owner = EXCLUDED.owner,
					fence = work_leases.fence + 1,
					acquired_at = CURRENT_TIMESTAMP,
					heartbeat_at = CURRENT_TIMESTAMP,
					expires_at = CURRENT_TIMESTAMP + (?::double precision * INTERVAL '1 second')
				WHERE work_leases.expires_at < CURRENT_TIMESTAMP
				RETURNING fence`, name, owner, ttl.Seconds(), ttl.Seconds()).Row()
		} else {
			row = tx.Raw(`INSERT INTO work_leases (name, owner, fence, acquired_at, heartbeat_at, expires_at)
				VALUES (?, ?, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, datetime('now', ?))
				ON CONFLICT (name) DO UPDATE SET
					owner = excluded.owner,
					fence = work_leases.fence + 1,
					acquired_at = CURRENT_TIMESTAMP,
					heartbeat_at = CURRENT_TIMESTAMP,
					expires_at = datetime('now', ?)
				RETURNING fence`, name, owner, sqliteDurationModifier(ttl), sqliteDurationModifier(ttl)).Row()
		}
		if err := row.Scan(&fence); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		held = true
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return fence, held, nil
}

// HeartbeatWorkLease renews name for owner for another ttl. It reports false
// when the row no longer matches name/owner/fence: the lease was lost (expired
// and taken over, or released) and the caller must stop its work.
func (d *DB) HeartbeatWorkLease(ctx context.Context, name, owner string, fence int64, ttl time.Duration) (bool, error) {
	if name == "" {
		return false, errors.New("work lease name is required")
	}
	if ttl <= 0 {
		ttl = WorkLeaseTTL
	}
	var res *gorm.DB
	if d.dialect.Name() == PostgresDriver {
		res = d.WithContext(ctx).Exec(`UPDATE work_leases
			SET heartbeat_at = CURRENT_TIMESTAMP,
			    expires_at = CURRENT_TIMESTAMP + (?::double precision * INTERVAL '1 second')
			WHERE name = ? AND owner = ? AND fence = ?`, ttl.Seconds(), name, owner, fence)
	} else {
		res = d.WithContext(ctx).Exec(`UPDATE work_leases
			SET heartbeat_at = CURRENT_TIMESTAMP, expires_at = datetime('now', ?)
			WHERE name = ? AND owner = ? AND fence = ?`, sqliteDurationModifier(ttl), name, owner, fence)
	}
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// ReleaseWorkLease deletes name only while owner/fence still identify the
// caller, so a replica that lost the lease can never release its successor's.
func (d *DB) ReleaseWorkLease(ctx context.Context, name, owner string, fence int64) error {
	return d.WithContext(ctx).Where("name = ? AND owner = ? AND fence = ?", name, owner, fence).Delete(&WorkLease{}).Error
}

// ReleaseAllWorkLeases deletes every lease owned by owner. It runs at shutdown
// after the workers stopped, so the next replica does not have to wait for the
// TTL to expire.
func (d *DB) ReleaseAllWorkLeases(ctx context.Context, owner string) error {
	if owner == "" {
		return nil
	}
	return d.WithContext(ctx).Where("owner = ?", owner).Delete(&WorkLease{}).Error
}

// LeaseHandle is one held WorkLease with a background heartbeat. Its context
// is cancelled when the lease is lost or released; derive long-running work
// from it so a stolen lease aborts that work.
type LeaseHandle struct {
	db    *DB
	name  string
	owner string
	fence int64
	ttl   time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	lost   chan struct{}
	stop   chan struct{}
	done   chan struct{}

	mu       sync.Mutex
	held     bool
	released bool
	lostOnce sync.Once
}

// AcquireWorkLease claims name and starts its heartbeat. It returns a nil
// handle and false when another replica holds an unexpired lease.
func (d *DB) AcquireWorkLease(ctx context.Context, name, owner string, ttl time.Duration) (*LeaseHandle, bool, error) {
	if ttl <= 0 {
		ttl = WorkLeaseTTL
	}
	if owner == "" {
		owner = WorkLeaseOwner()
	}
	fence, ok, err := d.ClaimWorkLease(ctx, name, owner, ttl)
	if err != nil || !ok {
		return nil, ok, err
	}
	h := &LeaseHandle{
		db: d, name: name, owner: owner, fence: fence, ttl: ttl,
		lost: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{}),
		held: true,
	}
	h.ctx, h.cancel = context.WithCancel(context.Background())
	go h.heartbeatLoop() // #nosec G118 -- the lease heartbeat must outlive the request context that acquired it; h.ctx is cancelled on Release or lease loss
	return h, true, nil
}

// Context is cancelled when the lease is lost or released.
func (h *LeaseHandle) Context() context.Context { return h.ctx }

// Lost is closed when the lease is lost. It is never closed by Release.
func (h *LeaseHandle) Lost() <-chan struct{} { return h.lost }

// Fence is the fencing token of this acquisition.
func (h *LeaseHandle) Fence() int64 { return h.fence }

// Name is the lease identity.
func (h *LeaseHandle) Name() string { return h.name }

// Owner is the process identity that holds the lease.
func (h *LeaseHandle) Owner() string { return h.owner }

// IsHeld reports whether the lease is still held.
func (h *LeaseHandle) IsHeld() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.held
}

// Release stops the heartbeat and deletes the lease. It is idempotent and
// cancels Context even on a clean release, so derived work stops.
func (h *LeaseHandle) Release() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	if h.released {
		h.mu.Unlock()
		return nil
	}
	h.released = true
	h.held = false
	close(h.stop)
	h.mu.Unlock()

	<-h.done
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := h.db.ReleaseWorkLease(ctx, h.name, h.owner, h.fence)
	h.cancel()
	return err
}

// markLost flips the handle to lost and cancels derived work exactly once.
func (h *LeaseHandle) markLost() {
	h.mu.Lock()
	h.held = false
	h.mu.Unlock()
	h.lostOnce.Do(func() {
		close(h.lost)
		h.cancel()
	})
}

// heartbeatLoop renews the lease until Release or the first proof of loss.
// A failed renewal (query error or zero rows) is treated as loss: continuing
// work without a provable lease risks two replicas acting on the same unit.
func (h *LeaseHandle) heartbeatLoop() {
	defer close(h.done)
	interval := workLeaseHeartbeatInterval(h.ttl)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-h.stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), interval)
			ok, err := h.db.HeartbeatWorkLease(ctx, h.name, h.owner, h.fence, h.ttl)
			cancel()
			if err != nil || !ok {
				h.markLost()
				return
			}
		}
	}
}

// workLeaseHeartbeatInterval renews at a third of the TTL, capped at the
// production 10s cadence (tests use short TTLs to exercise expiry quickly).
func workLeaseHeartbeatInterval(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		ttl = WorkLeaseTTL
	}
	interval := ttl / 3
	if interval > WorkLeaseHeartbeat {
		interval = WorkLeaseHeartbeat
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	return interval
}

// sqliteDurationModifier renders a duration as a SQLite datetime modifier
// ("+1500 milliseconds").
func sqliteDurationModifier(d time.Duration) string {
	return fmt.Sprintf("+%d milliseconds", d.Milliseconds())
}

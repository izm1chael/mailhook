package db

import (
	"context"
	"testing"
	"time"
)

// leaderTestDB opens the suite database, skipping the Postgres-only tests on
// SQLite where the leader lock is an always-held no-op.
func leaderTestDB(t *testing.T) *DB {
	t.Helper()
	if !IsPostgresTest(t) {
		t.Skip("leader election needs real Postgres sessions")
	}
	gdb, cleanup := newTestDB(t)
	t.Cleanup(cleanup)
	return gdb
}

func acquireLeader(t *testing.T, gdb *DB, key string) *LeaderLock {
	t.Helper()
	lock, ok, err := gdb.AcquireLeader(context.Background(), key, 10*time.Second)
	if err != nil {
		t.Fatalf("AcquireLeader(%q): %v", key, err)
	}
	if !ok {
		t.Fatalf("AcquireLeader(%q) did not become leader", key)
	}
	return lock
}

// TestLeaderLockExclusiveAndRelease: two sessions on one schema, exactly one
// wins; release hands the lease (and the next epoch) to the waiter.
func TestLeaderLockExclusiveAndRelease(t *testing.T) {
	gdb := leaderTestDB(t)
	ctx := context.Background()

	first := acquireLeader(t, gdb, "test:exclusive")
	second, ok, err := gdb.AcquireLeader(ctx, "test:exclusive", 10*time.Second)
	if err != nil {
		t.Fatalf("second AcquireLeader: %v", err)
	}
	if ok {
		second.Release() //nolint:errcheck
		t.Fatal("two sessions held the same leader lock")
	}
	if !first.IsLeader() {
		t.Fatal("holder stopped being leader while it still held the lock")
	}

	if err := first.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if first.IsLeader() {
		t.Fatal("released lock still reports leader")
	}
	third := acquireLeader(t, gdb, "test:exclusive")
	defer third.Release() //nolint:errcheck
	if third.Epoch() != first.Epoch()+1 {
		t.Errorf("epoch after reacquire = %d, want %d", third.Epoch(), first.Epoch()+1)
	}
}

// TestLeaderLockLostOnTerminate: killing the lock's backend must fire Lost,
// cancel its context, and free the lease for the next session with epoch+1.
func TestLeaderLockLostOnTerminate(t *testing.T) {
	gdb := leaderTestDB(t)
	ctx := context.Background()

	first := acquireLeader(t, gdb, "test:terminate")
	var pid int
	if err := first.conn.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatalf("backend pid: %v", err)
	}
	var terminated bool
	if err := gdb.Raw("SELECT pg_terminate_backend(?)", pid).Scan(&terminated).Error; err != nil {
		t.Fatalf("terminate backend: %v", err)
	}
	if !terminated {
		t.Fatal("pg_terminate_backend reported false")
	}

	select {
	case <-first.Lost():
	case <-time.After(15 * time.Second):
		t.Fatal("Lost did not fire after the lock connection was terminated")
	}
	if first.IsLeader() {
		t.Fatal("terminated lock still reports leader")
	}
	select {
	case <-first.Context().Done():
	default:
		t.Fatal("leader context was not cancelled when the lock was lost")
	}
	if err := first.Release(); err != nil {
		t.Fatalf("Release after loss: %v", err)
	}

	second := acquireLeader(t, gdb, "test:terminate")
	defer second.Release() //nolint:errcheck
	if second.Epoch() != first.Epoch()+1 {
		t.Errorf("epoch after takeover = %d, want %d", second.Epoch(), first.Epoch()+1)
	}
}

// TestLeaderLockSchemaScoped: the advisory key includes current_schema(), so
// two test schemas in one cluster lead independently (and keep separate epochs).
func TestLeaderLockSchemaScoped(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("schema scoping is Postgres-only")
	}
	dsn := testPostgresDSN(t)
	a := openPostgresTestDB(t, dsn)
	b := openPostgresTestDB(t, dsn)

	la := acquireLeader(t, a, "test:schema-scope")
	defer la.Release() //nolint:errcheck
	lb, ok, err := b.AcquireLeader(context.Background(), "test:schema-scope", 10*time.Second)
	if err != nil {
		t.Fatalf("AcquireLeader in second schema: %v", err)
	}
	if !ok {
		t.Fatal("a lock in another schema blocked this schema")
	}
	defer lb.Release() //nolint:errcheck
	if la.Epoch() != 1 || lb.Epoch() != 1 {
		t.Errorf("epochs = (%d, %d), want (1, 1): each schema owns its lease row", la.Epoch(), lb.Epoch())
	}
}

// TestLeaderLockSQLiteNoop: SQLite is one embedded file, so leadership is
// always granted and can never be lost before Release.
func TestLeaderLockSQLiteNoop(t *testing.T) {
	if IsPostgresTest(t) {
		t.Skip("SQLite no-op lock")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	a := acquireLeader(t, gdb, "test:noop")
	b := acquireLeader(t, gdb, "test:noop") // two handles still succeed: no-op
	select {
	case <-a.Lost():
		t.Fatal("SQLite leader lock was lost while held")
	default:
	}
	if !a.IsLeader() || !b.IsLeader() {
		t.Fatal("SQLite leader lock is not always held")
	}
	if err := a.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if a.IsLeader() {
		t.Fatal("released SQLite lock still reports leader")
	}
	if err := b.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
}

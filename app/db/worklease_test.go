package db

import (
	"context"
	"testing"
	"time"
)

// TestWorkLeaseClaimExclusive: two real Postgres sessions, exactly one holds a
// name; the loser is told so without an error and gets it after a release.
func TestWorkLeaseClaimExclusive(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("work lease exclusivity needs real Postgres sessions")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	ctx := context.Background()

	fenceA, ok, err := gdb.ClaimWorkLease(ctx, "test:exclusive", "owner-a", time.Minute)
	if err != nil || !ok {
		t.Fatalf("first claim: fence=%d ok=%v err=%v", fenceA, ok, err)
	}
	if fenceB, ok, err := gdb.ClaimWorkLease(ctx, "test:exclusive", "owner-b", time.Minute); err != nil || ok {
		t.Fatalf("second claim while held: fence=%d ok=%v err=%v, want not granted", fenceB, ok, err)
	}
	if ok, err := gdb.HeartbeatWorkLease(ctx, "test:exclusive", "owner-a", fenceA, time.Minute); err != nil || !ok {
		t.Fatalf("holder heartbeat: ok=%v err=%v", ok, err)
	}

	if err := gdb.ReleaseWorkLease(ctx, "test:exclusive", "owner-a", fenceA); err != nil {
		t.Fatalf("release: %v", err)
	}
	// The released row is gone, so the next claim is a fresh insert. The old
	// owner can never renew it again because owner and fence no longer match.
	if _, ok, err := gdb.ClaimWorkLease(ctx, "test:exclusive", "owner-b", time.Minute); err != nil || !ok {
		t.Fatalf("claim after release: ok=%v err=%v", ok, err)
	}
	if ok, err := gdb.HeartbeatWorkLease(ctx, "test:exclusive", "owner-a", fenceA, time.Minute); err != nil || ok {
		t.Errorf("released owner heartbeat: ok=%v err=%v, want rejected", ok, err)
	}
}

// TestWorkLeaseExpiryTakeover: an unexpired lease is exclusive, an expired one
// is taken over, and the takeover bumps the fence.
func TestWorkLeaseExpiryTakeover(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("expiry is only enforced on Postgres (SQLite always grants)")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	ctx := context.Background()

	fenceA, ok, err := gdb.ClaimWorkLease(ctx, "test:expiry", "owner-a", time.Second)
	if err != nil || !ok {
		t.Fatalf("first claim: fence=%d ok=%v err=%v", fenceA, ok, err)
	}
	if _, ok, err := gdb.ClaimWorkLease(ctx, "test:expiry", "owner-b", time.Minute); err != nil || ok {
		t.Fatalf("claim before expiry: ok=%v err=%v, want not granted", ok, err)
	}
	time.Sleep(1200 * time.Millisecond)
	fenceB, ok, err := gdb.ClaimWorkLease(ctx, "test:expiry", "owner-b", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim after expiry: fence=%d ok=%v err=%v", fenceB, ok, err)
	}
	if fenceB != fenceA+1 {
		t.Errorf("fence after expiry takeover = %d, want %d", fenceB, fenceA+1)
	}
	if ok, err := gdb.HeartbeatWorkLease(ctx, "test:expiry", "owner-a", fenceA, time.Minute); err != nil || ok {
		t.Errorf("stale owner heartbeat: ok=%v err=%v, want rejected", ok, err)
	}
	if ok, err := gdb.HeartbeatWorkLease(ctx, "test:expiry", "owner-b", fenceB, time.Minute); err != nil || !ok {
		t.Errorf("new owner heartbeat: ok=%v err=%v, want accepted", ok, err)
	}
}

// TestWorkLeaseStaleHeartbeatRejected runs on both dialects: a heartbeat from a
// superseded owner/fence must report loss, never renew the new owner's lease.
func TestWorkLeaseStaleHeartbeatRejected(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	ctx := context.Background()

	fenceA, ok, err := gdb.ClaimWorkLease(ctx, "test:stale", "owner-a", time.Minute)
	if err != nil || !ok {
		t.Fatalf("first claim: fence=%d ok=%v err=%v", fenceA, ok, err)
	}
	if err := gdb.ReleaseWorkLease(ctx, "test:stale", "owner-a", fenceA); err != nil {
		t.Fatalf("release: %v", err)
	}
	fenceB, ok, err := gdb.ClaimWorkLease(ctx, "test:stale", "owner-b", time.Minute)
	if err != nil || !ok {
		t.Fatalf("second claim: fence=%d ok=%v err=%v", fenceB, ok, err)
	}
	if ok, err := gdb.HeartbeatWorkLease(ctx, "test:stale", "owner-a", fenceA, time.Minute); err != nil || ok {
		t.Errorf("stale heartbeat: ok=%v err=%v, want rejected", ok, err)
	}
	if ok, err := gdb.HeartbeatWorkLease(ctx, "test:stale", "owner-b", fenceB, time.Minute); err != nil || !ok {
		t.Errorf("current heartbeat: ok=%v err=%v, want accepted", ok, err)
	}
}

// TestWorkLeaseSQLiteAlwaysGrants: SQLite is one embedded file owned by one
// process, so a second claim succeeds and bumps the fence.
func TestWorkLeaseSQLiteAlwaysGrants(t *testing.T) {
	if IsPostgresTest(t) {
		t.Skip("SQLite single-process semantics")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	ctx := context.Background()

	fenceA, ok, err := gdb.ClaimWorkLease(ctx, "test:sqlite", "owner-a", time.Minute)
	if err != nil || !ok {
		t.Fatalf("first claim: fence=%d ok=%v err=%v", fenceA, ok, err)
	}
	fenceB, ok, err := gdb.ClaimWorkLease(ctx, "test:sqlite", "owner-b", time.Minute)
	if err != nil || !ok {
		t.Fatalf("second claim on SQLite: fence=%d ok=%v err=%v, want granted", fenceB, ok, err)
	}
	if fenceB != fenceA+1 {
		t.Errorf("fence = %d, want %d", fenceB, fenceA+1)
	}
}

// TestLeaseHandleLossCancelsContext: the background heartbeat notices a
// takeover and cancels the context the owner's work derives from. The takeover
// is forced (the row disappears, as after expiry or an operator release)
// because a live heartbeat would otherwise renew the lease forever.
func TestLeaseHandleLossCancelsContext(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	ctx := context.Background()

	handle, ok, err := gdb.AcquireWorkLease(ctx, "test:handle", "owner-a", 150*time.Millisecond)
	if err != nil || !ok {
		t.Fatalf("acquire: ok=%v err=%v", ok, err)
	}
	defer handle.Release() //nolint:errcheck

	if err := gdb.ReleaseWorkLease(ctx, "test:handle", "owner-a", handle.Fence()); err != nil {
		t.Fatalf("force release: %v", err)
	}
	if _, ok, err := gdb.ClaimWorkLease(ctx, "test:handle", "owner-b", time.Minute); err != nil || !ok {
		t.Fatalf("second claim: ok=%v err=%v", ok, err)
	}
	select {
	case <-handle.Lost():
	case <-time.After(5 * time.Second):
		t.Fatal("lease handle did not notice the takeover")
	}
	select {
	case <-handle.Context().Done():
	default:
		t.Fatal("lease context was not cancelled on loss")
	}
	if handle.IsHeld() {
		t.Error("lost handle still reports held")
	}
}

// TestReleaseAllWorkLeases: shutdown cleanup deletes every lease of one owner
// and leaves other owners untouched.
func TestReleaseAllWorkLeases(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	ctx := context.Background()

	for _, name := range []string{"test:shutdown:a", "test:shutdown:b"} {
		if _, ok, err := gdb.ClaimWorkLease(ctx, name, "owner-a", time.Minute); err != nil || !ok {
			t.Fatalf("claim %s: ok=%v err=%v", name, ok, err)
		}
	}
	fenceOther, ok, err := gdb.ClaimWorkLease(ctx, "test:shutdown:other", "owner-b", time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim other: ok=%v err=%v", ok, err)
	}
	if err := gdb.ReleaseAllWorkLeases(ctx, "owner-a"); err != nil {
		t.Fatalf("release all: %v", err)
	}
	var count int64
	gdb.Model(&WorkLease{}).Where("owner = ?", "owner-a").Count(&count)
	if count != 0 {
		t.Errorf("owner-a still has %d leases", count)
	}
	if ok, err := gdb.HeartbeatWorkLease(ctx, "test:shutdown:other", "owner-b", fenceOther, time.Minute); err != nil || !ok {
		t.Errorf("other owner's lease was disturbed: ok=%v err=%v", ok, err)
	}
}

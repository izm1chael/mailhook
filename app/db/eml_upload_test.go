package db

import (
	"context"
	"testing"
	"time"
)

// TestEMLUploadQueueLifecycle covers enqueue, lease, retry and dead-letter,
// the state machine the storage worker relies on.
func TestEMLUploadQueueLifecycle(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	queue := NewEMLUploadQueue(gdb)
	ctx := context.Background()

	if err := queue.Enqueue(ctx, "emls/2026/01/02/a.eml"); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	// Enqueue is idempotent.
	if err := queue.Enqueue(ctx, "emls/2026/01/02/a.eml"); err != nil {
		t.Fatalf("second Enqueue: %v", err)
	}
	if n, err := queue.Pending(ctx); err != nil || n != 1 {
		t.Fatalf("Pending = (%d, %v), want (1, nil)", n, err)
	}

	key, attempts, ok, err := queue.Next(ctx, time.Now())
	if err != nil || !ok || key != "emls/2026/01/02/a.eml" || attempts != 0 {
		t.Fatalf("Next = (%q, %d, %v, %v)", key, attempts, ok, err)
	}
	// The lease hides the job from a second worker.
	if _, _, ok, _ := queue.Next(ctx, time.Now()); ok {
		t.Error("leased job was handed out twice")
	}

	next := time.Now().Add(-time.Second)
	if err := queue.Retry(ctx, key, 1, next, "boom"); err != nil {
		t.Fatalf("Retry: %v", err)
	}
	_, attempts, ok, err = queue.Next(ctx, time.Now())
	if err != nil || !ok || attempts != 1 {
		t.Fatalf("Next after retry = (attempts %d, ok %v, err %v), want attempts 1", attempts, ok, err)
	}

	if err := queue.DeadLetter(ctx, key, "gave up"); err != nil {
		t.Fatalf("DeadLetter: %v", err)
	}
	if _, _, ok, _ := queue.Next(ctx, time.Now()); ok {
		t.Error("dead-lettered job is still claimable")
	}
	if n, _ := queue.Pending(ctx); n != 1 {
		t.Errorf("Pending after dead letter = %d, want 1 (kept for operators)", n)
	}
	// Re-enqueueing the same identity (a new spooled copy) revives it.
	if err := queue.Enqueue(ctx, key); err != nil {
		t.Fatalf("re-Enqueue: %v", err)
	}
	if _, attempts, ok, _ := queue.Next(ctx, time.Now()); !ok || attempts != 0 {
		t.Errorf("revived job = (attempts %d, ok %v), want attempts 0", attempts, ok)
	}

	if err := queue.Complete(ctx, key); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if n, _ := queue.Pending(ctx); n != 0 {
		t.Errorf("Pending after complete = %d, want 0", n)
	}
}

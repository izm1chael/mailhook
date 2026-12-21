package imap

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// sizedMessage builds a parseable RFC822 message of roughly n bytes.
func sizedMessage(n int) []byte {
	header := "From: a@example.com\r\nSubject: big\r\n\r\n"
	if n < len(header)+2 {
		n = len(header) + 2
	}
	return []byte(header + strings.Repeat("x", n-len(header)-2) + "\r\n")
}

func TestByteBudgetBoundsAndHonoursContext(t *testing.T) {
	b := newByteBudget(10)
	if err := b.acquire(context.Background(), 10); err != nil {
		t.Fatalf("acquire: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := b.acquire(ctx, 1); err == nil {
		t.Fatal("acquire succeeded beyond the budget")
	}
	if got := b.inUse(); got != 10 {
		t.Fatalf("inUse = %d, want 10", got)
	}

	b.release(5)
	if err := b.acquire(context.Background(), 5); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	if got := b.inUse(); got != 10 {
		t.Fatalf("inUse = %d, want 10", got)
	}
	if got := b.highWater(); got != 10 {
		t.Fatalf("highWater = %d, want 10", got)
	}
	b.release(10)
	if got := b.inUse(); got != 0 {
		t.Fatalf("inUse after full release = %d, want 0", got)
	}
}

// TestFetchUnseenStreamsWithinByteBudget delivers several bodies larger than
// half the budget and verifies that concurrent in-memory body bytes never
// exceed it: backpressure is measured in bytes, not goroutines.
func TestFetchUnseenStreamsWithinByteBudget(t *testing.T) {
	srv := newInternalTestServer(t)
	acfg := internalTestAccount(srv, "stream-budget-test")

	const (
		msgSize = 256 << 10
		budget  = 512 << 10
		count   = 4
	)
	for i := 0; i < count; i++ {
		srv.Deliver(sizedMessage(msgSize))
	}

	var current, peak atomic.Int64
	var dispatched atomic.Int32
	allDone := make(chan struct{})
	onEmail := func(_ context.Context, _ string, raw []byte, _ uint32, _ string) {
		n := int64(len(raw))
		cur := current.Add(n)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		current.Add(-n)
		if dispatched.Add(1) == count {
			close(allDone)
		}
	}

	l := NewListener(acfg, nil, onEmail, discardLogger(),
		WithLimits(Limits{MaxMessageBytes: 1 << 20, MaxInFlightBytes: budget}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- l.runOnce(ctx) }()

	select {
	case <-allDone:
	case <-time.After(10 * time.Second):
		t.Fatal("messages were not dispatched")
	}
	cancel()
	<-done

	if p := peak.Load(); p > budget {
		t.Fatalf("peak in-memory callback bytes = %d, want <= %d", p, budget)
	}
	if hw := l.budget.highWater(); hw > budget {
		t.Fatalf("byte budget high-water mark = %d, want <= %d", hw, budget)
	}
}

// TestFetchUnseenSkipsOversizedMessage verifies the RFC822.SIZE pre-check: a
// message above the limit is never body-fetched or dispatched, and the
// following message is still processed.
func TestFetchUnseenSkipsOversizedMessage(t *testing.T) {
	srv := newInternalTestServer(t)
	acfg := internalTestAccount(srv, "size-skip-test")
	srv.Deliver(sizedMessage(64 << 10))                                          // UID 1: too big
	srv.Deliver([]byte("From: b@example.com\r\nSubject: small\r\n\r\nbody\r\n")) // UID 2

	got := make(chan uint32, 4)
	l := NewListener(acfg, nil, func(_ context.Context, _ string, _ []byte, uid uint32, _ string) {
		got <- uid
	}, discardLogger(), WithLimits(Limits{MaxMessageBytes: 8 << 10, MaxInFlightBytes: 32 << 10}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.runOnce(ctx) //nolint:errcheck

	select {
	case uid := <-got:
		if uid != 2 {
			t.Fatalf("dispatched UID %d, want 2", uid)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("small message was not dispatched")
	}
	select {
	case uid := <-got:
		t.Fatalf("oversized UID %d was dispatched", uid)
	case <-time.After(200 * time.Millisecond):
	}
	if n := srv.BodyFetchCount(1); n != 0 {
		t.Fatalf("oversized message body fetched %d times, want 0", n)
	}
	if n := srv.BodyFetchCount(2); n == 0 {
		t.Fatal("small message body was never fetched")
	}
}

// TestBackfillStreamsWithinByteBudget covers the backfill scanner with the
// same byte-bounded streaming.
func TestBackfillStreamsWithinByteBudget(t *testing.T) {
	srv := newInternalTestServer(t)
	acfg := internalTestAccount(srv, "backfill-budget-test")
	acfg.BackfillDays = -1
	for i := 0; i < 3; i++ {
		srv.Deliver(sizedMessage(64 << 10))
	}
	gdb := newInternalTestDB(t)

	const budget = 128 << 10
	var current, peak atomic.Int64
	b := NewBackfillScanner(acfg, gdb, func(_ context.Context, _ string, raw []byte, _ uint32, _ string) {
		n := int64(len(raw))
		cur := current.Add(n)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		current.Add(-n)
	}, discardLogger(), WithLimits(Limits{MaxMessageBytes: 1 << 20, MaxInFlightBytes: budget}))

	if err := b.scan(context.Background()); err != nil {
		t.Fatalf("backfill scan: %v", err)
	}
	if p := peak.Load(); p > budget {
		t.Fatalf("peak backfill in-memory bytes = %d, want <= %d", p, budget)
	}
	if hw := b.budget.highWater(); hw > budget {
		t.Fatalf("backfill byte budget high-water mark = %d, want <= %d", hw, budget)
	}
}

// TestOptionsDeriveMessageLimit ensures a single message can never exceed the
// in-flight budget.
func TestOptionsDeriveMessageLimit(t *testing.T) {
	o := applyOptions([]Option{WithLimits(Limits{MaxMessageBytes: 500, MaxInFlightBytes: 100})})
	if got := o.maxMessage(); got != 100 {
		t.Fatalf("maxMessage = %d, want 100 (capped by in-flight budget)", got)
	}
	o = applyOptions([]Option{WithLimits(Limits{MaxMessageBytes: 50})})
	if got := o.maxMessage(); got != 50 {
		t.Fatalf("maxMessage = %d, want 50", got)
	}
	if got := o.maxInFlight(); got != 200 {
		t.Fatalf("maxInFlight = %d, want 4×50", got)
	}
	// An explicit zero limit means unlimited, matching MaxEmailSizeMB == 0.
	o = applyOptions([]Option{WithLimits(Limits{})})
	if got := o.maxMessage(); got != 0 {
		t.Fatalf("maxMessage with explicit zero limits = %d, want 0 (unlimited)", got)
	}
	if b := newByteBudget(o.maxInFlight()); b != nil {
		t.Fatal("explicit zero limits must not install a byte budget")
	}
}

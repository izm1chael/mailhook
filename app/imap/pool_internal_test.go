package imap

import (
	"context"
	"testing"
	"time"
)

func TestConnPoolReusesConnection(t *testing.T) {
	srv := newInternalTestServer(t)
	acfg := internalTestAccount(srv, "pool-reuse-test")
	p := newConnPool(acfg, 1, time.Minute)
	defer p.close()

	ctx := context.Background()
	pc, err := p.acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if _, err := pc.client.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("select: %v", err)
	}
	p.release(pc, true)

	pc2, err := p.acquire(ctx)
	if err != nil {
		t.Fatalf("second acquire: %v", err)
	}
	if got := srv.Connections(); got != 1 {
		t.Fatalf("server saw %d connections, want 1 (reused)", got)
	}
	p.release(pc2, true)
}

func TestConnPoolWaitsWhenExhausted(t *testing.T) {
	srv := newInternalTestServer(t)
	acfg := internalTestAccount(srv, "pool-wait-test")
	p := newConnPool(acfg, 1, time.Minute)
	defer p.close()

	pc, err := p.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.acquire(ctx); err == nil {
		t.Fatal("second acquire succeeded although the pool is exhausted")
	}
	if waited := time.Since(start); waited < 50*time.Millisecond {
		t.Fatalf("second acquire returned after %v without waiting", waited)
	}
	if got := srv.Connections(); got != 1 {
		t.Fatalf("pool dialed %d connections while exhausted, want 1", got)
	}

	p.release(pc, true)
	pc2, err := p.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	p.release(pc2, true)
}

func TestConnPoolReplacesUnhealthyConnection(t *testing.T) {
	srv := newInternalTestServer(t)
	acfg := internalTestAccount(srv, "pool-health-test")
	p := newConnPool(acfg, 1, time.Minute)
	defer p.close()

	pc, err := p.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	p.release(pc, true)

	// Kill the idle connection behind the pool's back: the health check must
	// notice and dial a replacement instead of handing out a dead client.
	p.mu.Lock()
	p.idle[0].client.Close()
	p.mu.Unlock()

	pc2, err := p.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire after stale connection: %v", err)
	}
	if got := srv.Connections(); got != 2 {
		t.Fatalf("server saw %d connections, want 2 (stale one replaced)", got)
	}
	p.release(pc2, true)
}

func TestConnPoolClosesIdleConnections(t *testing.T) {
	srv := newInternalTestServer(t)
	acfg := internalTestAccount(srv, "pool-idle-test")
	p := newConnPool(acfg, 1, 50*time.Millisecond)
	defer p.close()

	pc, err := p.acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	p.release(pc, true)

	deadline := time.Now().Add(2 * time.Second)
	for p.openCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := p.openCount(); got != 0 {
		t.Fatalf("idle connection was not closed: open=%d", got)
	}
}

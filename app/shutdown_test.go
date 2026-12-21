package main

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

// TestShutdownGateWaitsForInFlightWork verifies close() prevents new work and
// wait() only returns after work registered before close() finished.
func TestShutdownGateWaitsForInFlightWork(t *testing.T) {
	var gate shutdownGate
	if !gate.begin() {
		t.Fatal("begin before close = false, want true")
	}

	waited := make(chan struct{})
	go func() {
		gate.close()
		gate.wait()
		close(waited)
	}()

	// wait() must not return while the registered unit is still running.
	select {
	case <-waited:
		t.Fatal("wait returned before in-flight work completed")
	case <-time.After(50 * time.Millisecond):
	}

	gate.done()
	select {
	case <-waited:
	case <-time.After(time.Second):
		t.Fatal("wait did not return after in-flight work completed")
	}

	if gate.begin() {
		t.Fatal("begin after close = true, want false")
	}
}

// TestShutdownGateConcurrentBeginClose exercises the exact WaitGroup misuse the
// gate prevents: Add from many goroutines racing with Wait. Run with -race.
func TestShutdownGateConcurrentBeginClose(t *testing.T) {
	for i := 0; i < 50; i++ {
		var gate shutdownGate
		var callers sync.WaitGroup
		for j := 0; j < 8; j++ {
			callers.Add(1)
			go func() {
				defer callers.Done()
				if gate.begin() {
					time.Sleep(time.Millisecond)
					gate.done()
				}
			}()
		}
		closed := make(chan struct{})
		go func() {
			gate.close()
			gate.wait()
			close(closed)
		}()
		callers.Wait()
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("wait did not return after concurrent callers finished")
		}
	}
}

// TestReleaseWorkLeasesAtShutdown: the final shutdown step deletes every lease
// owned by this process (so successors take over immediately) and leaves other
// replicas' leases alone.
func TestReleaseWorkLeasesAtShutdown(t *testing.T) {
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "shutdown-leases.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = gdb.Close() })
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	ctx := context.Background()
	for _, name := range []string{"imap:account-a", "connector:1:subs", "connector:1:mailbox:2"} {
		if _, ok, err := gdb.ClaimWorkLease(ctx, name, db.WorkLeaseOwner(), time.Minute); err != nil || !ok {
			t.Fatalf("claim %s: ok=%v err=%v", name, ok, err)
		}
	}
	if _, ok, err := gdb.ClaimWorkLease(ctx, "imap:account-b", "other-replica", time.Minute); err != nil || !ok {
		t.Fatalf("claim other replica: ok=%v err=%v", ok, err)
	}

	releaseWorkLeases(gdb, testLogger())

	var count int64
	gdb.Model(&db.WorkLease{}).Where("owner = ?", db.WorkLeaseOwner()).Count(&count)
	if count != 0 {
		t.Errorf("this process still owns %d leases after shutdown cleanup", count)
	}
	gdb.Model(&db.WorkLease{}).Where("owner = ?", "other-replica").Count(&count)
	if count != 1 {
		t.Errorf("other replica's leases = %d, want 1 untouched", count)
	}
}

// TestShutdownCancelsStreamingHandlers reproduces the SSE drain: a handler that
// only exits when its request context is cancelled must not hold Shutdown for
// the whole timeout. RegisterOnShutdown cancels the BaseContext, which is what
// main.go relies on for /api/events.
func TestShutdownCancelsStreamingHandlers(t *testing.T) {
	baseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	handlerDone := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})

	srv := &http.Server{
		Handler:     mux,
		BaseContext: func(net.Listener) context.Context { return baseCtx },
	}
	srv.RegisterOnShutdown(cancel)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go srv.Serve(ln) //nolint:errcheck

	resp, err := http.Get("http://" + ln.Addr().String() + "/events")
	if err != nil {
		t.Fatalf("connect to stream: %v", err)
	}
	defer resp.Body.Close()

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	start := time.Now()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("Shutdown took %v; streaming handler was not cancelled", elapsed)
	}
	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("streaming handler did not exit")
	}
}

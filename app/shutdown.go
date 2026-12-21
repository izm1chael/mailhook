package main

import "sync"

// shutdownGate tracks in-flight pipeline work and prevents new work from
// starting once shutdown begins. A plain sync.WaitGroup cannot be used here:
// Add called concurrently with Wait (from untracked IMAP dispatch goroutines)
// is a documented WaitGroup misuse that can panic. close() takes the same mutex
// as begin(), so after it returns no further Add can happen and wait() is safe.
type shutdownGate struct {
	mu     sync.Mutex
	wg     sync.WaitGroup
	closed bool
}

// begin registers one unit of work. It reports false when shutdown has already
// started; the caller must then abandon the work (the message stays unprocessed
// and is retried on the next run).
func (g *shutdownGate) begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.wg.Add(1)
	return true
}

// done marks one unit of work registered by begin as finished.
func (g *shutdownGate) done() {
	g.wg.Done()
}

// close stops any new begin from succeeding. It does not wait.
func (g *shutdownGate) close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

// wait blocks until all work registered before close has finished.
func (g *shutdownGate) wait() {
	g.wg.Wait()
}

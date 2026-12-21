package imap

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/izm1chael/mailhook/config"
)

// healthCheckTimeout bounds the NOOP issued before an idle connection is
// reused, so a half-open connection is detected instead of failing an action.
const healthCheckTimeout = 5 * time.Second

// pooledConn is one reusable authenticated IMAP connection. conn is the
// underlying network connection, kept to set per-action deadlines (the
// imapclient does not expose it).
type pooledConn struct {
	client    *imapclient.Client
	conn      net.Conn
	idleSince time.Time
}

func (pc *pooledConn) close() {
	pc.client.Close() //nolint:errcheck
}

// connPool is a small bounded pool of authenticated connections for one
// account. It keeps the TLS handshake and LOGIN cost out of every action
// while staying well below Dovecot's default of 10 connections per user.
type connPool struct {
	account     config.AccountConfig
	max         int
	idleTimeout time.Duration

	mu        sync.Mutex
	idle      []*pooledConn
	open      int           // idle + checked out
	wait      chan struct{} // closed and replaced whenever a connection is freed
	reapTimer *time.Timer
	closed    bool
}

func newConnPool(account config.AccountConfig, max int, idleTimeout time.Duration) *connPool {
	if max <= 0 {
		max = defaultActionPoolSize
	}
	if idleTimeout <= 0 {
		idleTimeout = defaultActionIdleTimeout
	}
	return &connPool{
		account:     account,
		max:         max,
		idleTimeout: idleTimeout,
		wait:        make(chan struct{}),
	}
}

// notifyLocked wakes everyone waiting for a connection. Caller holds p.mu.
func (p *connPool) notifyLocked() {
	close(p.wait)
	p.wait = make(chan struct{})
}

// actionPools shares one pool per account identity across every Actions
// instance (pipeline, HTTP handler, retro scan) in the process.
var actionPools = struct {
	sync.Mutex
	m map[string]*connPool
}{m: map[string]*connPool{}}

func actionPoolKey(account config.AccountConfig) string {
	return strings.Join([]string{
		account.Name, account.Host, strconv.Itoa(account.Port), account.User,
	}, "\x00")
}

func actionPoolFor(account config.AccountConfig, o options) *connPool {
	key := actionPoolKey(account)
	actionPools.Lock()
	defer actionPools.Unlock()
	if p, ok := actionPools.m[key]; ok {
		return p
	}
	p := newConnPool(account, o.poolSize, o.poolIdleTimeout)
	actionPools.m[key] = p
	return p
}

// acquire returns a healthy connection, waiting for one to become free (or
// for a dial slot) when the pool is exhausted. It never opens more than max
// connections and honors ctx while waiting.
func (p *connPool) acquire(ctx context.Context) (*pooledConn, error) {
	for {
		p.mu.Lock()
		if n := len(p.idle); n > 0 {
			pc := p.idle[n-1]
			p.idle = p.idle[:n-1]
			p.mu.Unlock()
			if p.healthy(ctx, pc) {
				p.setDeadline(pc, ctx)
				return pc, nil
			}
			pc.close()
			p.mu.Lock()
			p.open--
			p.notifyLocked()
			p.mu.Unlock()
			continue
		}
		if p.closed {
			p.mu.Unlock()
			return nil, context.Canceled
		}
		if p.open < p.max {
			p.open++
			p.mu.Unlock()
			c, conn, err := dialAccountConn(ctx, p.account, nil)
			if err != nil {
				p.mu.Lock()
				p.open--
				p.notifyLocked()
				p.mu.Unlock()
				return nil, err
			}
			pc := &pooledConn{client: c, conn: conn}
			p.setDeadline(pc, ctx)
			return pc, nil
		}
		wait := p.wait
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
		}
	}
}

// healthy verifies the connection is still usable with a bounded NOOP.
func (p *connPool) healthy(ctx context.Context, pc *pooledConn) bool {
	deadline := time.Now().Add(healthCheckTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := pc.conn.SetDeadline(deadline); err != nil {
		return false
	}
	err := pc.client.Noop().Wait()
	pc.conn.SetDeadline(time.Time{}) //nolint:errcheck
	return err == nil
}

// setDeadline applies the caller's deadline to a pooled connection so a hung
// action cannot hold a pool slot forever.
func (p *connPool) setDeadline(pc *pooledConn, ctx context.Context) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return
	}
	pc.conn.SetDeadline(deadline) //nolint:errcheck
}

// release returns a connection to the pool. reusable must be false whenever
// the connection may be in an unknown state (network error, failed command):
// it is then closed and its slot freed.
func (p *connPool) release(pc *pooledConn, reusable bool) {
	if pc == nil {
		return
	}
	pc.conn.SetDeadline(time.Time{}) //nolint:errcheck
	p.mu.Lock()
	if reusable && !p.closed {
		pc.idleSince = time.Now()
		p.idle = append(p.idle, pc)
		p.scheduleReapLocked()
		p.notifyLocked()
		p.mu.Unlock()
		return
	}
	p.open--
	p.notifyLocked()
	p.mu.Unlock()
	pc.close()
}

// scheduleReapLocked arms the idle-close timer. Caller holds p.mu.
func (p *connPool) scheduleReapLocked() {
	if p.reapTimer != nil || len(p.idle) == 0 {
		return
	}
	p.reapTimer = time.AfterFunc(p.idleTimeout, p.reap)
}

// reap closes connections that have been idle for longer than idleTimeout.
func (p *connPool) reap() {
	p.mu.Lock()
	p.reapTimer = nil
	now := time.Now()
	kept := p.idle[:0]
	var expired []*pooledConn
	for _, pc := range p.idle {
		if now.Sub(pc.idleSince) >= p.idleTimeout {
			expired = append(expired, pc)
		} else {
			kept = append(kept, pc)
		}
	}
	p.idle = kept
	p.open -= len(expired)
	if len(expired) > 0 {
		p.notifyLocked()
	}
	p.scheduleReapLocked()
	p.mu.Unlock()

	for _, pc := range expired {
		pc.close()
	}
}

// close shuts down the pool: idle connections are closed, waiters are woken
// and connections released afterwards are closed instead of kept.
func (p *connPool) close() {
	p.mu.Lock()
	p.closed = true
	if p.reapTimer != nil {
		p.reapTimer.Stop()
		p.reapTimer = nil
	}
	idle := p.idle
	p.idle = nil
	p.open -= len(idle)
	p.notifyLocked()
	p.mu.Unlock()
	for _, pc := range idle {
		pc.close()
	}
}

// openCount reports how many connections are currently open (idle or in use).
func (p *connPool) openCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.open
}

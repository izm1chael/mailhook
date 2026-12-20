package imap

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
)

// Manager tracks live IMAP listeners and provides add/remove/restart without process restart.
type Manager struct {
	mu        sync.RWMutex
	cancels   map[string]context.CancelFunc
	workers   sync.WaitGroup
	parentCtx context.Context
	gdb       *db.DB
	log       *slog.Logger
	opts      []Option
}

// NewManager returns a Manager whose per-account goroutines are children of parentCtx.
// Options are forwarded to every Listener the Manager starts (e.g. WithLimits).
func NewManager(parentCtx context.Context, gdb *db.DB, log *slog.Logger, opts ...Option) *Manager {
	return &Manager{
		cancels:   make(map[string]context.CancelFunc),
		parentCtx: parentCtx,
		gdb:       gdb,
		log:       log,
		opts:      opts,
	}
}

// Start launches listener + recovery goroutines for account. Returns error if already running.
func (m *Manager) Start(account config.AccountConfig, onEmail OnEmailFn) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.cancels[account.Name]; exists {
		return fmt.Errorf("account %q already running", account.Name)
	}
	// Load the persisted mailbox generation before any component selects the
	// mailbox, so actions can detect a UIDVALIDITY change too (they have no
	// database access of their own).
	seedUIDValidity(m.gdb, account.Name, account.Mailbox, m.log)

	ctx, cancel := context.WithCancel(m.parentCtx) // #nosec G118 -- cancel is retained in m.cancels and invoked by Stop()
	m.cancels[account.Name] = cancel

	m.workers.Add(2)
	go func() {
		defer m.workers.Done()
		NewListener(account, m.gdb, onEmail, m.log, m.opts...).Run(ctx)
	}()
	go func() {
		defer m.workers.Done()
		NewRecovery(account, m.gdb, onEmail, m.log, m.opts...).Run(ctx)
	}()
	return nil
}

// Wait blocks until every listener/recovery goroutine started by this Manager
// has exited. Call it only after the parent context is cancelled (or every
// account is stopped) and no further Start can run, e.g. during shutdown.
func (m *Manager) Wait() {
	m.workers.Wait()
}

// Stop cancels goroutines for the named account. No-op if not running.
func (m *Manager) Stop(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cancel, ok := m.cancels[name]; ok {
		cancel()
		delete(m.cancels, name)
	}
}

// Restart stops then starts an account listener with potentially updated config.
func (m *Manager) Restart(account config.AccountConfig, onEmail OnEmailFn) error {
	m.Stop(account.Name)
	return m.Start(account, onEmail)
}

// IsRunning reports whether the named account has active goroutines.
func (m *Manager) IsRunning(name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.cancels[name]
	return ok
}

// Test dials the IMAP server and attempts authentication to verify credentials.
// Returns nil on success.
func (m *Manager) Test(ctx context.Context, account config.AccountConfig) error {
	c, err := dialAccount(ctx, account, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	return nil
}

package imap

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/util"
)

// accountLeaseRetry is how often a standby replica retries the account lease
// after another replica holds it.
const accountLeaseRetry = 5 * time.Second

// AccountTask is extra per-account background work that must run only on the
// replica owning the account lease (for example the report-folder watcher or
// the one-shot backfill). It blocks until ctx is cancelled or it finishes.
type AccountTask func(context.Context)

// managedAccount is one account this replica knows about. The entry exists on
// every replica (registration and the UIDVALIDITY baseline are replica-local);
// the listener/recovery/tasks only run while the account lease is held.
type managedAccount struct {
	account config.AccountConfig
	onEmail OnEmailFn
	tasks   []AccountTask
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
}

// Manager tracks live IMAP listeners and provides add/remove/restart without process restart.
// In a multi-replica deployment every replica manages the account, but only the
// replica holding the fenced account lease runs its listener, recovery, report
// watcher and backfill.
type Manager struct {
	mu        sync.RWMutex
	accounts  map[string]*managedAccount
	workers   sync.WaitGroup
	parentCtx context.Context
	gdb       *db.DB
	log       *slog.Logger
	opts      []Option
	owner     string
	leaseTTL  time.Duration
	retry     time.Duration
}

// NewManager returns a Manager whose per-account goroutines are children of parentCtx.
// Options are forwarded to every Listener the Manager starts (e.g. WithLimits).
func NewManager(parentCtx context.Context, gdb *db.DB, log *slog.Logger, opts ...Option) *Manager {
	return &Manager{
		accounts:  make(map[string]*managedAccount),
		parentCtx: parentCtx,
		gdb:       gdb,
		log:       log,
		opts:      opts,
		owner:     db.WorkLeaseOwner(),
		leaseTTL:  db.WorkLeaseTTL,
		retry:     accountLeaseRetry,
	}
}

// SetLeaseOwner overrides the process identity written to work leases
// (tests use distinct owners to simulate two replicas).
func (m *Manager) SetLeaseOwner(owner string) {
	if owner != "" {
		m.owner = owner
	}
}

// SetLeaseTTL overrides how long the account lease stays valid without a
// heartbeat (tests use a short TTL to exercise takeover quickly).
func (m *Manager) SetLeaseTTL(ttl time.Duration) {
	if ttl > 0 {
		m.leaseTTL = ttl
	}
}

// SetLeaseRetry overrides how often a standby replica retries the lease.
func (m *Manager) SetLeaseRetry(d time.Duration) {
	if d > 0 {
		m.retry = d
	}
}

// Start launches the account's leased background work. Registration and the
// UIDVALIDITY baseline happen immediately on every replica; the listener,
// recovery and any extra tasks start only once this replica acquires the lease.
// Returns error if the account is already managed by this Manager.
func (m *Manager) Start(account config.AccountConfig, onEmail OnEmailFn) error {
	return m.StartWithTasks(account, onEmail)
}

// StartWithTasks is Start plus extra tasks that run under the same account
// lease (report watcher, backfill). See AccountTask.
func (m *Manager) StartWithTasks(account config.AccountConfig, onEmail OnEmailFn, tasks ...AccountTask) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.accounts[account.Name]; exists {
		return fmt.Errorf("account %q already running", account.Name)
	}
	// Registration and the persisted mailbox generation are replica-local:
	// HTTP actions and rescan use this replica's registry, and IMAP actions
	// compare UIDVALIDITY against this baseline. They must happen even when the
	// lease ends up on another replica.
	seedUIDValidity(m.gdb, account.Name, account.Mailbox, m.log)

	ctx, cancel := context.WithCancel(m.parentCtx) // #nosec G118 -- cancel is retained in m.accounts and invoked by Stop()
	a := &managedAccount{
		account: account,
		onEmail: onEmail,
		tasks:   tasks,
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	m.accounts[account.Name] = a
	m.workers.Add(1)
	go func() {
		defer m.workers.Done()
		defer close(a.done)
		m.runAccount(a)
	}()
	return nil
}

// runAccount holds the account lease while it can and retries as a standby.
// Losing the lease aborts the listener through its context; this replica then
// competes for it again so a failed owner is replaced without a restart.
func (m *Manager) runAccount(a *managedAccount) {
	if m.gdb == nil {
		// No database (unit tests and embedded use): behave like the legacy
		// single-process manager and run the workers until Stop.
		m.runOwned(a, nil)
		return
	}
	name := "imap:" + a.account.Name
	for a.ctx.Err() == nil {
		handle, ok, err := m.gdb.AcquireWorkLease(a.ctx, name, m.owner, m.leaseTTL)
		switch {
		case err != nil:
			if a.ctx.Err() == nil {
				m.log.Warn("IMAP account lease failed", "account", util.LogSafe(a.account.Name), "err", util.LogSafe(err.Error()))
			}
		case ok:
			m.log.Info("IMAP account lease acquired", "account", util.LogSafe(a.account.Name), "fence", handle.Fence())
			m.runOwned(a, handle)
			if err := handle.Release(); err != nil {
				m.log.Warn("IMAP account lease release failed", "account", util.LogSafe(a.account.Name), "err", util.LogSafe(err.Error()))
			}
			continue // still want to lead: reacquire immediately
		}
		select {
		case <-a.ctx.Done():
		case <-time.After(m.retry):
		}
	}
}

// runOwned starts the listener, recovery and tasks for one ownership period
// and waits for them to stop when the lease is lost or the account is stopped.
func (m *Manager) runOwned(a *managedAccount, handle *db.LeaseHandle) {
	workCtx, cancel := context.WithCancel(a.ctx)
	defer cancel()
	if handle != nil {
		// Cancel the workers as soon as the lease is lost (heartbeat mismatch).
		stop := context.AfterFunc(handle.Context(), cancel)
		defer stop()
		if handle.Context().Err() != nil {
			return // lease already gone: nothing to start
		}
	}

	var wg sync.WaitGroup
	start := func(run func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run(workCtx)
		}()
	}
	start(NewListener(a.account, m.gdb, a.onEmail, m.log, m.opts...).Run)
	start(NewRecovery(a.account, m.gdb, a.onEmail, m.log, m.opts...).Run)
	for _, task := range a.tasks {
		start(task)
	}

	<-workCtx.Done()
	cancel()
	wg.Wait()
}

// Wait blocks until every account goroutine started by this Manager has
// exited. Call it only after the parent context is cancelled (or every account
// is stopped) and no further Start can run, e.g. during shutdown.
func (m *Manager) Wait() {
	m.workers.Wait()
}

// Stop cancels the account's lease loop and workers. No-op if unknown.
func (m *Manager) Stop(name string) {
	m.mu.Lock()
	a := m.accounts[name]
	delete(m.accounts, name)
	m.mu.Unlock()
	if a != nil {
		a.cancel()
	}
}

// Restart stops then starts an account with potentially updated config.
func (m *Manager) Restart(account config.AccountConfig, onEmail OnEmailFn) error {
	m.Stop(account.Name)
	return m.Start(account, onEmail)
}

// IsRunning reports whether this replica manages the named account (it may be
// the lease owner or a standby; the account is served either way by the cluster).
func (m *Manager) IsRunning(name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.accounts[name]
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

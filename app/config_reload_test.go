package main

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/imap"
	"github.com/izm1chael/mailhook/testdb"
	"github.com/izm1chael/mailhook/web/handlers"
)

func testLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeListenerManager records the reconciler's Start/Restart/Stop calls.
type fakeListenerManager struct {
	started   []config.AccountConfig
	restarted []config.AccountConfig
	stopped   []string
	running   map[string]bool
}

func newFakeListenerManager() *fakeListenerManager {
	return &fakeListenerManager{running: make(map[string]bool)}
}

func (f *fakeListenerManager) Start(account config.AccountConfig, _ imap.OnEmailFn) error {
	f.started = append(f.started, account)
	f.running[account.Name] = true
	return nil
}

func (f *fakeListenerManager) Stop(name string) {
	f.stopped = append(f.stopped, name)
	delete(f.running, name)
}

func (f *fakeListenerManager) Restart(account config.AccountConfig, _ imap.OnEmailFn) error {
	f.restarted = append(f.restarted, account)
	f.running[account.Name] = true
	return nil
}

func (f *fakeListenerManager) IsRunning(name string) bool { return f.running[name] }

func newReconcilerTestDB(t *testing.T) *db.DB {
	t.Helper()
	if err := db.SetEncryptionKey(make([]byte, 32)); err != nil {
		t.Fatalf("set encryption key: %v", err)
	}
	t.Cleanup(func() { _ = db.SetEncryptionKey(nil) })
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "reconcile.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return gdb
}

// TestAccountReconcilerStartsAndRestartsYAMLAccounts verifies a new YAML
// account starts, an updated one restarts, and an unchanged one is left alone.
func TestAccountReconcilerStartsAndRestartsYAMLAccounts(t *testing.T) {
	gdb := newReconcilerTestDB(t)
	mgr := newFakeListenerManager()
	registry := handlers.NewAccountRegistry()
	reconciler := newAccountReconciler(gdb, mgr,
		func(config.AccountConfig) imap.OnEmailFn { return nil },
		registry, testLogger(), nil, "")

	first := config.AccountConfig{Name: "a", Host: "imap.a.example", Port: 993, User: "u", Pass: "p"}
	if err := reconciler.Apply(&config.Hot{Accounts: []config.AccountConfig{first}}); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if len(mgr.started) != 1 || mgr.started[0].Name != "a" {
		t.Fatalf("started = %+v, want account a", mgr.started)
	}
	var row db.Account
	if err := gdb.Where("name = ?", "a").First(&row).Error; err != nil {
		t.Fatalf("YAML account not upserted into the database: %v", err)
	}

	// Unchanged account: no restart.
	if err := reconciler.Apply(&config.Hot{Accounts: []config.AccountConfig{first}}); err != nil {
		t.Fatalf("idempotent apply: %v", err)
	}
	if len(mgr.restarted) != 0 {
		t.Errorf("unchanged account restarted: %+v", mgr.restarted)
	}

	// Changed host: restart.
	updated := first
	updated.Host = "imap.b.example"
	if err := reconciler.Apply(&config.Hot{Accounts: []config.AccountConfig{updated}}); err != nil {
		t.Fatalf("updated apply: %v", err)
	}
	if len(mgr.restarted) != 1 || mgr.restarted[0].Host != "imap.b.example" {
		t.Errorf("restarted = %+v, want the updated account", mgr.restarted)
	}
}

// TestAccountReconcilerNeverDeletesDBOnlyAccounts verifies accounts created
// through the settings UI survive a YAML reload.
func TestAccountReconcilerNeverDeletesDBOnlyAccounts(t *testing.T) {
	gdb := newReconcilerTestDB(t)
	uiOnly := db.Account{Name: "ui-only", Host: "imap.ui.example", Port: 993, User: "u", Pass: "p", Mailbox: "INBOX", Quarantine: "Quarantine"}
	if err := gdb.Create(&uiOnly).Error; err != nil {
		t.Fatalf("seed UI account: %v", err)
	}
	mgr := newFakeListenerManager()
	mgr.running[uiOnly.Name] = true
	reconciler := newAccountReconciler(gdb, mgr,
		func(config.AccountConfig) imap.OnEmailFn { return nil },
		handlers.NewAccountRegistry(), testLogger(), []db.Account{uiOnly}, "")

	if err := reconciler.Apply(&config.Hot{Accounts: []config.AccountConfig{{Name: "yaml", Host: "h", User: "u", Pass: "p"}}}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var count int64
	gdb.Model(&db.Account{}).Where("name = ?", uiOnly.Name).Count(&count)
	if count != 1 {
		t.Errorf("DB-only account was deleted by reconciliation")
	}
	if len(mgr.stopped) != 0 {
		t.Errorf("DB-only account listener was stopped: %v", mgr.stopped)
	}
}

// TestAccountReconcilerRestartRequired verifies backfill and report-watcher
// changes are reported instead of silently ignored.
func TestAccountReconcilerRestartRequired(t *testing.T) {
	gdb := newReconcilerTestDB(t)
	reconciler := newAccountReconciler(gdb, newFakeListenerManager(),
		func(config.AccountConfig) imap.OnEmailFn { return nil },
		handlers.NewAccountRegistry(), testLogger(), nil, "Reports")

	old := &config.Hot{Accounts: []config.AccountConfig{{Name: "a", BackfillDays: 0}}}
	next := &config.Hot{Accounts: []config.AccountConfig{
		{Name: "a", BackfillDays: 7},
		{Name: "b", BackfillDays: 1},
	}}
	got := reconciler.RestartRequired(old, next)
	want := map[string]bool{"accounts.backfill": true, "accounts.report_watcher": true}
	if len(got) != 2 {
		t.Fatalf("RestartRequired = %v, want backfill and report watcher", got)
	}
	for _, key := range got {
		if !want[key] {
			t.Errorf("unexpected restart key %q", key)
		}
	}
}

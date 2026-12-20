package imap_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	imaplib "github.com/izm1chael/mailhook/imap"
)

// TestManagerWaitTracksWorkers verifies Wait only returns after the listener and
// recovery goroutines started by Start have exited following Stop.
func TestManagerWaitTracksWorkers(t *testing.T) {
	gdb := newIMAPTestDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := imaplib.NewManager(ctx, gdb, log)
	account := config.AccountConfig{
		Name: "wait-test", Host: "127.0.0.1", Port: 1,
		User: "user", Pass: "pass", Mailbox: "INBOX", Quarantine: "Quarantine",
	}
	if err := m.Start(account, func(context.Context, string, []byte, uint32, string) {}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	m.Stop(account.Name)

	done := make(chan struct{})
	go func() {
		m.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Manager.Wait did not return after the workers were stopped")
	}
}

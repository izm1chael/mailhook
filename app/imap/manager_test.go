package imap_test

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	imaplib "github.com/izm1chael/mailhook/imap"
	"github.com/izm1chael/mailhook/testdb"
)

// waitFor polls cond until it is true or the timeout expires.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// workLeaseOwner returns the owner of a named work lease, or "" when absent.
func workLeaseOwner(t *testing.T, gdb *db.DB, name string) string {
	t.Helper()
	var lease db.WorkLease
	if err := gdb.Where("name = ?", name).First(&lease).Error; err != nil {
		return ""
	}
	return lease.Owner
}

// TestManagerWaitTracksWorkers verifies Wait only returns after the account
// goroutines started by Start have exited following Stop.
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

// TestAccountLeaseSingleListenerAndTakeover runs two managers against one
// account and one fake IMAP server: exactly one IDLE session, a message is
// processed exactly once, and the standby takes over after the owner stops.
func TestAccountLeaseSingleListenerAndTakeover(t *testing.T) {
	if !testdb.Postgres(t) {
		t.Skip("account lease exclusivity needs real Postgres")
	}
	gdb := newIMAPTestDB(t)
	srv := newTestServer(t)
	acfg := testAccount(srv, "leased-account")

	var mu sync.Mutex
	processed := map[uint32]int{}
	onEmail := func(_ context.Context, accountName string, _ []byte, uid uint32, mailbox string) {
		mu.Lock()
		processed[uid]++
		mu.Unlock()
		// Persist a scan row like the real pipeline: the listener only marks a
		// message \Seen after it can see the processed record.
		scan := db.Scan{
			AccountName: accountName,
			AccountUID:  db.MakeAccountUID(accountName, mailbox, uid),
			IMAPUID:     uid,
			IMAPMailbox: mailbox,
			Status:      db.StatusInbox,
			Subject:     "leased message",
		}
		if err := gdb.Create(&scan).Error; err != nil {
			t.Errorf("persist scan: %v", err)
		}
	}
	processedCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		total := 0
		for _, n := range processed {
			total += n
		}
		return total
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	mA := imaplib.NewManager(ctxA, gdb, log)
	mA.SetLeaseOwner("replica-a")
	mA.SetLeaseRetry(100 * time.Millisecond)
	mB := imaplib.NewManager(ctxB, gdb, log)
	mB.SetLeaseOwner("replica-b")
	mB.SetLeaseRetry(100 * time.Millisecond)

	if err := mA.Start(acfg, onEmail); err != nil {
		t.Fatalf("manager A Start: %v", err)
	}
	if err := mB.Start(acfg, onEmail); err != nil {
		t.Fatalf("manager B Start: %v", err)
	}

	waitFor(t, 10*time.Second, "one IDLE session", func() bool { return srv.IdleSessions() == 1 })
	// Either replica may win the initial race; the other must stay standby.
	owner := workLeaseOwner(t, gdb, "imap:"+acfg.Name)
	var ownerCancel context.CancelFunc
	standby := ""
	switch owner {
	case "replica-a":
		ownerCancel, standby = cancelA, "replica-b"
	case "replica-b":
		ownerCancel, standby = cancelB, "replica-a"
	default:
		t.Fatalf("account lease owner = %q, want replica-a or replica-b", owner)
	}

	srv.Deliver([]byte(rawEmail))
	waitFor(t, 15*time.Second, "first message processed", func() bool { return processedCount() == 1 })

	// The owner stops: the standby must take the lease and become the listener.
	ownerCancel()
	waitFor(t, 15*time.Second, "lease takeover by "+standby, func() bool {
		return workLeaseOwner(t, gdb, "imap:"+acfg.Name) == standby
	})
	waitFor(t, 15*time.Second, "one IDLE session after takeover", func() bool { return srv.IdleSessions() == 1 })

	srv.Deliver([]byte(rawEmail))
	waitFor(t, 15*time.Second, "second message processed", func() bool { return processedCount() == 2 })

	mu.Lock()
	defer mu.Unlock()
	for uid, n := range processed {
		if n != 1 {
			t.Errorf("uid %d processed %d times across the takeover, want exactly once", uid, n)
		}
	}
}

package imap_test

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	imaplib "github.com/izm1chael/mailhook/imap"
	"github.com/izm1chael/mailhook/imap/testserver"
	"github.com/izm1chael/mailhook/testdb"
)

func newIMAPTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "imap-test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() {
		sqlDB, _ := gdb.DB.DB()
		_ = sqlDB.Close()
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return gdb
}

func newTestServer(t *testing.T) *testserver.Server {
	t.Helper()
	srv, err := testserver.New("testuser", "testpass")
	if err != nil {
		t.Fatalf("testserver.New: %v", err)
	}
	t.Cleanup(func() { srv.Close() }) //nolint:errcheck
	return srv
}

func testAccount(srv *testserver.Server, name string) config.AccountConfig {
	return config.AccountConfig{
		Name:          name,
		Host:          srv.Host(),
		Port:          srv.Port(),
		User:          "testuser",
		Pass:          "testpass",
		Mailbox:       "INBOX",
		Quarantine:    "Quarantine",
		TLSSkipVerify: true,
	}
}

// TestListenerEmptyMessageDoesNotStall is the regression test for the tight
// re-fetch loop: an empty message stays UNSEEN forever, so fetchUnseen must
// give up on it for the connection instead of fetching it again and again.
func TestListenerEmptyMessageDoesNotStall(t *testing.T) {
	srv := newTestServer(t)
	acfg := testAccount(srv, "empty-body-test")

	dispatched := make(chan uint32, 4)
	onEmail := func(_ context.Context, _ string, _ []byte, uid uint32, _ string) {
		dispatched <- uid
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	mgr := imaplib.NewManager(ctx, nil, log)
	if err := mgr.Start(acfg, onEmail); err != nil {
		t.Fatalf("Manager.Start: %v", err)
	}
	time.Sleep(200 * time.Millisecond)

	// UID 1 has a zero-length body and can never be processed.
	srv.DeliverEmpty()
	deadline := time.Now().Add(5 * time.Second)
	for srv.FetchCount(1) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.FetchCount(1) == 0 {
		t.Fatal("empty message was never fetched")
	}
	time.Sleep(200 * time.Millisecond)
	if hits := srv.FetchCount(1); hits > 5 {
		t.Fatalf("empty UID fetched %d times in 200ms; fetch loop is spinning", hits)
	}

	// The listener must still be responsive for the next message.
	srv.Deliver([]byte(rawEmail))
	select {
	case uid := <-dispatched:
		if uid != 2 {
			t.Fatalf("dispatched UID %d, want 2", uid)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("listener did not dispatch the message after the empty one")
	}
}

// TestListenerMarksSeenOnlyAfterProcessingPersists verifies that the listener
// acknowledges a message with \Seen only when the callback actually persisted a
// scan record. OnEmailFn cannot report an error, so persistence is the success
// signal.
func TestListenerMarksSeenOnlyAfterProcessingPersists(t *testing.T) {
	t.Run("failure leaves message unseen", func(t *testing.T) {
		srv := newTestServer(t)
		gdb := newIMAPTestDB(t)
		acfg := testAccount(srv, "seen-failure-test")

		called := make(chan struct{})
		var once sync.Once
		onEmail := func(_ context.Context, _ string, _ []byte, _ uint32, _ string) {
			once.Do(func() { close(called) })
		}

		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		mgr := imaplib.NewManager(ctx, gdb, log)
		if err := mgr.Start(acfg, onEmail); err != nil {
			t.Fatalf("Manager.Start: %v", err)
		}
		time.Sleep(200 * time.Millisecond)

		srv.Deliver([]byte(rawEmail))
		select {
		case <-called:
		case <-time.After(5 * time.Second):
			t.Fatal("callback was never invoked")
		}
		// Trigger another fetch cycle: a wrongly queued \Seen would be applied now.
		srv.Deliver(nil)
		time.Sleep(300 * time.Millisecond)

		if srv.MessageSeen(1) {
			t.Fatal("message was marked \\Seen although processing persisted nothing")
		}
	})

	t.Run("success marks message seen", func(t *testing.T) {
		srv := newTestServer(t)
		gdb := newIMAPTestDB(t)
		acfg := testAccount(srv, "seen-success-test")

		persisted := make(chan struct{})
		onEmail := func(_ context.Context, accountName string, _ []byte, uid uint32, mailbox string) {
			if err := gdb.Create(&db.Scan{
				Provider:    "imap",
				AccountName: accountName,
				IMAPMailbox: mailbox,
				IMAPUID:     uid,
				AccountUID:  db.MakeAccountUID(accountName, mailbox, uid),
			}).Error; err != nil {
				return
			}
			close(persisted)
		}

		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		mgr := imaplib.NewManager(ctx, gdb, log)
		if err := mgr.Start(acfg, onEmail); err != nil {
			t.Fatalf("Manager.Start: %v", err)
		}
		time.Sleep(200 * time.Millisecond)

		srv.Deliver([]byte(rawEmail))
		select {
		case <-persisted:
		case <-time.After(5 * time.Second):
			t.Fatal("callback was never invoked")
		}
		// Trigger a fetch cycle so the queued \Seen is drained.
		srv.Deliver(nil)

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if srv.MessageSeen(1) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("message was not marked \\Seen after processing persisted a scan record")
	})
}

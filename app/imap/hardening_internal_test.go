package imap

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/imap/testserver"
)

func newInternalTestServerWithOptions(t *testing.T, opts testserver.Options) *testserver.Server {
	t.Helper()
	srv, err := testserver.NewWithOptions("testuser", "testpass", opts)
	if err != nil {
		t.Fatalf("testserver.NewWithOptions: %v", err)
	}
	t.Cleanup(func() { srv.Close() }) //nolint:errcheck
	return srv
}

// TestFetchUnseenDrainsSeenBeforeReturning verifies that the last dispatched
// batch is acknowledged with \Seen before the fetch loop returns, instead of
// staying UNSEEN until the next IDLE event.
func TestFetchUnseenDrainsSeenBeforeReturning(t *testing.T) {
	srv := newInternalTestServer(t)
	acfg := internalTestAccount(srv, "seen-drain-test")
	srv.Deliver([]byte("From: a@example.com\r\nSubject: drain\r\n\r\nbody\r\n"))

	l := NewListener(acfg, nil, func(context.Context, string, []byte, uint32, string) {}, discardLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- l.runOnce(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.MessageSeen(1) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !srv.MessageSeen(1) {
		t.Fatal("\\Seen was not stored before fetchUnseen returned")
	}
	cancel()
	<-done
}

// TestListenerPollsWhenIDLEUnsupported verifies the RFC 2177 fallback: a
// server without IDLE is polled instead of reconnect-looping.
func TestListenerPollsWhenIDLEUnsupported(t *testing.T) {
	srv := newInternalTestServerWithOptions(t, testserver.Options{
		Caps: imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}},
	})
	old := imapPollInterval
	imapPollInterval = 50 * time.Millisecond
	t.Cleanup(func() { imapPollInterval = old })

	acfg := internalTestAccount(srv, "no-idle-test")
	dispatched := make(chan uint32, 8)
	l := NewListener(acfg, nil, func(_ context.Context, _ string, _ []byte, uid uint32, _ string) {
		dispatched <- uid
	}, discardLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.Run(ctx)

	time.Sleep(150 * time.Millisecond) // let the listener connect and enter the poll loop
	srv.Deliver([]byte("From: a@example.com\r\nSubject: poll\r\n\r\nbody\r\n"))

	select {
	case uid := <-dispatched:
		if uid != 1 {
			t.Fatalf("dispatched UID %d, want 1", uid)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("message was not fetched by the polling fallback")
	}
	if n := srv.Connections(); n != 1 {
		t.Fatalf("server saw %d connections, want 1 (no reconnect storm without IDLE)", n)
	}
}

// TestRecoveryUIDFetchSurvivesConcurrentExpunge reproduces the sequence-number
// hazard: a message before the target is expunged during FETCH, shifting
// sequence numbers. UID-based recovery must still fetch UID 2 exactly once.
func TestRecoveryUIDFetchSurvivesConcurrentExpunge(t *testing.T) {
	var once sync.Once
	srv := newInternalTestServerWithOptions(t, testserver.Options{
		OnFetch: func(s *testserver.Server) {
			once.Do(func() { s.Expunge(1) })
		},
	})
	srv.Deliver([]byte("From: a@example.com\r\nSubject: one\r\n\r\nbody1\r\n"))
	srv.Deliver([]byte("From: b@example.com\r\nSubject: two\r\n\r\nbody2\r\n"))

	gdb := newInternalTestDB(t)
	acfg := internalTestAccount(srv, "recovery-expunge-test")
	// UID 1 is already processed; UID 2 is not.
	if err := gdb.Create(&db.Scan{
		Provider:    "imap",
		AccountName: acfg.Name,
		IMAPMailbox: "INBOX",
		IMAPUID:     1,
		AccountUID:  db.MakeAccountUID(acfg.Name, "INBOX", 1),
	}).Error; err != nil {
		t.Fatal(err)
	}

	var dispatched []uint32
	r := NewRecovery(acfg, gdb, func(_ context.Context, _ string, _ []byte, uid uint32, _ string) {
		dispatched = append(dispatched, uid)
	}, discardLogger())
	if err := r.scan(context.Background()); err != nil {
		t.Fatalf("recovery scan: %v", err)
	}
	if len(dispatched) != 1 || dispatched[0] != 2 {
		t.Fatalf("dispatched %v, want [2]: expunging UID 1 must not hide or duplicate UID 2", dispatched)
	}
}

// TestActionsRefuseAfterRuntimeUIDValidityChange verifies the testserver can
// change UIDVALIDITY at runtime and that actions then fail closed.
func TestActionsRefuseAfterRuntimeUIDValidityChange(t *testing.T) {
	srv := newInternalTestServer(t)
	srv.Deliver([]byte("From: a@example.com\r\nSubject: x\r\n\r\nbody\r\n"))
	acfg := internalTestAccount(srv, "uidv-runtime-test")

	a := NewActions(acfg, discardLogger())
	ctx := context.Background()
	if ok, err := a.MessageExists(ctx, "INBOX", 1); err != nil || !ok {
		t.Fatalf("baseline MessageExists = (%v, %v), want (true, nil)", ok, err)
	}

	srv.SetUIDValidity(2)
	if _, err := a.MessageExists(ctx, "INBOX", 1); err == nil {
		t.Fatal("expected the action to be refused after a runtime UIDVALIDITY change")
	}
}

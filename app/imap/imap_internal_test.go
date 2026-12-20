package imap

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/imap/testserver"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newInternalTestServer(t *testing.T) *testserver.Server {
	t.Helper()
	srv, err := testserver.New("testuser", "testpass")
	if err != nil {
		t.Fatalf("testserver.New: %v", err)
	}
	t.Cleanup(func() { srv.Close() }) //nolint:errcheck
	return srv
}

func newInternalTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := db.Open(filepath.Join(t.TempDir(), "imap-internal.db"))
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

func internalTestAccount(srv *testserver.Server, name string) config.AccountConfig {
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

func TestReconnectBackoffGrowsCapsAndResets(t *testing.T) {
	var b reconnectBackoff
	for attempt := range reconnectDelays {
		base := reconnectDelays[attempt]
		got := b.next()
		if got < base || got > base+base/4 {
			t.Fatalf("attempt %d: delay %v outside [%v, %v]", attempt, got, base, base+base/4)
		}
	}
	// Once capped, further failures stay at the longest delay.
	base := reconnectDelays[len(reconnectDelays)-1]
	if got := b.next(); got < base || got > base+base/4 {
		t.Fatalf("capped delay %v outside [%v, %v]", got, base, base+base/4)
	}
	// A successful connection resets the sequence to the shortest delay.
	b.reset()
	base = reconnectDelays[0]
	if got := b.next(); got < base || got > base+base/4 {
		t.Fatalf("after reset delay %v outside [%v, %v]", got, base, base+base/4)
	}
}

// TestListenerResetsBackoffAfterConnect covers the reconnect regression: a
// successfully established connection must clear previous failure attempts so
// the next disconnect does not start with a multi-minute delay.
func TestListenerResetsBackoffAfterConnect(t *testing.T) {
	srv := newInternalTestServer(t)
	acfg := internalTestAccount(srv, "backoff-reset-test")
	srv.Deliver([]byte("From: a@example.com\r\nSubject: x\r\n\r\nbody\r\n"))

	dispatched := make(chan struct{}, 1)
	l := NewListener(acfg, nil, func(context.Context, string, []byte, uint32, string) {
		select {
		case dispatched <- struct{}{}:
		default:
		}
	}, discardLogger())
	l.backoff.attempts = 3

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.runOnce(ctx) }()

	select {
	case <-dispatched:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("listener never connected")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runOnce: %v", err)
	}
	if l.backoff.attempts != 0 {
		t.Fatalf("backoff attempts = %d after a successful connect, want 0", l.backoff.attempts)
	}
}

func TestUIDValidityRegistryDetectsChangeAndKeepsBaseline(t *testing.T) {
	r := &uidValidityRegistry{values: map[string]uint32{}}
	if prev, changed := r.observe("acct", "INBOX", 10); changed || prev != 0 {
		t.Fatalf("first observe = (%d, %v), want (0, false)", prev, changed)
	}
	if prev, changed := r.observe("acct", "INBOX", 10); changed || prev != 10 {
		t.Fatalf("same observe = (%d, %v), want (10, false)", prev, changed)
	}
	if prev, changed := r.observe("acct", "INBOX", 11); !changed || prev != 10 {
		t.Fatalf("changed observe = (%d, %v), want (10, true)", prev, changed)
	}
	// The baseline is kept on mismatch so callers keep failing closed.
	if prev, changed := r.observe("acct", "INBOX", 11); !changed || prev != 10 {
		t.Fatalf("repeat changed observe = (%d, %v), want (10, true)", prev, changed)
	}
	// Seeding never replaces an existing baseline.
	r.seed("acct", "INBOX", 99)
	if prev, changed := r.observe("acct", "INBOX", 11); !changed || prev != 10 {
		t.Fatalf("observe after seed = (%d, %v), want (10, true)", prev, changed)
	}
	// Servers that omit UIDVALIDITY are ignored, and seed establishes new keys.
	if prev, changed := r.observe("acct", "Other", 0); changed || prev != 0 {
		t.Fatalf("zero observe = (%d, %v), want (0, false)", prev, changed)
	}
	r.seed("acct", "Other", 7)
	if prev, changed := r.observe("acct", "Other", 7); changed || prev != 7 {
		t.Fatalf("seeded observe = (%d, %v), want (7, false)", prev, changed)
	}
}

func TestListenerUIDValidityChangeResetsDedupState(t *testing.T) {
	l := NewListener(config.AccountConfig{Name: "uidv-listener-reset", Mailbox: "INBOX"}, nil,
		func(context.Context, string, []byte, uint32, string) {}, discardLogger())
	uidValidity.seed(l.account.Name, l.account.Mailbox, 42)

	l.inFlight[7] = struct{}{}
	l.skipped[8] = struct{}{}
	l.seenCh <- 7
	l.seenConfirmCh <- 7

	l.observeUIDValidity(1)

	if len(l.inFlight) != 0 || len(l.skipped) != 0 {
		t.Fatalf("dedup state not reset: inFlight=%d skipped=%d", len(l.inFlight), len(l.skipped))
	}
	if len(l.seenCh) != 0 || len(l.seenConfirmCh) != 0 {
		t.Fatalf("pending acknowledgements not dropped: seen=%d confirm=%d", len(l.seenCh), len(l.seenConfirmCh))
	}
	if l.lastUIDValidity != 1 {
		t.Fatalf("lastUIDValidity = %d, want 1", l.lastUIDValidity)
	}
}

func TestActionsRefuseAfterUIDValidityChange(t *testing.T) {
	srv := newInternalTestServer(t)
	srv.Deliver([]byte("From: a@example.com\r\nSubject: x\r\n\r\nbody\r\n"))
	acfg := internalTestAccount(srv, "uidv-actions-refuse")

	// Simulate the persisted generation from before the mailbox was rebuilt.
	uidValidity.seed(acfg.Name, "INBOX", 42)
	a := NewActions(acfg, discardLogger())
	ref := connectors.MessageRef{Provider: connectors.ProviderIMAP, AccountName: acfg.Name, FolderID: "INBOX", ExternalID: "1", LegacyUID: 1}
	if err := a.FlagMessage(context.Background(), ref); err == nil {
		t.Fatal("expected action to be refused after UIDVALIDITY change")
	}
	if srv.MessageSeen(1) {
		t.Fatal("action was applied despite the UIDVALIDITY change")
	}

	// Control: a fresh account observes the generation on first select and works.
	control := acfg
	control.Name = "uidv-actions-control"
	c := NewActions(control, discardLogger())
	controlRef := ref
	controlRef.AccountName = control.Name
	if err := c.FlagMessage(context.Background(), controlRef); err != nil {
		t.Fatalf("control action failed: %v", err)
	}
}

func TestRecoveryIgnoresStoredUIDsAfterUIDValidityChange(t *testing.T) {
	srv := newInternalTestServer(t)
	srv.Deliver([]byte("From: a@example.com\r\nSubject: x\r\n\r\nbody\r\n"))
	acfg := internalTestAccount(srv, "uidv-recovery-test")
	gdb := newInternalTestDB(t)

	conn := db.Connector{OrganizationID: 1, Provider: connectors.ProviderIMAP, Name: acfg.Name, Mode: "legacy", Enabled: true, Status: db.ConnectorStatusActive}
	if err := gdb.Create(&conn).Error; err != nil {
		t.Fatal(err)
	}
	mb := db.ManagedMailbox{OrganizationID: 1, ConnectorID: conn.ID, ExternalID: acfg.Name, Address: "user@example.com", InboxFolderID: "INBOX", Enabled: true, UIDValidity: 42}
	if err := gdb.Create(&mb).Error; err != nil {
		t.Fatal(err)
	}
	// A scan stored for UID 1 by the previous mailbox generation.
	if err := gdb.Create(&db.Scan{
		Provider:    "imap",
		AccountName: acfg.Name,
		IMAPMailbox: "INBOX",
		IMAPUID:     1,
		AccountUID:  db.MakeAccountUID(acfg.Name, "INBOX", 1),
	}).Error; err != nil {
		t.Fatal(err)
	}
	seedUIDValidity(gdb, acfg.Name, acfg.Mailbox, discardLogger())

	var dispatched int
	r := NewRecovery(acfg, gdb, func(context.Context, string, []byte, uint32, string) { dispatched++ }, discardLogger())
	if err := r.scan(context.Background()); err != nil {
		t.Fatalf("recovery scan: %v", err)
	}
	if dispatched != 1 {
		t.Fatalf("recovery deduped against a stale UID: dispatched=%d, want 1", dispatched)
	}

	var stored db.ManagedMailbox
	if err := gdb.First(&stored, mb.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.UIDValidity != 1 {
		t.Fatalf("persisted UIDValidity = %d, want 1", stored.UIDValidity)
	}
}

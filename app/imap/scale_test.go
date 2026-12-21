package imap_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/izm1chael/mailhook/connectors"
	imaplib "github.com/izm1chael/mailhook/imap"
	"github.com/izm1chael/mailhook/imap/testserver"
)

// TestDialSendsID verifies the RFC 2971 ID command is sent after login with a
// minimal client identity (Gmail recommends it).
func TestDialSendsID(t *testing.T) {
	caps := testserver.DefaultCaps()
	caps[imap.CapID] = struct{}{}
	srv := newTestServerWithOptions(t, testserver.Options{Caps: caps, RecordCommands: true})
	acfg := testAccount(srv, "id-command-test")

	mgr := imaplib.NewManager(context.Background(), nil, testActionLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mgr.Test(ctx, acfg); err != nil {
		t.Fatalf("Test: %v", err)
	}

	if !srv.CommandSent("ID") {
		t.Fatalf("ID was not sent; commands: %v", srv.Commands())
	}
	found := false
	for _, cmd := range srv.Commands() {
		if strings.HasPrefix(cmd, "ID ") && strings.Contains(cmd, `"name" "MailHook"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("ID did not carry the MailHook identity: %v", srv.Commands())
	}
}

// TestDialEnablesUTF8Accept verifies ENABLE UTF8=ACCEPT is sent when the
// server advertises it.
func TestDialEnablesUTF8Accept(t *testing.T) {
	caps := testserver.DefaultCaps()
	caps[imap.CapUTF8Accept] = struct{}{}
	srv := newTestServerWithOptions(t, testserver.Options{Caps: caps, RecordCommands: true})
	acfg := testAccount(srv, "utf8-enable-test")

	mgr := imaplib.NewManager(context.Background(), nil, testActionLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mgr.Test(ctx, acfg); err != nil {
		t.Fatalf("Test: %v", err)
	}

	found := false
	for _, cmd := range srv.Commands() {
		if strings.HasPrefix(cmd, "ENABLE") && strings.Contains(cmd, "UTF8=ACCEPT") {
			found = true
		}
	}
	if !found {
		t.Fatalf("ENABLE UTF8=ACCEPT was not sent; commands: %v", srv.Commands())
	}
}

// TestMailboxNameEncoding exercises a non-ASCII folder both with UTF8=ACCEPT
// enabled (raw UTF-8 on the wire) and without it (mUTF-7 fallback).
func TestMailboxNameEncoding(t *testing.T) {
	const folder = "INBOX.Quarantäne"
	for _, tc := range []struct {
		name string
		utf8 bool
	}{
		{name: "utf8", utf8: true},
		{name: "mutf7_fallback", utf8: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caps := testserver.DefaultCaps()
			if tc.utf8 {
				caps[imap.CapUTF8Accept] = struct{}{}
			}
			srv := newTestServerWithOptions(t, testserver.Options{Caps: caps, RecordCommands: true})
			srv.DeliverTo(folder, []byte("From: a@example.com\r\nSubject: folder\r\n\r\nbody\r\n"))
			acfg := testAccount(srv, "folder-encoding-"+tc.name)

			actions := imaplib.NewActions(acfg, testActionLogger())
			t.Cleanup(actions.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			if ok, err := actions.MessageExists(ctx, folder, 1); err != nil || !ok {
				t.Fatalf("MessageExists(%q) = (%v, %v), want (true, nil)", folder, ok, err)
			}

			var selectLine string
			for _, cmd := range srv.Commands() {
				if strings.HasPrefix(cmd, "SELECT ") {
					selectLine = cmd
					break
				}
			}
			if selectLine == "" {
				t.Fatalf("no SELECT recorded: %v", srv.Commands())
			}
			if tc.utf8 {
				if !strings.Contains(selectLine, "Quarantäne") {
					t.Fatalf("UTF8=ACCEPT enabled but SELECT sent %q", selectLine)
				}
			} else if !strings.Contains(selectLine, "&") || strings.Contains(selectLine, "ä") {
				t.Fatalf("mUTF-7 fallback expected, SELECT sent %q", selectLine)
			}
		})
	}
}

// TestActionsReusePooledConnection verifies actions share one authenticated
// connection instead of dialing TLS+LOGIN per action.
func TestActionsReusePooledConnection(t *testing.T) {
	srv := newTestServer(t)
	srv.Deliver([]byte("From: a@example.com\r\nSubject: pooled\r\n\r\nbody\r\n"))
	acfg := testAccount(srv, "actions-pool-reuse-test")

	actions := imaplib.NewActions(acfg, testActionLogger())
	t.Cleanup(actions.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for i := 0; i < 3; i++ {
		ok, err := actions.MessageExists(ctx, "INBOX", 1)
		if err != nil || !ok {
			t.Fatalf("MessageExists #%d = (%v, %v), want (true, nil)", i, ok, err)
		}
	}
	if got := srv.Connections(); got != 1 {
		t.Fatalf("server saw %d connections, want 1 (pooled)", got)
	}
}

// TestMoveToQuarantineNamespacedFolder moves a message into INBOX.Quarantine
// and releases it back, exercising a hierarchy-namespaced quarantine folder.
func TestMoveToQuarantineNamespacedFolder(t *testing.T) {
	srv := newTestServer(t)
	srv.Deliver([]byte("From: a@example.com\r\nSubject: q\r\n\r\nbody\r\n"))
	acfg := testAccount(srv, "namespace-quarantine-test")
	acfg.Quarantine = "INBOX.Quarantine"

	actions := imaplib.NewActions(acfg, testActionLogger())
	t.Cleanup(actions.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ref := connectors.MessageRef{Provider: connectors.ProviderIMAP, AccountName: acfg.Name, FolderID: "INBOX", ExternalID: "1", LegacyUID: 1}
	updated, err := actions.MoveToQuarantine(ctx, ref)
	if err != nil {
		t.Fatalf("MoveToQuarantine: %v", err)
	}
	if updated.FolderID != "INBOX.Quarantine" {
		t.Fatalf("FolderID = %q, want INBOX.Quarantine", updated.FolderID)
	}
	if srv.HasMessageIn("INBOX", 1) {
		t.Fatal("source message still in INBOX after move")
	}
	if !srv.HasMessageIn("INBOX.Quarantine", imap.UID(updated.LegacyUID)) {
		t.Fatalf("message not in INBOX.Quarantine as UID %d", updated.LegacyUID)
	}

	released, err := actions.ReleaseToInbox(ctx, updated)
	if err != nil {
		t.Fatalf("ReleaseToInbox: %v", err)
	}
	if released.FolderID != "INBOX" {
		t.Fatalf("FolderID after release = %q, want INBOX", released.FolderID)
	}
	if !srv.HasMessageIn("INBOX", imap.UID(released.LegacyUID)) {
		t.Fatalf("released message not in INBOX as UID %d", released.LegacyUID)
	}
	if srv.HasMessageIn("INBOX.Quarantine", imap.UID(updated.LegacyUID)) {
		t.Fatal("released message still in INBOX.Quarantine")
	}
}

// TestReleaseFromMismatchedQuarantineFolderFails covers the namespace/case
// mismatch path: the configured quarantine name does not match the folder
// that actually holds the message. The action must fail and never lose or
// wrongly move the message.
func TestReleaseFromMismatchedQuarantineFolderFails(t *testing.T) {
	for _, tc := range []struct {
		name       string
		serverName string
		configured string
	}{
		{name: "case_mismatch", serverName: "Quarantine", configured: "quarantine"},
		{name: "namespace_mismatch", serverName: "INBOX.Quarantine", configured: "Quarantine"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t)
			srv.DeliverTo(tc.serverName, []byte("From: a@example.com\r\nMessage-ID: <mismatch@example.com>\r\n\r\nbody\r\n"))
			acfg := testAccount(srv, "quarantine-mismatch-"+tc.name)
			acfg.Quarantine = tc.configured

			actions := imaplib.NewActions(acfg, testActionLogger())
			t.Cleanup(actions.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			ref := connectors.MessageRef{Provider: connectors.ProviderIMAP, AccountName: acfg.Name, FolderID: tc.serverName, ExternalID: "1", LegacyUID: 1}
			if _, err := actions.ReleaseToInbox(ctx, ref); err == nil {
				t.Fatalf("ReleaseToInbox succeeded from %q although the configured folder is %q", tc.serverName, tc.configured)
			}
			if !srv.HasMessageIn(tc.serverName, 1) {
				t.Fatalf("message was lost from %q", tc.serverName)
			}
			if srv.HasMessageIn("INBOX", 1) {
				t.Fatal("message was moved to INBOX from a mismatched quarantine folder")
			}
		})
	}
}

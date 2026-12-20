package imap_test

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	imaplib "github.com/izm1chael/mailhook/imap"
	"github.com/izm1chael/mailhook/imap/testserver"
)

func newTestServerWithOptions(t *testing.T, opts testserver.Options) *testserver.Server {
	t.Helper()
	srv, err := testserver.NewWithOptions("testuser", "testpass", opts)
	if err != nil {
		t.Fatalf("testserver.NewWithOptions: %v", err)
	}
	t.Cleanup(func() { srv.Close() }) //nolint:errcheck
	return srv
}

func actionRef(account config.AccountConfig, uid uint32) connectors.MessageRef {
	return connectors.MessageRef{
		Provider:    connectors.ProviderIMAP,
		AccountName: account.Name,
		FolderID:    "INBOX",
		ExternalID:  "1",
		LegacyUID:   uid,
	}
}

func testActionLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// TestMoveToQuarantineCopyFailureKeepsMessage covers emersion/go-imap#809: when
// the server has no MOVE and COPY fails, the source message must not be
// \Deleted or expunged (go-imap's own MOVE fallback would delete it).
func TestMoveToQuarantineCopyFailureKeepsMessage(t *testing.T) {
	srv := newTestServerWithOptions(t, testserver.Options{CopyFail: true})
	srv.Deliver([]byte("From: a@example.com\r\nMessage-ID: <copy-fail@example.com>\r\n\r\nbody\r\n"))
	acfg := testAccount(srv, "copy-failure-test")

	actions := imaplib.NewActions(acfg, testActionLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	if _, err := actions.MoveToQuarantine(ctx, actionRef(acfg, 1)); err == nil {
		t.Fatal("MoveToQuarantine succeeded although COPY failed")
	}
	if !srv.HasMessage(1) {
		t.Fatal("message was expunged after a failed COPY")
	}
	if srv.MessageDeleted(1) {
		t.Fatal("message was flagged \\Deleted after a failed COPY")
	}
}

// TestMoveToQuarantineWithoutUIDPLUSRefuses verifies that a server with
// neither MOVE nor UIDPLUS is refused instead of falling back to a plain
// EXPUNGE, which would delete unrelated \Deleted mail.
func TestMoveToQuarantineWithoutUIDPLUSRefuses(t *testing.T) {
	srv := newTestServerWithOptions(t, testserver.Options{
		Caps: imap.CapSet{imap.CapIMAP4rev1: {}},
	})
	srv.Deliver([]byte("From: a@example.com\r\nMessage-ID: <no-uidplus@example.com>\r\n\r\nbody\r\n"))
	acfg := testAccount(srv, "no-uidplus-test")

	actions := imaplib.NewActions(acfg, testActionLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	_, err := actions.MoveToQuarantine(ctx, actionRef(acfg, 1))
	if err == nil {
		t.Fatal("MoveToQuarantine succeeded without MOVE or UIDPLUS")
	}
	if !strings.Contains(err.Error(), "UIDPLUS") {
		t.Fatalf("error %q does not explain the missing UIDPLUS capability", err)
	}
	if !srv.HasMessage(1) {
		t.Fatal("message was expunged without UIDPLUS")
	}
	if srv.MessageDeleted(1) {
		t.Fatal("message was flagged \\Deleted without UIDPLUS")
	}
}

// TestMoveToQuarantineWithoutCopyUIDReportsFailure verifies that a COPY
// without COPYUID never yields a destination folder paired with the source
// UID: the move fails and the source message is preserved.
func TestMoveToQuarantineWithoutCopyUIDReportsFailure(t *testing.T) {
	srv := newTestServerWithOptions(t, testserver.Options{CopyNoUID: true})
	srv.Deliver([]byte("From: a@example.com\r\nMessage-ID: <no-copyuid@example.com>\r\n\r\nbody\r\n"))
	acfg := testAccount(srv, "no-copyuid-test")

	actions := imaplib.NewActions(acfg, testActionLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	updated, err := actions.MoveToQuarantine(ctx, actionRef(acfg, 1))
	if err == nil {
		t.Fatalf("MoveToQuarantine succeeded without COPYUID: %+v", updated)
	}
	if updated.FolderID == "Quarantine" {
		t.Fatal("destination folder was returned even though the destination UID is unknown")
	}
	if !srv.HasMessage(1) {
		t.Fatal("message was expunged although its copy could not be addressed")
	}
	if srv.MessageDeleted(1) {
		t.Fatal("message was flagged \\Deleted although its copy could not be addressed")
	}
}

// TestMoveToQuarantineUsesMoveWhenSupported verifies the MOVE capability path
// still moves the message and reports the destination UID.
func TestMoveToQuarantineUsesMoveWhenSupported(t *testing.T) {
	caps := testserver.DefaultCaps()
	caps[imap.CapMove] = struct{}{}
	srv := newTestServerWithOptions(t, testserver.Options{Caps: caps})
	srv.Deliver([]byte("From: a@example.com\r\nMessage-ID: <move@example.com>\r\n\r\nbody\r\n"))
	acfg := testAccount(srv, "move-cap-test")

	actions := imaplib.NewActions(acfg, testActionLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	updated, err := actions.MoveToQuarantine(ctx, actionRef(acfg, 1))
	if err != nil {
		t.Fatalf("MoveToQuarantine: %v", err)
	}
	if updated.FolderID != "Quarantine" {
		t.Fatalf("FolderID = %q, want Quarantine", updated.FolderID)
	}
	if updated.LegacyUID == 0 || updated.LegacyUID == 1 {
		t.Fatalf("LegacyUID = %d, want the destination UID (2)", updated.LegacyUID)
	}
	if srv.HasMessage(1) {
		t.Fatal("source message still exists after MOVE")
	}
}

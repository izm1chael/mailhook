package pipeline

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
	"gorm.io/gorm"
)

func newThreadDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "thread.db"))
	if err != nil {
		t.Fatalf("open thread db: %v", err)
	}
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate thread db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			sqlDB.Close()
		}
	})
	return gdb
}

var threadScanUID int

func seedThreadScan(t *testing.T, gdb *db.DB, org uint, from, messageID, subject string) {
	t.Helper()
	threadScanUID++
	scan := &db.Scan{
		OrganizationID: org,
		AccountName:    "acct",
		AccountUID:     fmt.Sprintf("acct:INBOX:%d", threadScanUID),
		IMAPUID:        uint32(threadScanUID),
		IMAPMailbox:    "INBOX",
		Provider:       "imap",
		MessageID:      messageID,
		From:           from,
		Subject:        subject,
		Status:         db.StatusInbox,
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(scan).Error }); err != nil {
		t.Fatalf("seed thread scan: %v", err)
	}
}

func TestApplyThreadContextFirstContact(t *testing.T) {
	gdb := newThreadDB(t)
	email := &Email{Ref: refForOrg(1), FromAddress: "alice@example.com", FromDomain: "example.com"}
	applyThreadContext(gdb, email, true)
	if !email.ThreadFirstContact {
		t.Fatal("unknown sender/domain should be first contact")
	}
	if email.ThreadFabricatedReferences || email.ThreadReplyToMismatch || email.ThreadSubjectMismatch {
		t.Fatalf("reference signals require a referenced thread: %+v", email)
	}
}

func TestApplyThreadContextKnownSenderAndOrgScope(t *testing.T) {
	gdb := newThreadDB(t)
	seedThreadScan(t, gdb, 1, "Alice <alice@example.com>", "hello@example.com", "Hello")

	known := &Email{Ref: refForOrg(1), FromAddress: "alice@example.com", FromDomain: "example.com"}
	applyThreadContext(gdb, known, true)
	if known.ThreadFirstContact {
		t.Fatal("sender already in org history must not be first contact")
	}

	otherOrg := &Email{Ref: refForOrg(2), FromAddress: "alice@example.com", FromDomain: "example.com"}
	applyThreadContext(gdb, otherOrg, true)
	if !otherOrg.ThreadFirstContact {
		t.Fatal("history from another organization must not suppress first contact")
	}
}

func TestApplyThreadContextReplySignals(t *testing.T) {
	gdb := newThreadDB(t)
	seedThreadScan(t, gdb, 1, "Bob <bob@example.com>", "parent@example.com", "Wire transfer")

	email := &Email{
		Ref:         refForOrg(1),
		FromAddress: "alice@example.com",
		FromDomain:  "example.com",
		ReplyTo:     "alice@elsewhere.test",
		Subject:     "RE: Wire transfer",
		InReplyTo:   "<parent@example.com>",
		References:  "<root@example.com> <parent@example.com>",
	}
	applyThreadContext(gdb, email, true)
	if !email.ThreadSubjectMismatch {
		t.Fatal("RE: reply from a non-participant should be a subject mismatch")
	}
	if !email.ThreadReplyToMismatch {
		t.Fatal("Reply-To outside the prior thread should be a mismatch")
	}
	if email.ThreadFabricatedReferences {
		t.Fatal("a known referenced message must not look fabricated")
	}
}

func TestApplyThreadContextFabricatedReferences(t *testing.T) {
	gdb := newThreadDB(t)
	seedThreadScan(t, gdb, 1, "Alice <alice@example.com>", "sent@example.com", "Earlier")

	email := &Email{
		Ref:         refForOrg(1),
		FromAddress: "alice@example.com",
		FromDomain:  "example.com",
		Subject:     "RE: Quarterly numbers",
		InReplyTo:   "<never-seen@example.com>",
	}
	applyThreadContext(gdb, email, true)
	if !email.ThreadFabricatedReferences {
		t.Fatal("all-unknown references from a known sender should look fabricated")
	}
	if email.ThreadSubjectMismatch {
		t.Fatal("subject mismatch needs a known thread")
	}
}

func TestApplyThreadContextDisabledAndUnavailable(t *testing.T) {
	gdb := newThreadDB(t)
	disabled := &Email{Ref: refForOrg(1), FromAddress: "alice@example.com"}
	applyThreadContext(gdb, disabled, false)
	if disabled.ThreadFirstContact {
		t.Fatal("disabled lookup must not set thread fields")
	}

	nilDB := &Email{Ref: refForOrg(1), FromAddress: "alice@example.com"}
	applyThreadContext(nil, nilDB, true)
	if nilDB.ThreadFirstContact {
		t.Fatal("nil database must degrade to no thread signals")
	}
}

func TestThreadReferenceIDsBoundedAndDeduped(t *testing.T) {
	var refs string
	for i := 0; i < maxThreadReferences+10; i++ {
		refs += fmt.Sprintf("<m%d@example.com> ", i)
	}
	ids := threadReferenceIDs("<parent@example.com>", refs+"<PARENT@example.com>")
	if len(ids) != maxThreadReferences {
		t.Fatalf("ids = %d, want %d", len(ids), maxThreadReferences)
	}
	if ids[0] != "parent@example.com" {
		t.Fatalf("In-Reply-To should be considered first: %v", ids)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}

func TestDomainFromAddress(t *testing.T) {
	tests := map[string]string{
		"alice@example.com":         "example.com",
		"Alice <alice@Example.COM>": "example.com",
		"<id@example.com>":          "example.com",
		"":                          "",
		"not-an-address":            "",
	}
	for in, want := range tests {
		if got := domainFromAddress(in); got != want {
			t.Errorf("domainFromAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

// refForOrg builds the minimal MessageRef used by thread tests.
func refForOrg(org uint) connectors.MessageRef {
	return connectors.MessageRef{OrganizationID: org}
}

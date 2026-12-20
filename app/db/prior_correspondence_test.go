package db

import (
	"fmt"
	"testing"

	"gorm.io/gorm"
)

var correspondenceSeedUID uint32

func seedCorrespondenceScan(t *testing.T, gdb *DB, org uint, from, messageID string) {
	t.Helper()
	correspondenceSeedUID++
	scan := &Scan{
		OrganizationID: org,
		AccountName:    "acct",
		AccountUID:     fmt.Sprintf("acct:INBOX:%d", correspondenceSeedUID),
		IMAPUID:        correspondenceSeedUID,
		IMAPMailbox:    "INBOX",
		Provider:       "imap",
		MessageID:      messageID,
		From:           from,
		Status:         StatusInbox,
	}
	if err := gdb.Write(func(tx *gorm.DB) error { return tx.Create(scan).Error }); err != nil {
		t.Fatalf("seed correspondence scan: %v", err)
	}
}

func TestPriorCorrespondence(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	seedCorrespondenceScan(t, gdb, 1, "Alice <alice@example.com>", "parent@example.com")
	seedCorrespondenceScan(t, gdb, 1, "Bob <bob@example.com>", "parent@example.com")
	seedCorrespondenceScan(t, gdb, 2, "Alice <alice@example.com>", "other@example.com")

	prior, err := gdb.PriorCorrespondence(1, "alice@example.com", []string{"<parent@example.com>", "missing@example.com"}, 10)
	if err != nil {
		t.Fatalf("PriorCorrespondence: %v", err)
	}
	if !prior.SenderSeen || !prior.DomainSeen {
		t.Fatalf("sender/domain should be known: %+v", prior)
	}
	if len(prior.KnownMessageIDs) != 1 || prior.KnownMessageIDs[0] != "parent@example.com" {
		t.Fatalf("known ids = %v", prior.KnownMessageIDs)
	}
	if len(prior.ThreadSenders) != 2 || prior.ThreadSenders[0] != "bob@example.com" || prior.ThreadSenders[1] != "alice@example.com" {
		t.Fatalf("thread senders = %v", prior.ThreadSenders)
	}

	// Another organization sees none of that history.
	other, err := gdb.PriorCorrespondence(2, "alice@example.com", []string{"parent@example.com"}, 10)
	if err != nil {
		t.Fatalf("PriorCorrespondence org 2: %v", err)
	}
	if !other.SenderSeen {
		t.Fatal("alice was seeded in org 2")
	}
	if len(other.KnownMessageIDs) != 0 {
		t.Fatalf("parent@example.com belongs to org 1, got %v", other.KnownMessageIDs)
	}
}

func TestPriorCorrespondenceEscapesLikeWildcards(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	seedCorrespondenceScan(t, gdb, 1, "Alice <alice@example.com>", "parent@example.com")

	prior, err := gdb.PriorCorrespondence(1, "ali%e@example.com", nil, 10)
	if err != nil {
		t.Fatalf("PriorCorrespondence: %v", err)
	}
	if prior.SenderSeen {
		t.Fatalf("LIKE wildcards in the sender must not match another address: %+v", prior)
	}
	if !prior.DomainSeen {
		t.Fatalf("the seeded domain should still be seen: %+v", prior)
	}
}

func TestPriorCorrespondenceBoundsAndEmptyInput(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	prior, err := gdb.PriorCorrespondence(1, "", nil, 0)
	if err != nil || prior.SenderSeen || len(prior.KnownMessageIDs) != 0 {
		t.Fatalf("empty input = %+v, err %v", prior, err)
	}

	ids := make([]string, 0, priorCorrespondenceMaxIDs+10)
	for i := 0; i < priorCorrespondenceMaxIDs+10; i++ {
		ids = append(ids, fmt.Sprintf("m%d@example.com", i))
	}
	// No rows: the call still succeeds and the id list is bounded internally.
	if _, err := gdb.PriorCorrespondence(1, "", ids, 1000); err != nil {
		t.Fatalf("bounded lookup: %v", err)
	}

	var nilDB *DB
	if _, err := nilDB.PriorCorrespondence(1, "a@example.com", nil, 10); err == nil {
		t.Fatal("nil database should return an error")
	}
	if _, err := gdb.PriorCorrespondence(0, "a@example.com", nil, 10); err == nil {
		t.Fatal("missing organization should return an error")
	}
}

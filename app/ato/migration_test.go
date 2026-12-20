package ato

import (
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
)

func TestATOMigrationCreatesTablesAndIndexes(t *testing.T) {
	gdb := newATOTestDB(t)
	for _, model := range []interface{}{&db.ATOEvent{}, &db.ATOPollState{}} {
		if !gdb.Migrator().HasTable(model) {
			t.Fatalf("missing table for %T", model)
		}
	}
	if !gdb.Migrator().HasIndex(&db.ATOEvent{}, "idx_ato_event_dedup") {
		t.Fatal("missing dedup index idx_ato_event_dedup")
	}
	if !gdb.Migrator().HasIndex(&db.ATOPollState{}, "idx_ato_poll_mailbox") {
		t.Fatal("missing poll index idx_ato_poll_mailbox")
	}
	var version db.SchemaVersion
	if err := gdb.Where("version = ?", 21).First(&version).Error; err != nil {
		t.Fatalf("schema version 21 not recorded: %v", err)
	}
}

func TestATODedupIndexRejectsDuplicates(t *testing.T) {
	gdb := newATOTestDB(t)
	now := time.Now().UTC()
	first := db.ATOEvent{
		MailboxID: 7, Kind: KindInboxRuleForward, Fingerprint: "same",
		FirstSeen: now, LastSeen: now, Status: db.ATOStatusOpen,
	}
	if err := gdb.Create(&first).Error; err != nil {
		t.Fatalf("create first event: %v", err)
	}
	duplicate := first
	duplicate.ID = 0
	if err := gdb.Create(&duplicate).Error; err == nil {
		t.Fatal("duplicate (mailbox, kind, fingerprint) was accepted")
	}
}

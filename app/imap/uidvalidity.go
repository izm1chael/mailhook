package imap

import (
	"errors"
	"log/slog"
	"sync"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
)

// uidValidityRegistry remembers the UIDVALIDITY baseline for each account
// mailbox in this process. IMAP UIDs are only meaningful while UIDVALIDITY is
// unchanged; a different value means the mailbox was rebuilt and every stored
// UID refers to a different message. The baseline is kept on mismatch (rather
// than replaced) so callers keep failing closed for the rest of the process.
type uidValidityRegistry struct {
	mu     sync.Mutex
	values map[string]uint32
}

var uidValidity = &uidValidityRegistry{values: map[string]uint32{}}

func uidValidityKey(account, mailbox string) string {
	return account + "\x00" + mailbox
}

// observe records value and reports the baseline it was compared against.
// The first observation establishes the baseline; a mismatch keeps it.
func (r *uidValidityRegistry) observe(account, mailbox string, value uint32) (uint32, bool) {
	if value == 0 {
		return 0, false
	}
	key := uidValidityKey(account, mailbox)
	r.mu.Lock()
	defer r.mu.Unlock()
	previous, known := r.values[key]
	if !known {
		r.values[key] = value
		return 0, false
	}
	return previous, previous != value
}

// seed installs a persisted baseline without reporting it as a change.
func (r *uidValidityRegistry) seed(account, mailbox string, value uint32) {
	if value == 0 {
		return
	}
	key := uidValidityKey(account, mailbox)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, known := r.values[key]; !known {
		r.values[key] = value
	}
}

// managedMailbox loads the enterprise mailbox row that owns accountName.
func managedMailbox(gdb *db.DB, accountName string) (*db.ManagedMailbox, error) {
	if gdb == nil {
		return nil, nil
	}
	var managed db.ManagedMailbox
	err := gdb.Table("managed_mailboxes").
		Select("managed_mailboxes.*").
		Joins("JOIN connectors ON connectors.id = managed_mailboxes.connector_id").
		Where("connectors.provider = ? AND connectors.name = ?", connectors.ProviderIMAP, accountName).
		First(&managed).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &managed, nil
}

// loadPersistedUIDValidity returns the UIDVALIDITY recorded for mailbox, or 0
// when it has never been recorded. Only the account's inbox folder is tracked:
// ManagedMailbox stores one generation for the mailbox MailHook listens on.
func loadPersistedUIDValidity(gdb *db.DB, accountName, mailbox string) uint32 {
	managed, err := managedMailbox(gdb, accountName)
	if err != nil || managed == nil {
		return 0
	}
	if managed.InboxFolderID != "" && managed.InboxFolderID != mailbox {
		return 0
	}
	return managed.UIDValidity
}

// persistUIDValidity stores the current generation so a UIDVALIDITY change is
// still detected after a restart. It never overwrites the row's other fields.
func persistUIDValidity(gdb *db.DB, accountName, mailbox string, value uint32, log *slog.Logger) {
	if gdb == nil || value == 0 {
		return
	}
	managed, err := managedMailbox(gdb, accountName)
	if err != nil {
		log.Warn("could not load mailbox to persist UIDVALIDITY", "account", accountName, "err", err)
		return
	}
	if managed == nil {
		return
	}
	if managed.InboxFolderID != "" && managed.InboxFolderID != mailbox {
		// Other folders have no persisted slot; they are only checked in-process.
		return
	}
	if managed.UIDValidity == value {
		return
	}
	if err := gdb.Model(&db.ManagedMailbox{}).Where("id = ?", managed.ID).Update("uid_validity", value).Error; err != nil {
		log.Warn("could not persist UIDVALIDITY", "account", accountName, "mailbox", mailbox, "err", err)
		return
	}
	log.Info("persisted new IMAP UIDVALIDITY", "account", accountName, "mailbox", mailbox, "uidvalidity", value)
}

// seedUIDValidity loads the persisted mailbox generation into the in-process
// registry so components without database access (IMAP actions) can detect a
// change too.
func seedUIDValidity(gdb *db.DB, accountName, mailbox string, log *slog.Logger) {
	value := loadPersistedUIDValidity(gdb, accountName, mailbox)
	if value == 0 {
		return
	}
	uidValidity.seed(accountName, mailbox, value)
}

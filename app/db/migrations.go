package db

import (
	"fmt"
	"time"

	"gorm.io/gorm"
)

// versionedMigration describes a schema version and an optional data-transform function.
// fn may be nil when AutoMigrate alone is sufficient for that version (additive-only changes).
type versionedMigration struct {
	version int
	note    string
	fn      func(*gorm.DB) error
}

// migrations is the ordered list of all schema versions. New entries are appended here;
// existing entries must never be modified once the version has been deployed.
var migrations = []versionedMigration{
	{1, "initial schema", nil},
	{2, "add nrd_cache table and resolved_url_hits/nrd_hits columns to scans", nil},
	{3, "add html_smuggling_hits and hidden_text_hits columns to scans", nil},
	{4, "add malware_bazaar_hashes table and mb_results column on scans", nil},
	{5, "add scanned_urls column to scans for retrospective scanning", nil},
	{6, "rebuild account_uid as account:mailbox:uid (F-056)", migrateV6AccountUIDMailboxScoped},
	{7, "add source column to scans and backfill_days to accounts", nil},
	{8, "invalidate legacy plaintext bearer sessions before storing token digests", migrateV8InvalidateLegacySessions},
	{9, "add enterprise organizations, connectors, mailboxes, oauth, cursors, subscriptions, queue and dedup ledger", migrateV9EnterpriseFoundation},
}

// migrateV9EnterpriseFoundation creates a default organization and maps every
// existing IMAP account into the provider-neutral connector/mailbox model. The
// legacy account rows remain the source of IMAP credentials for compatibility.
func migrateV9EnterpriseFoundation(tx *gorm.DB) error {
	org := Organization{Slug: "default", Name: "Default Organization", Enabled: true}
	if err := tx.Where("slug = ?", org.Slug).FirstOrCreate(&org).Error; err != nil {
		return fmt.Errorf("create default organization: %w", err)
	}

	var accounts []Account
	if err := tx.Find(&accounts).Error; err != nil {
		return fmt.Errorf("load legacy accounts: %w", err)
	}
	for _, account := range accounts {
		connector := Connector{
			OrganizationID: org.ID,
			Provider:       "imap",
			Name:           account.Name,
			Mode:           "legacy",
			Enabled:        true,
			Status:         "active",
		}
		if err := tx.Where("organization_id = ? AND provider = ? AND name = ?", org.ID, "imap", account.Name).
			FirstOrCreate(&connector).Error; err != nil {
			return fmt.Errorf("create connector %q: %w", account.Name, err)
		}
		mailbox := ManagedMailbox{
			OrganizationID:     org.ID,
			ConnectorID:        connector.ID,
			ExternalID:         account.Name,
			Address:            account.User,
			InboxFolderID:      account.Mailbox,
			QuarantineFolderID: account.Quarantine,
			Enabled:            true,
		}
		if err := tx.Where("connector_id = ? AND external_id = ?", connector.ID, account.Name).
			FirstOrCreate(&mailbox).Error; err != nil {
			return fmt.Errorf("create mailbox %q: %w", account.Name, err)
		}
		if err := tx.Model(&Scan{}).Where("account_name = ?", account.Name).Updates(map[string]any{
			"organization_id":     org.ID,
			"connector_id":        connector.ID,
			"mailbox_id":          mailbox.ID,
			"provider":            "imap",
			"provider_message_id": gorm.Expr("CAST(imap_uid AS TEXT)"),
			"provider_folder_id":  gorm.Expr("imap_mailbox"),
		}).Error; err != nil {
			return fmt.Errorf("migrate scans for account %q: %w", account.Name, err)
		}
	}
	return nil
}

// migrateV8InvalidateLegacySessions deliberately expires sessions created by
// older releases because the legacy sessions.token column stored a reusable
// bearer token. New releases keep the same physical column for compatibility
// but store SHA-256(token) instead. Existing values cannot be distinguished
// safely from digests because both are 64 hex characters, so invalidation is
// the secure migration.
func migrateV8InvalidateLegacySessions(tx *gorm.DB) error {
	return tx.Exec("DELETE FROM sessions").Error
}

// migrateV6AccountUIDMailboxScoped rewrites existing scans.account_uid from the
// old "account:uid" format to the mailbox-scoped "account:mailbox:uid" format so
// post-upgrade dedup lookups still match (F-056). COALESCE guards against NULL
// imap_mailbox (NULL concatenation would otherwise null the whole value).
// Idempotent: recomputed purely from the stable account_name/imap_mailbox/imap_uid
// columns, so re-running yields the same result.
func migrateV6AccountUIDMailboxScoped(tx *gorm.DB) error {
	return tx.Exec(
		"UPDATE scans SET account_uid = account_name || ':' || COALESCE(imap_mailbox,'') || ':' || imap_uid",
	).Error
}

// Migrate runs GORM AutoMigrate for all models (additive-only, safe on every startup),
// then applies any versioned migrations that have not yet been recorded in SchemaVersion.
// This replaces the standalone seedSchemaVersion call in main.go.
func (d *DB) Migrate() error {
	models := []interface{}{
		&SchemaVersion{},
		&Scan{},
		&IPReputationCache{},
		&VTHashCache{},
		&FeedMeta{},
		&Session{},
		&AuditLog{},
		&Whitelist{},
		&Blocklist{},
		&DailyStat{},
		&AppSetting{},
		&Account{},
		&Organization{},
		&Connector{},
		&ManagedMailbox{},
		&OAuthCredential{},
		&SyncCursor{},
		&ProviderSubscription{},
		&IngestionEvent{},
		&MessageReceipt{},
		&ConnectorHealth{},
		&CustomFeedEntry{},
		&NRDCache{},
		&MalwareBazaarHash{},
	}
	for _, m := range models {
		if err := d.AutoMigrate(m); err != nil {
			return fmt.Errorf("automigrate %T: %w", m, err)
		}
	}

	// Determine the highest version already applied.
	var current SchemaVersion
	d.DB.Order("version desc").First(&current) // version stays 0 if table is empty

	for _, m := range migrations {
		if m.version <= current.Version {
			continue
		}
		// Apply the data transform and its schema-version marker in the same
		// serialized transaction. A crash can therefore never leave a partially
		// applied enterprise ownership migration recorded as complete.
		if err := d.Write(func(tx *gorm.DB) error {
			if m.fn != nil {
				if err := m.fn(tx); err != nil {
					return err
				}
			}
			return tx.Save(&SchemaVersion{
				Version:   m.version,
				AppliedAt: time.Now(),
				Note:      m.note,
			}).Error
		}); err != nil {
			return fmt.Errorf("migration v%d (%s): %w", m.version, m.note, err)
		}
		current.Version = m.version
	}
	return nil
}

package enterprise

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
)

// ProvisionFromConfig reconciles operator-provided connector settings into the
// encrypted provider-neutral database model. Environment variables are treated
// as bootstrap input: they are safe to remove after the first successful start.
func ProvisionFromConfig(gdb *db.DB, cfg *config.Config, log *slog.Logger) error {
	var (
		org *db.Organization
		err error
	)
	if cfg.M365Enabled {
		org, err = ensureConfiguredOrganization(gdb, cfg.M365OrganizationSlug, cfg.M365OrganizationName)
	} else {
		// Once bootstrap provisioning is disabled, preserve the existing tenant
		// identity instead of renaming it back to the default environment values.
		org, err = existingOrDefaultOrganization(gdb)
	}
	if err != nil {
		return fmt.Errorf("ensure organization: %w", err)
	}
	if err := reconcileIMAPAccounts(gdb, org, cfg.Accounts); err != nil {
		return err
	}
	if !cfg.M365Enabled {
		return nil
	}

	connector := db.Connector{
		OrganizationID: org.ID,
		Provider:       connectors.ProviderMicrosoft365,
		Name:           cfg.M365ConnectorName,
		Mode:           "application",
		Enabled:        true,
		Status:         db.ConnectorStatusPending,
	}
	if err := gdb.UpsertConnector(&connector); err != nil {
		return fmt.Errorf("upsert microsoft 365 connector: %w", err)
	}
	// SQLite/GORM does not guarantee that an upsert conflict populates the input
	// primary key, so always resolve the canonical row before creating children.
	if err := gdb.Where("organization_id = ? AND provider = ? AND name = ?", org.ID, connectors.ProviderMicrosoft365, cfg.M365ConnectorName).First(&connector).Error; err != nil {
		return fmt.Errorf("reload microsoft 365 connector: %w", err)
	}

	credential := db.OAuthCredential{
		ConnectorID:  connector.ID,
		TenantID:     cfg.M365TenantID,
		ClientID:     cfg.M365ClientID,
		ClientSecret: db.EncryptedString(cfg.M365ClientSecret),
		Scopes:       "https://graph.microsoft.com/.default",
	}
	if err := gdb.SaveOAuthCredential(&credential); err != nil {
		return fmt.Errorf("save microsoft 365 credential: %w", err)
	}

	lookback := cfg.M365InitialLookback
	if lookback <= 0 {
		lookback = 15 * time.Minute
	}
	mailboxAddresses := make([]string, 0, len(cfg.M365Mailboxes))
	seenMailboxes := make(map[string]struct{}, len(cfg.M365Mailboxes))
	for _, address := range cfg.M365Mailboxes {
		address = strings.TrimSpace(strings.ToLower(address))
		if address == "" {
			continue
		}
		if _, exists := seenMailboxes[address]; exists {
			continue
		}
		seenMailboxes[address] = struct{}{}
		mailboxAddresses = append(mailboxAddresses, address)
	}
	// While bootstrap reconciliation is enabled, the explicit mailbox list is
	// authoritative. Removing a mailbox from the environment disables ingestion
	// and invalidates its local active subscription rather than leaving stale
	// tenant-wide access running silently.
	if err := gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Model(&db.ManagedMailbox{}).
			Where("connector_id = ? AND external_id NOT IN ?", connector.ID, mailboxAddresses).
			Updates(map[string]any{"enabled": false, "updated_at": time.Now()}).Error; err != nil {
			return err
		}
		return tx.Model(&db.ProviderSubscription{}).
			Where("connector_id = ? AND mailbox_id IN (SELECT id FROM managed_mailboxes WHERE connector_id = ? AND enabled = ?)", connector.ID, connector.ID, false).
			Updates(map[string]any{"status": "disabled", "updated_at": time.Now()}).Error
	}); err != nil {
		return fmt.Errorf("disable removed microsoft 365 mailboxes: %w", err)
	}
	for _, address := range mailboxAddresses {
		mailbox := db.ManagedMailbox{
			OrganizationID: org.ID,
			ConnectorID:    connector.ID,
			ExternalID:     address,
			Address:        address,
			InboxFolderID:  "inbox",
			Enabled:        true,
			SyncFrom:       time.Now().UTC().Add(-lookback),
		}
		if err := gdb.UpsertManagedMailbox(&mailbox); err != nil {
			return fmt.Errorf("upsert microsoft 365 mailbox %q: %w", address, err)
		}
	}
	log.Info("enterprise connector configuration reconciled", "provider", connectors.ProviderMicrosoft365, "organization", org.Slug, "mailboxes", len(mailboxAddresses))
	return nil
}

func existingOrDefaultOrganization(gdb *db.DB) (*db.Organization, error) {
	var org db.Organization
	err := gdb.Where("enabled = ?", true).Order("id").First(&org).Error
	if err == nil {
		return &org, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	return gdb.EnsureOrganization("default", "Default Organization")
}

func ensureConfiguredOrganization(gdb *db.DB, slug, name string) (*db.Organization, error) {
	slug = strings.TrimSpace(strings.ToLower(slug))
	name = strings.TrimSpace(name)
	if slug == "" {
		slug = "default"
	}
	if name == "" {
		name = "Default Organization"
	}

	var existing db.Organization
	err := gdb.Where("slug = ?", slug).First(&existing).Error
	if err == nil {
		if existing.Name != name || !existing.Enabled {
			if updateErr := gdb.Write(func(tx *gorm.DB) error {
				return tx.Model(&existing).Updates(map[string]any{"name": name, "enabled": true}).Error
			}); updateErr != nil {
				return nil, updateErr
			}
			existing.Name = name
			existing.Enabled = true
		}
		return &existing, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}

	// Migration v9 creates one default organization to preserve ownership for
	// existing single-user installations. When that is the only tenant, rename
	// it instead of creating a second organization and splitting legacy scans
	// from the new API connector.
	var count int64
	if err := gdb.Model(&db.Organization{}).Count(&count).Error; err != nil {
		return nil, err
	}
	if count == 1 {
		if err := gdb.Order("id").First(&existing).Error; err != nil {
			return nil, err
		}
		if err := gdb.Write(func(tx *gorm.DB) error {
			return tx.Model(&existing).Updates(map[string]any{"slug": slug, "name": name, "enabled": true}).Error
		}); err != nil {
			return nil, err
		}
		existing.Slug = slug
		existing.Name = name
		existing.Enabled = true
		return &existing, nil
	}

	return gdb.EnsureOrganization(slug, name)
}

func reconcileIMAPAccounts(gdb *db.DB, org *db.Organization, accounts []config.AccountConfig) error {
	for _, account := range accounts {
		if err := ensureIMAPAccount(gdb, org, account); err != nil {
			return err
		}
	}
	return nil
}

// EnsureIMAPAccount reconciles an account created or updated at runtime into the
// provider-neutral ownership model.
func EnsureIMAPAccount(gdb *db.DB, account config.AccountConfig) error {
	var org db.Organization
	err := gdb.Where("enabled = ?", true).Order("id").First(&org).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		created, createErr := gdb.EnsureOrganization("default", "Default Organization")
		if createErr != nil {
			return createErr
		}
		org = *created
	} else if err != nil {
		return err
	}
	return ensureIMAPAccount(gdb, &org, account)
}

func ensureIMAPAccount(gdb *db.DB, org *db.Organization, account config.AccountConfig) error {
	connector := db.Connector{
		OrganizationID: org.ID,
		Provider:       connectors.ProviderIMAP,
		Name:           account.Name,
		Mode:           "legacy",
		Enabled:        true,
		Status:         db.ConnectorStatusActive,
	}
	if err := gdb.UpsertConnector(&connector); err != nil {
		return fmt.Errorf("upsert IMAP connector %q: %w", account.Name, err)
	}
	if err := gdb.Where("organization_id = ? AND provider = ? AND name = ?", org.ID, connectors.ProviderIMAP, account.Name).First(&connector).Error; err != nil {
		return fmt.Errorf("reload IMAP connector %q: %w", account.Name, err)
	}
	mailbox := db.ManagedMailbox{
		OrganizationID:     org.ID,
		ConnectorID:        connector.ID,
		ExternalID:         account.Name,
		Address:            account.User,
		InboxFolderID:      account.Mailbox,
		QuarantineFolderID: account.Quarantine,
		Enabled:            true,
	}
	if err := gdb.UpsertManagedMailbox(&mailbox); err != nil {
		return fmt.Errorf("upsert IMAP mailbox %q: %w", account.Name, err)
	}
	return nil
}

// IMAPMessageRef returns enterprise ownership for a legacy IMAP message while
// preserving the historical dedup key and action-registry key.
func IMAPMessageRef(gdb *db.DB, accountName, mailbox string, uid uint32) connectors.MessageRef {
	ref := connectors.MessageRef{
		Provider:    connectors.ProviderIMAP,
		AccountName: accountName,
		FolderID:    mailbox,
		ExternalID:  fmt.Sprintf("%d", uid),
		LegacyUID:   uid,
	}
	var managed db.ManagedMailbox
	err := gdb.Table("managed_mailboxes").
		Select("managed_mailboxes.*").
		Joins("JOIN connectors ON connectors.id = managed_mailboxes.connector_id").
		Where("connectors.provider = ? AND connectors.name = ?", connectors.ProviderIMAP, accountName).
		First(&managed).Error
	if err == nil {
		ref.OrganizationID = managed.OrganizationID
		ref.ConnectorID = managed.ConnectorID
		ref.MailboxID = managed.ID
		ref.MailboxAddress = managed.Address
		ref.InboxFolderID = managed.InboxFolderID
		ref.QuarantineFolderID = managed.QuarantineFolderID
	} else if err != gorm.ErrRecordNotFound {
		// The legacy path remains usable if ownership lookup fails. The scanning
		// pipeline records its traditional account identity and logs no secret.
	}
	return ref
}

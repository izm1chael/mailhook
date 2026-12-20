package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	ConnectorStatusPending  = "pending"
	ConnectorStatusActive   = "active"
	ConnectorStatusDegraded = "degraded"
	ConnectorStatusDisabled = "disabled"

	EventStatusPending    = "pending"
	EventStatusProcessing = "processing"
	EventStatusCompleted  = "completed"
	EventStatusFailed     = "failed"
	EventStatusDeadLetter = "dead_letter"
)

func (d *DB) EnsureOrganization(slug, name string) (*Organization, error) {
	if slug == "" || name == "" {
		return nil, errors.New("organization slug and name are required")
	}
	var org Organization
	err := d.Write(func(tx *gorm.DB) error {
		return tx.Where("slug = ?", slug).FirstOrCreate(&org, Organization{Slug: slug, Name: name, Enabled: true}).Error
	})
	if err != nil {
		return nil, err
	}
	return &org, nil
}

func (d *DB) UpsertConnector(c *Connector) error {
	if c.OrganizationID == 0 || c.Provider == "" || c.Name == "" {
		return errors.New("connector organization, provider and name are required")
	}
	return d.Write(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "organization_id"}, {Name: "provider"}, {Name: "name"}},
			DoUpdates: clause.AssignmentColumns([]string{"mode", "enabled", "status", "last_error", "updated_at"}),
		}).Create(c).Error
	})
}

func (d *DB) UpsertManagedMailbox(m *ManagedMailbox) error {
	if m.OrganizationID == 0 || m.ConnectorID == 0 || m.ExternalID == "" || m.Address == "" {
		return errors.New("mailbox organization, connector, external id and address are required")
	}
	return d.Write(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "connector_id"}, {Name: "external_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"organization_id", "address", "display_name", "inbox_folder_id", "quarantine_folder_id", "enabled", "updated_at"}),
		}).Create(m).Error
	})
}

func (d *DB) SaveOAuthCredential(cred *OAuthCredential) error {
	if cred.ConnectorID == 0 {
		return errors.New("oauth connector id is required")
	}
	return d.Write(func(tx *gorm.DB) error {
		var existing OAuthCredential
		err := tx.Where("connector_id = ?", cred.ConnectorID).First(&existing).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return tx.Create(cred).Error
		}
		if err != nil {
			return err
		}
		// Provisioning re-runs on every start with only static configuration
		// populated. Merge with the persisted row so token material, metadata and
		// the original creation time are not zeroed by a partial save.
		if cred.TenantID == "" {
			cred.TenantID = existing.TenantID
		}
		if cred.ClientID == "" {
			cred.ClientID = existing.ClientID
		}
		if cred.ClientSecret == "" {
			cred.ClientSecret = existing.ClientSecret
		}
		if cred.AccessToken == "" {
			cred.AccessToken = existing.AccessToken
		}
		if cred.RefreshToken == "" {
			cred.RefreshToken = existing.RefreshToken
		}
		if cred.TokenExpiresAt == nil {
			cred.TokenExpiresAt = existing.TokenExpiresAt
		}
		if cred.Scopes == "" {
			cred.Scopes = existing.Scopes
		}
		if cred.Metadata == "" {
			cred.Metadata = existing.Metadata
		}
		cred.CreatedAt = existing.CreatedAt
		cred.UpdatedAt = time.Now()
		return tx.Save(cred).Error
	})
}

func (d *DB) SaveSyncCursor(connectorID, mailboxID uint, scope, cursor string) error {
	if connectorID == 0 || mailboxID == 0 || scope == "" {
		return errors.New("sync cursor identity is incomplete")
	}
	row := SyncCursor{ConnectorID: connectorID, MailboxID: mailboxID, Scope: scope, Cursor: EncryptedString(cursor), UpdatedAt: time.Now()}
	return d.Write(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "connector_id"}, {Name: "mailbox_id"}, {Name: "scope"}},
			DoUpdates: clause.AssignmentColumns([]string{"cursor", "updated_at"}),
		}).Create(&row).Error
	})
}

func (d *DB) LoadSyncCursor(connectorID, mailboxID uint, scope string) (string, error) {
	var row SyncCursor
	err := d.Where("connector_id = ? AND mailbox_id = ? AND scope = ?", connectorID, mailboxID, scope).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return string(row.Cursor), nil
}

func (d *DB) SaveProviderSubscription(s *ProviderSubscription) error {
	if s.ExternalID == "" || s.ConnectorID == 0 {
		return errors.New("provider subscription identity is incomplete")
	}
	return d.Write(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "external_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"connector_id", "mailbox_id", "resource", "client_state", "expires_at", "status", "last_renewed_at", "updated_at"}),
		}).Create(s).Error
	})
}

func (d *DB) EnqueueIngestionEvent(event *IngestionEvent) (bool, error) {
	if event.Provider == "" || event.ExternalEventID == "" || event.EventType == "" || event.ConnectorID == 0 {
		return false, errors.New("ingestion event identity is incomplete")
	}
	if event.Status == "" {
		event.Status = EventStatusPending
	}
	if event.NextAttemptAt.IsZero() {
		event.NextAttemptAt = time.Now()
	}
	var created bool
	err := d.Write(func(tx *gorm.DB) error {
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(event)
		created = res.RowsAffected == 1
		return res.Error
	})
	return created, err
}

// ingestionProcessingLease bounds how long a claimed ingestion event may stay
// in "processing" before another worker may reclaim it. It mirrors the lease
// used for MessageReceipt reservations so a crashed worker cannot strand work.
const ingestionProcessingLease = 15 * time.Minute

// ClaimIngestionEvents atomically reserves due work for one worker. On
// Postgres the candidate rows are locked with FOR UPDATE SKIP LOCKED so
// concurrent workers claim disjoint sets without blocking; SQLite has no SKIP
// LOCKED, so MailHook's serialized write transaction provides mutual
// exclusion. Rows left in "processing" by a crashed worker are reclaimed after
// the lease expires.
func (d *DB) ClaimIngestionEvents(limit int) ([]IngestionEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	now := time.Now()
	leaseCutoff := now.Add(-ingestionProcessingLease)
	var events []IngestionEvent
	err := d.Write(func(tx *gorm.DB) error {
		claim := tx.Where(
			"(status IN ? AND next_attempt_at <= ?) OR (status = ? AND updated_at <= ?)",
			[]string{EventStatusPending, EventStatusFailed}, now, EventStatusProcessing, leaseCutoff,
		)
		if d.dialect.Name() == PostgresDriver {
			claim = claim.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"})
		}
		if err := claim.Order("id").Limit(limit).Find(&events).Error; err != nil {
			return err
		}
		if len(events) == 0 {
			return nil
		}
		ids := make([]uint, 0, len(events))
		for i := range events {
			ids = append(ids, events[i].ID)
		}
		if err := tx.Model(&IngestionEvent{}).Where("id IN ?", ids).Updates(map[string]any{"status": EventStatusProcessing, "updated_at": now, "attempts": gorm.Expr("attempts + 1")}).Error; err != nil {
			return err
		}
		for i := range events {
			events[i].Status = EventStatusProcessing
			events[i].Attempts++
		}
		return nil
	})
	return events, err
}

func (d *DB) CompleteIngestionEvent(id uint) error {
	now := time.Now()
	return d.Write(func(tx *gorm.DB) error {
		return tx.Model(&IngestionEvent{}).Where("id = ?", id).Updates(map[string]any{"status": EventStatusCompleted, "completed_at": now, "last_error": "", "updated_at": now}).Error
	})
}

func (d *DB) FailIngestionEvent(id uint, attempts int, cause error) error {
	if cause == nil {
		cause = errors.New("unknown ingestion failure")
	}
	now := time.Now()
	status := EventStatusFailed
	delay := time.Minute * time.Duration(1<<min(max(attempts-1, 0), 6))
	if attempts >= 10 {
		status = EventStatusDeadLetter
		delay = 0
	}
	message := cause.Error()
	if len(message) > 2048 {
		message = message[:2048]
	}
	updates := map[string]any{"status": status, "last_error": message, "updated_at": now}
	if delay > 0 {
		updates["next_attempt_at"] = now.Add(delay)
	}
	return d.Write(func(tx *gorm.DB) error {
		return tx.Model(&IngestionEvent{}).Where("id = ?", id).Updates(updates).Error
	})
}

func (d *DB) ReserveMessageReceipt(connectorID, mailboxID uint, providerMessageID, internetMessageID string) (bool, error) {
	if connectorID == 0 || mailboxID == 0 || providerMessageID == "" {
		return false, errors.New("message receipt identity is incomplete")
	}
	reserved := false
	now := time.Now()
	err := d.Write(func(tx *gorm.DB) error {
		var row MessageReceipt
		err := tx.Where("connector_id = ? AND mailbox_id = ? AND provider_message_id = ?", connectorID, mailboxID, providerMessageID).First(&row).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			row = MessageReceipt{ConnectorID: connectorID, MailboxID: mailboxID, ProviderMessageID: providerMessageID, InternetMessageID: internetMessageID, Status: "processing", Attempts: 1, FirstSeenAt: now, LastSeenAt: now}
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
			reserved = true
			return nil
		}
		if err != nil {
			return err
		}
		if row.Status == "completed" {
			return nil
		}
		if row.Status == "processing" && now.Sub(row.LastSeenAt) < 15*time.Minute {
			return nil
		}
		reserved = true
		return tx.Model(&row).Updates(map[string]any{"status": "processing", "attempts": gorm.Expr("attempts + 1"), "internet_message_id": internetMessageID, "last_seen_at": now, "last_error": ""}).Error
	})
	return reserved, err
}

func (d *DB) CompleteMessageReceipt(connectorID, mailboxID uint, providerMessageID string, scanID uint) error {
	now := time.Now()
	return d.Write(func(tx *gorm.DB) error {
		return tx.Model(&MessageReceipt{}).Where("connector_id = ? AND mailbox_id = ? AND provider_message_id = ?", connectorID, mailboxID, providerMessageID).Updates(map[string]any{"status": "completed", "scan_id": scanID, "last_seen_at": now, "completed_at": now, "last_error": ""}).Error
	})
}

func (d *DB) FailMessageReceipt(connectorID, mailboxID uint, providerMessageID string, cause error) error {
	if cause == nil {
		cause = errors.New("unknown message ingestion failure")
	}
	return d.Write(func(tx *gorm.DB) error {
		return tx.Model(&MessageReceipt{}).Where("connector_id = ? AND mailbox_id = ? AND provider_message_id = ?", connectorID, mailboxID, providerMessageID).Updates(map[string]any{"status": "failed", "last_error": cause.Error(), "last_seen_at": time.Now()}).Error
	})
}

func (d *DB) UpdateConnectorHealth(connectorID uint, status, message string, success bool, throttledUntil *time.Time) error {
	if connectorID == 0 {
		return errors.New("connector id is required")
	}
	now := time.Now()
	row := ConnectorHealth{ConnectorID: connectorID, Status: status, Message: message, ThrottledUntil: throttledUntil, UpdatedAt: now}
	if success {
		row.LastSuccessAt = &now
	} else if status != "" {
		row.LastFailureAt = &now
	}
	return d.Write(func(tx *gorm.DB) error {
		updates := map[string]any{"status": status, "message": message, "throttled_until": throttledUntil, "updated_at": now}
		if success {
			updates["last_success_at"] = now
		} else {
			updates["last_failure_at"] = now
		}
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "connector_id"}}, DoUpdates: clause.Assignments(updates)}).Create(&row).Error
	})
}

func EventPayload(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal ingestion payload: %w", err)
	}
	return b, nil
}

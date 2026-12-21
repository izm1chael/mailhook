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

// CompareAndSwapSyncCursor advances a mailbox cursor only while it still has
// the expected value. It reports false when another replica already moved it:
// the caller lost ownership of the mailbox and must abort the current page
// and reload instead of overwriting the winner's cursor.
//
// The comparison happens on the decrypted value inside one transaction (the
// row is locked with FOR UPDATE on Postgres, SQLite's write mutex serializes
// writers), because EncryptedString ciphertext is salted and cannot be
// compared in SQL.
func (d *DB) CompareAndSwapSyncCursor(connectorID, mailboxID uint, scope, expected, next string) (bool, error) {
	if connectorID == 0 || mailboxID == 0 || scope == "" {
		return false, errors.New("sync cursor identity is incomplete")
	}
	swapped := false
	err := d.Write(func(tx *gorm.DB) error {
		var row SyncCursor
		load := tx.Where("connector_id = ? AND mailbox_id = ? AND scope = ?", connectorID, mailboxID, scope)
		if d.dialect.Name() == PostgresDriver {
			load = load.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		err := load.First(&row).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			if expected != "" {
				return nil // a cursor was expected: we are not the owner anymore
			}
			row = SyncCursor{ConnectorID: connectorID, MailboxID: mailboxID, Scope: scope, Cursor: EncryptedString(next), UpdatedAt: time.Now()}
			res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
			if res.Error != nil {
				return res.Error
			}
			swapped = res.RowsAffected == 1
			return nil
		}
		if err != nil {
			return err
		}
		if string(row.Cursor) != expected {
			return nil
		}
		res := tx.Model(&SyncCursor{}).Where("id = ? AND updated_at = ?", row.ID, row.UpdatedAt).
			Updates(map[string]any{"cursor": EncryptedString(next), "updated_at": time.Now()})
		if res.Error != nil {
			return res.Error
		}
		swapped = res.RowsAffected == 1
		return nil
	})
	return swapped, err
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

// ConnectorClientState returns the webhook client state already persisted for
// a connector, or "" when no subscription was ever stored. It keeps the state
// stable across restarts: regenerating it per runtime would invalidate every
// subscription created by an earlier process.
func (d *DB) ConnectorClientState(connectorID uint) (string, error) {
	if connectorID == 0 {
		return "", nil
	}
	var row ProviderSubscription
	err := d.Where("connector_id = ? AND client_state <> ''", connectorID).Order("id ASC").First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return string(row.ClientState), nil
}

// RenewProviderSubscription updates an active subscription identified by its
// external id. It reports false when the row is no longer active (another
// replica renewed it into a different state or the provider removed it): the
// caller lost the renewal race and must not assume its work was applied.
func (d *DB) RenewProviderSubscription(externalID string, expiresAt time.Time, resource string, renewedAt time.Time) (bool, error) {
	if externalID == "" {
		return false, errors.New("provider subscription external id is required")
	}
	updated := false
	err := d.Write(func(tx *gorm.DB) error {
		updates := map[string]any{"expires_at": expiresAt, "last_renewed_at": renewedAt, "updated_at": time.Now()}
		if resource != "" {
			updates["resource"] = resource
		}
		res := tx.Model(&ProviderSubscription{}).
			Where("external_id = ? AND status = ?", externalID, "active").
			Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		updated = res.RowsAffected == 1
		return nil
	})
	return updated, err
}

// UpdateProviderSubscriptionStatus moves one subscription between states only
// while it still has the expected status, so a concurrent renewal is never
// overwritten. It reports whether this caller performed the transition.
func (d *DB) UpdateProviderSubscriptionStatus(externalID, from, to string) (bool, error) {
	if externalID == "" || to == "" {
		return false, errors.New("provider subscription identity is incomplete")
	}
	updated := false
	err := d.Write(func(tx *gorm.DB) error {
		res := tx.Model(&ProviderSubscription{}).
			Where("external_id = ? AND status = ?", externalID, from).
			Updates(map[string]any{"status": to, "updated_at": time.Now()})
		if res.Error != nil {
			return res.Error
		}
		updated = res.RowsAffected == 1
		return nil
	})
	return updated, err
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
	// Microsecond precision is the finest both backends keep: the claim
	// timestamp is the fence later completion/failure compares against.
	now := time.Now().UTC().Truncate(time.Microsecond)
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
			events[i].UpdatedAt = now
		}
		return nil
	})
	return events, err
}

// ErrIngestionLeaseLost means the claimed ingestion event was taken over (its
// processing lease expired and another worker reclaimed it) or released. The
// loser must not touch the event's outcome.
var ErrIngestionLeaseLost = errors.New("ingestion event lease lost")

// CompleteIngestionEvent marks a claimed event completed, fenced on the claim
// identity (processing + claimedAt). A stale worker whose lease was reclaimed
// gets ErrIngestionLeaseLost instead of overwriting the new owner's outcome.
func (d *DB) CompleteIngestionEvent(id uint, claimedAt time.Time) error {
	now := time.Now()
	return d.Write(func(tx *gorm.DB) error {
		res := tx.Model(&IngestionEvent{}).
			Where("id = ? AND status = ? AND updated_at = ?", id, EventStatusProcessing, claimedAt).
			Updates(map[string]any{"status": EventStatusCompleted, "completed_at": now, "last_error": "", "updated_at": now})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrIngestionLeaseLost
		}
		return nil
	})
}

// FailIngestionEvent records a failure for a claimed event, fenced on the
// claim identity exactly like CompleteIngestionEvent.
func (d *DB) FailIngestionEvent(id uint, attempts int, claimedAt time.Time, cause error) error {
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
		res := tx.Model(&IngestionEvent{}).
			Where("id = ? AND status = ? AND updated_at = ?", id, EventStatusProcessing, claimedAt).
			Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrIngestionLeaseLost
		}
		return nil
	})
}

// ReleaseIngestionEvent returns a claimed event to pending without consuming
// an attempt. A replica that claimed an event but does not own the mailbox
// work lease calls it so the owner can process the event instead of waiting
// for the processing lease to expire.
func (d *DB) ReleaseIngestionEvent(id uint, claimedAt time.Time) error {
	now := time.Now()
	return d.Write(func(tx *gorm.DB) error {
		res := tx.Model(&IngestionEvent{}).
			Where("id = ? AND status = ? AND updated_at = ?", id, EventStatusProcessing, claimedAt).
			Updates(map[string]any{
				"status":     EventStatusPending,
				"attempts":   gorm.Expr("CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END"),
				"updated_at": now,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrIngestionLeaseLost
		}
		return nil
	})
}

// ReserveMessageReceipt claims one provider message for ingestion. The insert
// is ON CONFLICT DO NOTHING: a conflict means another worker reserved it and
// the answer is "not reserved", never an error. Only a failed receipt, or a
// processing one whose 15 minute lease expired, may be retried, and that retry
// is itself a conditional update so exactly one contender wins.
func (d *DB) ReserveMessageReceipt(connectorID, mailboxID uint, providerMessageID, internetMessageID string) (bool, error) {
	if connectorID == 0 || mailboxID == 0 || providerMessageID == "" {
		return false, errors.New("message receipt identity is incomplete")
	}
	reserved := false
	now := time.Now()
	err := d.Write(func(tx *gorm.DB) error {
		row := MessageReceipt{ConnectorID: connectorID, MailboxID: mailboxID, ProviderMessageID: providerMessageID, InternetMessageID: internetMessageID, Status: "processing", Attempts: 1, FirstSeenAt: now, LastSeenAt: now}
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 1 {
			reserved = true
			return nil
		}
		retry := tx.Model(&MessageReceipt{}).
			Where("connector_id = ? AND mailbox_id = ? AND provider_message_id = ?", connectorID, mailboxID, providerMessageID).
			Where("status = ? OR (status = ? AND last_seen_at < ?)", "failed", "processing", now.Add(-15*time.Minute)).
			Updates(map[string]any{"status": "processing", "attempts": gorm.Expr("attempts + 1"), "internet_message_id": internetMessageID, "last_seen_at": now, "last_error": ""})
		if retry.Error != nil {
			return retry.Error
		}
		reserved = retry.RowsAffected == 1
		return nil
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

package db

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	RoleAdmin   = "admin"
	RoleAnalyst = "analyst"
	RoleViewer  = "viewer"
	RoleAuditor = "auditor"

	PolicyModeMonitor = "monitor"
	PolicyModeEnforce = "enforce"
)

// ErrLastAdministrator is returned when an update would leave an organization
// without an enabled administrator.
var ErrLastAdministrator = errors.New("cannot demote or disable the last active administrator")

// ErrAmbiguousUsername is returned when an unscoped login lookup matches the
// same username in more than one organization. Guessing an organization would
// let a user in the wrong tenant authenticate with their own password.
var ErrAmbiguousUsername = errors.New("username exists in multiple organizations")

func ValidRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case RoleAdmin, RoleAnalyst, RoleViewer, RoleAuditor:
		return true
	default:
		return false
	}
}

// EnsureBootstrapAdmin creates the configured bootstrap administrator or
// reconciles an existing one. The supplied password hash is authoritative: when
// it differs from the stored hash it is rotated in (and password_changed_at is
// bumped). A user disabled deliberately (UI or direct DB edit) stays disabled
// across restarts; re-enable it explicitly in the database.
func (d *DB) EnsureBootstrapAdmin(orgID uint, username, passwordHash string) (*User, error) {
	username = strings.TrimSpace(username)
	if orgID == 0 || username == "" || passwordHash == "" {
		return nil, errors.New("bootstrap admin organization, username and password hash are required")
	}
	var user User
	err := d.Write(func(tx *gorm.DB) error {
		err := tx.Where("organization_id = ? AND username = ?", orgID, username).First(&user).Error
		if err == nil {
			updates := map[string]any{}
			if user.Role == "" {
				updates["role"] = RoleAdmin
			}
			if user.PasswordHash != passwordHash {
				updates["password_hash"] = passwordHash
				updates["password_changed_at"] = time.Now().UTC()
			}
			if len(updates) == 0 {
				return nil
			}
			return tx.Model(&user).Updates(updates).Error
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		user = User{OrganizationID: orgID, Username: username, DisplayName: username, PasswordHash: passwordHash, Role: RoleAdmin}
		return tx.Create(&user).Error
	})
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// FindEnabledUser returns the enabled user with the given username. When orgID
// is non-zero the lookup is scoped to that organization. Passing 0 is the login
// lookup: it fails with ErrAmbiguousUsername instead of silently picking one
// tenant when the same username exists in several organizations.
func (d *DB) FindEnabledUser(orgID uint, username string) (*User, error) {
	username = strings.TrimSpace(username)
	query := func() *gorm.DB {
		q := d.Where("username = ? AND disabled = ?", username, false)
		if orgID != 0 {
			q = q.Where("organization_id = ?", orgID)
		}
		return q
	}
	if orgID == 0 {
		var matches int64
		if err := query().Model(&User{}).Count(&matches).Error; err != nil {
			return nil, err
		}
		if matches > 1 {
			return nil, ErrAmbiguousUsername
		}
	}
	var user User
	if err := query().Order("id").First(&user).Error; err != nil {
		return nil, err
	}
	return &user, nil
}

func (d *DB) SaveUser(user *User) error {
	if err := validateUser(user); err != nil {
		return err
	}
	return d.Write(func(tx *gorm.DB) error { return tx.Save(user).Error })
}

// SaveUserGuarded persists an existing user while guaranteeing that every
// organization keeps at least one enabled administrator. The count and the
// update share one serialized write transaction, so two concurrent demotions
// cannot both observe another administrator and both commit.
func (d *DB) SaveUserGuarded(user *User) error {
	if err := validateUser(user); err != nil {
		return err
	}
	return d.Write(func(tx *gorm.DB) error {
		if user.ID != 0 && (user.Role != RoleAdmin || user.Disabled) {
			var otherAdmins int64
			if err := tx.Model(&User{}).
				Where("organization_id = ? AND id <> ? AND role = ? AND disabled = ?", user.OrganizationID, user.ID, RoleAdmin, false).
				Count(&otherAdmins).Error; err != nil {
				return err
			}
			if otherAdmins == 0 {
				return ErrLastAdministrator
			}
		}
		return tx.Save(user).Error
	})
}

func validateUser(user *User) error {
	if user.OrganizationID == 0 || strings.TrimSpace(user.Username) == "" || !ValidRole(user.Role) {
		return errors.New("user organization, username and valid role are required")
	}
	if strings.TrimSpace(user.PasswordHash) == "" {
		return errors.New("user password hash is required")
	}
	user.Username = strings.TrimSpace(user.Username)
	user.Role = strings.ToLower(strings.TrimSpace(user.Role))
	return nil
}

func (d *DB) AuditEnterprise(entry *EnterpriseAuditLog) error {
	if strings.TrimSpace(entry.Actor) == "" || strings.TrimSpace(entry.Action) == "" {
		return errors.New("enterprise audit actor and action are required")
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	if len(entry.Details) == 0 {
		entry.Details = datatypes.JSON([]byte(`{}`))
	}
	return d.Write(func(tx *gorm.DB) error { return tx.Create(entry).Error })
}

func JSONDetails(value any) datatypes.JSON {
	b, err := json.Marshal(value)
	if err != nil {
		return datatypes.JSON([]byte(`{"error":"detail encoding failed"}`))
	}
	return datatypes.JSON(b)
}

func (d *DB) CreatePolicyVersion(policy *PolicySet, assignment *PolicyAssignment) error {
	if policy.OrganizationID == 0 || strings.TrimSpace(policy.Name) == "" || len(policy.Rules) == 0 {
		return errors.New("policy organization, name and rules are required")
	}
	if policy.Mode != PolicyModeMonitor && policy.Mode != PolicyModeEnforce {
		return errors.New("policy mode must be monitor or enforce")
	}
	sum := sha256.Sum256(policy.Rules)
	policy.DocumentSHA256 = hex.EncodeToString(sum[:])
	return d.Write(func(tx *gorm.DB) error {
		var maxVersion int
		if err := tx.Model(&PolicySet{}).Where("organization_id = ? AND name = ?", policy.OrganizationID, policy.Name).Select("COALESCE(MAX(version), 0)").Scan(&maxVersion).Error; err != nil {
			return err
		}
		policy.ID = 0
		policy.Version = maxVersion + 1
		if err := tx.Create(policy).Error; err != nil {
			return err
		}
		if assignment != nil {
			assignment.ID = 0
			assignment.PolicySetID = policy.ID
			assignment.OrganizationID = policy.OrganizationID
			if err := tx.Create(assignment).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// ListPolicyAssignments returns every policy assignment in an organization,
// including disabled ones, newest first. Callers join policy, connector and
// mailbox names for display.
func (d *DB) ListPolicyAssignments(orgID uint) ([]PolicyAssignment, error) {
	if orgID == 0 {
		return nil, nil
	}
	var assignments []PolicyAssignment
	err := d.Where("organization_id = ?", orgID).Order("created_at DESC, id DESC").Find(&assignments).Error
	return assignments, err
}

// SetPolicyAssignmentEnabled enables or disables one assignment. The update is
// scoped to the organization and returns gorm.ErrRecordNotFound when the
// assignment does not exist there.
func (d *DB) SetPolicyAssignmentEnabled(orgID, assignmentID uint, enabled bool) error {
	if orgID == 0 || assignmentID == 0 {
		return errors.New("organization and assignment are required")
	}
	return d.Write(func(tx *gorm.DB) error {
		var assignment PolicyAssignment
		if err := tx.Where("id = ? AND organization_id = ?", assignmentID, orgID).First(&assignment).Error; err != nil {
			return err
		}
		if assignment.Enabled == enabled {
			return nil
		}
		assignment.Enabled = enabled
		return tx.Save(&assignment).Error
	})
}

// ValidatePolicyScope verifies that a connector or mailbox referenced by an
// assignment exists in the organization. When both are supplied the mailbox
// must belong to the connector.
func (d *DB) ValidatePolicyScope(orgID, connectorID, mailboxID uint) error {
	if orgID == 0 {
		return errors.New("organization is required")
	}
	if connectorID != 0 {
		var count int64
		if err := d.Model(&Connector{}).Where("id = ? AND organization_id = ?", connectorID, orgID).Count(&count).Error; err != nil {
			return err
		}
		if count == 0 {
			return fmt.Errorf("connector %d does not belong to this organization", connectorID)
		}
	}
	if mailboxID != 0 {
		var mailbox ManagedMailbox
		if err := d.Where("id = ? AND organization_id = ?", mailboxID, orgID).First(&mailbox).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("mailbox %d does not belong to this organization", mailboxID)
			}
			return err
		}
		if connectorID != 0 && mailbox.ConnectorID != connectorID {
			return fmt.Errorf("mailbox %d does not belong to connector %d", mailboxID, connectorID)
		}
	}
	return nil
}

// ListDetectionFeedback returns recent analyst dispositions for an organization,
// newest first. A non-positive limit defaults to 100 and is capped at 500.
func (d *DB) ListDetectionFeedback(orgID uint, limit int) ([]DetectionFeedback, error) {
	if orgID == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	var entries []DetectionFeedback
	err := d.Where("organization_id = ?", orgID).Order("created_at DESC, id DESC").Limit(limit).Find(&entries).Error
	return entries, err
}

// ResolvePolicy returns the enabled policy that applies to a connector/mailbox.
//
// Precedence, highest first:
//  1. assignment scope specificity (mailbox > connector > organization);
//  2. policy priority (lower number wins);
//  3. newest immutable version.
//
// Specificity deliberately outranks version: a mailbox-targeted assignment is
// an explicit operator decision and must not silently lose to a newer
// organization-wide policy (which could be monitor-only). Stale, overly
// specific assignments are visible and can be disabled on the policies page.
func (d *DB) ResolvePolicy(orgID, connectorID, mailboxID uint) (*PolicySet, error) {
	if orgID == 0 {
		return nil, nil
	}
	type candidate struct {
		PolicySet
		Specificity int
	}
	var rows []candidate
	err := d.Table("policy_sets").
		Select("policy_sets.*, CASE WHEN policy_assignments.mailbox_id != 0 THEN 3 WHEN policy_assignments.connector_id != 0 THEN 2 ELSE 1 END AS specificity").
		Joins("JOIN policy_assignments ON policy_assignments.policy_set_id = policy_sets.id").
		Where("policy_sets.enabled = ? AND policy_assignments.enabled = ? AND policy_assignments.organization_id = ?", true, true, orgID).
		Where("(policy_assignments.connector_id = 0 OR policy_assignments.connector_id = ?)", connectorID).
		Where("(policy_assignments.mailbox_id = 0 OR policy_assignments.mailbox_id = ?)", mailboxID).
		Order("specificity DESC, policy_sets.priority ASC, policy_sets.version DESC, policy_assignments.id DESC").
		Limit(1).Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0].PolicySet, nil
}

func (d *DB) ReplayIngestionEvent(id uint) error {
	return d.Write(func(tx *gorm.DB) error {
		res := tx.Model(&IngestionEvent{}).Where("id = ? AND status IN ?", id, []string{EventStatusFailed, EventStatusDeadLetter, EventStatusCompleted}).Updates(map[string]any{
			"status":          EventStatusPending,
			"attempts":        0,
			"last_error":      "",
			"next_attempt_at": time.Now().UTC(),
			"completed_at":    nil,
			"updated_at":      time.Now().UTC(),
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return fmt.Errorf("event %d is not replayable", id)
		}
		return nil
	})
}

// UpsertNotificationChannel creates or updates a channel keyed by
// (organization_id, name). Re-submitting an edit form without a secret keeps
// the stored secret instead of overwriting it with an encrypted empty string;
// pass a non-empty Secret to rotate it. Endpoint is always written, so an empty
// endpoint explicitly clears it.
func (d *DB) UpsertNotificationChannel(channel *NotificationChannel) error {
	if channel.OrganizationID == 0 || channel.Name == "" || channel.Kind == "" {
		return errors.New("notification organization, name and kind are required")
	}
	updates := map[string]any{
		"kind":       channel.Kind,
		"verdicts":   channel.Verdicts,
		"enabled":    channel.Enabled,
		"updated_at": time.Now().UTC(),
	}
	// Encrypt explicitly: raw EncryptedString values in a clause.Assignments
	// map would bypass the driver.Valuer and could be stored as plaintext.
	endpoint, err := channel.Endpoint.Value()
	if err != nil {
		return err
	}
	updates["endpoint"] = endpoint
	if channel.Secret != "" {
		secret, err := channel.Secret.Value()
		if err != nil {
			return err
		}
		updates["secret"] = secret
	}
	return d.Write(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "organization_id"}, {Name: "name"}},
			DoUpdates: clause.Assignments(updates),
		}).Create(channel).Error
	})
}

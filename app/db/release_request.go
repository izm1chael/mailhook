package db

import (
	"errors"
	"time"

	"gorm.io/gorm"
)

// Release-request lifecycle. Status is the compare-and-set field: an analyst
// decision only applies while the row is still pending.
const (
	ReleaseRequestPending  = "pending"
	ReleaseRequestApproved = "approved"
	ReleaseRequestDenied   = "denied"
)

// Release-request sources.
const (
	ReleaseRequestSourceUser = "user_action"
	ReleaseRequestSourceAuto = "auto_approve"
)

// ReleaseRequestStatuses lists every accepted status, for filters and UI.
func ReleaseRequestStatuses() []string {
	return []string{ReleaseRequestPending, ReleaseRequestApproved, ReleaseRequestDenied}
}

// Audit actions for the end-user self-service and release-request workflow.
// The vocabulary is shared by the scan chain (where a scan exists) and the
// enterprise chain (admin decisions).
const (
	ActionReleaseRequested    = "RELEASE_REQUESTED"
	ActionReleaseApproved     = "RELEASE_APPROVED"
	ActionReleaseDenied       = "RELEASE_DENIED"
	ActionReleaseAutoApproved = "RELEASE_AUTO_APPROVED"
	ActionReleaseRequestFail  = "RELEASE_REQUEST_FAILED"
	ActionPhishReported       = "PHISH_REPORTED"
)

// ErrUserActionAlreadyHandled is returned when a self-service token was
// already consumed. The public page answers it with 409.
var ErrUserActionAlreadyHandled = errors.New("user action token was already used")

// ClaimUserActionToken consumes one token exactly once: the update only
// matches while actioned_at is NULL, and the row count is the CAS result.
// fn runs in the same transaction as the claim, so a release request (or the
// audit row for it) can never be lost after the token was burned. When fn
// returns an error the claim rolls back too.
func (d *DB) ClaimUserActionToken(jti string, now time.Time, fn func(tx *gorm.DB, token *UserActionToken) error) (*UserActionToken, error) {
	var token UserActionToken
	err := d.Write(func(tx *gorm.DB) error {
		res := tx.Model(&UserActionToken{}).
			Where("jti = ? AND actioned_at IS NULL", jti).
			Update("actioned_at", now)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrUserActionAlreadyHandled
		}
		if err := tx.Where("jti = ?", jti).First(&token).Error; err != nil {
			return err
		}
		if fn != nil {
			return fn(tx, &token)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &token, nil
}

// RevertUserActionToken returns a consumed token to usable after the action it
// authorized failed before changing anything. The CAS on claimedAt keeps a
// concurrent (already successful) action intact.
func (d *DB) RevertUserActionToken(id uint, claimedAt time.Time) error {
	return d.Write(func(tx *gorm.DB) error {
		return tx.Model(&UserActionToken{}).
			Where("id = ? AND actioned_at = ?", id, claimedAt).
			Update("actioned_at", nil).Error
	})
}

// DecideReleaseRequest is the CAS that lets exactly one analyst decide a
// pending request. It is organization-scoped so a foreign id is never touched.
func (d *DB) DecideReleaseRequest(orgID, id uint, from, to, actor, note string, now time.Time) (bool, error) {
	decided := false
	err := d.Write(func(tx *gorm.DB) error {
		updates := map[string]any{
			"status": to, "decided_by": actor, "decided_at": now, "updated_at": now,
		}
		if note != "" {
			updates["note"] = note
		}
		res := tx.Model(&ReleaseRequest{}).
			Where("id = ? AND organization_id = ? AND status = ?", id, orgID, from).
			Updates(updates)
		decided = res.RowsAffected == 1
		return res.Error
	})
	return decided, err
}

// RevertReleaseRequest puts a request back to pending after its provider
// action failed, so the analyst can retry or deny it.
func (d *DB) RevertReleaseRequest(id uint, now time.Time) error {
	return d.Write(func(tx *gorm.DB) error {
		return tx.Model(&ReleaseRequest{}).
			Where("id = ? AND status = ?", id, ReleaseRequestApproved).
			Updates(map[string]any{
				"status": ReleaseRequestPending, "decided_by": "", "decided_at": nil, "updated_at": now,
			}).Error
	})
}

// CountApprovedReleaseRequests counts approved releases for one recipient since
// since. The auto-approval policy uses it as a per-recipient daily cap.
func (d *DB) CountApprovedReleaseRequests(orgID uint, recipient string, since time.Time) (int64, error) {
	var n int64
	q := d.Model(&ReleaseRequest{}).
		Where("organization_id = ? AND status = ? AND decided_at >= ?", orgID, ReleaseRequestApproved, since)
	if recipient != "" {
		q = q.Where("requested_by = ?", recipient)
	}
	return n, q.Count(&n).Error
}

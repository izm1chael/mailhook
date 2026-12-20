package db

import (
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
)

const (
	// CampaignMatchWindow is the rolling window in which a new message may
	// join an existing campaign. A campaign is closed by inactivity: the same
	// phish a month later is a new incident, not a continuation.
	CampaignMatchWindow = 7 * 24 * time.Hour

	// campaignCandidateLimit bounds how many campaigns one match query may
	// return. Keys are unique per campaign, so normally at most one row per
	// key matches anyway.
	campaignCandidateLimit = 5
)

// CampaignVerdictRank orders verdicts by severity so a campaign keeps the
// worst verdict any of its members produced.
func CampaignVerdictRank(verdict string) int {
	switch verdict {
	case VerdictMalware:
		return 5
	case VerdictPhish:
		return 4
	case VerdictSuspicious:
		return 3
	case VerdictSpam:
		return 2
	case VerdictClean:
		return 1
	default:
		return 0
	}
}

// CampaignRiskForScan returns the effective 0-100 risk of a scan. Policy
// evaluated scans carry a RiskScore; otherwise the verdict's floor keeps weak
// indicator matching meaningful for deployments without an enterprise policy.
func CampaignRiskForScan(scan *Scan) float64 {
	if scan == nil {
		return 0
	}
	risk := scan.RiskScore
	var floor float64
	switch scan.Verdict {
	case VerdictMalware:
		floor = 90
	case VerdictPhish:
		floor = 80
	case VerdictSuspicious:
		floor = 60
	case VerdictSpam:
		floor = 50
	}
	if floor > risk {
		risk = floor
	}
	return risk
}

// CampaignMemberForScan returns the campaign already owning scan, or nil.
func CampaignMemberForScan(tx *gorm.DB, scanID uint) (*CampaignMember, error) {
	var member CampaignMember
	err := tx.Where("scan_id = ?", scanID).First(&member).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &member, nil
}

// FindCampaignByKeys returns the most recently active campaign in org whose
// key is one of keys. The (organization_id, key, last_seen) index bounds the
// query: one organization, a short key list, a rolling window and a hard limit.
func FindCampaignByKeys(tx *gorm.DB, orgID uint, keys []string, since time.Time) (*Campaign, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	var campaigns []Campaign
	if err := tx.Where("organization_id = ? AND key IN ? AND last_seen >= ?", orgID, keys, since).
		Order("last_seen DESC").Limit(campaignCandidateLimit).Find(&campaigns).Error; err != nil {
		return nil, err
	}
	if len(campaigns) == 0 {
		return nil, nil
	}
	return &campaigns[0], nil
}

// FindCampaign returns one organization-scoped campaign, or nil when it does
// not exist in that organization.
func FindCampaign(tx *gorm.DB, orgID, id uint) (*Campaign, error) {
	var campaign Campaign
	err := tx.Where("organization_id = ?", orgID).First(&campaign, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &campaign, nil
}

// AttachCampaignMember adds scan to campaign and refreshes the rollup fields.
// It is idempotent: an existing membership for the scan is left untouched and
// reported as false, so a rescan never inflates the campaign count.
func AttachCampaignMember(tx *gorm.DB, campaign *Campaign, scan *Scan, indicator string, now time.Time) (bool, error) {
	if campaign == nil || scan == nil || scan.ID == 0 {
		return false, errors.New("campaign and persisted scan are required")
	}
	existing, err := CampaignMemberForScan(tx, scan.ID)
	if err != nil {
		return false, err
	}
	if existing != nil {
		return false, nil
	}
	member := CampaignMember{CampaignID: campaign.ID, ScanID: scan.ID, Indicator: indicator, AddedAt: now}
	if err := tx.Create(&member).Error; err != nil {
		return false, fmt.Errorf("add campaign member: %w", err)
	}
	updates := map[string]any{
		"last_seen":     now,
		"message_count": gorm.Expr("message_count + 1"),
		"updated_at":    now,
	}
	if campaign.FirstSeen.IsZero() || now.Before(campaign.FirstSeen) {
		updates["first_seen"] = now
	}
	if CampaignVerdictRank(scan.Verdict) > CampaignVerdictRank(campaign.Verdict) {
		updates["verdict"] = scan.Verdict
	}
	if risk := CampaignRiskForScan(scan); risk > campaign.Risk {
		updates["risk"] = risk
	}
	if campaign.Status == CampaignStatusPurged {
		updates["status"] = CampaignStatusOpen
	}
	if err := tx.Model(&Campaign{}).Where("id = ?", campaign.ID).Updates(updates).Error; err != nil {
		return false, fmt.Errorf("refresh campaign: %w", err)
	}
	// Keep the caller's copy consistent for the rest of the transaction.
	campaign.LastSeen = now
	campaign.MessageCount++
	if v, ok := updates["verdict"].(string); ok {
		campaign.Verdict = v
	}
	if v, ok := updates["risk"].(float64); ok {
		campaign.Risk = v
	}
	if v, ok := updates["status"].(string); ok {
		campaign.Status = v
	}
	return true, nil
}

// CreateCampaignWithMember inserts a new campaign seeded by scan and attaches
// the scan as its first member. It returns false without an error when the scan
// already belongs to a campaign, so callers can treat a concurrent attach as
// success.
func CreateCampaignWithMember(tx *gorm.DB, campaign *Campaign, scan *Scan, indicator string, now time.Time) (bool, error) {
	if campaign == nil || scan == nil || scan.ID == 0 {
		return false, errors.New("campaign and persisted scan are required")
	}
	existing, err := CampaignMemberForScan(tx, scan.ID)
	if err != nil {
		return false, err
	}
	if existing != nil {
		return false, nil
	}
	campaign.FirstSeen = now
	campaign.LastSeen = now
	campaign.MessageCount = 0
	campaign.Status = CampaignStatusOpen
	if campaign.Verdict == "" {
		campaign.Verdict = scan.Verdict
	}
	if risk := CampaignRiskForScan(scan); risk > campaign.Risk {
		campaign.Risk = risk
	}
	campaign.CreatedAt = now
	campaign.UpdatedAt = now
	if err := tx.Create(campaign).Error; err != nil {
		return false, fmt.Errorf("create campaign: %w", err)
	}
	return AttachCampaignMember(tx, campaign, scan, indicator, now)
}

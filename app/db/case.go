package db

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
)

const (
	// CaseTitleMax bounds a case title in characters. It matches the handler
	// validation so a hook and an API caller cannot store different shapes.
	CaseTitleMax = 255

	// caseEnsureAttempts bounds the retry loop around the unique
	// (link_type, link_id) race. Three attempts is enough: the first loser
	// re-reads the winner, and a persistent failure is a real error.
	caseEnsureAttempts = 3
)

// CaseSeed is the idempotent auto-open request. Details is merged into the
// CASE_AUTO_OPENED audit payload (redacted values only).
type CaseSeed struct {
	OrganizationID uint
	Title          string
	Severity       string
	LinkType       string
	LinkID         uint
	Actor          string
	Details        map[string]any
}

// ValidCaseStatus reports whether status is one of the case lifecycle states.
func ValidCaseStatus(status string) bool {
	switch status {
	case CaseStatusOpen, CaseStatusInvestigating, CaseStatusResolved, CaseStatusClosed:
		return true
	}
	return false
}

// ValidCaseSeverity reports whether severity is one of the four case levels.
func ValidCaseSeverity(severity string) bool {
	switch severity {
	case CaseSeverityLow, CaseSeverityMedium, CaseSeverityHigh, CaseSeverityCritical:
		return true
	}
	return false
}

// ValidCaseLinkType reports whether linkType is a supported evidence type.
func ValidCaseLinkType(linkType string) bool {
	switch linkType {
	case CaseLinkScan, CaseLinkCampaign, CaseLinkATOEvent, CaseLinkReport, CaseLinkAudit:
		return true
	}
	return false
}

// CaseSeverityRank orders severities low -> critical so callers can decide
// whether a new signal is worse than the case's current level.
func CaseSeverityRank(severity string) int {
	switch severity {
	case CaseSeverityCritical:
		return 4
	case CaseSeverityHigh:
		return 3
	case CaseSeverityMedium:
		return 2
	case CaseSeverityLow:
		return 1
	}
	return 0
}

// CaseSeverityForCampaignRisk maps a campaign's 0-100 risk onto case severity:
// >=90 critical, >=75 high, >=50 medium, otherwise low.
func CaseSeverityForCampaignRisk(risk float64) string {
	switch {
	case risk >= 90:
		return CaseSeverityCritical
	case risk >= 75:
		return CaseSeverityHigh
	case risk >= 50:
		return CaseSeverityMedium
	default:
		return CaseSeverityLow
	}
}

// normalized validates a seed and fills defaults. Titles are bounded (not
// rejected) because they are generated from incident keys, not user input.
func (s CaseSeed) normalized() (CaseSeed, error) {
	s.Title = strings.TrimSpace(s.Title)
	if s.Title == "" {
		return s, errors.New("case title is required")
	}
	if runes := []rune(s.Title); len(runes) > CaseTitleMax {
		s.Title = string(runes[:CaseTitleMax])
	}
	s.LinkType = strings.ToLower(strings.TrimSpace(s.LinkType))
	if !ValidCaseLinkType(s.LinkType) {
		return s, fmt.Errorf("invalid case link type %q", s.LinkType)
	}
	if s.LinkID == 0 {
		return s, errors.New("case link id is required")
	}
	s.Severity = strings.ToLower(strings.TrimSpace(s.Severity))
	if s.Severity == "" {
		s.Severity = CaseSeverityMedium
	}
	if !ValidCaseSeverity(s.Severity) {
		return s, fmt.Errorf("invalid case severity %q", s.Severity)
	}
	s.Actor = strings.TrimSpace(s.Actor)
	if s.Actor == "" {
		s.Actor = "system"
	}
	return s, nil
}

// FindCaseForLink returns the organization-scoped case already owning one
// evidence link, or nil. It is the read side of the (link_type, link_id)
// idempotency key.
func FindCaseForLink(gdb *gorm.DB, orgID uint, linkType string, linkID uint) (*Case, error) {
	if gdb == nil || linkID == 0 || !ValidCaseLinkType(linkType) {
		return nil, nil
	}
	var c Case
	err := gdb.Model(&Case{}).
		Joins("JOIN case_links ON case_links.case_id = cases.id").
		Where("case_links.link_type = ? AND case_links.link_id = ? AND cases.organization_id = ?",
			linkType, linkID, orgID).
		Order("cases.id ASC").First(&c).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// FindCase returns one organization-scoped case, or nil when it does not
// exist in that organization. A cross-organization id is indistinguishable
// from a missing one.
func FindCase(gdb *gorm.DB, orgID, id uint) (*Case, error) {
	if gdb == nil || id == 0 {
		return nil, nil
	}
	var c Case
	err := gdb.Where("id = ? AND organization_id = ?", id, orgID).First(&c).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// LoadCaseTags batch-loads the tags of many cases in one query, keyed by case
// id. The list view uses it to avoid one query per row.
func LoadCaseTags(gdb *gorm.DB, caseIDs []uint) (map[uint][]string, error) {
	out := make(map[uint][]string, len(caseIDs))
	if gdb == nil || len(caseIDs) == 0 {
		return out, nil
	}
	var rows []CaseTag
	if err := gdb.Where("case_id IN ?", caseIDs).Order("case_id ASC, tag ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.CaseID] = append(out[row.CaseID], row.Tag)
	}
	return out, nil
}

// BumpCaseUpdated moves a case to the top of the updated_at ordering after a
// note/link/tag change. It runs inside the caller's transaction when one is
// supplied.
func BumpCaseUpdated(gdb *gorm.DB, caseID uint, now time.Time) error {
	if gdb == nil || caseID == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return gdb.Model(&Case{}).Where("id = ?", caseID).UpdateColumn("updated_at", now).Error
}

// EnsureCaseForLink is the idempotent incident-grouping primitive used by the
// campaign and ATO hooks. An existing link returns its case (raising severity
// when the new signal is worse); otherwise the case, its evidence link and the
// CASE_AUTO_OPENED audit row are written in one transaction.
//
// Postgres can run two of these concurrently: the loser of the unique
// (link_type, link_id) insert retries and resolves the winner's case. SQLite is
// already serialized by DB.Write's write mutex, so the retry there only covers
// a second process sharing the file.
func EnsureCaseForLink(gdb *DB, seed CaseSeed) (*Case, error) {
	if gdb == nil {
		return nil, errors.New("database is required")
	}
	seed, err := seed.normalized()
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 0; attempt < caseEnsureAttempts; attempt++ {
		c, err := gdb.ensureCaseOnce(seed)
		if err == nil {
			return c, nil
		}
		lastErr = err
		if !isUniqueViolation(err) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("ensure case for %s %d after %d attempts: %w",
		seed.LinkType, seed.LinkID, caseEnsureAttempts, lastErr)
}

// ensureCaseOnce performs one attempt in its own write transaction. The link
// lookup runs inside the transaction so a retry after a lost race sees the
// committed winner.
func (d *DB) ensureCaseOnce(seed CaseSeed) (*Case, error) {
	now := time.Now().UTC()
	var out *Case
	err := d.Write(func(tx *gorm.DB) error {
		var link CaseLink
		err := tx.Where("link_type = ? AND link_id = ?", seed.LinkType, seed.LinkID).First(&link).Error
		if err == nil {
			var c Case
			if err := tx.First(&c, link.CaseID).Error; err != nil {
				return err
			}
			// A link id is globally unique per type, so a case in another
			// organization means the evidence was mis-linked. Refuse instead
			// of leaking it across tenants.
			if c.OrganizationID != seed.OrganizationID {
				return fmt.Errorf("case link %s %d belongs to organization %d",
					seed.LinkType, seed.LinkID, c.OrganizationID)
			}
			if err := upgradeCaseSeverityTx(tx, &c, seed, now); err != nil {
				return err
			}
			out = &c
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}

		c := Case{
			OrganizationID: seed.OrganizationID,
			Title:          seed.Title,
			Status:         CaseStatusOpen,
			Severity:       seed.Severity,
			CreatedBy:      seed.Actor,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := tx.Create(&c).Error; err != nil {
			return err
		}
		if err := tx.Create(&CaseLink{
			CaseID: c.ID, LinkType: seed.LinkType, LinkID: seed.LinkID,
			AddedBy: seed.Actor, CreatedAt: now,
		}).Error; err != nil {
			return err
		}
		details := map[string]any{
			"title": seed.Title, "severity": seed.Severity,
			"link_type": seed.LinkType, "link_id": seed.LinkID,
		}
		for key, value := range seed.Details {
			if _, exists := details[key]; !exists {
				details[key] = value
			}
		}
		if err := tx.Create(&EnterpriseAuditLog{
			OrganizationID: seed.OrganizationID,
			Actor:          seed.Actor,
			Action:         ActionCaseAutoOpened,
			ResourceType:   "case",
			ResourceID:     strconv.FormatUint(uint64(c.ID), 10),
			Details:        AuditDetails(details),
			CreatedAt:      now,
		}).Error; err != nil {
			return err
		}
		out = &c
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// upgradeCaseSeverityTx raises a case to the seed's severity when it is worse
// and records the field transition. It is a no-op for equal or weaker signals.
func upgradeCaseSeverityTx(tx *gorm.DB, c *Case, seed CaseSeed, now time.Time) error {
	if CaseSeverityRank(seed.Severity) <= CaseSeverityRank(c.Severity) {
		return nil
	}
	old := c.Severity
	if err := tx.Model(&Case{}).Where("id = ?", c.ID).
		Updates(map[string]any{"severity": seed.Severity, "updated_at": now}).Error; err != nil {
		return err
	}
	c.Severity = seed.Severity
	c.UpdatedAt = now
	return tx.Create(&EnterpriseAuditLog{
		OrganizationID: c.OrganizationID,
		Actor:          seed.Actor,
		Action:         ActionCaseUpdated,
		ResourceType:   "case",
		ResourceID:     strconv.FormatUint(uint64(c.ID), 10),
		Details: AuditDetails(map[string]any{
			"field": "severity", "old": old, "new": seed.Severity, "reason": "auto",
		}),
		CreatedAt: now,
	}).Error
}

// isUniqueViolation recognizes a unique-constraint failure on both dialects
// without depending on a driver-specific error type. GORM's translated error
// is checked first for deployments that enable it.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") ||
		strings.Contains(message, "duplicate key") ||
		strings.Contains(message, "unique failed")
}

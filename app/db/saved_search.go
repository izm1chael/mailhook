package db

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ErrDuplicateName is returned when a user already owns a saved search with
// the requested name (names are unique per organization and owner).
var ErrDuplicateName = errors.New("a saved search with that name already exists")

// Bounds for a canonical saved-search query. The total matches
// SavedSearch.Query's storage limit; per-key bounds keep one filter from
// consuming the whole budget.
const (
	SavedSearchMaxQueryLen = 2048
	savedSearchMaxQ        = 512
	savedSearchMaxValue    = 256
)

// savedSearchFilterKeys is exactly the vocabulary applyScanFilters understands.
// A key outside this set would silently do nothing when the search is applied,
// so it is rejected at save time instead.
var savedSearchFilterKeys = map[string]bool{
	"status": true, "verdict": true, "source": true, "account": true,
	"from": true, "to": true, "subject": true, "message_id": true,
	"q": true, "body": true, "from_date": true, "to_date": true,
}

var savedSearchStatuses = map[string]bool{
	StatusInbox: true, StatusQuarantined: true, StatusReleased: true,
	StatusDeleted: true, StatusLearnedHam: true, StatusLearnedSpam: true,
}

var savedSearchVerdicts = map[string]bool{
	VerdictClean: true, VerdictSpam: true, VerdictPhish: true,
	VerdictMalware: true, VerdictSuspicious: true,
}

// CanonicalScanFilterQuery validates a raw scan-filter query string and returns
// its canonical form: only supported keys, one non-empty bounded value each,
// page/page_size stripped, enum values normalized and keys sorted by
// url.Values.Encode. An empty raw query is valid and canonicalizes to "".
func CanonicalScanFilterQuery(raw string) (string, error) {
	return canonicalScanFilterQuery(raw, false)
}

// RevalidateSavedSearchQuery canonicalizes a stored query at apply time. Keys
// this build no longer knows are dropped instead of failing the whole search,
// so a saved search stays usable when filters are added or retired.
func RevalidateSavedSearchQuery(raw string) (string, error) {
	return canonicalScanFilterQuery(raw, true)
}

func canonicalScanFilterQuery(raw string, ignoreUnknown bool) (string, error) {
	raw = strings.TrimPrefix(strings.TrimSpace(raw), "?")
	if raw == "" {
		return "", nil
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", fmt.Errorf("invalid query: %w", err)
	}
	canonical := url.Values{}
	for key, vals := range values {
		// Pagination is a view position, not part of a saved filter.
		if key == "page" || key == "page_size" {
			continue
		}
		if !savedSearchFilterKeys[key] {
			if ignoreUnknown {
				continue
			}
			return "", fmt.Errorf("unsupported filter %q", key)
		}
		if len(vals) != 1 {
			return "", fmt.Errorf("filter %q must be given exactly once", key)
		}
		value := vals[0]
		if value == "" {
			return "", fmt.Errorf("filter %q must not be empty", key)
		}
		if strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return "", fmt.Errorf("filter %q contains control characters", key)
		}
		// body is a flag, not free text: the checkbox sends 1, API clients may
		// send true. A falsey value is dropped so "body=0" canonicalizes the
		// same as no body key at all.
		if key == "body" {
			normalized, keep, err := normalizeSavedSearchBody(value)
			if err != nil {
				return "", err
			}
			if keep {
				canonical.Set(key, normalized)
			}
			continue
		}
		limit := savedSearchMaxValue
		if key == "q" {
			limit = savedSearchMaxQ
		}
		if len(value) > limit {
			return "", fmt.Errorf("filter %q exceeds %d characters", key, limit)
		}
		if value, err = normalizeSavedSearchValue(key, value); err != nil {
			return "", err
		}
		canonical.Set(key, value)
	}
	encoded := canonical.Encode()
	if len(encoded) > SavedSearchMaxQueryLen {
		return "", fmt.Errorf("query exceeds %d characters", SavedSearchMaxQueryLen)
	}
	return encoded, nil
}

// normalizeSavedSearchValue validates enum and date filters and returns the
// form applyScanFilters interprets: case-insensitive enums are upper-cased
// (status/verdict) or lower-cased (source), dates must be strict YYYY-MM-DD.
func normalizeSavedSearchValue(key, value string) (string, error) {
	switch key {
	case "status":
		v := strings.ToUpper(value)
		if !savedSearchStatuses[v] {
			return "", fmt.Errorf("invalid status %q", value)
		}
		return v, nil
	case "verdict":
		v := strings.ToUpper(value)
		if !savedSearchVerdicts[v] {
			return "", fmt.Errorf("invalid verdict %q", value)
		}
		return v, nil
	case "source":
		v := strings.ToLower(value)
		if v != SourceBackfill {
			return "", fmt.Errorf("invalid source %q", value)
		}
		return v, nil
	case "from_date", "to_date":
		if len(value) != len("2006-01-02") || value[4] != '-' || value[7] != '-' {
			return "", fmt.Errorf("%s must be YYYY-MM-DD", key)
		}
		if _, err := time.Parse("2006-01-02", value); err != nil {
			return "", fmt.Errorf("%s must be YYYY-MM-DD", key)
		}
		return value, nil
	}
	return value, nil
}

// normalizeSavedSearchBody canonicalizes the body-search flag. It reports
// whether the key should be kept in the canonical query.
func normalizeSavedSearchBody(value string) (string, bool, error) {
	switch strings.ToLower(value) {
	case "1", "true":
		return "1", true, nil
	case "0", "false":
		return "", false, nil
	default:
		return "", false, fmt.Errorf("invalid body %q (want 1 or 0)", value)
	}
}

// CreateSavedSearch inserts s. A duplicate (organization, owner, name) is
// reported as ErrDuplicateName instead of a driver-specific constraint error.
func (d *DB) CreateSavedSearch(s *SavedSearch) error {
	var affected int64
	err := d.Write(func(tx *gorm.DB) error {
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(s)
		affected = res.RowsAffected
		return res.Error
	})
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrDuplicateName
	}
	return nil
}

// ListSavedSearchesForUser returns the caller's own searches plus every search
// shared inside the same organization, ordered for display: unshared first
// (shared ASC), then by name.
func (d *DB) ListSavedSearchesForUser(orgID, ownerID uint) ([]SavedSearch, error) {
	var rows []SavedSearch
	err := d.Where("organization_id = ? AND (owner_id = ? OR shared = ?)", orgID, ownerID, true).
		Order("shared ASC").Order("name ASC").
		Find(&rows).Error
	return rows, err
}

// GetSavedSearch loads one search scoped to its organization. A search from
// another organization is indistinguishable from a missing one.
func (d *DB) GetSavedSearch(orgID, id uint) (*SavedSearch, error) {
	var s SavedSearch
	if err := d.Where("id = ? AND organization_id = ?", id, orgID).First(&s).Error; err != nil {
		return nil, err
	}
	return &s, nil
}

// UpdateSavedSearch persists the mutable fields of s, scoped to orgID, and
// reloads the row (including UpdatedAt). It returns gorm.ErrRecordNotFound when
// the row does not exist in that organization.
func (d *DB) UpdateSavedSearch(orgID uint, s *SavedSearch) error {
	return d.Write(func(tx *gorm.DB) error {
		// Report a rename collision as ErrDuplicateName instead of a
		// driver-specific constraint error. The unique index remains the
		// authority; this check runs inside the serialized write transaction.
		var existing int64
		if err := tx.Model(&SavedSearch{}).
			Where("organization_id = ? AND owner_id = ? AND name = ? AND id <> ?", orgID, s.OwnerID, s.Name, s.ID).
			Count(&existing).Error; err != nil {
			return err
		}
		if existing > 0 {
			return ErrDuplicateName
		}
		res := tx.Model(&SavedSearch{}).
			Where("id = ? AND organization_id = ?", s.ID, orgID).
			Updates(map[string]any{
				"name": s.Name, "query": s.Query, "shared": s.Shared, "updated_at": time.Now(),
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}
		return tx.Where("id = ? AND organization_id = ?", s.ID, orgID).First(s).Error
	})
}

// DeleteSavedSearch removes one search scoped to its organization. A
// cross-organization id returns gorm.ErrRecordNotFound.
func (d *DB) DeleteSavedSearch(orgID, id uint) error {
	return d.Write(func(tx *gorm.DB) error {
		res := tx.Where("id = ? AND organization_id = ?", id, orgID).Delete(&SavedSearch{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}
		return nil
	})
}

// Enterprise audit actions for saved searches.
const (
	ActionSavedSearchCreated = "SAVED_SEARCH_CREATED"
	ActionSavedSearchUpdated = "SAVED_SEARCH_UPDATED"
	ActionSavedSearchDeleted = "SAVED_SEARCH_DELETED"
)

// SavedSearchAuditDetails builds the redacted audit payload for a saved
// search: the name, sharing flag, the filter keys (never their values) and a
// digest of the canonical query. Audit rows must not leak what was searched.
func SavedSearchAuditDetails(s *SavedSearch) AuditJSON {
	keys := make([]string, 0)
	if values, err := url.ParseQuery(s.Query); err == nil {
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
	}
	sum := sha256.Sum256([]byte(s.Query))
	return AuditDetails(map[string]any{
		"name":         s.Name,
		"shared":       s.Shared,
		"filters":      keys,
		"query_sha256": hex.EncodeToString(sum[:]),
	})
}

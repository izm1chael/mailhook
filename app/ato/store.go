package ato

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
)

// ErrInvalidStatus is returned for an ATO action other than acknowledge or
// resolve.
var ErrInvalidStatus = errors.New("ato: status must be acknowledged or resolved")

// ErrEventResolved is returned when an action targets an already resolved
// event.
var ErrEventResolved = errors.New("ato: event is already resolved")

// UpsertSignals persists detected signals with (mailbox, kind, fingerprint)
// deduplication: a repeat observation only refreshes LastSeen and raises
// severity/risk (never lowers them). It returns every touched event so the
// caller can run correlation on exactly what changed.
func UpsertSignals(gdb *db.DB, connectorID uint, mailbox db.ManagedMailbox, provider string, signals []Signal, now time.Time) ([]db.ATOEvent, error) {
	touched := make([]db.ATOEvent, 0, len(signals))
	if len(signals) == 0 {
		return touched, nil
	}
	err := gdb.Write(func(tx *gorm.DB) error {
		for _, signal := range signals {
			var existing db.ATOEvent
			err := tx.Where("mailbox_id = ? AND kind = ? AND fingerprint = ?",
				mailbox.ID, signal.Kind, signal.Fingerprint).First(&existing).Error
			switch {
			case err == nil:
				updates := map[string]any{"last_seen": now, "updated_at": now}
				if severityRank(signal.Severity) > severityRank(existing.Severity) {
					updates["severity"] = signal.Severity
					existing.Severity = signal.Severity
				}
				if signal.Score > existing.RiskScore {
					updates["risk_score"] = signal.Score
					existing.RiskScore = signal.Score
				}
				if err := tx.Model(&existing).Updates(updates).Error; err != nil {
					return err
				}
				existing.LastSeen = now
				touched = append(touched, existing)
			case errors.Is(err, gorm.ErrRecordNotFound):
				event := db.ATOEvent{
					OrganizationID: mailbox.OrganizationID,
					ConnectorID:    connectorID,
					MailboxID:      mailbox.ID,
					MailboxAddress: mailbox.Address,
					Provider:       provider,
					Kind:           signal.Kind,
					Severity:       signal.Severity,
					RiskScore:      signal.Score,
					Fingerprint:    signal.Fingerprint,
					Details:        db.JSONDetails(signal.Details),
					FirstSeen:      now,
					LastSeen:       now,
					Status:         db.ATOStatusOpen,
				}
				if err := tx.Create(&event).Error; err != nil {
					return err
				}
				touched = append(touched, event)
			default:
				return err
			}
		}
		return nil
	})
	return touched, err
}

// SavePollState upserts the per-mailbox poll cursor/health row.
func SavePollState(gdb *db.DB, state *db.ATOPollState) error {
	return gdb.Write(func(tx *gorm.DB) error {
		var existing db.ATOPollState
		err := tx.Where("connector_id = ? AND mailbox_id = ?", state.ConnectorID, state.MailboxID).
			First(&existing).Error
		switch {
		case err == nil:
			state.ID = existing.ID
			state.CreatedAt = existing.CreatedAt
			if state.LastSuccessAt == nil {
				state.LastSuccessAt = existing.LastSuccessAt
			}
			if state.MailboxAddress == "" {
				state.MailboxAddress = existing.MailboxAddress
			}
			return tx.Save(state).Error
		case errors.Is(err, gorm.ErrRecordNotFound):
			return tx.Create(state).Error
		default:
			return err
		}
	})
}

// LoadPollState returns the per-mailbox poll cursor/health row, or nil when the
// mailbox has never been polled.
func LoadPollState(gdb *db.DB, connectorID, mailboxID uint) (*db.ATOPollState, error) {
	var state db.ATOPollState
	err := gdb.Where("connector_id = ? AND mailbox_id = ?", connectorID, mailboxID).First(&state).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &state, nil
}

// ListPollStates returns the ATO health rows of one organization.
func ListPollStates(gdb *db.DB, orgID uint, limit int) ([]db.ATOPollState, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var states []db.ATOPollState
	err := gdb.Where("organization_id = ?", orgID).Order("status DESC, updated_at DESC").Limit(limit).Find(&states).Error
	return states, err
}

// EventFilter bounds and scopes an ATO event listing.
type EventFilter struct {
	OrganizationID uint
	Status         string
	Severity       string
	Kind           string
	Mailbox        string
	From           *time.Time
	To             *time.Time
	Limit          int
	Offset         int
}

// ListEvents returns one page of ATO events and the total matching count.
func ListEvents(gdb *db.DB, filter EventFilter) ([]db.ATOEvent, int64, error) {
	if filter.Limit <= 0 || filter.Limit > 200 {
		filter.Limit = 50
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	query := gdb.Model(&db.ATOEvent{}).Where("organization_id = ?", filter.OrganizationID)
	if filter.Status != "" {
		query = query.Where("status = ?", filter.Status)
	}
	if filter.Severity != "" {
		query = query.Where("severity = ?", filter.Severity)
	}
	if filter.Kind != "" {
		query = query.Where("kind = ?", filter.Kind)
	}
	if filter.Mailbox != "" {
		query = query.Where(db.LikeClause(query, "mailbox_address"), "%"+escapeLike(filter.Mailbox)+"%")
	}
	if filter.From != nil {
		query = query.Where("last_seen >= ?", *filter.From)
	}
	if filter.To != nil {
		query = query.Where("last_seen <= ?", *filter.To)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var events []db.ATOEvent
	err := query.Order("last_seen DESC, id DESC").Limit(filter.Limit).Offset(filter.Offset).Find(&events).Error
	return events, total, err
}

// MailboxSummary is the per-mailbox ATO card shown above the event list.
type MailboxSummary struct {
	MailboxID      uint      `gorm:"column:mailbox_id"`
	MailboxAddress string    `gorm:"column:mailbox_address"`
	Total          int64     `gorm:"column:total"`
	Open           int64     `gorm:"column:open_count"`
	Acknowledged   int64     `gorm:"column:acknowledged_count"`
	Resolved       int64     `gorm:"column:resolved_count"`
	Critical       int64     `gorm:"column:critical_count"`
	High           int64     `gorm:"column:high_count"`
	LastSeen       time.Time `gorm:"column:last_seen"`
}

// SummarizeMailboxes aggregates open ATO exposure per mailbox.
func SummarizeMailboxes(gdb *db.DB, orgID uint) ([]MailboxSummary, error) {
	// MAX(last_seen) is text on SQLite and time.Time on Postgres, so the
	// aggregate is scanned raw and normalized afterwards.
	type summaryRow struct {
		MailboxID      uint   `gorm:"column:mailbox_id"`
		MailboxAddress string `gorm:"column:mailbox_address"`
		Total          int64  `gorm:"column:total"`
		Open           int64  `gorm:"column:open_count"`
		Acknowledged   int64  `gorm:"column:acknowledged_count"`
		Resolved       int64  `gorm:"column:resolved_count"`
		Critical       int64  `gorm:"column:critical_count"`
		High           int64  `gorm:"column:high_count"`
		LastSeen       string `gorm:"column:last_seen"`
	}
	var raw []summaryRow
	lastSeenExpr := "MAX(last_seen)"
	if gdb.Dialect().Name() == db.PostgresDriver {
		// Postgres returns a time.Time for MAX(timestamptz); render it as
		// RFC3339 text so both backends share the string parser below.
		lastSeenExpr = `to_char(MAX(last_seen) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`
	}
	err := gdb.Model(&db.ATOEvent{}).
		Select(`mailbox_id, mailbox_address,
			COUNT(*) AS total,
			COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0) AS open_count,
			COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0) AS acknowledged_count,
			COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0) AS resolved_count,
			COALESCE(SUM(CASE WHEN severity = ? THEN 1 ELSE 0 END), 0) AS critical_count,
			COALESCE(SUM(CASE WHEN severity = ? THEN 1 ELSE 0 END), 0) AS high_count,
			`+lastSeenExpr+` AS last_seen`,
			db.ATOStatusOpen, db.ATOStatusAcknowledged, db.ATOStatusResolved,
			db.ATOSeverityCritical, db.ATOSeverityHigh).
		Where("organization_id = ?", orgID).
		Group("mailbox_id, mailbox_address").
		Order("MAX(last_seen) DESC").
		Scan(&raw).Error
	if err != nil {
		return nil, err
	}
	rows := make([]MailboxSummary, 0, len(raw))
	for _, row := range raw {
		rows = append(rows, MailboxSummary{
			MailboxID: row.MailboxID, MailboxAddress: row.MailboxAddress, Total: row.Total,
			Open: row.Open, Acknowledged: row.Acknowledged, Resolved: row.Resolved,
			Critical: row.Critical, High: row.High, LastSeen: parseStoredTime(row.LastSeen),
		})
	}
	return rows, nil
}

// parseStoredTime accepts the RFC3339 or SQLite space-separated timestamp text
// that the driver returns for an aggregate of a time column.
func parseStoredTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

// SetEventStatus acknowledges or resolves one event and writes the matching
// enterprise audit row in the same transaction.
func SetEventStatus(gdb *db.DB, orgID, id uint, status, actor string, now time.Time) (*db.ATOEvent, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != db.ATOStatusAcknowledged && status != db.ATOStatusResolved {
		return nil, ErrInvalidStatus
	}
	if actor == "" {
		actor = "system"
	}
	var event db.ATOEvent
	err := gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Where("id = ? AND organization_id = ?", id, orgID).First(&event).Error; err != nil {
			return err
		}
		if event.Status == db.ATOStatusResolved {
			return ErrEventResolved
		}
		updates := map[string]any{"status": status, "updated_at": now}
		action := db.ActionATOAcknowledged
		if status == db.ATOStatusResolved {
			updates["resolved_by"] = actor
			updates["resolved_at"] = now
			action = db.ActionATOResolved
		}
		if err := tx.Model(&event).Updates(updates).Error; err != nil {
			return err
		}
		event.Status = status
		if status == db.ATOStatusResolved {
			event.ResolvedBy = actor
			event.ResolvedAt = &now
		}
		return tx.Create(&db.EnterpriseAuditLog{
			OrganizationID: orgID,
			Actor:          actor,
			Action:         action,
			ResourceType:   "ato_event",
			ResourceID:     strconv.FormatUint(uint64(id), 10),
			Details: db.AuditDetails(map[string]any{
				"kind": event.Kind, "mailbox": event.MailboxAddress, "severity": event.Severity,
			}),
			CreatedAt: now,
		}).Error
	})
	if err != nil {
		return nil, err
	}
	return &event, nil
}

func severityRank(severity string) int {
	switch severity {
	case db.ATOSeverityCritical:
		return 4
	case db.ATOSeverityHigh:
		return 3
	case db.ATOSeverityMedium:
		return 2
	case db.ATOSeverityLow:
		return 1
	default:
		return 0
	}
}

func escapeLike(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return replacer.Replace(value)
}

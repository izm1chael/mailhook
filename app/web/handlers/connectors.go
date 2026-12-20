package handlers

import (
	"net/http"
	"time"

	"github.com/izm1chael/mailhook/db"
)

// ConnectorStatusHandler exposes non-secret operational state for the dashboard
// and automation. Credentials, cursors and client-state values are never returned.
type ConnectorStatusHandler struct {
	gdb *db.DB
}

func NewConnectorStatusHandler(gdb *db.DB) *ConnectorStatusHandler {
	return &ConnectorStatusHandler{gdb: gdb}
}

type connectorStatusResponse struct {
	ID                 uint       `json:"id"`
	OrganizationID     uint       `json:"organization_id"`
	Organization       string     `json:"organization"`
	Provider           string     `json:"provider"`
	Name               string     `json:"name"`
	Mode               string     `json:"mode"`
	Enabled            bool       `json:"enabled"`
	Status             string     `json:"status"`
	Message            string     `json:"message,omitempty"`
	MailboxCount       int64      `json:"mailbox_count"`
	LastSyncAt         *time.Time `json:"last_sync_at,omitempty"`
	LastSuccessAt      *time.Time `json:"last_success_at,omitempty"`
	LastFailureAt      *time.Time `json:"last_failure_at,omitempty"`
	ThrottledUntil     *time.Time `json:"throttled_until,omitempty"`
	SubscriptionExpiry *time.Time `json:"subscription_expiry,omitempty"`
}

// List returns connector health and subscription freshness for the caller's
// organization only.
func (h *ConnectorStatusHandler) List(w http.ResponseWriter, r *http.Request) {
	var connectors []db.Connector
	if err := h.gdb.Where("organization_id = ?", requestOrgID(r)).Order("organization_id, provider, name").Find(&connectors).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "connector query failed"})
		return
	}
	out := make([]connectorStatusResponse, 0, len(connectors))
	for _, connector := range connectors {
		row := connectorStatusResponse{
			ID:             connector.ID,
			OrganizationID: connector.OrganizationID,
			Provider:       connector.Provider,
			Name:           connector.Name,
			Mode:           connector.Mode,
			Enabled:        connector.Enabled,
			Status:         connector.Status,
			Message:        connector.LastError,
			LastSyncAt:     connector.LastSyncAt,
		}
		var org db.Organization
		if err := h.gdb.First(&org, connector.OrganizationID).Error; err == nil {
			row.Organization = org.Name
		}
		_ = h.gdb.Model(&db.ManagedMailbox{}).Where("connector_id = ? AND enabled = ?", connector.ID, true).Count(&row.MailboxCount).Error
		var health db.ConnectorHealth
		if err := h.gdb.First(&health, "connector_id = ?", connector.ID).Error; err == nil {
			if health.Status != "" {
				row.Status = health.Status
			}
			if health.Message != "" {
				row.Message = health.Message
			}
			row.LastSuccessAt = health.LastSuccessAt
			row.LastFailureAt = health.LastFailureAt
			row.ThrottledUntil = health.ThrottledUntil
		}
		var sub db.ProviderSubscription
		if err := h.gdb.Where("connector_id = ? AND status = ?", connector.ID, "active").Order("expires_at desc").First(&sub).Error; err == nil {
			row.SubscriptionExpiry = &sub.ExpiresAt
		}
		out = append(out, row)
	}
	respondJSON(w, http.StatusOK, out)
}

package enterprise

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/connectors/microsoft365"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/util"
	"gorm.io/datatypes"
)

// MicrosoftWebhookHandler validates Graph webhook challenges and durably queues
// notifications before acknowledging them. Provider API work happens in workers.
type MicrosoftWebhookHandler struct {
	gdb  *db.DB
	log  *slog.Logger
	wake func()
}

func NewMicrosoftWebhookHandler(gdb *db.DB, log *slog.Logger, wake func()) *MicrosoftWebhookHandler {
	return &MicrosoftWebhookHandler{gdb: gdb, log: log, wake: wake}
}

func (h *MicrosoftWebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if token := r.URL.Query().Get("validationToken"); token != "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(token)) // #nosec G705 -- Content-Type is text/plain, and token is only echoed, not rendered as HTML
		return
	}
	if h.gdb == nil {
		http.Error(w, "connector store unavailable", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var batch microsoft365.NotificationCollection
	if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
		http.Error(w, "invalid notification payload", http.StatusBadRequest)
		return
	}
	for _, notification := range batch.Value {
		if err := h.enqueue(notification); err != nil {
			h.log.Warn("microsoft graph notification rejected", "subscription", util.LogSafe(notification.SubscriptionID), "err", util.LogSafe(err.Error()))
		}
	}
	w.WriteHeader(http.StatusAccepted)
	if h.wake != nil {
		h.wake()
	}
}

func (h *MicrosoftWebhookHandler) enqueue(notification microsoft365.Notification) error {
	if notification.SubscriptionID == "" {
		return fmt.Errorf("subscription id is missing")
	}
	var sub db.ProviderSubscription
	if err := h.gdb.Where("external_id = ? AND status = ?", notification.SubscriptionID, "active").First(&sub).Error; err != nil {
		return fmt.Errorf("unknown subscription: %w", err)
	}
	if notification.TenantID != "" {
		var credential db.OAuthCredential
		if err := h.gdb.Select("connector_id", "tenant_id").First(&credential, "connector_id = ?", sub.ConnectorID).Error; err != nil {
			return fmt.Errorf("load connector tenant: %w", err)
		}
		if !strings.EqualFold(strings.TrimSpace(credential.TenantID), strings.TrimSpace(notification.TenantID)) {
			return fmt.Errorf("tenant id mismatch")
		}
	}
	expected := []byte(string(sub.ClientState))
	actual := []byte(notification.ClientState)
	if len(expected) == 0 || len(expected) != len(actual) || subtle.ConstantTimeCompare(expected, actual) != 1 {
		return fmt.Errorf("client state mismatch")
	}
	payload, err := json.Marshal(notification)
	if err != nil {
		return err
	}
	eventType := notification.ChangeType
	if notification.LifecycleEvent != "" {
		eventType = "lifecycle:" + notification.LifecycleEvent
	}
	if eventType == "" {
		eventType = "changed"
	}
	externalID := notificationID(notification)
	_, err = h.gdb.EnqueueIngestionEvent(&db.IngestionEvent{
		ConnectorID:     sub.ConnectorID,
		MailboxID:       sub.MailboxID,
		Provider:        connectors.ProviderMicrosoft365,
		ExternalEventID: externalID,
		EventType:       eventType,
		Payload:         datatypes.JSON(payload),
		Status:          db.EventStatusPending,
		NextAttemptAt:   time.Now(),
	})
	return err
}

func notificationID(n microsoft365.Notification) string {
	parts := []string{n.SubscriptionID, n.Resource, n.ChangeType, n.LifecycleEvent, n.ResourceData.ID, n.ResourceData.ODataID, n.SubscriptionExpirationDateTime.UTC().Format(time.RFC3339Nano)}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

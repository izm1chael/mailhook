package enterprise

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/util"
	"gorm.io/datatypes"
)

type googlePushEnvelope struct {
	Message struct {
		Data        string            `json:"data"`
		MessageID   string            `json:"messageId"`
		PublishTime time.Time         `json:"publishTime"`
		Attributes  map[string]string `json:"attributes"`
	} `json:"message"`
	Subscription string `json:"subscription"`
}
type googleNotification struct {
	EmailAddress string `json:"emailAddress"`
	HistoryID    string `json:"historyId"`
}
type googleConnectorMetadata struct {
	PrivateKeyID       string `json:"private_key_id"`
	PubSubTopic        string `json:"pubsub_topic"`
	VerificationToken  string `json:"verification_token"`
	PushAudience       string `json:"push_audience"`
	PushServiceAccount string `json:"push_service_account"`
}
type oidcCacheEntry struct {
	expires         time.Time
	audience, email string
}

type GoogleWebhookHandler struct {
	gdb    *db.DB
	log    *slog.Logger
	wake   func()
	client *http.Client
	mu     sync.Mutex
	oidc   map[string]oidcCacheEntry
}

func NewGoogleWebhookHandler(gdb *db.DB, log *slog.Logger, wake func()) *GoogleWebhookHandler {
	return &GoogleWebhookHandler{gdb: gdb, log: log, wake: wake, client: &http.Client{Timeout: 5 * time.Second}, oidc: map[string]oidcCacheEntry{}}
}
func (h *GoogleWebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.gdb == nil {
		http.Error(w, "connector store unavailable", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var env googlePushEnvelope
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil || env.Message.MessageID == "" || env.Message.Data == "" {
		http.Error(w, "invalid Pub/Sub payload", http.StatusBadRequest)
		return
	}
	decoded, err := base64.RawURLEncoding.DecodeString(env.Message.Data)
	if err != nil {
		if decoded, err = base64.StdEncoding.DecodeString(env.Message.Data); err != nil {
			http.Error(w, "invalid Pub/Sub data", http.StatusBadRequest)
			return
		}
	}
	var note googleNotification
	if err := json.Unmarshal(decoded, &note); err != nil || strings.TrimSpace(note.EmailAddress) == "" || strings.TrimSpace(note.HistoryID) == "" {
		http.Error(w, "invalid Gmail notification", http.StatusBadRequest)
		return
	}
	if err := h.enqueue(r, note, env); err != nil {
		h.log.Warn("google workspace notification rejected", "mailbox", util.LogSafe(note.EmailAddress), "err", util.LogSafe(err.Error()))
		http.Error(w, "notification rejected", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusNoContent)
	if h.wake != nil {
		h.wake()
	}
}
func (h *GoogleWebhookHandler) enqueue(r *http.Request, note googleNotification, env googlePushEnvelope) error {
	// A mailbox address is not a globally unique key: several connectors or
	// organizations may manage the same address. Resolve every claim and
	// reject ambiguity instead of authenticating against an arbitrary one.
	var mailboxes []db.ManagedMailbox
	err := h.gdb.Table("managed_mailboxes").Select("managed_mailboxes.*").Joins("JOIN connectors ON connectors.id = managed_mailboxes.connector_id").Where("connectors.provider = ? AND connectors.enabled = ? AND managed_mailboxes.enabled = ? AND lower(managed_mailboxes.address) = ?", connectors.ProviderGoogle, true, true, strings.ToLower(strings.TrimSpace(note.EmailAddress))).Order("managed_mailboxes.id ASC").Find(&mailboxes).Error
	if err != nil {
		return fmt.Errorf("resolve mailbox: %w", err)
	}
	if len(mailboxes) == 0 {
		return fmt.Errorf("unknown mailbox %q", note.EmailAddress)
	}
	if len(mailboxes) > 1 {
		return fmt.Errorf("ambiguous mailbox %q: managed by %d enabled connectors", note.EmailAddress, len(mailboxes))
	}
	mailbox := mailboxes[0]
	var cred db.OAuthCredential
	if err := h.gdb.First(&cred, "connector_id = ?", mailbox.ConnectorID).Error; err != nil {
		return err
	}
	var meta googleConnectorMetadata
	if err := json.Unmarshal([]byte(cred.Metadata), &meta); err != nil {
		return fmt.Errorf("decode connector metadata: %w", err)
	}
	actual := []byte(r.URL.Query().Get("token"))
	expected := []byte(meta.VerificationToken)
	if len(expected) < 32 || len(actual) != len(expected) || subtle.ConstantTimeCompare(actual, expected) != 1 {
		return errors.New("verification token mismatch")
	}
	if meta.PushAudience != "" || meta.PushServiceAccount != "" {
		if err := h.verifyOIDC(r.Context(), r.Header.Get("Authorization"), meta.PushAudience, meta.PushServiceAccount); err != nil {
			return err
		}
	}
	payload, _ := json.Marshal(map[string]any{"email_address": note.EmailAddress, "history_id": note.HistoryID, "subscription": env.Subscription, "publish_time": env.Message.PublishTime})
	_, err = h.gdb.EnqueueIngestionEvent(&db.IngestionEvent{ConnectorID: mailbox.ConnectorID, MailboxID: mailbox.ID, Provider: connectors.ProviderGoogle, ExternalEventID: "google:" + env.Message.MessageID, EventType: "history", Payload: datatypes.JSON(payload), Status: db.EventStatusPending, NextAttemptAt: time.Now().UTC()})
	return err
}
func (h *GoogleWebhookHandler) verifyOIDC(ctx context.Context, authorization, audience, email string) error {
	const prefix = "Bearer "
	if !strings.HasPrefix(authorization, prefix) {
		return errors.New("authenticated Pub/Sub push bearer token is required")
	}
	token := strings.TrimSpace(strings.TrimPrefix(authorization, prefix))
	if token == "" {
		return errors.New("empty Pub/Sub bearer token")
	}
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	h.mu.Lock()
	entry, ok := h.oidc[key]
	h.mu.Unlock()
	if ok && time.Now().Before(entry.expires.Add(-time.Minute)) {
		return compareOIDC(entry, audience, email)
	}
	endpoint := "https://oauth2.googleapis.com/tokeninfo?id_token=" + url.QueryEscape(token)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil) // #nosec G704 -- fixed Google host; token is query-escaped, so it cannot alter scheme, host or path
	if err != nil {
		return err
	}
	resp, err := h.client.Do(req) // #nosec G704 -- request URL is the fixed Google tokeninfo endpoint built above
	if err != nil {
		return fmt.Errorf("verify Pub/Sub OIDC token: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Pub/Sub OIDC token rejected: status %d", resp.StatusCode)
	}
	var info struct {
		Audience      string `json:"aud"`
		Email         string `json:"email"`
		EmailVerified string `json:"email_verified"`
		Expires       string `json:"exp"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return err
	}
	if !strings.EqualFold(info.EmailVerified, "true") {
		return errors.New("Pub/Sub OIDC email is not verified")
	}
	exp, err := strconv.ParseInt(info.Expires, 10, 64)
	if err != nil || time.Unix(exp, 0).Before(time.Now()) {
		return errors.New("Pub/Sub OIDC token is expired")
	}
	entry = oidcCacheEntry{expires: time.Unix(exp, 0), audience: info.Audience, email: info.Email}
	if err := compareOIDC(entry, audience, email); err != nil {
		return err
	}
	h.mu.Lock()
	if len(h.oidc) > 256 {
		h.oidc = map[string]oidcCacheEntry{}
	}
	h.oidc[key] = entry
	h.mu.Unlock()
	return nil
}
func compareOIDC(entry oidcCacheEntry, audience, email string) error {
	if audience != "" && !constantEqual(entry.audience, audience) {
		return errors.New("Pub/Sub OIDC audience mismatch")
	}
	if email != "" && !strings.EqualFold(strings.TrimSpace(entry.email), strings.TrimSpace(email)) {
		return errors.New("Pub/Sub OIDC service account mismatch")
	}
	return nil
}
func constantEqual(a, b string) bool {
	aa, bb := []byte(a), []byte(b)
	return len(aa) == len(bb) && subtle.ConstantTimeCompare(aa, bb) == 1
}

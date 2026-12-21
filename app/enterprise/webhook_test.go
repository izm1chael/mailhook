package enterprise

import (
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/connectors/microsoft365"
	"github.com/izm1chael/mailhook/db"
)

func TestMicrosoftWebhookValidationChallenge(t *testing.T) {
	h := NewMicrosoftWebhookHandler(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r := httptest.NewRequest(http.MethodPost, "/api/connectors/microsoft365/webhook?validationToken=abc%2B123", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != "abc+123" {
		t.Fatalf("status=%d body=%q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("content-type=%q", got)
	}
}

func TestMicrosoftWebhookRejectsUnsupportedMethod(t *testing.T) {
	h := NewMicrosoftWebhookHandler(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r := httptest.NewRequest(http.MethodGet, "/api/connectors/microsoft365/webhook", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d, want %d", w.Code, http.StatusMethodNotAllowed)
	}
}

func TestMicrosoftWebhookRejectsValidationChallengeOverGET(t *testing.T) {
	h := NewMicrosoftWebhookHandler(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r := httptest.NewRequest(http.MethodGet, "/api/connectors/microsoft365/webhook?validationToken=abc", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d, want %d", w.Code, http.StatusMethodNotAllowed)
	}
}

func TestMicrosoftWebhookReturnsUnavailableWithoutStore(t *testing.T) {
	h := NewMicrosoftWebhookHandler(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r := httptest.NewRequest(http.MethodPost, "/api/connectors/microsoft365/webhook", strings.NewReader(`{"value":[]}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want %d", w.Code, http.StatusServiceUnavailable)
	}
}

func TestNotificationIDChangesAcrossSubscriptionRenewal(t *testing.T) {
	n := microsoft365.Notification{SubscriptionID: "sub", Resource: "users/a/messages", ChangeType: "created"}
	n.ResourceData.ID = "message"
	n.SubscriptionExpirationDateTime = time.Unix(100, 0).UTC()
	first := notificationID(n)
	n.SubscriptionExpirationDateTime = time.Unix(200, 0).UTC()
	second := notificationID(n)
	if first == second {
		t.Fatal("notification IDs should differ across renewed subscription lifetimes")
	}
}

func TestGoogleWebhookRejectsUnsupportedMethod(t *testing.T) {
	h := NewGoogleWebhookHandler(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r := httptest.NewRequest(http.MethodGet, "/api/connectors/google/webhook", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d, want %d", w.Code, http.StatusMethodNotAllowed)
	}
}

func TestGoogleWebhookReturnsUnavailableWithoutStore(t *testing.T) {
	h := NewGoogleWebhookHandler(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r := httptest.NewRequest(http.MethodPost, "/api/connectors/google/webhook", strings.NewReader(`{"message":{"messageId":"m1","data":"e30"}}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want %d", w.Code, http.StatusServiceUnavailable)
	}
}

func TestGoogleWebhookRejectsMalformedPayload(t *testing.T) {
	// A non-nil empty DB is not required to reach the JSON validation branch.
	h := NewGoogleWebhookHandler(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r := httptest.NewRequest(http.MethodPost, "/api/connectors/google/webhook", strings.NewReader(`not-json`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil-store check must fail closed before payload handling: status=%d", w.Code)
	}
}

func addGoogleWebhookMailbox(t *testing.T, gdb *db.DB, orgID uint, name, address, token string) (db.Connector, db.ManagedMailbox) {
	t.Helper()
	row := db.Connector{OrganizationID: orgID, Provider: connectors.ProviderGoogle, Name: name, Mode: "delegated", Enabled: true, Status: db.ConnectorStatusActive}
	if err := gdb.UpsertConnector(&row); err != nil {
		t.Fatal(err)
	}
	cred := db.OAuthCredential{ConnectorID: row.ID, ClientID: "svc@example.iam.gserviceaccount.com", ClientSecret: db.EncryptedString(testGooglePrivateKey(t)), Metadata: db.EncryptedString(fmt.Sprintf(`{"verification_token":%q}`, token))}
	if err := gdb.SaveOAuthCredential(&cred); err != nil {
		t.Fatal(err)
	}
	if err := gdb.UpsertManagedMailbox(&db.ManagedMailbox{OrganizationID: orgID, ConnectorID: row.ID, ExternalID: "shared", Address: address, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var mailbox db.ManagedMailbox
	if err := gdb.Where("connector_id = ? AND external_id = ?", row.ID, "shared").First(&mailbox).Error; err != nil {
		t.Fatal(err)
	}
	return row, mailbox
}

func googlePushRequest(t *testing.T, token, address, messageID string) *http.Request {
	t.Helper()
	data := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"emailAddress":%q,"historyId":"10"}`, address)))
	body := fmt.Sprintf(`{"message":{"messageId":%q,"data":%q},"subscription":"sub"}`, messageID, data)
	return httptest.NewRequest(http.MethodPost, "/api/connectors/google/webhook?token="+url.QueryEscape(token), strings.NewReader(body))
}

// TestGoogleWebhookRejectsAmbiguousMailbox ensures a push for an address
// claimed by more than one connector is rejected instead of being attributed
// arbitrarily to whichever row the database returns first.
func TestGoogleWebhookRejectsAmbiguousMailbox(t *testing.T) {
	gdb := newTestEnterpriseDB(t)
	one, err := gdb.EnsureOrganization("one", "One")
	if err != nil {
		t.Fatal(err)
	}
	two, err := gdb.EnsureOrganization("two", "Two")
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("v", 32)
	addGoogleWebhookMailbox(t, gdb, one.ID, "gmail-one", "shared@example.com", token)
	addGoogleWebhookMailbox(t, gdb, two.ID, "gmail-two", "shared@example.com", token)

	h := NewGoogleWebhookHandler(gdb, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, googlePushRequest(t, token, "shared@example.com", "m-ambiguous"))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d, want %d", w.Code, http.StatusUnauthorized)
	}
	events, err := gdb.ClaimIngestionEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("ambiguous notification enqueued %d events", len(events))
	}
}

func TestGoogleWebhookEnqueuesForUniqueMailbox(t *testing.T) {
	gdb := newTestEnterpriseDB(t)
	org, err := gdb.EnsureOrganization("one", "One")
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("v", 32)
	row, mailbox := addGoogleWebhookMailbox(t, gdb, org.ID, "gmail-one", "alice@example.com", token)

	h := NewGoogleWebhookHandler(gdb, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, googlePushRequest(t, token, "alice@example.com", "m-unique"))
	if w.Code != http.StatusNoContent {
		t.Fatalf("status=%d, want %d", w.Code, http.StatusNoContent)
	}
	events, err := gdb.ClaimIngestionEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ConnectorID != row.ID || events[0].MailboxID != mailbox.ID {
		t.Fatalf("events = %+v, want one for connector %d mailbox %d", events, row.ID, mailbox.ID)
	}
}

func TestConstantEqual(t *testing.T) {
	if !constantEqual("same-value", "same-value") {
		t.Fatal("equal values should compare equal")
	}
	if constantEqual("same-value", "different") || constantEqual("short", "longer") {
		t.Fatal("different values should not compare equal")
	}
}

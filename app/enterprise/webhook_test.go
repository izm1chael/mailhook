package enterprise

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors/microsoft365"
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

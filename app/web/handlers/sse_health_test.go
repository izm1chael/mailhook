package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/db"
)

// staticSSEBusHealth stands in for *db.SSEBus on the health endpoint.
type staticSSEBusHealth db.SSEBusHealth

func (s staticSSEBusHealth) Health() db.SSEBusHealth { return db.SSEBusHealth(s) }

func TestHealthReportsSSEBusState(t *testing.T) {
	gdb := newTestDB(t)
	h := NewHealthHandler(gdb, okPinger{}, okPinger{}, okFeeds{}, okYARA{}, "test", testStorageLogger())
	h.SetSSEBus(staticSSEBusHealth{ListenerConnected: true, LastEventID: 17})

	rec := httptest.NewRecorder()
	h.GetHealth(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"sse_bus"`) ||
		!strings.Contains(body, `"listener_connected":true`) ||
		!strings.Contains(body, `"last_event_id":17`) {
		t.Fatalf("health body missing sse bus state: %s", body)
	}
}

// TestHealthReportsSSEBusDegraded: a dropped listener is degraded (polling
// still delivers) but must not turn the whole health check into a 503.
func TestHealthReportsSSEBusDegraded(t *testing.T) {
	gdb := newTestDB(t)
	h := NewHealthHandler(gdb, okPinger{}, okPinger{}, okFeeds{}, okYARA{}, "test", testStorageLogger())
	h.SetSSEBus(staticSSEBusHealth{ListenerConnected: false, LastEventID: 3})

	rec := httptest.NewRecorder()
	h.GetHealth(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"status":"degraded"`) || !strings.Contains(body, `"listener_connected":false`) {
		t.Fatalf("health body missing degraded sse bus: %s", body)
	}
}

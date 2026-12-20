package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/izm1chael/mailhook/web"
)

// SSEHandler streams real-time scan events to the dashboard.
type SSEHandler struct {
	hub *web.SSEHub
}

// NewSSEHandler creates an SSEHandler.
func NewSSEHandler(hub *web.SSEHub) *SSEHandler {
	return &SSEHandler{hub: hub}
}

// GetEvents handles GET /api/events — the Server-Sent Events endpoint.
func (h *SSEHandler) GetEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable nginx proxy buffering
	w.WriteHeader(http.StatusOK)

	ch := h.hub.Subscribe()
	defer h.hub.Unsubscribe(ch)
	orgID := requestOrgID(r)

	// Heartbeat keeps the connection alive through proxies that close idle streams
	heartbeat := time.NewTicker(30 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case data, ok := <-ch:
			if !ok {
				return
			}
			// Events are broadcast process-wide; each stream only forwards
			// payloads that belong to its session's organization. Non-scan
			// payloads (no organization field) are system-wide and pass
			// through to keep legacy single-org dashboards working.
			if eventOrg, ok := sseEventOrg(data); ok && eventOrg != orgID {
				continue
			}
			w.Write([]byte("data: "))
			w.Write(data) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
			w.Write([]byte("\n\n"))
			flusher.Flush()

		case <-heartbeat.C:
			io.WriteString(w, ": heartbeat\n\n")
			flusher.Flush()

		case <-r.Context().Done():
			return
		}
	}
}

// sseEventOrg extracts the organization from a broadcast scan payload.
func sseEventOrg(data []byte) (uint, bool) {
	var envelope struct {
		OrganizationID *uint `json:"OrganizationID"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil || envelope.OrganizationID == nil {
		return 0, false
	}
	return *envelope.OrganizationID, true
}

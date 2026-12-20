package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/siem"
	"github.com/izm1chael/mailhook/testdb"
)

type capturingHub struct{ data []byte }

func (h *capturingHub) Broadcast(data []byte) { h.data = data }

// TestSIEMHubMirrorsScanEvents covers the main.go wiring: the SSE payload still
// reaches the dashboard hub and scan verdicts/lifecycle actions are exported.
func TestSIEMHubMirrorsScanEvents(t *testing.T) {
	received := make(chan siem.Event, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev siem.Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
			received <- ev
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	exporter, err := siem.New(siem.Config{
		Enabled: true, Sinks: []string{"webhook"}, WebhookURL: srv.URL,
		Events: []string{"verdict", "action"}, RedactPII: true,
		RequestTimeout: time.Second,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("siem.New: %v", err)
	}
	if exporter == nil {
		t.Fatal("exporter is nil although enabled")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		exporter.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	inner := &capturingHub{}
	hub := siemHub{inner: inner, exporter: exporter}
	payload, err := json.Marshal(db.Scan{
		ID: 5, OrganizationID: 1, Verdict: db.VerdictPhish, Status: db.StatusQuarantined,
		From: "alice@example.com", Subject: "secret subject",
	})
	if err != nil {
		t.Fatalf("marshal scan: %v", err)
	}
	hub.Broadcast(payload)
	if string(inner.data) != string(payload) {
		t.Error("inner dashboard hub did not receive the broadcast")
	}

	var events []siem.Event
	deadline := time.After(3 * time.Second)
	for len(events) < 2 {
		select {
		case ev := <-received:
			events = append(events, ev)
		case <-deadline:
			t.Fatalf("timed out after %d events", len(events))
		}
	}
	if events[0].Kind != siem.KindVerdict || events[0].Verdict != db.VerdictPhish {
		t.Errorf("first event = %+v, want verdict PHISH", events[0])
	}
	if events[0].From != "***@example.com" || events[0].Subject != "[redacted]" {
		t.Errorf("verdict event was not redacted: %+v", events[0])
	}
	if events[1].Kind != siem.KindAction || events[1].Action != db.ActionQuarantine {
		t.Errorf("second event = %+v, want QUARANTINE action", events[1])
	}

	// Non-scan broadcasts are forwarded but never parsed as events.
	hub.Broadcast([]byte(`{"type":"ato"}`))
	hub.Broadcast([]byte(`not json`))
}

// TestSIEMActionEmitsOnlyAfterSuccessfulAction covers the HTTP action wrapper:
// the event is derived from the persisted scan, so a failed or foreign action
// produces nothing.
func TestSIEMActionEmitsOnlyAfterSuccessfulAction(t *testing.T) {
	received := make(chan siem.Event, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev siem.Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
			received <- ev
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	exporter, err := siem.New(siem.Config{
		Enabled: true, Sinks: []string{"webhook"}, WebhookURL: srv.URL,
		Events: []string{"action"}, RequestTimeout: time.Second,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("siem.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		exporter.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "wiring.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	scan := db.Scan{
		OrganizationID: 3, AccountName: "alice@example.com", AccountUID: "alice:INBOX:1", IMAPUID: 1,
		Verdict: db.VerdictPhish, Status: db.StatusQuarantined, Subject: "invoice",
	}
	if err := gdb.Create(&scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}

	request := func(id uint) *http.Request {
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/release/%d", id), nil)
		return req.WithContext(auth.WithSession(req.Context(), &auth.Session{
			OrganizationID: 3, UserID: 1, Username: "alice", Role: db.RoleAdmin,
		}))
	}

	// Successful action: status changes, event emitted.
	rec := httptest.NewRecorder()
	siemAction(exporter, gdb, db.ActionRelease, db.StatusReleased, func(w http.ResponseWriter, r *http.Request) {
		gdb.Model(&scan).Update("status", db.StatusReleased) //nolint:errcheck
		w.WriteHeader(http.StatusOK)
	})(rec, request(scan.ID))
	select {
	case ev := <-received:
		if ev.Kind != siem.KindAction || ev.Action != db.ActionRelease || ev.ScanID != scan.ID {
			t.Errorf("event = %+v, want RELEASE for scan %d", ev, scan.ID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no SIEM event for a successful action")
	}

	// Failed action: status unchanged, nothing emitted.
	rec = httptest.NewRecorder()
	siemAction(exporter, gdb, db.ActionDelete, db.StatusDeleted, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})(rec, request(scan.ID))
	select {
	case ev := <-received:
		t.Errorf("unexpected event after failed action: %+v", ev)
	case <-time.After(150 * time.Millisecond):
	}
}

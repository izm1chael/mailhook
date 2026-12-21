package db

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingHub captures everything the bus fans out to one replica's hub.
type recordingHub struct {
	mu     sync.Mutex
	events [][]byte
	ch     chan []byte
}

func newRecordingHub() *recordingHub {
	return &recordingHub{ch: make(chan []byte, 64)}
}

func (h *recordingHub) Broadcast(data []byte) {
	copied := append([]byte(nil), data...)
	h.mu.Lock()
	h.events = append(h.events, copied)
	h.mu.Unlock()
	select {
	case h.ch <- copied:
	default:
	}
}

func (h *recordingHub) next(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	select {
	case data := <-h.ch:
		return data
	case <-time.After(timeout):
		t.Fatal("timed out waiting for an SSE event")
		return nil
	}
}

func (h *recordingHub) none(t *testing.T, wait time.Duration) {
	t.Helper()
	select {
	case data := <-h.ch:
		t.Fatalf("unexpected SSE event: %q", data)
	case <-time.After(wait):
	}
}

func sseTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// runBus starts a bus for the test and stops it (and waits for the listener)
// before the database is torn down.
func runBus(t *testing.T, gdb *DB, hub SSEBroadcaster) *SSEBus {
	t.Helper()
	bus := NewSSEBus(gdb, hub, sseTestLogger())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		bus.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("sse bus did not stop")
		}
	})
	waitFor(t, "sse bus", func() bool { return bus.Health().ListenerConnected })
	return bus
}

// TestSSEBusSQLiteInProcess: SQLite has one process, so Publish is a direct hub
// fan-out and never grows the delivery table.
func TestSSEBusSQLiteInProcess(t *testing.T) {
	if IsPostgresTest(t) {
		t.Skip("in-process path is SQLite-only")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	hub := newRecordingHub()
	bus := NewSSEBus(gdb, hub, sseTestLogger())
	payload := []byte(`{"OrganizationID":7,"Subject":"hello"}`)
	if err := bus.Publish(context.Background(), 7, payload); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if got := hub.next(t, time.Second); string(got) != string(payload) {
		t.Fatalf("hub got %q, want %q", got, payload)
	}

	var rows int64
	if err := gdb.Model(&SSEEvent{}).Count(&rows).Error; err != nil {
		t.Fatalf("count sse_events: %v", err)
	}
	if rows != 0 {
		t.Fatalf("SQLite wrote %d sse_events rows, want 0 (in-process only)", rows)
	}
	if !bus.Health().ListenerConnected {
		t.Fatal("in-process bus reports unhealthy")
	}
}

// TestSSEBusPostgresCrossReplica: an event published through bus A reaches the
// hub of bus B, which only has its own LISTEN connection to the same database.
func TestSSEBusPostgresCrossReplica(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("cross-replica delivery needs Postgres")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	hubA, hubB := newRecordingHub(), newRecordingHub()
	busA := runBus(t, gdb, hubA)
	busB := runBus(t, gdb, hubB)

	payload := []byte(`{"OrganizationID":42,"Subject":"replica"}`)
	if err := busA.Publish(context.Background(), 42, payload); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	for name, hub := range map[string]*recordingHub{"A": hubA, "B": hubB} {
		if got := hub.next(t, 5*time.Second); string(got) != string(payload) {
			t.Fatalf("hub %s got %q, want %q", name, got, payload)
		}
	}
	waitFor(t, "both replicas to advance", func() bool {
		return busA.LastID() > 0 && busB.LastID() > 0
	})

	// The organization is persisted with the event, not only embedded in it.
	var event SSEEvent
	if err := gdb.Order("id DESC").First(&event).Error; err != nil {
		t.Fatalf("load event: %v", err)
	}
	if event.OrganizationID == nil || *event.OrganizationID != 42 {
		t.Fatalf("stored organization = %v, want 42", event.OrganizationID)
	}
}

// TestSSEBusPostgresLargePayloadIntact sends a payload well past Postgres
// NOTIFY's 8000-byte limit: it must arrive byte-for-byte because only the row id
// travels through NOTIFY.
func TestSSEBusPostgresLargePayloadIntact(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("durable payload delivery needs Postgres")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	hub := newRecordingHub()
	bus := runBus(t, gdb, hub)

	payload, err := json.Marshal(map[string]any{
		"OrganizationID": 1,
		"Subject":        strings.Repeat("x", 20<<10),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) <= 8000 {
		t.Fatalf("test payload is only %d bytes; it must exceed the NOTIFY limit", len(payload))
	}
	if err := bus.Publish(context.Background(), 1, payload); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if got := hub.next(t, 5*time.Second); string(got) != string(payload) {
		t.Fatalf("large payload was altered in transit: got %d bytes, want %d", len(got), len(payload))
	}
}

// TestSSEBusPostgresDuplicateNotificationHarmless re-fires the NOTIFY for an
// already delivered id: the listener wakes, finds nothing past lastID and the
// client sees no second frame.
func TestSSEBusPostgresDuplicateNotificationHarmless(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("needs Postgres NOTIFY")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	hub := newRecordingHub()
	bus := runBus(t, gdb, hub)
	payload := []byte(`{"OrganizationID":1,"Subject":"once"}`)
	if err := bus.Publish(context.Background(), 1, payload); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	hub.next(t, 5*time.Second)

	var event SSEEvent
	if err := gdb.Order("id DESC").First(&event).Error; err != nil {
		t.Fatalf("load event: %v", err)
	}
	waitFor(t, "listener to advance", func() bool { return bus.LastID() >= event.ID })
	if err := gdb.Exec("SELECT pg_notify(?, ?)", SSEChannel, strconv.FormatUint(event.ID, 10)).Error; err != nil {
		t.Fatalf("re-notify: %v", err)
	}
	hub.none(t, 500*time.Millisecond)
}

// TestSSEBusPostgresListenerReconnectCatchesUp kills the LISTEN backend, then
// publishes while the listener is down: the event must arrive once the bus
// reconnects (or from the polling fallback) without losing the id sequence.
func TestSSEBusPostgresListenerReconnectCatchesUp(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("needs Postgres LISTEN sessions")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	hub := newRecordingHub()
	bus := runBus(t, gdb, hub)

	bus.mu.Lock()
	if bus.listener == nil {
		bus.mu.Unlock()
		t.Fatal("bus reported connected without a listener connection")
	}
	pid := bus.listener.PgConn().PID()
	bus.mu.Unlock()

	var terminated bool
	if err := gdb.Raw("SELECT pg_terminate_backend(?)", pid).Scan(&terminated).Error; err != nil {
		t.Fatalf("terminate listener: %v", err)
	}
	if !terminated {
		t.Fatal("pg_terminate_backend reported false")
	}
	waitFor(t, "listener disconnect", func() bool { return !bus.Health().ListenerConnected })

	payload := []byte(`{"OrganizationID":3,"Subject":"while-down"}`)
	if err := bus.Publish(context.Background(), 3, payload); err != nil {
		t.Fatalf("Publish while listener is down: %v", err)
	}
	if got := hub.next(t, 15*time.Second); string(got) != string(payload) {
		t.Fatalf("hub got %q, want %q", got, payload)
	}
	waitFor(t, "listener reconnect", func() bool { return bus.Health().ListenerConnected })
}

// TestBoundSSEPayload proves truncation is deterministic, bounded and keeps
// the organization the per-connection filter depends on.
func TestBoundSSEPayload(t *testing.T) {
	small := []byte(`{"OrganizationID":1}`)
	if got := BoundSSEPayload(small, 1024); string(got) != string(small) {
		t.Fatalf("small payload changed: %q", got)
	}

	big := strings.Repeat("A", 4096)
	payload, err := json.Marshal(map[string]any{
		"ID": 9, "OrganizationID": 3, "Verdict": "MALWARE",
		"Attachments": big, "YARAMatches": big,
	})
	if err != nil {
		t.Fatal(err)
	}
	const limit = 1024
	first := BoundSSEPayload(payload, limit)
	second := BoundSSEPayload(payload, limit)
	if string(first) != string(second) {
		t.Fatal("truncation is not deterministic")
	}
	if len(first) > limit {
		t.Fatalf("truncated payload is %d bytes, want <= %d", len(first), limit)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(first, &got); err != nil {
		t.Fatalf("truncated payload is not valid JSON: %v (%q)", err, first)
	}
	if string(got["_truncated"]) != "true" {
		t.Fatalf("missing truncation marker: %q", first)
	}
	if string(got["OrganizationID"]) != "3" {
		t.Fatalf("truncation dropped the organization: %q", first)
	}
	if _, ok := got["Attachments"]; ok {
		t.Fatalf("oversized JSON column survived truncation: %q", first)
	}

	// A huge non-droppable string still yields a bounded envelope that keeps
	// the organization.
	huge := []byte(`{"OrganizationID":5,"Subject":"` + strings.Repeat("x", 5000) + `"}`)
	out := BoundSSEPayload(huge, 200)
	if len(out) > 200 {
		t.Fatalf("fallback payload is %d bytes, want <= 200", len(out))
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(out, &envelope); err != nil {
		t.Fatalf("fallback payload is not valid JSON: %v (%q)", err, out)
	}
	if string(envelope["OrganizationID"]) != "5" {
		t.Fatalf("fallback dropped the organization: %q", out)
	}

	// Non-object payloads cannot be truncated field-wise; they collapse to the
	// fixed marker rather than an invalid JSON prefix.
	if got := BoundSSEPayload([]byte(`["`+strings.Repeat("x", 5000)+`"]`), 100); string(got) != `{"_truncated":true}` {
		t.Fatalf("non-object truncation = %q", got)
	}
}

// TestSSEPayloadOrgID pins the organization extraction the durable row uses.
func TestSSEPayloadOrgID(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		want    uint
	}{
		{"scan", `{"OrganizationID":12,"Subject":"x"}`, 12},
		{"null", `{"OrganizationID":null}`, 0},
		{"nested ATO", `{"type":"ato","event":{"organization_id":12}}`, 0},
		{"not JSON", `oops`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ssePayloadOrgID([]byte(tc.payload)); got != tc.want {
				t.Fatalf("ssePayloadOrgID(%q) = %d, want %d", tc.payload, got, tc.want)
			}
		})
	}
}

// TestPurgeOldSSEEvents: cleanup is age-based and never deletes fresh rows.
func TestPurgeOldSSEEvents(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	old := SSEEvent{Payload: []byte("old"), CreatedAt: time.Now().Add(-2 * time.Hour)}
	fresh := SSEEvent{Payload: []byte("fresh"), CreatedAt: time.Now()}
	if err := gdb.Create(&old).Error; err != nil {
		t.Fatalf("create old event: %v", err)
	}
	if err := gdb.Create(&fresh).Error; err != nil {
		t.Fatalf("create fresh event: %v", err)
	}

	deleted, err := PurgeOldSSEEvents(gdb, time.Now().Add(-SSEEventRetention))
	if err != nil {
		t.Fatalf("PurgeOldSSEEvents: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("deleted = %d, want 1", deleted)
	}
	var remaining []SSEEvent
	if err := gdb.Find(&remaining).Error; err != nil {
		t.Fatalf("load remaining: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ID != fresh.ID {
		t.Fatalf("remaining = %+v, want only fresh event %d", remaining, fresh.ID)
	}
}

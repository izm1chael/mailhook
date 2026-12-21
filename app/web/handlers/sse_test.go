package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
)

// TestSSEBusKeepsOrganizationFilter drives events through the real bus (in
// process on SQLite, LISTEN/NOTIFY on Postgres) and proves the per-connection
// organization filter still drops another tenant's payload.
func TestSSEBusKeepsOrganizationFilter(t *testing.T) {
	gdb := newTestDB(t)
	hub := web.NewSSEHub()
	bus := db.NewSSEBus(gdb, hub, orgScopeTestLogger())

	busCtx, stopBus := context.WithCancel(context.Background())
	busDone := make(chan struct{})
	go func() {
		defer close(busDone)
		bus.Run(busCtx)
	}()
	defer func() {
		stopBus()
		<-busDone
	}()
	if gdb.Dialect().Name() == db.PostgresDriver {
		deadline := time.Now().Add(15 * time.Second)
		for !bus.Health().ListenerConnected {
			if time.Now().After(deadline) {
				t.Fatal("sse bus listener did not connect")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	h := NewSSEHandler(hub)
	reqCtx, stopReq := context.WithCancel(context.Background())
	defer stopReq()
	req := httptest.NewRequest(http.MethodGet, "/api/events", nil).
		WithContext(auth.WithSession(reqCtx, &auth.Session{OrganizationID: 1, Username: "alice"}))
	rec := newSSERecorder()
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		h.GetEvents(rec, req)
	}()
	defer func() {
		stopReq()
		<-handlerDone
	}()

	deadline := time.Now().Add(2 * time.Second)
	for hub.ConnectedClients() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("SSE handler never subscribed")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := bus.Publish(busCtx, 2, []byte(`{"OrganizationID":2,"Subject":"foreign"}`)); err != nil {
		t.Fatalf("publish foreign event: %v", err)
	}
	if err := bus.Publish(busCtx, 1, []byte(`{"OrganizationID":1,"Subject":"own"}`)); err != nil {
		t.Fatalf("publish own event: %v", err)
	}

	select {
	case <-rec.flushed:
	case <-time.After(5 * time.Second):
		t.Fatal("own-org event was not flushed")
	}
	body := rec.String()
	if !strings.Contains(body, "own") {
		t.Fatalf("own-org event missing: %q", body)
	}
	if strings.Contains(body, "foreign") {
		t.Fatalf("SSE stream leaked another organization's event: %q", body)
	}
}

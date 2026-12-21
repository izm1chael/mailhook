package handlers

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
)

// replicaActions is the action handler available on a replica that does not
// own the IMAP listener: provider calls are recorded, never dialed.
type replicaActions struct {
	mu       sync.Mutex
	released int
	deleted  int
}

func (a *replicaActions) MoveToQuarantine(context.Context, connectors.MessageRef) (connectors.MessageRef, error) {
	return connectors.MessageRef{}, nil
}
func (a *replicaActions) ReleaseToInbox(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	a.mu.Lock()
	a.released++
	a.mu.Unlock()
	ref.FolderID = "INBOX"
	return ref, nil
}
func (a *replicaActions) DeleteMessage(context.Context, connectors.MessageRef) error {
	a.mu.Lock()
	a.deleted++
	a.mu.Unlock()
	return nil
}
func (a *replicaActions) FlagMessage(context.Context, connectors.MessageRef) error { return nil }
func (a *replicaActions) BulkReleaseToInbox(context.Context, []connectors.MessageRef) error {
	return nil
}
func (a *replicaActions) BulkDeleteMessages(context.Context, []connectors.MessageRef) error {
	return nil
}

func (a *replicaActions) releases() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.released
}

func (a *replicaActions) deletes() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.deleted
}

// replicaProcessor stands in for the account pipeline on a non-owner replica.
type replicaProcessor struct{ rescanned chan struct{} }

func (p *replicaProcessor) ProcessMessage(context.Context, connectors.InboundMessage) {
	select {
	case p.rescanned <- struct{}{}:
	default:
	}
}

// TestActionsWorkOnReplicaWithoutListener verifies the HTTP actions depend only
// on this replica's registry, which every replica populates, and not on the
// IMAP listener lease: release and rescan succeed where no listener runs.
func TestActionsWorkOnReplicaWithoutListener(t *testing.T) {
	gdb := newTestDB(t)
	store := newTestStore(t)
	registry := NewAccountRegistry()
	actions := &replicaActions{}
	processor := &replicaProcessor{rescanned: make(chan struct{}, 1)}
	registry.Add("acct", actions, processor)
	h := NewActionsHandler(gdb, store, registry, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))

	raw := []byte("From: sender@example.com\r\nSubject: hi\r\n\r\nbody")
	path, err := store.WriteKey(context.Background(), "acct", "<a1@example.com>", "acct:INBOX:7", raw)
	if err != nil {
		t.Fatalf("store eml: %v", err)
	}
	scan := createScan(t, gdb, &db.Scan{
		AccountName: "acct", Provider: connectors.ProviderIMAP,
		IMAPMailbox: "Quarantine", IMAPUID: 7, EMLPath: path,
		Status: db.StatusQuarantined,
	})

	rec := httptest.NewRecorder()
	h.Release(rec, httptest.NewRequest(http.MethodPost, "/api/release/1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("release status = %d, body %s", rec.Code, rec.Body.String())
	}
	if actions.releases() != 1 {
		t.Fatalf("provider releases = %d, want 1", actions.releases())
	}
	var released db.Scan
	if err := gdb.First(&released, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if released.Status != db.StatusReleased {
		t.Errorf("scan status = %q, want RELEASED", released.Status)
	}

	rec = httptest.NewRecorder()
	h.Delete(rec, httptest.NewRequest(http.MethodPost, "/api/delete/1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status = %d, body %s", rec.Code, rec.Body.String())
	}
	if actions.deletes() != 1 {
		t.Fatalf("provider deletes = %d, want 1", actions.deletes())
	}
	var deleted db.Scan
	if err := gdb.First(&deleted, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if deleted.Status != db.StatusDeleted {
		t.Errorf("scan status = %q, want DELETED", deleted.Status)
	}

	rec = httptest.NewRecorder()
	h.Rescan(rec, httptest.NewRequest(http.MethodPost, "/api/rescan/1", nil))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("rescan status = %d, body %s", rec.Code, rec.Body.String())
	}
	select {
	case <-processor.rescanned:
	case <-time.After(5 * time.Second):
		t.Fatal("rescan never reached the registry processor")
	}
}

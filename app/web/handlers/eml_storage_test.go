package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/storage/storagetest"
)

func testStorageLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestDownloadEMLStreamsFromObjectStore covers the fake-store integration:
// Stat supplies Content-Length, Open streams the bytes and the audit entry is
// still written.
func TestDownloadEMLStreamsFromObjectStore(t *testing.T) {
	gdb := newTestDB(t)
	mem := storagetest.NewMemoryObjectStore()
	raw := []byte("From: s@example.com\r\nSubject: streamed\r\n\r\nbody")
	mem.Seed("emls/2026/01/02/a.eml", raw)
	h := NewEmailsHandler(gdb, storage.NewEMLStore(mem, testStorageLogger()))

	scan := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com", MessageID: "<stream@test>",
		EMLPath: "emls/2026/01/02/a.eml", Status: db.StatusQuarantined,
	})
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/eml/%d", scan.ID), nil)
	rec := httptest.NewRecorder()
	h.DownloadEML(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Length"); got != fmt.Sprintf("%d", len(raw)) {
		t.Errorf("Content-Length = %q, want %d", got, len(raw))
	}
	if rec.Body.String() != string(raw) {
		t.Errorf("body = %q, want %q", rec.Body.String(), raw)
	}
	assertAudit(t, gdb, AuditActionEMLDownload, scan.ID)
}

// TestDownloadEMLUnavailableReturns503 proves an S3 outage is a retryable 503
// with Retry-After, never a 404 that suggests the evidence is gone.
func TestDownloadEMLUnavailableReturns503(t *testing.T) {
	gdb := newTestDB(t)
	mem := storagetest.NewMemoryObjectStore()
	mem.Seed("emls/2026/01/02/a.eml", []byte("raw"))
	h := NewEmailsHandler(gdb, storage.NewEMLStore(mem, testStorageLogger()))
	scan := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com", MessageID: "<down@test>",
		EMLPath: "emls/2026/01/02/a.eml", Status: db.StatusQuarantined,
	})
	mem.ErrGet = storage.ErrUnavailable

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/eml/%d", scan.ID), nil)
	rec := httptest.NewRecorder()
	h.DownloadEML(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got == "" {
		t.Error("503 is missing Retry-After")
	}
	var audits int64
	gdb.Model(&db.AuditLog{}).Count(&audits)
	if audits != 0 {
		t.Errorf("audit rows = %d, want none for an unavailable read", audits)
	}
}

// TestPreviewEMLUnavailableReturns503 mirrors the download behaviour for the
// preview endpoint.
func TestPreviewEMLUnavailableReturns503(t *testing.T) {
	gdb := newTestDB(t)
	mem := storagetest.NewMemoryObjectStore()
	mem.Seed("emls/2026/01/02/a.eml", []byte("raw"))
	h := NewEmailsHandler(gdb, storage.NewEMLStore(mem, testStorageLogger()))
	scan := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com", MessageID: "<down@test>",
		EMLPath: "emls/2026/01/02/a.eml", Status: db.StatusQuarantined,
	})
	mem.ErrGet = storage.ErrUnavailable

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/preview/%d", scan.ID), nil)
	rec := httptest.NewRecorder()
	h.PreviewHTML(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("503 is missing Retry-After")
	}
}

// unavailableEMLStore keeps every EMLStore method except the read paths, which
// always fail: a provider action must not depend on them.
type unavailableEMLStore struct {
	storage.EMLStore
}

func (unavailableEMLStore) Read(context.Context, string) ([]byte, error) {
	return nil, storage.ErrUnavailable
}

func (unavailableEMLStore) Open(context.Context, string) (io.ReadCloser, error) {
	return nil, storage.ErrUnavailable
}

// TestReleaseSucceedsWhenEMLStoreUnavailable proves releasing a quarantined
// message still works while object storage is down (the provider action does
// not need the stored EML).
func TestReleaseSucceedsWhenEMLStoreUnavailable(t *testing.T) {
	h := newSelfServiceHarness(t)
	h.actions.store = unavailableEMLStore{EMLStore: h.actions.store}

	if err := h.actions.releaseScan(context.Background(), h.scan, "test"); err != nil {
		t.Fatalf("release must not depend on EML storage: %v", err)
	}
	var reloaded db.Scan
	if err := h.gdb.First(&reloaded, h.scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if reloaded.Status != db.StatusReleased {
		t.Errorf("status = %q, want released", reloaded.Status)
	}
}

// presigningEMLStore is an EMLStore that can mint presigned URLs.
type presigningEMLStore struct {
	storage.EMLStore
}

func (presigningEMLStore) PresignGet(context.Context, string, time.Duration) (string, error) {
	return "https://s3.example/presigned-eml", nil
}

// TestDownloadEMLPresignRedirect proves the opt-in presigned mode still audits
// the access and redirects instead of streaming through the gateway.
func TestDownloadEMLPresignRedirect(t *testing.T) {
	gdb := newTestDB(t)
	mem := storagetest.NewMemoryObjectStore()
	h := NewEmailsHandler(gdb, presigningEMLStore{EMLStore: storage.NewEMLStore(mem, testStorageLogger())})
	h.SetPresignDownloads(true)
	scan := createScan(t, gdb, &db.Scan{
		AccountName: "alice@example.com", MessageID: "<presign@test>",
		EMLPath: "emls/2026/01/02/a.eml", Status: db.StatusQuarantined,
	})

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/eml/%d", scan.ID), nil)
	rec := httptest.NewRecorder()
	h.DownloadEML(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "https://s3.example/presigned-eml" {
		t.Errorf("Location = %q", got)
	}
	assertAudit(t, gdb, AuditActionEMLDownload, scan.ID)
}

type okPinger struct{}

func (okPinger) Ping(context.Context) error { return nil }

type okFeeds struct{}

func (okFeeds) FeedStats() (map[string]int, time.Time) { return map[string]int{}, time.Time{} }

type okYARA struct{}

func (okYARA) RuleCount() int        { return 1 }
func (okYARA) LastLoaded() time.Time { return time.Now() }

type fakeEMLHealth struct{ err error }

func (f fakeEMLHealth) HealthCheck(context.Context) error { return f.err }
func (f fakeEMLHealth) Backend() string                   { return "s3" }

// TestHealthReportsEMLStorageDegraded proves a failed S3 probe marks /health
// degraded with 503 and names the component.
func TestHealthReportsEMLStorageDegraded(t *testing.T) {
	gdb := newTestDB(t)
	h := NewHealthHandler(gdb, okPinger{}, okPinger{}, okFeeds{}, okYARA{}, "test", testStorageLogger())
	h.SetEMLStore(fakeEMLHealth{err: errors.New("s3 down")})

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.GetHealth(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"eml_storage"`) || !strings.Contains(body, `"unhealthy"`) {
		t.Errorf("health body missing degraded eml_storage component: %s", body)
	}
}

// TestHealthReportsEMLStorageHealthy is the happy path of the same probe.
func TestHealthReportsEMLStorageHealthy(t *testing.T) {
	gdb := newTestDB(t)
	h := NewHealthHandler(gdb, okPinger{}, okPinger{}, okFeeds{}, okYARA{}, "test", testStorageLogger())
	h.SetEMLStore(fakeEMLHealth{})

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.GetHealth(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"backend":"s3"`) {
		t.Errorf("health body missing backend name: %s", rec.Body.String())
	}
}

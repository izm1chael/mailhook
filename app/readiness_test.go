package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/izm1chael/mailhook/testdb"
)

func TestReadinessHandler(t *testing.T) {
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "readiness.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = gdb.Close() })

	h := &readinessHandler{gdb: gdb}
	check := func(want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != want {
			t.Fatalf("status = %d, want %d (body %s)", rec.Code, want, rec.Body.String())
		}
	}

	// Before startup finishes a replica must not receive traffic.
	check(http.StatusServiceUnavailable)
	h.ready.Store(true)
	check(http.StatusOK)

	// A terminating replica drains instead of accepting new requests.
	h.shuttingDown.Store(true)
	check(http.StatusServiceUnavailable)

	// Readiness also fails when the database stops answering.
	h.shuttingDown.Store(false)
	if err := gdb.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	check(http.StatusServiceUnavailable)
}

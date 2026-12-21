package storage

import (
	"context"
	"io"
	"testing"
)

// TestStoreOpenStreams proves Open returns the stored bytes through an
// io.ReadCloser and rejects a path outside the store.
func TestStoreOpenStreams(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	raw := []byte("Subject: stream\r\n\r\nbody needle")
	path, err := store.WriteKey(ctx, "acct", "<open@test>", "acct:INBOX:1", raw)
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	rc, err := store.Open(ctx, path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != string(raw) {
		t.Errorf("streamed %q, want %q", got, raw)
	}

	if _, err := store.Open(ctx, "../outside.eml"); err == nil {
		t.Error("Open accepted a path outside the store")
	}
	if _, err := store.Open(ctx, "emls/2020/01/01/missing.eml"); err == nil {
		t.Error("Open accepted a missing file")
	}
}

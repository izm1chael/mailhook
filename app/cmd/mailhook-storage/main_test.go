package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"testing"

	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/storage/storagetest"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// sliceRows is a deterministic rowIter over a fixed set of scans.
type sliceRows struct {
	rows []scanRow
}

func (s *sliceRows) Next(_ context.Context, afterID uint, limit int) ([]scanRow, error) {
	var out []scanRow
	for _, row := range s.rows {
		if row.ID > afterID {
			out = append(out, row)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

// sourceStore returns a filesystem source populated with one object per key.
func sourceStore(t *testing.T, keys map[string][]byte) *storage.FSObjectStore {
	t.Helper()
	src, err := storage.NewFSObjectStore(t.TempDir(), discardLogger())
	if err != nil {
		t.Fatalf("NewFSObjectStore: %v", err)
	}
	for key, raw := range keys {
		if err := src.Put(context.Background(), key, bytes.NewReader(raw), int64(len(raw)), storage.PutOptions{}); err != nil {
			t.Fatalf("seed source %s: %v", key, err)
		}
	}
	return src
}

func rowsFor(keys ...string) *sliceRows {
	rows := &sliceRows{}
	for i, key := range keys {
		rows.rows = append(rows.rows, scanRow{ID: uint(i + 1), EMLPath: key})
	}
	return rows
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestMigrateUploadsAndVerifies(t *testing.T) {
	ctx := context.Background()
	messages := map[string][]byte{
		"emls/2026/01/02/a.eml": []byte("message a"),
		"emls/2026/01/02/b.eml": []byte("message b"),
	}
	src := sourceStore(t, messages)
	dst := storagetest.NewMemoryObjectStore()

	stats, err := migrate(ctx, src, dst, rowsFor("emls/2026/01/02/a.eml", "emls/2026/01/02/b.eml"), migrateOptions{BatchSize: 1, Log: discardLogger()})
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if stats.Uploaded != 2 || stats.Verified != 2 || stats.Failed != 0 {
		t.Fatalf("stats = %+v, want 2 uploaded/verified", stats)
	}
	for key, raw := range messages {
		rc, err := dst.Get(ctx, key)
		if err != nil {
			t.Fatalf("destination missing %s: %v", key, err)
		}
		got, _ := io.ReadAll(rc)
		rc.Close()
		if !bytes.Equal(got, raw) {
			t.Errorf("destination %s = %q, want %q", key, got, raw)
		}
		info, _ := dst.Stat(ctx, key)
		if info.Metadata["sha256"] != sha256Hex(raw) {
			t.Errorf("metadata sha256 = %q, want %q", info.Metadata["sha256"], sha256Hex(raw))
		}
	}
}

func TestMigrateIsResumableAfterInterruption(t *testing.T) {
	ctx := context.Background()
	keys := []string{"emls/1/a.eml", "emls/1/b.eml", "emls/1/c.eml"}
	messages := map[string][]byte{}
	for _, key := range keys {
		messages[key] = []byte("payload " + key)
	}
	src := sourceStore(t, messages)
	mem := storagetest.NewMemoryObjectStore()
	// Fail the second upload: the first object is already at the destination.
	dst := &failAfterStore{ObjectStore: mem, remaining: 1}

	rows := rowsFor(keys...)
	_, err := migrate(ctx, src, dst, rows, migrateOptions{BatchSize: 2, Log: discardLogger()})
	if err == nil {
		t.Fatal("first run should report the interrupted upload")
	}
	if len(mem.Keys()) != 1 {
		t.Fatalf("after interruption destination has %v, want exactly one object", mem.Keys())
	}

	// Rerun against the healthy destination with fresh rows: already-present
	// objects are verified and skipped, the rest is uploaded.
	dst.remaining = -1
	stats, err := migrate(ctx, src, mem, rowsFor(keys...), migrateOptions{BatchSize: 2, Log: discardLogger()})
	if err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if stats.Present != 1 || stats.Uploaded != 2 {
		t.Fatalf("rerun stats = %+v, want 1 present + 2 uploaded", stats)
	}
	if len(mem.Keys()) != 3 {
		t.Fatalf("destination keys = %v, want all 3", mem.Keys())
	}
}

// failAfterStore fails Put once remaining uploads have succeeded.
type failAfterStore struct {
	storage.ObjectStore
	remaining int
}

func (f *failAfterStore) Put(ctx context.Context, key string, r io.Reader, size int64, opts storage.PutOptions) error {
	if f.remaining == 0 {
		return storage.ErrUnavailable
	}
	if f.remaining > 0 {
		f.remaining--
	}
	return f.ObjectStore.Put(ctx, key, r, size, opts)
}

func TestVerifyDetectsCorruption(t *testing.T) {
	ctx := context.Background()
	key := "emls/2026/01/02/a.eml"
	raw := []byte("the original message")
	src := sourceStore(t, map[string][]byte{key: raw})
	dst := storagetest.NewMemoryObjectStore()
	// Same size, different content, no checksum metadata: only a real hash
	// comparison can catch it.
	dst.Seed(key, []byte("corrupt original msg"))

	stats, err := verifyMigration(ctx, src, dst, rowsFor(key), verifyOptions{BatchSize: 10, Log: discardLogger()})
	if err == nil {
		t.Fatal("verify accepted a corrupted destination object")
	}
	if stats.Failed != 1 || stats.Verified != 0 {
		t.Fatalf("stats = %+v, want one failure", stats)
	}
}

func TestVerifyAcceptsChecksumMetadata(t *testing.T) {
	ctx := context.Background()
	key := "emls/2026/01/02/a.eml"
	raw := []byte("checksummed message")
	src := sourceStore(t, map[string][]byte{key: raw})
	dst := storagetest.NewMemoryObjectStore()
	if err := dst.Put(ctx, key, bytes.NewReader(raw), int64(len(raw)), storage.PutOptions{Metadata: map[string]string{"sha256": sha256Hex(raw)}}); err != nil {
		t.Fatalf("seed destination: %v", err)
	}
	stats, err := verifyMigration(ctx, src, dst, rowsFor(key), verifyOptions{BatchSize: 10, Log: discardLogger()})
	if err != nil || stats.Verified != 1 {
		t.Fatalf("verify = (%+v, %v), want one verified", stats, err)
	}
}

func TestMigrateDeleteAfterOnlyVerified(t *testing.T) {
	ctx := context.Background()
	key := "emls/2026/01/02/a.eml"
	raw := []byte("delete after upload")
	src := sourceStore(t, map[string][]byte{key: raw})
	dst := storagetest.NewMemoryObjectStore()

	stats, err := migrate(ctx, src, dst, rowsFor(key), migrateOptions{BatchSize: 10, DeleteAfter: true, Log: discardLogger()})
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if stats.Deleted != 1 {
		t.Fatalf("stats = %+v, want one source deleted", stats)
	}
	if ok, _ := src.Exists(ctx, key); ok {
		t.Error("source object still exists after --delete-after")
	}
	if ok, _ := dst.Exists(ctx, key); !ok {
		t.Error("destination object missing")
	}
}

func TestMigrateDeleteAfterKeepsSourceOnVerificationFailure(t *testing.T) {
	ctx := context.Background()
	key := "emls/2026/01/02/a.eml"
	raw := []byte("must survive")
	src := sourceStore(t, map[string][]byte{key: raw})
	dst := storagetest.NewMemoryObjectStore()
	// Same size, different bytes, no metadata: verification fails.
	dst.Seed(key, []byte("must not survive"))

	stats, err := migrate(ctx, src, dst, rowsFor(key), migrateOptions{BatchSize: 10, DeleteAfter: true, Log: discardLogger()})
	if err == nil {
		t.Fatal("migrate should report the verification failure")
	}
	if stats.Deleted != 0 {
		t.Fatalf("stats = %+v, source must not be deleted", stats)
	}
	if ok, _ := src.Exists(ctx, key); !ok {
		t.Error("source was deleted despite a failed verification")
	}
}

func TestMigrateDryRunWritesNothing(t *testing.T) {
	ctx := context.Background()
	key := "emls/2026/01/02/a.eml"
	src := sourceStore(t, map[string][]byte{key: []byte("dry")})
	dst := storagetest.NewMemoryObjectStore()

	stats, err := migrate(ctx, src, dst, rowsFor(key), migrateOptions{DryRun: true, DeleteAfter: true, BatchSize: 10, Log: discardLogger()})
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if stats.Uploaded != 0 || stats.Deleted != 0 {
		t.Fatalf("dry-run stats = %+v, want no changes", stats)
	}
	if len(dst.Keys()) != 0 {
		t.Errorf("dry-run wrote %v", dst.Keys())
	}
	if ok, _ := src.Exists(ctx, key); !ok {
		t.Error("dry-run deleted the source")
	}
}

func TestMigrateReportsMissingSourceWithoutStopping(t *testing.T) {
	ctx := context.Background()
	present := "emls/2026/01/02/a.eml"
	src := sourceStore(t, map[string][]byte{present: []byte("present")})
	dst := storagetest.NewMemoryObjectStore()

	stats, err := migrate(ctx, src, dst, rowsFor("emls/2026/01/02/missing.eml", present), migrateOptions{BatchSize: 10, Log: discardLogger()})
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if stats.Missing != 1 || stats.Uploaded != 1 {
		t.Fatalf("stats = %+v, want 1 missing + 1 uploaded", stats)
	}
}

func TestMigrateDestinationOutageIsReported(t *testing.T) {
	ctx := context.Background()
	key := "emls/2026/01/02/a.eml"
	src := sourceStore(t, map[string][]byte{key: []byte("outage")})
	dst := storagetest.NewMemoryObjectStore()
	dst.ErrPut = storage.ErrUnavailable

	_, err := migrate(ctx, src, dst, rowsFor(key), migrateOptions{BatchSize: 10, Log: discardLogger()})
	if err == nil {
		t.Fatal("migrate hid a destination outage")
	}
	if ok, _ := src.Exists(ctx, key); !ok {
		t.Error("source deleted after a failed upload")
	}
}

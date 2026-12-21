package storage

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	store, err := New(dir, log)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	return store, dir
}

func TestStore_WriteRead(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	raw := []byte("From: test@example.com\r\n\r\nBody")
	relPath, err := store.WriteKey(ctx, "acct1", "<test-msg-001@example.com>", "acct1:INBOX:1", raw)
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}
	if relPath == "" {
		t.Fatal("relPath should not be empty")
	}

	got, err := store.Read(ctx, relPath)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(got) != string(raw) {
		t.Errorf("Read returned %q, want %q", got, raw)
	}
}

func TestStore_Write_SameIDIdempotent(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	raw := []byte("test content")
	msgID := "<idempotent@example.com>"

	path1, err := store.WriteKey(ctx, "acct1", msgID, "acct1:INBOX:1", raw)
	if err != nil {
		t.Fatalf("first WriteKey: %v", err)
	}
	path2, err := store.WriteKey(ctx, "acct1", msgID, "acct1:INBOX:1", raw)
	if err != nil {
		t.Fatalf("second WriteKey: %v", err)
	}
	if path1 != path2 {
		t.Errorf("expected same path for same identity: %q vs %q", path1, path2)
	}
}

// TestStore_Write_CrossAccountNoCollision verifies that two accounts with the same
// Message-ID and IMAP UID produce distinct file paths (UID counters are per-mailbox).
func TestStore_Write_CrossAccountNoCollision(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	msgID := "<same-campaign@spam.example>"
	raw := []byte("spam content")

	path1, err := store.WriteKey(ctx, "personal", msgID, "personal:INBOX:45012", raw)
	if err != nil {
		t.Fatalf("WriteKey account1: %v", err)
	}
	path2, err := store.WriteKey(ctx, "security", msgID, "security:INBOX:45012", raw)
	if err != nil {
		t.Fatalf("WriteKey account2: %v", err)
	}
	if path1 == path2 {
		t.Errorf("cross-account collision: same path %q for different accounts", path1)
	}
}

func TestStore_Delete(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	raw := []byte("delete me")
	relPath, _ := store.WriteKey(ctx, "acct1", "<delete-test@example.com>", "acct1:INBOX:1", raw)

	if err := store.Delete(ctx, relPath); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	// Second delete should not error (already gone)
	if err := store.Delete(ctx, relPath); err != nil {
		t.Errorf("Delete of non-existent should not error: %v", err)
	}

	// Read should fail
	if _, err := store.Read(ctx, relPath); err == nil {
		t.Error("expected Read error after Delete")
	}
}

func TestStore_PathTraversal(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	if _, err := store.Read(ctx, "../../etc/passwd"); err == nil {
		t.Error("expected path traversal error, got nil")
	}
	if _, err := store.Read(ctx, "../../../root/.ssh/id_rsa"); err == nil {
		t.Error("expected path traversal error, got nil")
	}
}

func TestStore_DirSize(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	// Empty store
	size, err := store.DirSize(ctx)
	if err != nil {
		t.Fatalf("DirSize on empty: %v", err)
	}
	if size != 0 {
		t.Errorf("empty store size = %d, want 0", size)
	}

	// After write
	raw := []byte("some content for size test")
	if _, err := store.WriteKey(ctx, "acct1", "<size-test@example.com>", "acct1:INBOX:1", raw); err != nil {
		t.Fatalf("WriteKey: %v", err)
	}

	size2, err := store.DirSize(ctx)
	if err != nil {
		t.Fatalf("DirSize after write: %v", err)
	}
	if size2 <= 0 {
		t.Errorf("expected positive size after write, got %d", size2)
	}
}

func TestStore_PurgeOlderThan(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	raw := []byte("old content")
	relPath, err := store.WriteKey(ctx, "acct1", "<old-msg@example.com>", "acct1:INBOX:1", raw)
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}

	// Purge with 0 age — should delete everything modified before now
	n, err := store.PurgeOlderThan(ctx, 0, nil)
	if err != nil {
		t.Fatalf("PurgeOlderThan: %v", err)
	}
	if n == 0 {
		t.Error("expected at least 1 file purged")
	}

	// File should be gone
	if _, err := store.Read(ctx, relPath); err == nil {
		t.Error("expected Read error after purge")
	}
}

func TestStore_PurgeOlderThan_KeepsRecent(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	raw := []byte("recent content")
	relPath, _ := store.WriteKey(ctx, "acct1", "<recent@example.com>", "acct1:INBOX:1", raw)

	// Purge with 24h age — just-written file should survive
	n, err := store.PurgeOlderThan(ctx, 24*time.Hour, nil)
	if err != nil {
		t.Fatalf("PurgeOlderThan: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 purged for recent file, got %d", n)
	}

	// File should still be readable
	if _, err := store.Read(ctx, relPath); err != nil {
		t.Errorf("recent file should survive purge: %v", err)
	}
}

// TestStore_PurgeOlderThan_SkipsProtected verifies that paths in the protected set
// (e.g. quarantined EML paths) are never deleted, even if they are old enough.
func TestStore_PurgeOlderThan_SkipsProtected(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	raw := []byte("quarantined evidence")
	quarantinedPath, err := store.WriteKey(ctx, "acct1", "<quarantine@example.com>", "acct1:INBOX:10", raw)
	if err != nil {
		t.Fatalf("WriteKey quarantined: %v", err)
	}
	normalPath, err := store.WriteKey(ctx, "acct1", "<normal@example.com>", "acct1:INBOX:11", raw)
	if err != nil {
		t.Fatalf("WriteKey normal: %v", err)
	}

	protected := map[string]struct{}{quarantinedPath: {}}
	n, err := store.PurgeOlderThan(ctx, 0, protected)
	if err != nil {
		t.Fatalf("PurgeOlderThan: %v", err)
	}
	if n != 1 {
		t.Errorf("expected 1 file purged (the non-protected one), got %d", n)
	}

	// Quarantined file must survive
	if _, err := store.Read(ctx, quarantinedPath); err != nil {
		t.Errorf("quarantined file should not be purged: %v", err)
	}
	// Normal file must be gone
	if _, err := store.Read(ctx, normalPath); err == nil {
		t.Error("normal file should have been purged")
	}
}

// TestStore_ReconcileOrphans_SkipsFreshFiles verifies that ReconcileOrphans does not
// delete files that are less than 1 hour old (in-flight pipeline protection).
func TestStore_ReconcileOrphans_SkipsFreshFiles(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	raw := []byte("in-flight eml")
	relPath, err := store.WriteKey(ctx, "acct1", "<inflight@example.com>", "acct1:INBOX:99", raw)
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}

	// File is fresh (just written), not in knownPaths — should NOT be deleted.
	known := map[string]struct{}{} // intentionally empty
	n, err := store.ReconcileOrphans(ctx, known)
	if err != nil {
		t.Fatalf("ReconcileOrphans: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 deleted (fresh file), got %d", n)
	}

	// File should still exist
	if _, err := store.Read(ctx, relPath); err != nil {
		t.Errorf("fresh file should not be deleted by orphan reaper: %v", err)
	}
}

// TestStore_ReconcileOrphans_DeletesOldOrphans verifies that files older than 1 hour
// that are not in knownPaths are removed.
func TestStore_ReconcileOrphans_DeletesOldOrphans(t *testing.T) {
	store, dir := newTestStore(t)
	ctx := context.Background()

	raw := []byte("old orphan")
	relPath, err := store.WriteKey(ctx, "acct1", "<orphan@example.com>", "acct1:INBOX:77", raw)
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}

	// Back-date the file by 2 hours to simulate an old orphan.
	absPath := filepath.Join(dir, filepath.FromSlash(relPath))
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(absPath, past, past); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	known := map[string]struct{}{} // not in DB
	n, err := store.ReconcileOrphans(ctx, known)
	if err != nil {
		t.Fatalf("ReconcileOrphans: %v", err)
	}
	if n != 1 {
		t.Errorf("expected 1 deleted (old orphan), got %d", n)
	}

	// File should be gone
	if _, err := store.Read(ctx, relPath); err == nil {
		t.Error("old orphan should have been deleted")
	}
}

// TestStore_ReconcileOrphans_KeepsKnownFiles verifies that files present in
// knownPaths are never deleted, regardless of age.
func TestStore_ReconcileOrphans_KeepsKnownFiles(t *testing.T) {
	store, dir := newTestStore(t)
	ctx := context.Background()

	raw := []byte("known file")
	relPath, err := store.WriteKey(ctx, "acct1", "<known@example.com>", "acct1:INBOX:55", raw)
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}

	// Back-date to make it old enough for deletion if it were an orphan.
	absPath := filepath.Join(dir, filepath.FromSlash(relPath))
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(absPath, past, past); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	known := map[string]struct{}{relPath: {}}
	n, err := store.ReconcileOrphans(ctx, known)
	if err != nil {
		t.Fatalf("ReconcileOrphans: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 deleted (file is known), got %d", n)
	}
}

func TestStore_WriteCreatesOwnerOnlyFile(t *testing.T) {
	store, dir := newTestStore(t)
	ctx := context.Background()

	relPath, err := store.WriteKey(ctx, "acct1", "<perms@example.com>", "acct1:INBOX:1", []byte("permissions"))
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(relPath)))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("eml permissions = %o, want 600", perm)
	}
}

// TestStore_WriteRejectsSymlinkedDirectoryEscape verifies that a date directory
// replaced with a symlink cannot redirect EML writes outside the store.
func TestStore_WriteRejectsSymlinkedDirectoryEscape(t *testing.T) {
	store, dir := newTestStore(t)
	ctx := context.Background()

	if _, err := store.WriteKey(ctx, "acct1", "<seed@example.com>", "acct1:INBOX:1", []byte("seed")); err != nil {
		t.Fatalf("seed WriteKey: %v", err)
	}
	now := time.Now()
	dayDir := filepath.Join(dir, "emls", now.Format("2006"), now.Format("01"), now.Format("02"))
	if err := os.RemoveAll(dayDir); err != nil {
		t.Fatalf("remove day dir: %v", err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, dayDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if _, err := store.WriteKey(ctx, "acct1", "<escape@example.com>", "acct1:INBOX:2", []byte("escape")); err == nil {
		t.Fatal("expected symlink escape to be rejected")
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatalf("read outside dir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("wrote %d file(s) outside the store", len(entries))
	}
}

// TestStore_ReadRejectsSymlinkedFile verifies that a symlink placed in the store
// cannot be used to read files outside it.
func TestStore_ReadRejectsSymlinkedFile(t *testing.T) {
	store, dir := newTestStore(t)
	ctx := context.Background()

	outside := filepath.Join(t.TempDir(), "outside.eml")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	relPath := filepath.Join("emls", "2026", "01", "02", "link.eml")
	absPath := filepath.Join(dir, relPath)
	if err := os.MkdirAll(filepath.Dir(absPath), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(outside, absPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if _, err := store.Read(ctx, filepath.ToSlash(relPath)); err == nil {
		t.Fatal("expected symlinked file read to be rejected")
	}
}

package storage_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"sort"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/storage/storagetest"
)

// runObjectStoreConformance is the shared contract every ObjectStore must
// satisfy. It runs against the filesystem store and the in-memory fake.
func runObjectStoreConformance(t *testing.T, newStore func(t *testing.T) storage.ObjectStore) {
	t.Helper()
	ctx := context.Background()

	t.Run("put get stat exists delete", func(t *testing.T) {
		store := newStore(t)
		raw := []byte("Subject: conformance\r\n\r\nbody")
		if err := store.Put(ctx, "emls/2026/01/02/a.eml", bytes.NewReader(raw), int64(len(raw)), storage.PutOptions{ContentType: "message/rfc822"}); err != nil {
			t.Fatalf("Put: %v", err)
		}
		info, err := store.Stat(ctx, "emls/2026/01/02/a.eml")
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if info.Size != int64(len(raw)) {
			t.Errorf("Stat size = %d, want %d", info.Size, len(raw))
		}
		ok, err := store.Exists(ctx, "emls/2026/01/02/a.eml")
		if err != nil || !ok {
			t.Fatalf("Exists = (%v, %v), want (true, nil)", ok, err)
		}
		rc, err := store.Get(ctx, "emls/2026/01/02/a.eml")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("Get = (%q, %v), want (%q, nil)", got, err, raw)
		}
		if err := store.Delete(ctx, "emls/2026/01/02/a.eml"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if ok, _ := store.Exists(ctx, "emls/2026/01/02/a.eml"); ok {
			t.Error("object still exists after Delete")
		}
		// Deleting a missing object is idempotent.
		if err := store.Delete(ctx, "emls/2026/01/02/a.eml"); err != nil {
			t.Errorf("second Delete: %v", err)
		}
	})

	t.Run("if absent keeps the first write", func(t *testing.T) {
		store := newStore(t)
		first := []byte("first")
		second := []byte("second")
		if err := store.Put(ctx, "emls/k.eml", bytes.NewReader(first), int64(len(first)), storage.PutOptions{IfAbsent: true}); err != nil {
			t.Fatalf("first Put: %v", err)
		}
		if err := store.Put(ctx, "emls/k.eml", bytes.NewReader(second), int64(len(second)), storage.PutOptions{IfAbsent: true}); err != nil {
			t.Fatalf("second Put: %v", err)
		}
		rc, err := store.Get(ctx, "emls/k.eml")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		got, _ := io.ReadAll(rc)
		rc.Close()
		if !bytes.Equal(got, first) {
			t.Errorf("IfAbsent overwrote the object: got %q, want %q", got, first)
		}
	})

	t.Run("plain put overwrites", func(t *testing.T) {
		store := newStore(t)
		old := []byte("old")
		updated := []byte("updated")
		if err := store.Put(ctx, "emls/k.eml", bytes.NewReader(old), int64(len(old)), storage.PutOptions{}); err != nil {
			t.Fatalf("Put old: %v", err)
		}
		if err := store.Put(ctx, "emls/k.eml", bytes.NewReader(updated), int64(len(updated)), storage.PutOptions{}); err != nil {
			t.Fatalf("Put updated: %v", err)
		}
		rc, _ := store.Get(ctx, "emls/k.eml")
		got, _ := io.ReadAll(rc)
		rc.Close()
		if !bytes.Equal(got, updated) {
			t.Errorf("object = %q, want %q", got, updated)
		}
	})

	t.Run("list prefix and pagination", func(t *testing.T) {
		store := newStore(t)
		keys := []string{
			"emls/2026/01/01/a.eml",
			"emls/2026/01/02/b.eml",
			"emls/2026/01/02/c.eml",
			"reports/r.eml",
		}
		for _, key := range keys {
			if err := store.Put(ctx, key, strings.NewReader(key), int64(len(key)), storage.PutOptions{}); err != nil {
				t.Fatalf("Put %s: %v", key, err)
			}
		}
		all, err := store.List(ctx, "emls/")
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		var got []string
		for _, info := range all {
			got = append(got, info.Key)
		}
		sort.Strings(got)
		want := keys[:3]
		if len(got) != len(want) {
			t.Fatalf("List returned %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("List[%d] = %q, want %q", i, got[i], want[i])
			}
		}
		day, err := store.List(ctx, "emls/2026/01/02/")
		if err != nil || len(day) != 2 {
			t.Fatalf("day List = (%v, %v), want 2 entries", day, err)
		}
		empty, err := store.List(ctx, "emls/2020/")
		if err != nil || len(empty) != 0 {
			t.Fatalf("missing prefix List = (%v, %v), want empty", empty, err)
		}
	})

	t.Run("missing object is not an outage", func(t *testing.T) {
		store := newStore(t)
		_, err := store.Get(ctx, "emls/missing.eml")
		if !errors.Is(err, storage.ErrObjectNotFound) {
			t.Errorf("Get error = %v, want ErrObjectNotFound", err)
		}
		if _, err := store.Stat(ctx, "emls/missing.eml"); !errors.Is(err, storage.ErrObjectNotFound) {
			t.Errorf("Stat error = %v, want ErrObjectNotFound", err)
		}
	})

	t.Run("rejects traversal", func(t *testing.T) {
		store := newStore(t)
		if _, err := store.Get(ctx, "../../etc/passwd"); err == nil {
			t.Error("Get accepted a traversal key")
		}
	})
}

func TestObjectStoreConformance(t *testing.T) {
	t.Run("filesystem", func(t *testing.T) {
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		runObjectStoreConformance(t, func(t *testing.T) storage.ObjectStore {
			store, err := storage.NewFSObjectStore(t.TempDir(), log)
			if err != nil {
				t.Fatalf("NewFSObjectStore: %v", err)
			}
			return store
		})
	})
	t.Run("memory", func(t *testing.T) {
		runObjectStoreConformance(t, func(t *testing.T) storage.ObjectStore {
			store := storagetest.NewMemoryObjectStore()
			store.ListPageSize = 1 // force multiple internal pages
			return store
		})
	})
}

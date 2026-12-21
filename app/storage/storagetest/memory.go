// Package storagetest provides in-memory and fault-injecting ObjectStore
// implementations for tests in storage, handlers and the migration command.
package storagetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/storage"
)

// MemoryObjectStore is a concurrency-safe in-memory ObjectStore. The Err*
// fields inject failures per operation (nil = healthy), which lets tests prove
// degraded-mode behaviour without a real S3 outage.
type MemoryObjectStore struct {
	mu      sync.Mutex
	objects map[string]storage.ObjectInfo
	data    map[string][]byte

	ErrPut    error
	ErrGet    error
	ErrDelete error
	ErrStat   error
	ErrList   error

	// ListPageSize > 0 makes List return objects in pages internally; it is a
	// hook for exercising callers that aggregate paginated listings.
	ListPageSize int
}

// NewMemoryObjectStore returns an empty store.
func NewMemoryObjectStore() *MemoryObjectStore {
	return &MemoryObjectStore{
		objects: make(map[string]storage.ObjectInfo),
		data:    make(map[string][]byte),
	}
}

// Seed inserts an object directly, bypassing fault injection.
func (m *MemoryObjectStore) Seed(key string, raw []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = append([]byte(nil), raw...)
	m.objects[key] = storage.ObjectInfo{Key: key, Size: int64(len(raw)), ModTime: time.Now()}
}

// Keys returns all stored keys, sorted.
func (m *MemoryObjectStore) Keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.objects))
	for key := range m.objects {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// Put implements storage.ObjectStore.
func (m *MemoryObjectStore) Put(_ context.Context, key string, r io.Reader, size int64, opts storage.PutOptions) error {
	if m.ErrPut != nil {
		return m.ErrPut
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if size >= 0 && int64(len(raw)) != size {
		return fmt.Errorf("memory store: short write: got %d want %d", len(raw), size)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.objects[key]; exists && opts.IfAbsent {
		return nil
	}
	m.data[key] = raw
	info := storage.ObjectInfo{Key: key, Size: int64(len(raw)), ModTime: time.Now(), ContentType: opts.ContentType}
	if len(opts.Metadata) > 0 {
		info.Metadata = make(map[string]string, len(opts.Metadata))
		for k, v := range opts.Metadata {
			info.Metadata[k] = v
		}
	}
	m.objects[key] = info
	return nil
}

// Get implements storage.ObjectStore.
func (m *MemoryObjectStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	if m.ErrGet != nil {
		return nil, m.ErrGet
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, ok := m.data[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", storage.ErrObjectNotFound, key)
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

// Delete implements storage.ObjectStore.
func (m *MemoryObjectStore) Delete(_ context.Context, key string) error {
	if m.ErrDelete != nil {
		return m.ErrDelete
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	delete(m.objects, key)
	return nil
}

// Exists implements storage.ObjectStore.
func (m *MemoryObjectStore) Exists(ctx context.Context, key string) (bool, error) {
	_, err := m.Stat(ctx, key)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, storage.ErrObjectNotFound) {
		return false, nil
	}
	return false, err
}

// Stat implements storage.ObjectStore.
func (m *MemoryObjectStore) Stat(_ context.Context, key string) (storage.ObjectInfo, error) {
	if m.ErrStat != nil {
		return storage.ObjectInfo{}, m.ErrStat
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	info, ok := m.objects[key]
	if !ok {
		return storage.ObjectInfo{}, fmt.Errorf("%w: %s", storage.ErrObjectNotFound, key)
	}
	return info, nil
}

// List implements storage.ObjectStore. ListPageSize is honoured internally so
// aggregation over pages is exercised.
func (m *MemoryObjectStore) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	if m.ErrList != nil {
		return nil, m.ErrList
	}
	m.mu.Lock()
	var all []storage.ObjectInfo
	for key, info := range m.objects {
		if strings.HasPrefix(key, prefix) {
			all = append(all, info)
		}
	}
	pageSize := m.ListPageSize
	m.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].Key < all[j].Key })
	if pageSize <= 0 || pageSize >= len(all) {
		return all, nil
	}
	var out []storage.ObjectInfo
	for start := 0; start < len(all); start += pageSize {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := start + pageSize
		if end > len(all) {
			end = len(all)
		}
		out = append(out, all[start:end]...)
	}
	return out, nil
}

var _ storage.ObjectStore = (*MemoryObjectStore)(nil)

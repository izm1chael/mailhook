package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeQueue is an in-memory UploadQueue with the same lease/backoff semantics
// as the database implementation.
type fakeQueue struct {
	mu   sync.Mutex
	jobs map[string]*fakeJob
}

type fakeJob struct {
	attempts    int
	nextAttempt time.Time
	lastErr     string
	dead        bool
}

func newFakeQueue() *fakeQueue { return &fakeQueue{jobs: make(map[string]*fakeJob)} }

func (q *fakeQueue) Enqueue(_ context.Context, key string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if job, ok := q.jobs[key]; ok {
		job.attempts = 0
		job.nextAttempt = time.Now()
		job.lastErr = ""
		job.dead = false
		return nil
	}
	q.jobs[key] = &fakeJob{nextAttempt: time.Now()}
	return nil
}

func (q *fakeQueue) Next(_ context.Context, now time.Time) (string, int, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	keys := make([]string, 0, len(q.jobs))
	for key := range q.jobs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		job := q.jobs[key]
		if job.dead || job.nextAttempt.After(now) {
			continue
		}
		job.nextAttempt = now.Add(5 * time.Minute) // lease
		return key, job.attempts, true, nil
	}
	return "", 0, false, nil
}

func (q *fakeQueue) Complete(_ context.Context, key string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.jobs, key)
	return nil
}

func (q *fakeQueue) Retry(_ context.Context, key string, attempts int, next time.Time, lastErr string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if job, ok := q.jobs[key]; ok {
		job.attempts, job.nextAttempt, job.lastErr = attempts, next, lastErr
	}
	return nil
}

func (q *fakeQueue) DeadLetter(_ context.Context, key, lastErr string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if job, ok := q.jobs[key]; ok {
		job.dead = true
		job.lastErr = lastErr
	}
	return nil
}

func (q *fakeQueue) Pending(context.Context) (int64, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return int64(len(q.jobs)), nil
}

func (q *fakeQueue) get(key string) (fakeJob, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	job, ok := q.jobs[key]
	if !ok {
		return fakeJob{}, false
	}
	return *job, true
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newDegradedStore returns an EML store over a failing memory backend with a
// spool and queue attached.
func newDegradedStore(t *testing.T) (*Store, *testObjectStore, *Spool, *fakeQueue, string) {
	t.Helper()
	mem := newTestObjectStore()
	mem.ErrPut = ErrUnavailable
	spoolDir := filepath.Join(t.TempDir(), "spool")
	spool, err := NewSpool(spoolDir, testLogger())
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}
	queue := newFakeQueue()
	store := NewEMLStore(mem, testLogger(), WithSpool(spool), WithUploadQueue(queue),
		WithUploadTuning(time.Millisecond, time.Millisecond, 3))
	return store, mem, spool, queue, spoolDir
}

// TestWriteKeySpoolsWhenObjectStoreFails proves a failed S3 write does not lose
// the message: it is fsync'd to the spool, queued, and readable through the
// fallback until the worker uploads it.
func TestWriteKeySpoolsWhenObjectStoreFails(t *testing.T) {
	store, mem, spool, queue, _ := newDegradedStore(t)
	ctx := context.Background()
	raw := []byte("From: spool@test\r\n\r\nspooled body")

	key, err := store.WriteKey(ctx, "acct", "<spool@test>", "acct:INBOX:1", raw)
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}
	if ok, _ := spool.Exists(key); !ok {
		t.Fatal("message was not spooled")
	}
	if _, ok := queue.get(key); !ok {
		t.Fatal("message was not queued for upload")
	}
	got, err := store.Read(ctx, key)
	if err != nil || string(got) != string(raw) {
		t.Fatalf("Read fallback = (%q, %v), want spooled content", got, err)
	}
	if info, err := store.Stat(ctx, key); err != nil || info.Size != int64(len(raw)) {
		t.Fatalf("Stat fallback = (%+v, %v)", info, err)
	}

	// Backend recovers: one drain uploads, clears the spool and the queue.
	mem.ErrPut = nil
	store.drainUploads(ctx)
	if _, ok := queue.get(key); ok {
		t.Error("queue row was not cleared after upload")
	}
	if ok, _ := spool.Exists(key); ok {
		t.Error("spool file was not removed after upload")
	}
	if ok, _ := mem.Exists(ctx, key); !ok {
		t.Error("object was not uploaded")
	}
}

// TestUploadWorkerRetriesWithBackoff proves a still-failing backend leaves the
// job queued with an increased attempt count and a future next attempt.
func TestUploadWorkerRetriesWithBackoff(t *testing.T) {
	store, mem, spool, queue, _ := newDegradedStore(t)
	ctx := context.Background()
	key, err := store.WriteKey(ctx, "acct", "<retry@test>", "acct:INBOX:2", []byte("retry me"))
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}

	store.drainUploads(ctx)
	job, ok := queue.get(key)
	if !ok || job.attempts != 1 {
		t.Fatalf("after first drain: job = %+v (ok=%v), want attempts 1", job, ok)
	}
	if !job.nextAttempt.After(time.Now()) {
		t.Error("retry was not scheduled in the future")
	}
	// Not due yet: a second drain must not retry it immediately.
	store.drainUploads(ctx)
	if job2, _ := queue.get(key); job2.attempts != 1 {
		t.Errorf("attempts = %d after early drain, want still 1", job2.attempts)
	}
	if ok, _ := spool.Exists(key); !ok {
		t.Error("spool file removed before a successful upload")
	}

	mem.ErrPut = nil
	queue.mu.Lock()
	queue.jobs[key].nextAttempt = time.Now().Add(-time.Second)
	queue.mu.Unlock()
	store.drainUploads(ctx)
	if _, ok := queue.get(key); ok {
		t.Error("job not cleared after a successful retry")
	}
}

// TestUploadWorkerDeadLetters proves an object that exhausts its attempts is
// parked (queue row kept, spool moved aside) instead of retried forever.
func TestUploadWorkerDeadLetters(t *testing.T) {
	store, _, spool, queue, spoolDir := newDegradedStore(t)
	store.uploadMaxAttempts = 1
	ctx := context.Background()
	key, err := store.WriteKey(ctx, "acct", "<dead@test>", "acct:INBOX:3", []byte("dead letter"))
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}

	store.drainUploads(ctx)
	job, ok := queue.get(key)
	if !ok || !job.dead {
		t.Fatalf("job = %+v (ok=%v), want dead-lettered", job, ok)
	}
	if ok, _ := spool.Exists(key); ok {
		t.Error("spool file still in the live area after dead-lettering")
	}
	if _, err := os.Stat(filepath.Join(spoolDir, "dead", filepath.FromSlash(key))); err != nil {
		t.Errorf("dead-letter copy missing: %v", err)
	}
}

// TestReadUnavailableWithoutSpool proves a backend outage surfaces as
// ErrUnavailable (HTTP 503), not as a missing message (404).
func TestReadUnavailableWithoutSpool(t *testing.T) {
	mem := newTestObjectStore()
	mem.ErrGet = ErrUnavailable
	store := NewEMLStore(mem, testLogger())

	if _, err := store.Read(context.Background(), "emls/x.eml"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Read error = %v, want ErrUnavailable", err)
	}
}

// TestPurgeAndReconcileAbortOnListFailure proves a failed listing never
// mass-deletes: purge, orphan reconciliation and DirSize all return the error
// and leave every object in place.
func TestPurgeAndReconcileAbortOnListFailure(t *testing.T) {
	mem := newTestObjectStore()
	mem.Seed("emls/2020/01/01/old.eml", []byte("old"))
	mem.ErrList = ErrUnavailable
	store := NewEMLStore(mem, testLogger())
	ctx := context.Background()

	if n, err := store.PurgeOlderThan(ctx, 0, nil); !errors.Is(err, ErrUnavailable) || n != 0 {
		t.Errorf("PurgeOlderThan = (%d, %v), want (0, ErrUnavailable)", n, err)
	}
	if n, err := store.ReconcileOrphans(ctx, map[string]struct{}{}); !errors.Is(err, ErrUnavailable) || n != 0 {
		t.Errorf("ReconcileOrphans = (%d, %v), want (0, ErrUnavailable)", n, err)
	}
	if _, err := store.DirSize(ctx); !errors.Is(err, ErrUnavailable) {
		t.Errorf("DirSize error = %v, want ErrUnavailable", err)
	}
	if keys := mem.Keys(); len(keys) != 1 || keys[0] != "emls/2020/01/01/old.eml" {
		t.Errorf("objects after failed operations = %v, want the original one", keys)
	}
}

// TestDeleteClearsPendingSpool proves deleting a message also removes its
// queued upload so a released/deleted EML is not resurrected by the worker.
func TestDeleteClearsPendingSpool(t *testing.T) {
	store, _, spool, queue, _ := newDegradedStore(t)
	ctx := context.Background()
	key, err := store.WriteKey(ctx, "acct", "<del@test>", "acct:INBOX:4", []byte("delete me"))
	if err != nil {
		t.Fatalf("WriteKey: %v", err)
	}
	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if ok, _ := spool.Exists(key); ok {
		t.Error("spool copy survived Delete")
	}
	if _, ok := queue.get(key); ok {
		t.Error("queue row survived Delete")
	}
}

// testObjectStore is a minimal in-memory ObjectStore for the storage package's
// own tests (the importable fake lives in storage/storagetest, but importing it
// here would create an import cycle inside the package's test binary).
type testObjectStore struct {
	mu      sync.Mutex
	objects map[string]ObjectInfo
	data    map[string][]byte
	ErrPut  error
	ErrGet  error
	ErrList error
}

func newTestObjectStore() *testObjectStore {
	return &testObjectStore{objects: make(map[string]ObjectInfo), data: make(map[string][]byte)}
}

func (m *testObjectStore) Seed(key string, raw []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = append([]byte(nil), raw...)
	m.objects[key] = ObjectInfo{Key: key, Size: int64(len(raw)), ModTime: time.Now()}
}

func (m *testObjectStore) Keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.objects))
	for key := range m.objects {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (m *testObjectStore) Put(_ context.Context, key string, r io.Reader, size int64, opts PutOptions) error {
	if m.ErrPut != nil {
		return m.ErrPut
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if size >= 0 && int64(len(raw)) != size {
		return errors.New("short write")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.objects[key]; exists && opts.IfAbsent {
		return nil
	}
	m.data[key] = raw
	m.objects[key] = ObjectInfo{Key: key, Size: int64(len(raw)), ModTime: time.Now()}
	return nil
}

func (m *testObjectStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	if m.ErrGet != nil {
		return nil, m.ErrGet
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, ok := m.data[key]
	if !ok {
		return nil, ErrObjectNotFound
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

func (m *testObjectStore) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	delete(m.objects, key)
	return nil
}

func (m *testObjectStore) Exists(ctx context.Context, key string) (bool, error) {
	_, err := m.Stat(ctx, key)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, ErrObjectNotFound) {
		return false, nil
	}
	return false, err
}

func (m *testObjectStore) Stat(_ context.Context, key string) (ObjectInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, ok := m.objects[key]
	if !ok {
		return ObjectInfo{}, ErrObjectNotFound
	}
	return info, nil
}

func (m *testObjectStore) List(_ context.Context, prefix string) ([]ObjectInfo, error) {
	if m.ErrList != nil {
		return nil, m.ErrList
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ObjectInfo
	for key, info := range m.objects {
		if strings.HasPrefix(key, prefix) {
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

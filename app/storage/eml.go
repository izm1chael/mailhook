package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"time"

	"github.com/izm1chael/mailhook/util"
)

// EMLStore is the raw-message store used by the pipeline, web handlers and
// maintenance jobs. Keys are opaque, slash-separated strings as returned by
// WriteKey ("emls/YYYY/MM/DD/<sha256>.eml"); they are identical for the local
// filesystem and S3 backends, so a migration never rewrites the database.
type EMLStore interface {
	WriteKey(ctx context.Context, sourceName, messageID, dedupKey string, raw []byte) (string, error)
	Read(ctx context.Context, key string) ([]byte, error)
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Exists(ctx context.Context, key string) (bool, error)
	Stat(ctx context.Context, key string) (ObjectInfo, error)
	PurgeOlderThan(ctx context.Context, age time.Duration, protectedPaths map[string]struct{}) (int, error)
	ReconcileOrphans(ctx context.Context, knownPaths map[string]struct{}) (int, error)
	DirSize(ctx context.Context) (int64, error)
}

// Store is the EML store: it keeps the historical date-partitioned key scheme
// and persistence rules on top of an ObjectStore. When a spool and upload queue
// are configured (S3 backend), a failed object write is durably spooled instead
// of losing the message; a background worker uploads it when the backend
// recovers.
type Store struct {
	objects ObjectStore
	log     *slog.Logger
	spool   *Spool
	queue   UploadQueue

	uploadInterval    time.Duration
	uploadBackoff     time.Duration
	uploadMaxAttempts int
}

// Option configures an EML store.
type Option func(*Store)

// WithSpool enables degraded-mode spooling of failed uploads.
func WithSpool(spool *Spool) Option {
	return func(s *Store) { s.spool = spool }
}

// WithUploadQueue enables the durable upload queue drained by RunUploadWorker.
func WithUploadQueue(queue UploadQueue) Option {
	return func(s *Store) { s.queue = queue }
}

// WithUploadTuning overrides the worker interval/backoff/attempt limit. It is
// mainly for tests; the production defaults are one minute, 15s and 10 tries.
func WithUploadTuning(interval, backoff time.Duration, maxAttempts int) Option {
	return func(s *Store) {
		if interval > 0 {
			s.uploadInterval = interval
		}
		if backoff > 0 {
			s.uploadBackoff = backoff
		}
		if maxAttempts > 0 {
			s.uploadMaxAttempts = maxAttempts
		}
	}
}

// New creates a filesystem-backed EML store rooted at dataDir/emls.
func New(dataDir string, log *slog.Logger) (*Store, error) {
	objects, err := NewFSObjectStore(dataDir, log)
	if err != nil {
		return nil, err
	}
	return NewEMLStore(objects, log), nil
}

// NewEMLStore wraps an ObjectStore with the EML key scheme and retention
// helpers.
func NewEMLStore(objects ObjectStore, log *slog.Logger, opts ...Option) *Store {
	s := &Store{
		objects:           objects,
		log:               log,
		uploadInterval:    time.Minute,
		uploadBackoff:     15 * time.Second,
		uploadMaxAttempts: 10,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Backend returns a short name for the object backend ("local" or "s3") for
// health output.
func (s *Store) Backend() string {
	if _, ok := s.objects.(*S3ObjectStore); ok {
		return "s3"
	}
	return "local"
}

// Objects exposes the underlying object store (used by the migration command
// and health probe).
func (s *Store) Objects() ObjectStore { return s.objects }

// WriteKey persists raw EML bytes using a provider-neutral dedup key.
// Key scheme: emls/YYYY/MM/DD/<sha256-of-source:messageID:dedupKey>.eml.
//
// The key is identity addressed: the same message always maps to the same key,
// so an existing object is never overwritten. Content addressing (hash of the
// raw bytes) is a documented phase 2 migration.
func (s *Store) WriteKey(ctx context.Context, sourceName, messageID, dedupKey string, raw []byte) (string, error) {
	key := EMLKey(sourceName, messageID, dedupKey, time.Now())
	err := s.objects.Put(ctx, key, bytes.NewReader(raw), int64(len(raw)), PutOptions{
		ContentType: "message/rfc822",
		IfAbsent:    true,
	})
	if err == nil {
		return key, nil
	}
	// Degraded mode: keep the message durable on local disk and let the upload
	// worker retry the object write. Reads fall back to the spool meanwhile.
	if s.spool != nil && s.queue != nil {
		if spoolErr := s.spool.Write(key, raw); spoolErr != nil {
			return "", fmt.Errorf("eml write failed (%v) and spooling failed: %w", err, spoolErr)
		}
		if queueErr := s.queue.Enqueue(ctx, key); queueErr != nil {
			return "", fmt.Errorf("eml write failed (%v) and queueing failed: %w", err, queueErr)
		}
		s.metricUpload("spooled")
		if s.log != nil {
			s.log.Debug("eml write degraded; spooled for upload", "key", key, "err", err)
		}
		return key, nil
	}
	return "", err
}

// EMLKey returns the stable object key for one message identity.
func EMLKey(sourceName, messageID, dedupKey string, now time.Time) string {
	filename := util.SHA256Hex([]byte(fmt.Sprintf("%s:%s:%s", sourceName, messageID, dedupKey))) + ".eml"
	return path.Join("emls", now.Format("2006"), now.Format("01"), now.Format("02"), filename)
}

// Read returns the raw EML bytes for the stored message.
func (s *Store) Read(ctx context.Context, key string) ([]byte, error) {
	rc, err := s.Open(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close() //nolint:errcheck
	return io.ReadAll(rc)
}

// Open returns the stored EML as a streaming reader: object storage first,
// then the degraded-mode spool. The caller must close the reader.
func (s *Store) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	rc, err := s.objects.Get(ctx, key)
	if err == nil {
		return rc, nil
	}
	if s.spool != nil {
		if rc, spoolErr := s.spool.Open(key); spoolErr == nil {
			return rc, nil
		}
	}
	return nil, err
}

// Delete removes the EML and any pending spool copy.
func (s *Store) Delete(ctx context.Context, key string) error {
	err := s.objects.Delete(ctx, key)
	if s.spool != nil {
		if spoolErr := s.spool.Remove(key); spoolErr != nil && s.log != nil {
			s.log.Warn("spool delete failed", "key", key, "err", spoolErr)
		}
	}
	if s.queue != nil {
		if qErr := s.queue.Complete(ctx, key); qErr != nil && s.log != nil {
			s.log.Debug("upload queue cleanup failed", "key", key, "err", qErr)
		}
	}
	if err != nil && !errors.Is(err, ErrObjectNotFound) {
		return err
	}
	return nil
}

// Exists reports whether the EML is readable from the backend or the spool.
func (s *Store) Exists(ctx context.Context, key string) (bool, error) {
	ok, err := s.objects.Exists(ctx, key)
	if err == nil && ok {
		return true, nil
	}
	if s.spool != nil {
		if spoolOK, _ := s.spool.Exists(key); spoolOK {
			return true, nil
		}
	}
	return ok, err
}

// Stat returns metadata for the EML, falling back to the spool.
func (s *Store) Stat(ctx context.Context, key string) (ObjectInfo, error) {
	info, err := s.objects.Stat(ctx, key)
	if err == nil {
		return info, nil
	}
	if s.spool != nil {
		if spoolInfo, spoolErr := s.spool.Stat(key); spoolErr == nil {
			return spoolInfo, nil
		}
	}
	return ObjectInfo{}, err
}

// PurgeOlderThan removes EML files whose modification time is older than age,
// skipping any path present in protectedPaths (e.g. quarantined scan EMLs that
// have their own longer retention policy). A failed List aborts the whole
// purge: an empty listing must never be mistaken for "nothing is protected".
// Returns the number of files deleted and any non-fatal error encountered.
func (s *Store) PurgeOlderThan(ctx context.Context, age time.Duration, protectedPaths map[string]struct{}) (int, error) {
	objects, err := s.objects.List(ctx, "emls/")
	if err != nil {
		return 0, err
	}
	cutoff := time.Now().Add(-age)
	var deleted int
	for _, obj := range objects {
		if _, protected := protectedPaths[obj.Key]; protected {
			continue
		}
		if !obj.ModTime.Before(cutoff) {
			continue
		}
		if err := s.objects.Delete(ctx, obj.Key); err == nil {
			deleted++
			if s.log != nil {
				s.log.Debug("purged eml", "path", obj.Key, "age", time.Since(obj.ModTime).Round(time.Hour))
			}
		}
	}
	return deleted, nil
}

// ReconcileOrphans removes .eml objects that are not present in knownPaths.
// knownPaths should contain all eml_path values from the scans table. This
// catches files written before a DB insert that failed or was interrupted by a
// crash.
//
// Files younger than 1 hour are never deleted: a pipeline may have written the
// file but not yet committed the DB record (the scan + all scanners can take up
// to ~10 s). Deleting a fresh file would corrupt an in-flight pipeline run.
// A failed List returns the error without deleting anything.
func (s *Store) ReconcileOrphans(ctx context.Context, knownPaths map[string]struct{}) (int, error) {
	objects, err := s.objects.List(ctx, "emls/")
	if err != nil {
		return 0, err
	}
	var deleted int
	for _, obj := range objects {
		if time.Since(obj.ModTime) < time.Hour {
			continue // too fresh: possibly an in-flight pipeline run
		}
		if _, ok := knownPaths[obj.Key]; ok {
			continue
		}
		if err := s.objects.Delete(ctx, obj.Key); err == nil {
			deleted++
			if s.log != nil {
				s.log.Debug("orphaned eml removed", "path", obj.Key)
			}
		}
	}
	return deleted, nil
}

// DirSize returns the total size in bytes of all objects in the EML store.
func (s *Store) DirSize(ctx context.Context) (int64, error) {
	objects, err := s.objects.List(ctx, "emls/")
	if err != nil {
		return 0, err
	}
	var total int64
	for _, obj := range objects {
		total += obj.Size
	}
	return total, nil
}

// HealthCheck probes the backend when it supports a health check.
func (s *Store) HealthCheck(ctx context.Context) error {
	if hc, ok := s.objects.(HealthChecker); ok {
		return hc.CheckHealth(ctx)
	}
	return nil
}

// PresignGet returns a presigned download URL when the backend supports it.
func (s *Store) PresignGet(ctx context.Context, key string, expiry time.Duration) (string, error) {
	if p, ok := s.objects.(Presigner); ok {
		return p.PresignGet(ctx, key, expiry)
	}
	return "", errors.New("storage: backend does not support presigned downloads")
}

var _ EMLStore = (*Store)(nil)

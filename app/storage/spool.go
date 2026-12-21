package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/metrics"
)

// UploadQueue is the durable retry queue for EML objects that could not be
// written to the object store. *db.EMLUploadQueue implements it; the interface
// keeps package storage independent of the database layer.
type UploadQueue interface {
	// Enqueue records key once (idempotent).
	Enqueue(ctx context.Context, key string) error
	// Next claims one due job. ok is false when nothing is due.
	Next(ctx context.Context, now time.Time) (key string, attempts int, ok bool, err error)
	// Complete removes a successfully uploaded job.
	Complete(ctx context.Context, key string) error
	// Retry reschedules a failed job with its new attempt count and backoff.
	Retry(ctx context.Context, key string, attempts int, next time.Time, lastErr string) error
	// DeadLetter parks a job that exhausted its attempts.
	DeadLetter(ctx context.Context, key string, lastErr string) error
	// Pending returns the number of queued jobs.
	Pending(ctx context.Context) (int64, error)
}

// Spool is the fsync'd local staging area for EMLs that could not be written to
// the object store. Files mirror their final object keys so a read can fall
// back to the spool transparently, and the upload worker can retry the exact
// key without touching the database.
type Spool struct {
	dir string
	log *slog.Logger
}

// NewSpool creates (if needed) and returns a spool rooted at dir.
func NewSpool(dir string, log *slog.Logger) (*Spool, error) {
	if dir == "" {
		return nil, errors.New("storage: spool dir is required")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create spool dir: %w", err)
	}
	return &Spool{dir: dir, log: log}, nil
}

// Dir returns the spool root.
func (s *Spool) Dir() string { return s.dir }

// path resolves key under the spool root, rejecting traversal.
func (s *Spool) path(key string) (string, error) {
	clean := filepath.Clean(filepath.Join(s.dir, filepath.FromSlash(key)))
	root := filepath.Clean(s.dir)
	if clean != root && !strings.HasPrefix(clean, root+string(filepath.Separator)) {
		return "", fmt.Errorf("spool path traversal attempt: %q", key)
	}
	return clean, nil
}

// Write durably stores raw at key: temporary file, fsync, rename, fsync of the
// parent directory. A crash after the rename leaves a complete file.
func (s *Spool) Write(key string, raw []byte) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	parent := filepath.Dir(p)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return fmt.Errorf("create spool dir: %w", err)
	}
	tmp, err := os.CreateTemp(parent, ".spool-*")
	if err != nil {
		return fmt.Errorf("create spool temp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck // no-op after a successful rename
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("write spool file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync spool file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close spool file: %w", err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		return fmt.Errorf("rename spool file: %w", err)
	}
	if dir, err := os.Open(parent); err == nil { // #nosec G304 -- parent comes from path() which rejects traversal
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// Read returns the spooled bytes for key.
func (s *Spool) Read(key string) ([]byte, error) {
	rc, err := s.Open(key)
	if err != nil {
		return nil, err
	}
	defer rc.Close() //nolint:errcheck
	return io.ReadAll(rc)
}

// Open returns the spooled object as a reader.
func (s *Spool) Open(key string) (io.ReadCloser, error) {
	p, err := s.path(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p) // #nosec G304 -- p comes from path() which rejects traversal
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: spool %s", ErrObjectNotFound, key)
		}
		return nil, fmt.Errorf("%w: spool %v", ErrUnavailable, err)
	}
	return f, nil
}

// Exists reports whether key is spooled. The error is non-nil only for an
// unreadable spool entry.
func (s *Spool) Exists(key string) (bool, error) {
	_, err := s.Stat(key)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, ErrObjectNotFound) {
		return false, nil
	}
	return false, err
}

// Stat returns metadata for a spooled object.
func (s *Spool) Stat(key string) (ObjectInfo, error) {
	p, err := s.path(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	info, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return ObjectInfo{}, fmt.Errorf("%w: spool %s", ErrObjectNotFound, key)
		}
		return ObjectInfo{}, fmt.Errorf("%w: spool %v", ErrUnavailable, err)
	}
	return ObjectInfo{Key: key, Size: info.Size(), ModTime: info.ModTime()}, nil
}

// Remove deletes a spooled object; a missing file is not an error.
func (s *Spool) Remove(key string) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// MoveToDead parks a spooled object under dead/<key> so a dead-lettered
// upload is kept for manual recovery instead of being retried forever.
func (s *Spool) MoveToDead(key string) error {
	src, err := s.path(key)
	if err != nil {
		return err
	}
	dst, err := s.path(filepath.ToSlash(filepath.Join("dead", filepath.FromSlash(key))))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// List returns spooled objects (excluding the dead-letter area).
func (s *Spool) List() ([]ObjectInfo, error) {
	var out []ObjectInfo
	err := filepath.WalkDir(s.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if filepath.Base(p) == "dead" && filepath.Dir(p) == s.dir {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(s.dir, p)
		if relErr != nil {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}
		out = append(out, ObjectInfo{Key: filepath.ToSlash(rel), Size: info.Size(), ModTime: info.ModTime()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// RunUploadWorker drains the upload queue until ctx is cancelled. It blocks,
// so callers run it in a goroutine. Without a spool or queue it returns at once.
func (s *Store) RunUploadWorker(ctx context.Context) {
	if s.spool == nil || s.queue == nil {
		return
	}
	ticker := time.NewTicker(s.uploadInterval)
	defer ticker.Stop()
	for {
		s.drainUploads(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// drainUploads processes at most one batch of due jobs.
func (s *Store) drainUploads(ctx context.Context) {
	const batch = 100
	for i := 0; i < batch; i++ {
		if ctx.Err() != nil {
			return
		}
		key, attempts, ok, err := s.queue.Next(ctx, time.Now())
		if err != nil {
			if s.log != nil {
				s.log.Warn("eml upload queue claim failed", "err", err)
			}
			return
		}
		if !ok {
			break
		}
		if err := s.uploadOne(ctx, key); err != nil {
			attempts++
			if attempts >= s.uploadMaxAttempts {
				if moveErr := s.spool.MoveToDead(key); moveErr != nil && s.log != nil {
					s.log.Error("eml upload dead-letter move failed", "key", key, "err", moveErr)
				}
				if qErr := s.queue.DeadLetter(ctx, key, err.Error()); qErr != nil && s.log != nil {
					s.log.Error("eml upload dead-letter persist failed", "key", key, "err", qErr)
				}
				metrics.EMLUploadsTotal.WithLabelValues("dead_letter").Inc()
				if s.log != nil {
					s.log.Error("eml upload dead-lettered", "key", key, "attempts", attempts, "err", err)
				}
				continue
			}
			next := time.Now().Add(s.uploadDelay(attempts))
			if qErr := s.queue.Retry(ctx, key, attempts, next, err.Error()); qErr != nil && s.log != nil {
				s.log.Warn("eml upload retry persist failed", "key", key, "err", qErr)
			}
			metrics.EMLUploadsTotal.WithLabelValues("retry").Inc()
			continue
		}
		if err := s.spool.Remove(key); err != nil && s.log != nil {
			s.log.Warn("spool cleanup failed after upload", "key", key, "err", err)
		}
		if err := s.queue.Complete(ctx, key); err != nil && s.log != nil {
			s.log.Warn("upload queue cleanup failed", "key", key, "err", err)
		}
		metrics.EMLUploadsTotal.WithLabelValues("uploaded").Inc()
	}
	if n, err := s.queue.Pending(ctx); err == nil {
		metrics.EMLUploadQueueDepth.Set(float64(n))
	}
}

// uploadOne streams one spooled object into the backend.
func (s *Store) uploadOne(ctx context.Context, key string) error {
	exists, err := s.spool.Exists(key)
	if err != nil {
		return err
	}
	if !exists {
		return nil // already gone: treat as uploaded so the queue row clears
	}
	info, err := s.spool.Stat(key)
	if err != nil {
		return err
	}
	rc, err := s.spool.Open(key)
	if err != nil {
		return err
	}
	defer rc.Close() //nolint:errcheck
	return s.objects.Put(ctx, key, rc, info.Size, PutOptions{ContentType: "message/rfc822", IfAbsent: true})
}

// metricUpload counts one upload-queue outcome (spooled, retry, uploaded,
// dead_letter) so operators can alert on degraded EML storage.
func (s *Store) metricUpload(result string) {
	metrics.EMLUploadsTotal.WithLabelValues(result).Inc()
}

// uploadDelay is exponential backoff capped at one hour.
func (s *Store) uploadDelay(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	shift := attempts - 1
	if shift > 10 {
		shift = 10
	}
	delay := s.uploadBackoff * time.Duration(1<<uint(shift))
	if delay > time.Hour || delay <= 0 {
		return time.Hour
	}
	return delay
}

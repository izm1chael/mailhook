package storage

import (
	"context"
	"errors"
	"io"
	"time"
)

// Object storage errors. Callers use errors.Is to distinguish a missing EML
// (404) from an unreachable backend (503 with Retry-After) so an outage is
// never reported as "message not found".
var (
	// ErrObjectNotFound means the key does not exist in the store.
	ErrObjectNotFound = errors.New("storage: object not found")
	// ErrUnavailable means the backing store could not be reached or answered
	// with a server/transport error. The operation may succeed on retry.
	ErrUnavailable = errors.New("storage: backend unavailable")
)

// PutOptions tunes one object write.
type PutOptions struct {
	// ContentType is stored alongside the object (S3 only; the filesystem has
	// no content-type metadata).
	ContentType string
	// IfAbsent makes the write conditional: an object that already exists at
	// the key is left untouched and the call succeeds. EML keys are identity
	// addressed, so the existing object is the same message.
	IfAbsent bool
	// Metadata is optional user metadata stored with the object (S3 only).
	Metadata map[string]string
}

// ObjectInfo describes one stored object.
type ObjectInfo struct {
	Key         string
	Size        int64
	ModTime     time.Time
	ETag        string
	ContentType string
	Metadata    map[string]string
}

// ObjectStore is a flat, prefix-addressable blob store. Keys are slash
// separated and relative to the store root; implementations must reject keys
// that escape it.
type ObjectStore interface {
	Put(ctx context.Context, key string, r io.Reader, size int64, opts PutOptions) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Exists(ctx context.Context, key string) (bool, error)
	Stat(ctx context.Context, key string) (ObjectInfo, error)
	List(ctx context.Context, prefix string) ([]ObjectInfo, error)
}

// HealthChecker is implemented by object stores that can cheaply probe their
// backend (S3: HeadBucket). Stores without it are always considered healthy.
type HealthChecker interface {
	CheckHealth(ctx context.Context) error
}

// Presigner is implemented by object stores that can mint a time-limited
// download URL (S3). Handlers use it only when the operator opts in.
type Presigner interface {
	PresignGet(ctx context.Context, key string, expiry time.Duration) (string, error)
}

package storage

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/encrypt"
)

// S3Config configures the S3-compatible object store. It mirrors the
// MAILHOOK_S3_* environment variables.
type S3Config struct {
	Endpoint        string
	Region          string
	Bucket          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	ForcePathStyle  bool
	// SSE is "AES256" (SSE-S3), "aws:kms" (SSE-KMS) or "none".
	SSE      string
	KMSKeyID string
	Insecure bool
	Timeout  time.Duration
	// MaxRetries is the number of retries after the first attempt. 0 disables
	// retrying (minio-go itself treats 1 as "no retry", see its Options docs).
	MaxRetries int
}

// S3ObjectStore stores EMLs in an S3-compatible bucket (AWS S3, MinIO, Ceph,
// Backblaze B2, Wasabi, ...). Object keys keep the same "emls/..." layout as
// the filesystem store, prefixed with the configured prefix.
type S3ObjectStore struct {
	client  *minio.Client
	bucket  string
	prefix  string // normalized, no leading/trailing slash; may be empty
	sse     encrypt.ServerSide
	timeout time.Duration
	log     *slog.Logger

	healthMu  sync.Mutex
	healthAt  time.Time
	healthErr error
	healthTTL time.Duration
}

// NewS3ObjectStore builds the client. It does not contact the endpoint, so
// MailHook still starts when S3 is down (the upload worker and spool cover the
// outage and /health reports the backend as degraded).
func NewS3ObjectStore(cfg S3Config, log *slog.Logger) (*S3ObjectStore, error) {
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, errors.New("s3: bucket is required")
	}
	endpoint, secure, err := s3Endpoint(cfg.Endpoint, cfg.Insecure)
	if err != nil {
		return nil, err
	}

	var creds *credentials.Credentials
	if cfg.AccessKeyID != "" {
		creds = credentials.NewStaticV4(cfg.AccessKeyID, cfg.SecretAccessKey, cfg.SessionToken)
	} else {
		// No static credentials: use the standard AWS chain (environment,
		// shared credentials file, then the instance/container IAM role).
		creds = credentials.NewChainCredentials([]credentials.Provider{
			&credentials.EnvAWS{},
			&credentials.FileAWSCredentials{},
			&credentials.IAM{},
		})
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	// Bound connection setup and the wait for response headers; streaming
	// bodies are governed by the caller's context instead.
	transport.ResponseHeaderTimeout = timeout
	if cfg.Insecure {
		// #nosec G402 -- explicit opt-in (MAILHOOK_S3_INSECURE) for self-signed
		// development endpoints; validation requires https otherwise.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	retries := cfg.MaxRetries
	if retries < 1 {
		retries = 1 // minio-go: 1 disables retries
	}
	lookup := minio.BucketLookupAuto
	if cfg.ForcePathStyle {
		lookup = minio.BucketLookupPath
	}
	client, err := minio.New(endpoint, &minio.Options{
		Creds:        creds,
		Secure:       secure,
		Region:       cfg.Region,
		BucketLookup: lookup,
		Transport:    transport,
		MaxRetries:   retries,
	})
	if err != nil {
		return nil, fmt.Errorf("s3 client: %w", err)
	}

	var sse encrypt.ServerSide
	switch cfg.SSE {
	case "", "none":
	case "AES256":
		sse = encrypt.NewSSE()
	case "aws:kms":
		if cfg.KMSKeyID == "" {
			return nil, fmt.Errorf("s3 SSE-KMS requires a KMS key id")
		}
		sse, err = encrypt.NewSSEKMS(cfg.KMSKeyID, nil)
		if err != nil {
			return nil, fmt.Errorf("s3 SSE-KMS: %w", err)
		}
	}

	return &S3ObjectStore{
		client:    client,
		bucket:    cfg.Bucket,
		prefix:    strings.Trim(cfg.Prefix, "/"),
		sse:       sse,
		timeout:   timeout,
		log:       log,
		healthTTL: 10 * time.Second,
	}, nil
}

// s3Endpoint splits an optional scheme from the endpoint. https is the default;
// http is only accepted together with the insecure opt-in.
func s3Endpoint(raw string, insecure bool) (endpoint string, secure bool, err error) {
	raw = strings.TrimSpace(raw)
	secure = !insecure
	if raw == "" {
		return "s3.amazonaws.com", secure, nil
	}
	if strings.Contains(raw, "://") {
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Host == "" {
			return "", false, fmt.Errorf("s3: invalid endpoint %q", raw)
		}
		endpoint = u.Host
		if u.Scheme == "http" {
			if !insecure {
				return "", false, fmt.Errorf("s3: endpoint %q uses http; set MAILHOOK_S3_INSECURE=true for non-TLS endpoints", raw)
			}
			secure = false
		} else if u.Scheme != "https" {
			return "", false, fmt.Errorf("s3: endpoint %q must use http or https", raw)
		}
		return endpoint, secure, nil
	}
	return strings.TrimSuffix(raw, "/"), secure, nil
}

// fullKey prefixes a store-relative key. The key is cleaned against "/" first
// so a key containing ".." can never escape the configured prefix (the object
// namespace is flat, so this is normalisation, not traversal).
func (s *S3ObjectStore) fullKey(key string) string {
	key = strings.TrimPrefix(path.Clean("/"+key), "/")
	if s.prefix == "" {
		return key
	}
	return path.Join(s.prefix, key)
}

// relativeKey strips the configured prefix from a listed object key.
func (s *S3ObjectStore) relativeKey(key string) string {
	if s.prefix == "" {
		return key
	}
	return strings.TrimPrefix(key, s.prefix+"/")
}

// withTimeout bounds one operation without overriding a shorter caller deadline.
func (s *S3ObjectStore) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, s.timeout)
}

// Put uploads one object. IfAbsent uses If-None-Match: * where the server
// supports it and falls back to Head-then-Put otherwise. The fallback race is
// benign: EML keys are identity addressed and an existing object is the same
// immutable message.
func (s *S3ObjectStore) Put(ctx context.Context, key string, r io.Reader, size int64, opts PutOptions) error {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	putOpts := minio.PutObjectOptions{ContentType: opts.ContentType}
	if s.sse != nil {
		putOpts.ServerSideEncryption = s.sse
	}
	if len(opts.Metadata) > 0 {
		putOpts.UserMetadata = opts.Metadata
	}
	object := s.fullKey(key)
	if !opts.IfAbsent {
		_, err := s.client.PutObject(ctx, s.bucket, object, r, size, putOpts)
		return s.classify("put", key, err)
	}

	putOpts.SetMatchETagExcept("*")
	_, err := s.client.PutObject(ctx, s.bucket, object, r, size, putOpts)
	if err == nil {
		return nil
	}
	if isPreconditionFailed(err) {
		return nil // already stored: same identity, immutable content
	}
	if !conditionalPutUnsupported(err) {
		return s.classify("put", key, err)
	}

	// Server does not implement conditional writes: Head-then-Put.
	if _, statErr := s.client.StatObject(ctx, s.bucket, object, minio.StatObjectOptions{}); statErr == nil {
		return nil
	} else if !isS3NotFound(statErr) {
		return s.classify("stat", key, statErr)
	}
	if seeker, ok := r.(io.Seeker); ok {
		if _, seekErr := seeker.Seek(0, io.SeekStart); seekErr != nil {
			return fmt.Errorf("s3: rewind after unsupported conditional put: %w", seekErr)
		}
	} else {
		return fmt.Errorf("s3: server does not support conditional put and the reader is not rewindable")
	}
	_, err = s.client.PutObject(ctx, s.bucket, object, r, size, minio.PutObjectOptions{
		ContentType:          opts.ContentType,
		ServerSideEncryption: s.sse,
		UserMetadata:         opts.Metadata,
	})
	return s.classify("put", key, err)
}

// Get streams one object. The caller's context governs the stream (a large
// download must not be cut by the per-operation timeout); a bounded Stat first
// surfaces a missing key or an unreachable backend before streaming starts.
func (s *S3ObjectStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if _, err := s.Stat(ctx, key); err != nil {
		return nil, err
	}
	obj, err := s.client.GetObject(ctx, s.bucket, s.fullKey(key), minio.GetObjectOptions{})
	if err != nil {
		return nil, s.classify("get", key, err)
	}
	return obj, nil
}

// Delete removes one object; a missing key is not an error.
func (s *S3ObjectStore) Delete(ctx context.Context, key string) error {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	err := s.client.RemoveObject(ctx, s.bucket, s.fullKey(key), minio.RemoveObjectOptions{})
	if err != nil && isS3NotFound(err) {
		return nil
	}
	return s.classify("delete", key, err)
}

// Exists reports whether the object is present.
func (s *S3ObjectStore) Exists(ctx context.Context, key string) (bool, error) {
	_, err := s.Stat(ctx, key)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, ErrObjectNotFound) {
		return false, nil
	}
	return false, err
}

// Stat returns object metadata (size, etag, mtime, user metadata).
func (s *S3ObjectStore) Stat(ctx context.Context, key string) (ObjectInfo, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	info, err := s.client.StatObject(ctx, s.bucket, s.fullKey(key), minio.StatObjectOptions{})
	if err != nil {
		return ObjectInfo{}, s.classify("stat", key, err)
	}
	return ObjectInfo{
		Key:         key,
		Size:        info.Size,
		ModTime:     info.LastModified,
		ETag:        strings.Trim(info.ETag, `"`),
		ContentType: info.ContentType,
		Metadata:    info.UserMetadata,
	}, nil
}

// List returns all objects under prefix, following S3 pagination until the
// listing is complete.
func (s *S3ObjectStore) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	cleanPrefix := strings.TrimPrefix(path.Clean("/"+prefix), "/")
	if prefix == "" || strings.HasSuffix(prefix, "/") {
		if cleanPrefix != "" {
			cleanPrefix += "/"
		}
	}
	fullPrefix := cleanPrefix
	if s.prefix != "" {
		fullPrefix = s.prefix + "/" + cleanPrefix
	}
	ch := s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{
		Prefix:    fullPrefix,
		Recursive: true,
	})
	var out []ObjectInfo
	for info := range ch {
		if info.Err != nil {
			return nil, s.classify("list", prefix, info.Err)
		}
		out = append(out, ObjectInfo{
			Key:     s.relativeKey(info.Key),
			Size:    info.Size,
			ModTime: info.LastModified,
			ETag:    strings.Trim(info.ETag, `"`),
		})
	}
	return out, nil
}

// PresignGet mints a temporary GET URL for one object.
func (s *S3ObjectStore) PresignGet(ctx context.Context, key string, expiry time.Duration) (string, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	u, err := s.client.PresignedGetObject(ctx, s.bucket, s.fullKey(key), expiry, nil)
	if err != nil {
		return "", s.classify("presign", key, err)
	}
	return u.String(), nil
}

// CheckHealth probes the bucket with a HeadBucket, cached for 10 seconds so a
// busy /health poll does not hammer the endpoint.
func (s *S3ObjectStore) CheckHealth(ctx context.Context) error {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if !s.healthAt.IsZero() && time.Since(s.healthAt) < s.healthTTL {
		return s.healthErr
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	ok, err := s.client.BucketExists(ctx, s.bucket)
	if err == nil && !ok {
		err = fmt.Errorf("bucket %q does not exist", s.bucket)
	}
	s.healthAt = time.Now()
	s.healthErr = err
	return err
}

// classify maps minio errors onto the storage sentinels so callers can decide
// between 404 and 503.
func (s *S3ObjectStore) classify(op, key string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: s3 %s %s: %v", ErrUnavailable, op, key, err)
	}
	resp := minio.ToErrorResponse(err)
	if resp.Code != "" {
		switch resp.Code {
		case "NoSuchKey", "NoSuchObject", "NotFound", "NoSuchBucket":
			if resp.Code == "NoSuchBucket" {
				return fmt.Errorf("%w: s3 %s %s: bucket %s missing", ErrUnavailable, op, key, s.bucket)
			}
			return fmt.Errorf("%w: s3 %s %s", ErrObjectNotFound, op, key)
		}
		// Access denied, slow down, internal errors and 5xx are all retryable
		// from the caller's point of view (the backend could not serve us).
		return fmt.Errorf("%w: s3 %s %s: %s (%s)", ErrUnavailable, op, key, resp.Code, resp.Message)
	}
	return fmt.Errorf("%w: s3 %s %s: %v", ErrUnavailable, op, key, err)
}

func isS3NotFound(err error) bool {
	resp := minio.ToErrorResponse(err)
	switch resp.Code {
	case "NoSuchKey", "NoSuchObject", "NotFound":
		return true
	}
	return false
}

func isPreconditionFailed(err error) bool {
	resp := minio.ToErrorResponse(err)
	return resp.StatusCode == http.StatusPreconditionFailed ||
		resp.Code == "PreconditionFailed" || resp.Code == "ConditionalRequestConflict"
}

// conditionalPutUnsupported reports whether the server rejected If-None-Match
// because it does not implement conditional writes. Any other error (auth,
// network, encryption) is returned to the caller unchanged.
func conditionalPutUnsupported(err error) bool {
	resp := minio.ToErrorResponse(err)
	switch resp.Code {
	case "NotImplemented", "MethodNotAllowed", "InvalidRequest", "InvalidArgument":
		return true
	}
	return resp.StatusCode == http.StatusNotImplemented || resp.StatusCode == http.StatusMethodNotAllowed
}

var (
	_ ObjectStore   = (*S3ObjectStore)(nil)
	_ HealthChecker = (*S3ObjectStore)(nil)
	_ Presigner     = (*S3ObjectStore)(nil)
)

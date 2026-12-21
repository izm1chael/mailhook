package storage_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/storage"
)

func TestS3EndpointParsing(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		insecure bool
		want     string
		secure   bool
		wantErr  bool
	}{
		{name: "default AWS", raw: "", want: "s3.amazonaws.com", secure: true},
		{name: "https URL", raw: "https://minio.example:9000", want: "minio.example:9000", secure: true},
		{name: "http URL with insecure", raw: "http://minio:9000", insecure: true, want: "minio:9000", secure: false},
		{name: "http URL without insecure", raw: "http://minio:9000", wantErr: true},
		{name: "host port", raw: "minio:9000", want: "minio:9000", secure: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, err := storage.NewS3ObjectStore(storage.S3Config{
				Bucket: "test", Endpoint: tc.raw, Insecure: tc.insecure, Region: "us-east-1",
			}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("NewS3ObjectStore: %v", err)
			}
			if store == nil {
				t.Fatal("nil store")
			}
		})
	}
}

func TestS3StoreRequiresBucket(t *testing.T) {
	if _, err := storage.NewS3ObjectStore(storage.S3Config{}, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("expected an error for a missing bucket")
	}
}

func TestS3KMSRequiresKey(t *testing.T) {
	_, err := storage.NewS3ObjectStore(storage.S3Config{Bucket: "b", SSE: "aws:kms"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		t.Fatal("expected an error for SSE-KMS without a key id")
	}
}

// TestS3Integration runs the ObjectStore conformance suite against a real
// S3-compatible endpoint. It is skipped unless MAILHOOK_TEST_S3_ENDPOINT is
// set; MAILHOOK_TEST_S3_BUCKET, _REGION, _ACCESS_KEY_ID and _SECRET_ACCESS_KEY
// configure the target. Objects live under a unique prefix and are removed
// afterwards.
func TestS3Integration(t *testing.T) {
	endpoint := os.Getenv("MAILHOOK_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("MAILHOOK_TEST_S3_ENDPOINT not set")
	}
	prefix := fmt.Sprintf("mailhook-test/%d", time.Now().UnixNano())
	store, err := storage.NewS3ObjectStore(storage.S3Config{
		Endpoint:        endpoint,
		Region:          os.Getenv("MAILHOOK_TEST_S3_REGION"),
		Bucket:          os.Getenv("MAILHOOK_TEST_S3_BUCKET"),
		Prefix:          prefix,
		AccessKeyID:     os.Getenv("MAILHOOK_TEST_S3_ACCESS_KEY_ID"),
		SecretAccessKey: os.Getenv("MAILHOOK_TEST_S3_SECRET_ACCESS_KEY"),
		ForcePathStyle:  true,
		SSE:             "none",
		Insecure:        strings.HasPrefix(endpoint, "http:"),
		Timeout:         30 * time.Second,
		MaxRetries:      2,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewS3ObjectStore: %v", err)
	}
	ctx := context.Background()
	if err := store.CheckHealth(ctx); err != nil {
		t.Fatalf("bucket is not reachable: %v", err)
	}
	t.Cleanup(func() {
		objects, err := store.List(context.Background(), "")
		if err != nil {
			return
		}
		for _, obj := range objects {
			_ = store.Delete(context.Background(), obj.Key)
		}
	})

	runObjectStoreConformance(t, func(t *testing.T) storage.ObjectStore { return store })

	// Stat/List round-trip through the prefix mapping.
	if _, err := store.List(ctx, path.Join("emls")+"/"); err != nil {
		t.Errorf("List after conformance: %v", err)
	}
}

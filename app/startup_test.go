package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// TestBinaryStartsAndServes builds the real MailHook binary and checks that it
// starts, answers /healthz, and shuts down cleanly. The in-process E2E tests
// construct their own mux, so only launching the actual binary can catch
// route-registration panics (e.g. a method-less pattern conflicting with
// "GET /" in net/http.ServeMux) or startup-order failures.
func TestBinaryStartsAndServes(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "mailhook-test")

	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = os.Environ()
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	// Pick a free port, then release it for the server to bind.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte("startup-test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("accounts: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(os.Environ(),
		"MAILHOOK_ADMIN_USER=admin",
		"MAILHOOK_ADMIN_PASSWORD_BCRYPT="+string(hash),
		"MAILHOOK_CSRF_SECRET=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"MAILHOOK_DB_ENCRYPTION_KEY=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		"MAILHOOK_DATA_DIR="+filepath.Join(dir, "data"),
		"MAILHOOK_FEEDS_CACHE_DIR="+filepath.Join(dir, "feeds"),
		"MAILHOOK_DB_PATH="+filepath.Join(dir, "data", "mailhook.db"),
		"MAILHOOK_CONFIG="+configPath,
		"MAILHOOK_LISTEN="+addr,
		"MAILHOOK_YARA_RULES_DIR="+filepath.Join(dir, "rules"),
		"MAILHOOK_LOG_LEVEL=warn",
	)
	var output bytesBuffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		select {
		case <-exited:
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
		}
	}()

	url := fmt.Sprintf("http://%s/healthz", addr)
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case err := <-exited:
			t.Fatalf("binary exited before serving (%v):\n%s", err, output.String())
		default:
		}
		resp, err := http.Get(url) //nolint:gosec // loopback test server
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not answer /healthz within 30s:\n%s", output.String())
		}
		time.Sleep(100 * time.Millisecond)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("clean shutdown expected, got %v:\n%s", err, output.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("binary did not shut down after SIGTERM:\n%s", output.String())
	}
}

// bytesBuffer is a minimal concurrency-safe-enough buffer for process output.
type bytesBuffer struct{ b []byte }

func (w *bytesBuffer) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	return len(p), nil
}

func (w *bytesBuffer) String() string { return string(w.b) }

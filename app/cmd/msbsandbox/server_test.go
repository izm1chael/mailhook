package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/scanners"
)

// fakeExecutor stands in for the microVM so the HTTP contract can be tested
// without KVM.
type fakeExecutor struct {
	mu  sync.Mutex
	got []execRequest
	run func(ctx context.Context, req execRequest) (execResult, error)
}

func (f *fakeExecutor) Run(ctx context.Context, req execRequest) (execResult, error) {
	f.mu.Lock()
	f.got = append(f.got, req)
	f.mu.Unlock()
	if f.run != nil {
		return f.run(ctx, req)
	}
	return execResult{Executed: true}, nil
}

func (f *fakeExecutor) calls() []execRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]execRequest(nil), f.got...)
}

func newTestServer(t *testing.T, cfg serverConfig, ex executor) *httptest.Server {
	t.Helper()
	if cfg.MaxFileBytes == 0 {
		cfg.MaxFileBytes = 25 << 20
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := newServer(context.Background(), cfg, ex, time.Minute, log)
	ts := httptest.NewServer(s.handler())
	t.Cleanup(func() {
		ts.Close()
		waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Wait(waitCtx); err != nil {
			t.Errorf("server did not drain: %v", err)
		}
	})
	return ts
}

func multipartBody(t *testing.T, field, filename string, data []byte) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile(field, filename)
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatalf("write form file: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	return &body, mw.FormDataContentType()
}

func postFile(t *testing.T, ts *httptest.Server, filename string, data []byte, headers map[string]string) *http.Response {
	t.Helper()
	body, contentType := multipartBody(t, "file", filename, data)
	req, err := http.NewRequest(http.MethodPost, ts.URL+submitPath+"/", body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("post file: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func get(t *testing.T, ts *httptest.Server, path string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("get %s: %v", path, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func decodeJSON[T any](t *testing.T, r io.Reader) T {
	t.Helper()
	var v T
	if err := json.NewDecoder(r).Decode(&v); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	return v
}

func submitFile(t *testing.T, ts *httptest.Server, filename string, data []byte) string {
	t.Helper()
	resp := postFile(t, ts, filename, data, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("submit status = %d, want 200", resp.StatusCode)
	}
	got := decodeJSON[submitResponse](t, resp.Body)
	if got.TaskID == 0 || len(got.TaskIDs) != 1 || got.TaskIDs[0] != got.TaskID {
		t.Fatalf("submit response = %+v", got)
	}
	return strconv.FormatInt(got.TaskID, 10)
}

func status(t *testing.T, ts *httptest.Server, id string) statusResponse {
	t.Helper()
	resp := get(t, ts, statusPath+id+"/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want 200", resp.StatusCode)
	}
	return decodeJSON[statusResponse](t, resp.Body)
}

func report(t *testing.T, ts *httptest.Server, id string) reportResponse {
	t.Helper()
	resp := get(t, ts, reportPath+id+"/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("report status = %d, want 200", resp.StatusCode)
	}
	return decodeJSON[reportResponse](t, resp.Body)
}

func waitStatus(t *testing.T, ts *httptest.Server, id, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := status(t, ts, id); got.Status == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("task %s never reached %q (last %q)", id, want, status(t, ts, id).Status)
}

func TestAsyncSubmitStatusReport(t *testing.T) {
	release := make(chan struct{})
	ex := &fakeExecutor{run: func(context.Context, execRequest) (execResult, error) {
		<-release
		return execResult{
			Executed: true,
			Command:  []string{"sh", guestSample},
			Stdout:   "hello from guest\n",
			Duration: 12 * time.Millisecond,
			Sandbox:  "msbsandbox-test",
			Image:    "alpine:3.20",
			Network:  "none",
			Files:    []guestFile{{Path: "/work/dropped.txt", Size: 8, SHA256: "abc"}},
		}, nil
	}}
	ts := newTestServer(t, serverConfig{}, ex)
	data := []byte("#!/bin/sh\necho hello\necho dropped > dropped.txt\n")
	id := submitFile(t, ts, "hello.sh", data)

	if got := status(t, ts, id); got.Status != "pending" {
		t.Fatalf("status while running = %q, want pending", got.Status)
	}
	close(release)
	waitStatus(t, ts, id, "reported")

	got := report(t, ts, id)
	if got.Target.File.Name != "hello.sh" || got.Target.File.Size != len(data) {
		t.Fatalf("target = %+v", got.Target.File)
	}
	if got.Target.File.Type != "shell script" {
		t.Fatalf("type = %q", got.Target.File.Type)
	}
	if got.Target.File.SHA256 != sha256Hex(data) || got.Target.File.MD5 != md5Hex(data) || got.Target.File.SHA1 != sha1Hex(data) {
		t.Fatalf("hashes = %+v", got.Target.File)
	}
	// shell_spawned (2) + one created file (1)
	if got.Score != 3 || got.MalScore != 3 || got.Info.Score != 3 {
		t.Fatalf("scores = %v/%v/%v, want 3", got.Score, got.MalScore, got.Info.Score)
	}
	if got.Info.Sandbox != "msbsandbox" {
		t.Fatalf("info.sandbox = %q", got.Info.Sandbox)
	}
	if !slicesContains(sigNames(got), "shell_spawned") || !slicesContains(sigNames(got), "created_files") {
		t.Fatalf("signatures = %v", sigNames(got))
	}
	if got.MSBSandbox == nil || got.MSBSandbox.Stdout != "hello from guest\n" || got.MSBSandbox.Sandbox != "msbsandbox-test" {
		t.Fatalf("msbsandbox block = %+v", got.MSBSandbox)
	}
	if len(got.MSBSandbox.Files) != 1 || got.MSBSandbox.Files[0].Path != "/work/dropped.txt" {
		t.Fatalf("files = %+v", got.MSBSandbox.Files)
	}
	if !strings.HasPrefix(got.ReportURL, ts.URL+reportPath) {
		t.Fatalf("report URL = %q", got.ReportURL)
	}
}

func sigNames(r reportResponse) []string {
	names := make([]string, 0, len(r.Signatures))
	for _, s := range r.Signatures {
		names = append(names, s.Name)
	}
	return names
}

func slicesContains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

func TestStaticOnlySkipsExecutor(t *testing.T) {
	ex := &fakeExecutor{}
	ts := newTestServer(t, serverConfig{}, ex)
	id := submitFile(t, ts, "sample.exe", peBytes())
	waitStatus(t, ts, id, "reported")

	if calls := ex.calls(); len(calls) != 0 {
		t.Fatalf("executor was called for a static-only artifact: %+v", calls)
	}
	got := report(t, ts, id)
	if got.Score != 2 || !slicesContains(sigNames(got), "static_only") {
		t.Fatalf("static-only report = score %v sigs %v", got.Score, sigNames(got))
	}
	if got.MSBSandbox == nil || !strings.Contains(got.MSBSandbox.Error, "static only") {
		t.Fatalf("static-only detail = %+v", got.MSBSandbox)
	}
}

func TestTimeoutVerdict(t *testing.T) {
	ex := &fakeExecutor{run: func(context.Context, execRequest) (execResult, error) {
		return execResult{Executed: true, TimedOut: true, ExitCode: -1, Error: "execution timed out"}, nil
	}}
	ts := newTestServer(t, serverConfig{}, ex)
	id := submitFile(t, ts, "loop.sh", []byte("while true; do :; done\n"))
	waitStatus(t, ts, id, "reported")

	got := report(t, ts, id)
	if got.Score != 3 || !slicesContains(sigNames(got), "timeout") {
		t.Fatalf("timeout report = score %v sigs %v", got.Score, sigNames(got))
	}
}

func TestFailedAnalysis(t *testing.T) {
	ex := &fakeExecutor{run: func(context.Context, execRequest) (execResult, error) {
		return execResult{}, errors.New("create microVM: kvm unavailable")
	}}
	ts := newTestServer(t, serverConfig{}, ex)
	id := submitFile(t, ts, "hello.sh", []byte("#!/bin/sh\necho hi\n"))
	waitStatus(t, ts, id, "failed_analysis")

	got := report(t, ts, id)
	if got.Score != 0 || !slicesContains(sigNames(got), "analysis_failed") {
		t.Fatalf("failed report = score %v sigs %v", got.Score, sigNames(got))
	}
}

func TestReportNotReady(t *testing.T) {
	release := make(chan struct{})
	ex := &fakeExecutor{run: func(context.Context, execRequest) (execResult, error) {
		<-release
		return execResult{Executed: true}, nil
	}}
	ts := newTestServer(t, serverConfig{}, ex)
	id := submitFile(t, ts, "hello.sh", []byte("#!/bin/sh\necho hi\n"))
	if resp := get(t, ts, reportPath+id+"/", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("report before completion = %d, want 404", resp.StatusCode)
	}
	close(release)
	waitStatus(t, ts, id, "reported")
}

func TestConcurrencyLimit(t *testing.T) {
	started := make(chan string, 4)
	release := make(chan struct{}, 4)
	ex := &fakeExecutor{run: func(context.Context, execRequest) (execResult, error) {
		started <- "started"
		<-release
		return execResult{Executed: true}, nil
	}}
	ts := newTestServer(t, serverConfig{MaxConcurrent: 1}, ex)

	id1 := submitFile(t, ts, "one.sh", []byte("#!/bin/sh\necho one\n"))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first detonation never started")
	}
	id2 := submitFile(t, ts, "two.sh", []byte("#!/bin/sh\necho two\n"))
	select {
	case <-started:
		t.Fatal("second detonation started while the first held the only slot")
	case <-time.After(150 * time.Millisecond):
	}

	release <- struct{}{}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("second detonation did not start after the first finished")
	}
	release <- struct{}{}
	waitStatus(t, ts, id1, "reported")
	waitStatus(t, ts, id2, "reported")
}

func TestPendingQueueCap(t *testing.T) {
	release := make(chan struct{})
	ex := &fakeExecutor{run: func(context.Context, execRequest) (execResult, error) {
		<-release
		return execResult{Executed: true}, nil
	}}
	ts := newTestServer(t, serverConfig{MaxConcurrent: 1}, ex)
	for i := 0; i < maxTasks; i++ {
		submitFile(t, ts, "a.sh", []byte("#!/bin/sh\necho x\n"))
	}
	resp := postFile(t, ts, "a.sh", []byte("#!/bin/sh\necho x\n"), nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("submit over the queue cap = %d, want 429", resp.StatusCode)
	}
	close(release)
}

func TestAuth(t *testing.T) {
	ex := &fakeExecutor{}
	ts := newTestServer(t, serverConfig{APIKey: "s3cret"}, ex)

	if resp := postFile(t, ts, "a.bin", []byte("x"), nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without key: %d, want 401", resp.StatusCode)
	}
	if resp := postFile(t, ts, "a.bin", []byte("x"), map[string]string{"Authorization": "Bearer wrong"}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key: %d, want 401", resp.StatusCode)
	}
	resp := postFile(t, ts, "a.bin", []byte("x"), map[string]string{"Authorization": "Bearer s3cret"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("correct key: %d, want 200", resp.StatusCode)
	}
	id := strconv.FormatInt(decodeJSON[submitResponse](t, resp.Body).TaskID, 10)
	if resp := get(t, ts, statusPath+id+"/", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status without key: %d, want 401", resp.StatusCode)
	}
	if resp := get(t, ts, "/healthz", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz = %d, want 200", resp.StatusCode)
	}
}

func TestArtifactSizeCap(t *testing.T) {
	ts := newTestServer(t, serverConfig{MaxFileBytes: 1024}, &fakeExecutor{})
	resp := postFile(t, ts, "big.bin", bytes.Repeat([]byte("A"), 2048), nil)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized artifact = %d, want 413", resp.StatusCode)
	}
}

func TestUnknownTaskIDReturns404(t *testing.T) {
	ts := newTestServer(t, serverConfig{}, &fakeExecutor{})
	for _, path := range []string{statusPath + "999/", reportPath + "999/"} {
		if resp := get(t, ts, path, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestSubmitRejectsBadRequests(t *testing.T) {
	ts := newTestServer(t, serverConfig{}, &fakeExecutor{})

	resp, err := ts.Client().Post(ts.URL+submitPath+"/", "application/json", strings.NewReader(`{"file":"x"}`))
	if err != nil {
		t.Fatalf("post JSON: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("non-multipart submit = %d, want 400", resp.StatusCode)
	}

	body, contentType := multipartBody(t, "other", "a.bin", []byte("x"))
	req, err := http.NewRequest(http.MethodPost, ts.URL+submitPath+"/", body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", contentType)
	resp2, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("post other field: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Errorf("missing file field = %d, want 400", resp2.StatusCode)
	}

	if resp := get(t, ts, submitPath+"/", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET submit = %d, want 405", resp.StatusCode)
	}
}

// TestHTTPSandboxClientContract drives the real MailHook client against this
// service. If paths, methods or JSON field names drift, it fails.
func TestHTTPSandboxClientContract(t *testing.T) {
	ex := &fakeExecutor{run: func(context.Context, execRequest) (execResult, error) {
		return execResult{
			Executed: true,
			Command:  []string{"sh", guestSample},
			Stdout:   "hello from the guest\n",
			ExitCode: 0,
			Sandbox:  "msbsandbox-contract",
			Image:    "alpine:3.20",
			Network:  "none",
		}, nil
	}}
	ts := newTestServer(t, serverConfig{}, ex)
	provider := scanners.NewHTTPSandbox(scanners.SandboxConfig{
		BaseURL:           ts.URL,
		AllowPrivateHosts: []string{"127.0.0.1"},
		PollInterval:      5 * time.Millisecond,
		Timeout:           5 * time.Second,
		RateLimit:         1000,
		RateBurst:         1000,
	}, nil)

	ctx := context.Background()
	artifact := []byte("#!/bin/sh\necho hello from the guest\n")
	id, err := provider.Submit(ctx, scanners.SandboxArtifact{Filename: "hello.sh", Data: artifact})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	verdict, err := provider.Wait(ctx, id)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if verdict.Status != "reported" || verdict.Verdict != "clean" || verdict.Score != 2 {
		t.Fatalf("verdict = %+v, want reported/clean/2", verdict)
	}
	if !slicesContains(verdict.Signatures, "shell_spawned") {
		t.Fatalf("signatures = %v", verdict.Signatures)
	}
	if !strings.HasPrefix(verdict.ReportURL, ts.URL+reportPath) {
		t.Fatalf("report URL = %q", verdict.ReportURL)
	}

	// The report the client points at carries the artifact hashes.
	got := report(t, ts, id)
	if got.Target.File.SHA256 != sha256Hex(artifact) {
		t.Fatalf("report sha256 = %q, want %q", got.Target.File.SHA256, sha256Hex(artifact))
	}
}

func TestHTTPSandboxClientSeesFailure(t *testing.T) {
	ex := &fakeExecutor{run: func(context.Context, execRequest) (execResult, error) {
		return execResult{}, errors.New("create microVM: no runtime")
	}}
	ts := newTestServer(t, serverConfig{}, ex)
	provider := scanners.NewHTTPSandbox(scanners.SandboxConfig{
		BaseURL:           ts.URL,
		AllowPrivateHosts: []string{"127.0.0.1"},
		PollInterval:      5 * time.Millisecond,
		Timeout:           5 * time.Second,
		RateLimit:         1000,
		RateBurst:         1000,
	}, nil)
	id, err := provider.Submit(context.Background(), scanners.SandboxArtifact{Filename: "a.sh", Data: []byte("echo hi\n")})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if _, err := provider.Wait(context.Background(), id); err == nil {
		t.Fatal("Wait succeeded for a failed analysis")
	}
}

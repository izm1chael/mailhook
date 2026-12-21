package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/scanners"
)

var eicarBytes = []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)

func newTestServer(t *testing.T, cfg config) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(newServer(cfg, log.New(io.Discard, "", 0)).handler())
	t.Cleanup(ts.Close)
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
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/apiv2/tasks/create/file/", body)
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

func get(t *testing.T, ts *httptest.Server, path string) *http.Response {
	t.Helper()
	resp, err := ts.Client().Get(ts.URL + path)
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
	if got.TaskID == 0 {
		t.Fatalf("submit returned no task id: %+v", got)
	}
	return strconv.FormatInt(got.TaskID, 10)
}

func getStatus(t *testing.T, ts *httptest.Server, id string) statusResponse {
	t.Helper()
	resp := get(t, ts, "/apiv2/tasks/status/"+id+"/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, want 200", resp.StatusCode)
	}
	return decodeJSON[statusResponse](t, resp.Body)
}

func getReport(t *testing.T, ts *httptest.Server, id string) reportResponse {
	t.Helper()
	resp := get(t, ts, "/apiv2/tasks/report/"+id+"/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("report status code = %d, want 200", resp.StatusCode)
	}
	return decodeJSON[reportResponse](t, resp.Body)
}

func TestSubmitReturnsTaskID(t *testing.T) {
	ts := newTestServer(t, config{pendingPolls: 1})

	first := submitFile(t, ts, "eicar.com", eicarBytes)
	second := submitFile(t, ts, "eicar.com", eicarBytes)
	if first == second {
		t.Fatalf("task ids are not unique: %q", first)
	}
	if first != "1" || second != "2" {
		t.Fatalf("task ids = %q, %q; want 1, 2", first, second)
	}
}

func TestStatusPendingThenReported(t *testing.T) {
	ts := newTestServer(t, config{pendingPolls: 2})
	id := submitFile(t, ts, "sample.bin", []byte("hello"))

	for i := 1; i <= 2; i++ {
		if got := getStatus(t, ts, id); got.Status != "pending" {
			t.Fatalf("poll %d status = %q, want pending", i, got.Status)
		}
	}
	if got := getStatus(t, ts, id); got.Status != "reported" {
		t.Fatalf("third poll status = %q, want reported", got.Status)
	}
	// A reported task stays reported.
	if got := getStatus(t, ts, id); got.Status != "reported" {
		t.Fatalf("fourth poll status = %q, want reported", got.Status)
	}
}

// fakeClock is a race-safe clock for the score-delay test.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestStatusHonorsScoreDelay(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	ts := newTestServer(t, config{
		pendingPolls: 0,
		scoreDelay:   time.Minute,
		now:          clock.Now,
	})
	id := submitFile(t, ts, "sample.bin", []byte("hello"))

	if got := getStatus(t, ts, id); got.Status != "pending" {
		t.Fatalf("status before delay = %q, want pending", got.Status)
	}
	clock.Advance(30 * time.Second)
	if got := getStatus(t, ts, id); got.Status != "pending" {
		t.Fatalf("status halfway through delay = %q, want pending", got.Status)
	}
	clock.Advance(30 * time.Second)
	if got := getStatus(t, ts, id); got.Status != "reported" {
		t.Fatalf("status after delay = %q, want reported", got.Status)
	}
}

func peWithSuspiciousStrings() []byte {
	b := make([]byte, 0x80)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	return append(b, []byte("...VirtualAllocEx...CreateRemoteThread...")...)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestReportShapeAndSignatures(t *testing.T) {
	cases := []struct {
		name      string
		data      []byte
		wantSigs  []string
		wantScore float64
		wantType  string
	}{
		{
			name:      "eicar.com",
			data:      eicarBytes,
			wantSigs:  []string{"static:executable"},
			wantScore: 10,
			wantType:  "data",
		},
		{
			name:      "sample.exe",
			data:      peWithSuspiciousStrings(),
			wantSigs:  []string{"static:executable"},
			wantScore: 8,
			wantType:  "PE32 executable",
		},
		{
			name:      "doc.pdf",
			data:      []byte("%PDF-1.7\n1 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\n"),
			wantSigs:  []string{"static:pdf_js"},
			wantScore: 6,
			wantType:  "PDF document",
		},
		{
			name:      "notes.txt",
			data:      []byte("hello world"),
			wantSigs:  nil,
			wantScore: 0,
			wantType:  "data",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := newTestServer(t, config{pendingPolls: 0})
			id := submitFile(t, ts, tc.name, tc.data)
			report := getReport(t, ts, id)

			if report.Target.File.Name != tc.name {
				t.Errorf("target file name = %q, want %q", report.Target.File.Name, tc.name)
			}
			if report.Target.File.Size != len(tc.data) {
				t.Errorf("target file size = %d, want %d", report.Target.File.Size, len(tc.data))
			}
			if report.Target.File.Type != tc.wantType {
				t.Errorf("target file type = %q, want %q", report.Target.File.Type, tc.wantType)
			}
			if report.Target.File.SHA256 != sha256Hex(tc.data) {
				t.Errorf("target sha256 = %q, want %q", report.Target.File.SHA256, sha256Hex(tc.data))
			}
			if report.MalScore != tc.wantScore || report.Score != tc.wantScore || report.Info.Score != tc.wantScore {
				t.Errorf("scores = %v/%v/%v, want %v", report.MalScore, report.Score, report.Info.Score, tc.wantScore)
			}
			var sigs []string
			for _, sig := range report.Signatures {
				sigs = append(sigs, sig.Name)
			}
			if !slices.Equal(sigs, tc.wantSigs) {
				t.Errorf("signatures = %v, want %v", sigs, tc.wantSigs)
			}
			wantURL := ts.URL + "/apiv2/tasks/report/" + id + "/"
			if report.ReportURL != wantURL {
				t.Errorf("report URL = %q, want %q", report.ReportURL, wantURL)
			}
		})
	}
}

func TestAPIKeyRequired(t *testing.T) {
	ts := newTestServer(t, config{apiKey: "s3cret", pendingPolls: 0})

	if resp := postFile(t, ts, "a.bin", []byte("x"), nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without key: status = %d, want 401", resp.StatusCode)
	}
	if resp := postFile(t, ts, "a.bin", []byte("x"), map[string]string{"Authorization": "Bearer wrong"}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("with wrong key: status = %d, want 401", resp.StatusCode)
	}
	resp := postFile(t, ts, "a.bin", []byte("x"), map[string]string{"Authorization": "Bearer s3cret"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("with correct key: status = %d, want 200", resp.StatusCode)
	}
	got := decodeJSON[submitResponse](t, resp.Body)
	id := strconv.FormatInt(got.TaskID, 10)

	if resp := get(t, ts, "/apiv2/tasks/status/"+id+"/"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status without key: status = %d, want 401", resp.StatusCode)
	}
}

func TestArtifactSizeCap(t *testing.T) {
	ts := newTestServer(t, config{})

	resp := postFile(t, ts, "big.bin", bytes.Repeat([]byte("A"), int(maxArtifactBytes)+1), nil)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized artifact: status = %d, want 413", resp.StatusCode)
	}
}

func TestUnknownTaskIDReturns404(t *testing.T) {
	ts := newTestServer(t, config{})
	for _, path := range []string{"/apiv2/tasks/status/999/", "/apiv2/tasks/report/999/"} {
		if resp := get(t, ts, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestSubmitRejectsBadRequests(t *testing.T) {
	ts := newTestServer(t, config{})

	resp, err := ts.Client().Post(ts.URL+"/apiv2/tasks/create/file/", "application/json", strings.NewReader(`{"file":"x"}`))
	if err != nil {
		t.Fatalf("post JSON: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("non-multipart submit: status = %d, want 400", resp.StatusCode)
	}

	body, contentType := multipartBody(t, "other", "a.bin", []byte("x"))
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/apiv2/tasks/create/file/", body)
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
		t.Errorf("missing file field: status = %d, want 400", resp2.StatusCode)
	}

	if resp := get(t, ts, "/apiv2/tasks/create/file/"); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET submit: status = %d, want 405", resp.StatusCode)
	}
}

// TestHTTPSandboxClientContract drives the real MailHook client against the
// mock, which is the point of the double: if the paths, methods or JSON field
// names drift, this test fails.
func TestHTTPSandboxClientContract(t *testing.T) {
	ts := newTestServer(t, config{pendingPolls: 1})
	provider := scanners.NewHTTPSandbox(scanners.SandboxConfig{
		BaseURL:           ts.URL,
		AllowPrivateHosts: []string{"127.0.0.1"},
		PollInterval:      5 * time.Millisecond,
		Timeout:           5 * time.Second,
		RateLimit:         1000,
		RateBurst:         1000,
	}, nil)

	ctx := context.Background()
	id, err := provider.Submit(ctx, scanners.SandboxArtifact{Filename: "eicar.com", Data: eicarBytes})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if id == "" {
		t.Fatal("Submit returned an empty task id")
	}
	verdict, err := provider.Result(ctx, id)
	if err != nil {
		t.Fatalf("Result: %v", err)
	}
	if verdict.Status != "pending" {
		t.Fatalf("first Result status = %q, want pending", verdict.Status)
	}
	verdict, err = provider.Wait(ctx, id)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if verdict.Status != "reported" || verdict.Verdict != "malicious" || verdict.Score != 10 {
		t.Fatalf("Wait verdict = %+v, want reported/malicious/10", verdict)
	}
	if !slices.Equal(verdict.Signatures, []string{"static:executable"}) {
		t.Fatalf("signatures = %v, want [static:executable]", verdict.Signatures)
	}
	if !strings.HasPrefix(verdict.ReportURL, ts.URL+"/apiv2/tasks/report/") {
		t.Fatalf("report URL = %q, want prefix %q", verdict.ReportURL, ts.URL)
	}

	cleanID, err := provider.Submit(ctx, scanners.SandboxArtifact{Filename: "notes.txt", Data: []byte("hello world")})
	if err != nil {
		t.Fatalf("Submit clean: %v", err)
	}
	clean, err := provider.Wait(ctx, cleanID)
	if err != nil {
		t.Fatalf("Wait clean: %v", err)
	}
	if clean.Verdict != "clean" || clean.Score != 0 {
		t.Fatalf("clean verdict = %+v, want clean/0", clean)
	}
}

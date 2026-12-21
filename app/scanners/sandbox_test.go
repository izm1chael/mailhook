package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func sandboxTestConfig(baseURL string) SandboxConfig {
	return SandboxConfig{
		BaseURL:           baseURL,
		PollInterval:      5 * time.Millisecond,
		Timeout:           2 * time.Second,
		RateLimit:         100,
		RateBurst:         10,
		AllowPrivateHosts: []string{"127.0.0.1"},
	}
}

func TestHTTPSandboxSubmitWaitAndReport(t *testing.T) {
	var polls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/apiv2/tasks/create/file/", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-API-Key"); got != "secret" {
			t.Errorf("API key header = %q, want secret", got)
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("multipart: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f, hdr, err := r.FormFile("file")
		if err != nil {
			t.Errorf("form file: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer f.Close()
		body, _ := io.ReadAll(f)
		if string(body) != "payload" {
			t.Errorf("submitted body = %q, want payload", body)
		}
		if hdr.Filename != "invoice.exe" {
			t.Errorf("filename = %q, want invoice.exe", hdr.Filename)
		}
		_, _ = io.WriteString(w, `{"task_id": 42}`)
	})
	mux.HandleFunc("/apiv2/tasks/status/42/", func(w http.ResponseWriter, _ *http.Request) {
		if polls.Add(1) == 1 {
			_, _ = io.WriteString(w, `{"status":"running"}`)
			return
		}
		_, _ = io.WriteString(w, `{"status":"reported"}`)
	})
	mux.HandleFunc("/apiv2/tasks/report/42/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"malscore": 9.5, "signatures":[{"name":"steal_creds"},{"name":"persistence"}]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := sandboxTestConfig(srv.URL)
	cfg.APIKey = "secret"
	cfg.APIKeyHeader = "X-API-Key"
	s := NewHTTPSandbox(cfg, newTestLogger())

	id, err := s.Submit(context.Background(), SandboxArtifact{Filename: "invoice.exe", Data: []byte("payload")})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if id != "42" {
		t.Fatalf("task id = %q, want 42", id)
	}
	v, err := s.Wait(context.Background(), id)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if v.Verdict != "malicious" || v.Score != 9.5 || v.Status != "reported" {
		t.Fatalf("verdict = %+v, want malicious score 9.5", v)
	}
	if v.ReportURL != srv.URL+"/apiv2/tasks/report/42/" {
		t.Errorf("report URL = %q", v.ReportURL)
	}
	if len(v.Signatures) != 2 || v.Signatures[0] != "steal_creds" {
		t.Errorf("signatures = %v", v.Signatures)
	}
}

func TestHTTPSandboxPollTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"status":"running"}`)
	}))
	defer srv.Close()

	cfg := sandboxTestConfig(srv.URL)
	cfg.PollInterval = 10 * time.Millisecond
	s := NewHTTPSandbox(cfg, newTestLogger())

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if _, err := s.Wait(ctx, "7"); err == nil {
		t.Fatal("Wait returned nil error, want timeout")
	}
}

func TestHTTPSandboxPendingIsNotAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"status":"pending"}`)
	}))
	defer srv.Close()

	s := NewHTTPSandbox(sandboxTestConfig(srv.URL), newTestLogger())
	v, err := s.Result(context.Background(), "9")
	if err != nil {
		t.Fatalf("Result: %v", err)
	}
	if v.Status != "pending" || v.Verdict != "unknown" {
		t.Fatalf("verdict = %+v, want pending/unknown", v)
	}
}

func TestHTTPSandboxErrors(t *testing.T) {
	t.Run("status HTTP error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		s := NewHTTPSandbox(sandboxTestConfig(srv.URL), newTestLogger())
		if _, err := s.Result(context.Background(), "1"); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("err = %v, want HTTP 500", err)
		}
	})

	t.Run("malformed report JSON", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/status/") {
				_, _ = io.WriteString(w, `{"status":"reported"}`)
				return
			}
			_, _ = io.WriteString(w, `{not json`)
		}))
		defer srv.Close()
		s := NewHTTPSandbox(sandboxTestConfig(srv.URL), newTestLogger())
		if _, err := s.Result(context.Background(), "1"); err == nil || !strings.Contains(err.Error(), "decode") {
			t.Fatalf("err = %v, want decode error", err)
		}
	})

	t.Run("submit HTTP error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer srv.Close()
		s := NewHTTPSandbox(sandboxTestConfig(srv.URL), newTestLogger())
		if _, err := s.Submit(context.Background(), SandboxArtifact{Data: []byte("x")}); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
			t.Fatalf("err = %v, want HTTP 502", err)
		}
	})

	t.Run("submit response without id", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{}`)
		}))
		defer srv.Close()
		s := NewHTTPSandbox(sandboxTestConfig(srv.URL), newTestLogger())
		if _, err := s.Submit(context.Background(), SandboxArtifact{Data: []byte("x")}); err == nil || !strings.Contains(err.Error(), "task id") {
			t.Fatalf("err = %v, want missing task id", err)
		}
	})
}

func TestHTTPSandboxDisabledIsNoOp(t *testing.T) {
	s := NewHTTPSandbox(SandboxConfig{}, newTestLogger())
	if s.Enabled() {
		t.Fatal("Enabled = true for empty config")
	}
	if _, err := s.Submit(context.Background(), SandboxArtifact{Data: []byte("x")}); !errors.Is(err, ErrSandboxDisabled) {
		t.Fatalf("Submit err = %v, want ErrSandboxDisabled", err)
	}
	if _, err := s.Result(context.Background(), "1"); !errors.Is(err, ErrSandboxDisabled) {
		t.Fatalf("Result err = %v, want ErrSandboxDisabled", err)
	}
}

func TestHTTPSandboxSSRFGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"task_id": 1}`)
	}))
	defer srv.Close()

	cfg := sandboxTestConfig(srv.URL)
	cfg.AllowPrivateHosts = nil // loopback must be rejected
	s := NewHTTPSandbox(cfg, newTestLogger())
	_, err := s.Submit(context.Background(), SandboxArtifact{Data: []byte("x")})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "ssrf") {
		t.Fatalf("err = %v, want SSRF rejection", err)
	}
}

func TestHTTPSandboxOversizeArtifact(t *testing.T) {
	cfg := sandboxTestConfig("http://sandbox.invalid")
	cfg.MaxFileBytes = 4
	s := NewHTTPSandbox(cfg, newTestLogger())
	if _, err := s.Submit(context.Background(), SandboxArtifact{Data: []byte("12345")}); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v, want size limit error", err)
	}
}

func TestHTTPSandboxFlexibleTaskIDs(t *testing.T) {
	cases := []struct {
		payload string
		want    string
	}{
		{`{"task_id": 42}`, "42"},
		{`{"task_ids": [7, 8]}`, "7"},
		{`{"id": "abc-123"}`, "abc-123"},
	}
	for _, tc := range cases {
		var resp sandboxSubmitResponse
		if err := json.Unmarshal([]byte(tc.payload), &resp); err != nil {
			t.Fatalf("%s: %v", tc.payload, err)
		}
		if got := resp.firstID(); got != tc.want {
			t.Errorf("%s: id = %q, want %q", tc.payload, got, tc.want)
		}
	}
}

func TestSandboxClassify(t *testing.T) {
	cases := map[float64]string{0: "clean", 3.9: "clean", 4: "suspicious", 7.9: "suspicious", 8: "malicious", 10: "malicious"}
	for score, want := range cases {
		if got := sandboxClassify(score); got != want {
			t.Errorf("sandboxClassify(%v) = %q, want %q", score, got, want)
		}
	}
}

func TestSandboxFilenameSanitised(t *testing.T) {
	cases := map[string]string{
		"../../etc/passwd": "passwd",
		`C:\temp\evil.exe`: "evil.exe",
		"":                 "sample.bin",
		"a b?.bin":         "a_b_.bin",
	}
	for in, want := range cases {
		if got := sandboxFilename(in); got != want {
			t.Errorf("sandboxFilename(%q) = %q, want %q", in, got, want)
		}
	}
}

// testSHA256 is a syntactically valid digest used by the fake reports.
const testSHA256 = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"

// sandboxRecorder captures the requests a fake sandbox receives.
type sandboxRecorder struct {
	mu       sync.Mutex
	requests []string
	auth     []string
}

func (r *sandboxRecorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, req.Method+" "+req.URL.Path)
	r.auth = append(r.auth, req.Header.Get("Authorization"))
}

func (r *sandboxRecorder) snapshot() (requests, auth []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.requests...), append([]string(nil), r.auth...)
}

func TestHTTPSandboxProviderPresets(t *testing.T) {
	capePaths := [3]string{"/apiv2/tasks/create/file/", "/apiv2/tasks/status/%s/", "/apiv2/tasks/report/%s/"}
	cuckooPaths := [3]string{"/tasks/create/file/", "/tasks/status/%s", "/tasks/report/%s"}
	cases := []struct {
		name       string
		cfg        SandboxConfig
		paths      [3]string
		wantHeader string
		wantPrefix string
	}{
		{"generic default", SandboxConfig{BaseURL: "http://sandbox.invalid"}, capePaths, "Authorization", "Bearer "},
		{"cape preset", SandboxConfig{BaseURL: "http://sandbox.invalid", Provider: "cape"}, capePaths, "Authorization", "Bearer "},
		{"cuckoo preset", SandboxConfig{BaseURL: "http://sandbox.invalid", Provider: "cuckoo"}, cuckooPaths, "Authorization", "Token "},
		{"provider is case-insensitive", SandboxConfig{BaseURL: "http://sandbox.invalid", Provider: " CuCkOo "}, cuckooPaths, "Authorization", "Token "},
		{
			"explicit paths win over preset",
			SandboxConfig{
				BaseURL: "http://sandbox.invalid", Provider: "cuckoo",
				SubmitPath: "/custom/submit", StatusPath: "/custom/status/%s", ReportPath: "/custom/report/%s",
			},
			[3]string{"/custom/submit", "/custom/status/%s", "/custom/report/%s"}, "Authorization", "Token ",
		},
		{"custom header keeps empty prefix", SandboxConfig{BaseURL: "http://sandbox.invalid", Provider: "cuckoo", APIKeyHeader: "X-API-Key"}, cuckooPaths, "X-API-Key", ""},
		{"explicit prefix wins", SandboxConfig{BaseURL: "http://sandbox.invalid", Provider: "cuckoo", APIKeyPrefix: "Api-Key "}, cuckooPaths, "Authorization", "Api-Key "},
		{"unknown provider falls back to generic", SandboxConfig{BaseURL: "http://sandbox.invalid", Provider: "typo"}, capePaths, "Authorization", "Bearer "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewHTTPSandbox(tc.cfg, newTestLogger())
			if s.cfg.SubmitPath != tc.paths[0] || s.cfg.StatusPath != tc.paths[1] || s.cfg.ReportPath != tc.paths[2] {
				t.Errorf("paths = %q/%q/%q, want %q/%q/%q", s.cfg.SubmitPath, s.cfg.StatusPath, s.cfg.ReportPath, tc.paths[0], tc.paths[1], tc.paths[2])
			}
			if s.cfg.APIKeyHeader != tc.wantHeader || s.cfg.APIKeyPrefix != tc.wantPrefix {
				t.Errorf("auth = %q/%q, want %q/%q", s.cfg.APIKeyHeader, s.cfg.APIKeyPrefix, tc.wantHeader, tc.wantPrefix)
			}
		})
	}
}

// capeReport is a realistic CAPEv2 report with intentionally malformed entries
// mixed in: providers do return nulls, numbers and wrong-typed fields.
const capeReport = `{
  "info": {"id": 1234, "score": 6.5, "duration": 42, "machine": {"label": "win10"}},
  "malscore": 9.2,
  "score": 8.4,
  "signatures": [
    {"name": "antisandbox_sleep", "description": "The sample sleeps", "severity": 2},
    {"name": "steal_credentials", "description": "Accesses browser credential stores"},
    {"description": "only a description"},
    {"name": ""},
    null,
    42,
    {"name": 123},
    {"name": "unicode_сигнатура_ダウンローダー"}
  ],
  "target": {
    "file": {"name": "invoice.exe", "size": 4096, "type": "PE32 executable", "md5": "0011", "sha1": "2233", "sha256": "` + testSHA256 + `"}
  },
  "behavior": {
    "processes": [
      {"process_id": 100, "process": {"process_name": "invoice.exe", "command_line": "C:\\Users\\x\\invoice.exe /q"}, "calls": []},
      {"process": {"process_name": "cmd.exe", "command_line": "cmd.exe /c whoami"}},
      {"process": {"process_name": 7}},
      "powershell -enc AAAA"
    ],
    "summary": {
      "files": ["C:\\Users\\x\\AppData\\Roaming\\evil.dll", {"path": "C:\\Temp\\dropped.bin"}, 42, null],
      "resolve": [{"hostname": "c2.evil.example", "ip": "203.0.113.9"}, "dns.evil.example", {"hostname": 9}],
      "keys": ["HKEY_LOCAL_MACHINE\\Software\\Run"]
    }
  },
  "network": {
    "domains": ["c2.evil.example", {"domain": "second.evil.example"}],
    "hosts": ["203.0.113.9", 42],
    "http": [{"host": "c2.evil.example", "uri": "http://c2.evil.example/gate.php", "method": "POST"}, {"uri": "https://third.evil.example/x"}],
    "dns": [{"request": "dns.evil.example", "answers": [{"data": "203.0.113.9"}]}, {"request": 5}]
  }
}`

func TestHTTPSandboxFakeCAPE(t *testing.T) {
	rec := &sandboxRecorder{}
	var polls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/apiv2/tasks/create/file/", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method != http.MethodPost {
			t.Errorf("submit method = %s, want POST", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer cape-token" {
			t.Errorf("Authorization = %q, want Bearer cape-token", got)
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("multipart: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			t.Errorf("form file: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer file.Close()
		body, _ := io.ReadAll(file)
		if string(body) != "MZ payload" || hdr.Filename != "invoice.exe" {
			t.Errorf("submitted %q as %q", body, hdr.Filename)
		}
		_, _ = io.WriteString(w, `{"task_id": 1234}`)
	})
	mux.HandleFunc("/apiv2/tasks/status/1234/", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		switch polls.Add(1) {
		case 1:
			_, _ = io.WriteString(w, `{"status":"pending"}`)
		case 2:
			_, _ = io.WriteString(w, `{"status":"running"}`)
		default:
			_, _ = io.WriteString(w, `{"status":"reported"}`)
		}
	})
	mux.HandleFunc("/apiv2/tasks/report/1234/", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		_, _ = io.WriteString(w, capeReport)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := sandboxTestConfig(srv.URL)
	cfg.Provider = "cape"
	cfg.APIKey = "cape-token"
	s := NewHTTPSandbox(cfg, newTestLogger())

	id, err := s.Submit(context.Background(), SandboxArtifact{Filename: "invoice.exe", Data: []byte("MZ payload")})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if id != "1234" {
		t.Fatalf("task id = %q, want 1234", id)
	}
	v, err := s.Wait(context.Background(), id)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if v.Status != "reported" || v.Verdict != "malicious" || v.Score != 9.2 {
		t.Fatalf("verdict = %+v, want reported/malicious 9.2", v)
	}
	if v.ReportURL != srv.URL+"/apiv2/tasks/report/1234/" {
		t.Errorf("ReportURL = %q", v.ReportURL)
	}
	if v.SHA256 != testSHA256 {
		t.Errorf("SHA256 = %q, want %q", v.SHA256, testSHA256)
	}
	wantSigs := []string{"antisandbox_sleep", "steal_credentials", "only a description", "unicode_сигнатура_ダウンローダー"}
	if strings.Join(v.Signatures, "|") != strings.Join(wantSigs, "|") {
		t.Errorf("signatures = %v, want %v", v.Signatures, wantSigs)
	}
	wantHosts := []string{"c2.evil.example", "second.evil.example", "203.0.113.9", "third.evil.example", "dns.evil.example"}
	if strings.Join(v.ContactedHosts, "|") != strings.Join(wantHosts, "|") {
		t.Errorf("contacted hosts = %v, want %v", v.ContactedHosts, wantHosts)
	}
	wantFiles := []string{`C:\Users\x\AppData\Roaming\evil.dll`, `C:\Temp\dropped.bin`}
	if strings.Join(v.DroppedFiles, "|") != strings.Join(wantFiles, "|") {
		t.Errorf("dropped files = %v, want %v", v.DroppedFiles, wantFiles)
	}
	wantProcs := []string{`invoice.exe: C:\Users\x\invoice.exe /q`, "cmd.exe: cmd.exe /c whoami", "powershell -enc AAAA"}
	if strings.Join(v.Processes, "|") != strings.Join(wantProcs, "|") {
		t.Errorf("processes = %v, want %v", v.Processes, wantProcs)
	}

	requests, auth := rec.snapshot()
	wantRequests := []string{
		"POST /apiv2/tasks/create/file/",
		"GET /apiv2/tasks/status/1234/",
		"GET /apiv2/tasks/status/1234/",
		"GET /apiv2/tasks/status/1234/",
		"GET /apiv2/tasks/report/1234/",
	}
	if strings.Join(requests, "|") != strings.Join(wantRequests, "|") {
		t.Errorf("requests = %v, want %v", requests, wantRequests)
	}
	for i, got := range auth {
		if got != "Bearer cape-token" {
			t.Errorf("request %d Authorization = %q, want Bearer cape-token", i, got)
		}
	}
}

// cuckooReport is a realistic Cuckoo 2/3 report.
const cuckooReport = `{
  "info": {"id": 77, "score": 5.0},
  "score": 7.8,
  "signatures": [
    {"name": "packer_upx", "description": "UPX packed", "severity": 1},
    {"name": "network_c2", "description": "Contacts known C2"},
    {"name": "packer_upx", "description": "duplicate"}
  ],
  "target": {"file": {"name": "sample.docm", "sha256": "` + testSHA256 + `", "type": "MS Word"}},
  "behavior": {
    "summary": {
      "files": ["C:\\Users\\x\\AppData\\Local\\Temp\\drop1.exe", "/tmp/drop2"],
      "keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\evil"],
      "resolve": [{"hostname": "c2.example.net", "ip": "198.51.100.7"}, {"hostname": "beacon.example.net"}]
    }
  },
  "network": {
    "domains": ["c2.example.net", "beacon.example.net"],
    "hosts": ["198.51.100.7"],
    "http": [{"host": "c2.example.net", "uri": "http://c2.example.net/beacon", "method": "GET"}],
    "dns": [{"request": "beacon.example.net", "answers": [{"data": "198.51.100.7"}]}]
  }
}`

func TestHTTPSandboxFakeCuckoo(t *testing.T) {
	rec := &sandboxRecorder{}
	var polls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/tasks/create/file/", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if got := r.Header.Get("Authorization"); got != "Token cuckoo-key" {
			t.Errorf("Authorization = %q, want Token cuckoo-key", got)
		}
		_, _ = io.WriteString(w, `{"task_id": 77}`)
	})
	mux.HandleFunc("/tasks/status/77", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if polls.Add(1) == 1 {
			_, _ = io.WriteString(w, `{"status":"pending"}`)
			return
		}
		_, _ = io.WriteString(w, `{"status":"reported"}`)
	})
	mux.HandleFunc("/tasks/report/77", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		_, _ = io.WriteString(w, cuckooReport)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := sandboxTestConfig(srv.URL)
	cfg.Provider = "cuckoo"
	cfg.APIKey = "cuckoo-key"
	s := NewHTTPSandbox(cfg, newTestLogger())

	id, err := s.Submit(context.Background(), SandboxArtifact{Filename: "sample.docm", Data: []byte("macro")})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	v, err := s.Wait(context.Background(), id)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if v.Status != "reported" || v.Verdict != "suspicious" || v.Score != 7.8 {
		t.Fatalf("verdict = %+v, want reported/suspicious 7.8", v)
	}
	if v.SHA256 != testSHA256 {
		t.Errorf("SHA256 = %q", v.SHA256)
	}
	if strings.Join(v.Signatures, "|") != "packer_upx|network_c2" {
		t.Errorf("signatures = %v", v.Signatures)
	}
	wantHosts := []string{"c2.example.net", "beacon.example.net", "198.51.100.7"}
	if strings.Join(v.ContactedHosts, "|") != strings.Join(wantHosts, "|") {
		t.Errorf("contacted hosts = %v, want %v", v.ContactedHosts, wantHosts)
	}
	if len(v.DroppedFiles) != 2 || v.DroppedFiles[0] != `C:\Users\x\AppData\Local\Temp\drop1.exe` {
		t.Errorf("dropped files = %v", v.DroppedFiles)
	}
	if v.ReportURL != srv.URL+"/tasks/report/77" {
		t.Errorf("ReportURL = %q", v.ReportURL)
	}
	requests, _ := rec.snapshot()
	want := []string{"POST /tasks/create/file/", "GET /tasks/status/77", "GET /tasks/status/77", "GET /tasks/report/77"}
	if strings.Join(requests, "|") != strings.Join(want, "|") {
		t.Errorf("requests = %v, want %v", requests, want)
	}
}

func TestHTTPSandboxPathOverridesWin(t *testing.T) {
	rec := &sandboxRecorder{}
	mux := http.NewServeMux()
	mux.HandleFunc("/custom/submit", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		_, _ = io.WriteString(w, `{"task_id": "abc"}`)
	})
	mux.HandleFunc("/custom/status/", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		_, _ = io.WriteString(w, `{"status":"completed"}`)
	})
	mux.HandleFunc("/custom/report/", func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		_, _ = io.WriteString(w, `{"score": 2}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := sandboxTestConfig(srv.URL)
	cfg.Provider = "cuckoo" // preset must not leak through
	cfg.SubmitPath = "/custom/submit"
	cfg.StatusPath = "/custom/status/%s"
	cfg.ReportPath = "/custom/report/%s"
	s := NewHTTPSandbox(cfg, newTestLogger())

	id, err := s.Submit(context.Background(), SandboxArtifact{Data: []byte("x")})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	v, err := s.Result(context.Background(), id)
	if err != nil {
		t.Fatalf("Result: %v", err)
	}
	if v.Status != "reported" || v.Verdict != "clean" || v.Score != 2 {
		t.Fatalf("verdict = %+v, want reported/clean 2", v)
	}
	requests, _ := rec.snapshot()
	want := []string{"POST /custom/submit", "GET /custom/status/abc", "GET /custom/report/abc"}
	if strings.Join(requests, "|") != strings.Join(want, "|") {
		t.Errorf("requests = %v, want %v", requests, want)
	}
}

func TestSandboxReportNormalization(t *testing.T) {
	t.Run("empty and wrong top-level shapes", func(t *testing.T) {
		for _, raw := range []string{`{}`, `null`, `[]`, `"text"`, `42`} {
			report, err := normalizeSandboxReport(json.RawMessage(raw))
			if err != nil {
				t.Fatalf("%s: %v", raw, err)
			}
			if report.Score != 0 || len(report.Signatures) != 0 || len(report.ContactedHosts) != 0 {
				t.Errorf("%s: report = %+v, want zero", raw, report)
			}
		}
	})

	t.Run("garbage fields degrade", func(t *testing.T) {
		raw := `{
			"malscore": "9.5", "score": true, "info": "nope",
			"signatures": {"name": "not-an-array"},
			"target": [],
			"behavior": {"summary": "nope", "processes": {"x": 1}},
			"network": {"domains": "nope", "hosts": [null, 42, ["nested"]]}
		}`
		report, err := normalizeSandboxReport(json.RawMessage(raw))
		if err != nil {
			t.Fatalf("normalize: %v", err)
		}
		if report.Score != 9.5 {
			t.Errorf("score = %v, want 9.5 from the numeric string", report.Score)
		}
		if len(report.Signatures) != 0 || len(report.ContactedHosts) != 0 || len(report.DroppedFiles) != 0 || len(report.Processes) != 0 {
			t.Errorf("report = %+v, want empty lists", report)
		}
	})

	t.Run("score is clamped", func(t *testing.T) {
		cases := map[string]float64{
			`{"score": -4}`:                         0,
			`{"score": 99}`:                         10,
			`{"score": "NaN"}`:                      0,
			`{"score": "Inf"}`:                      0,
			`{"score": 1e999}`:                      0,
			`{"malscore": 3, "info": {"score": 8}}`: 8,
		}
		for raw, want := range cases {
			report, err := normalizeSandboxReport(json.RawMessage(raw))
			if err != nil {
				t.Fatalf("%s: %v", raw, err)
			}
			if report.Score != want {
				t.Errorf("%s: score = %v, want %v", raw, report.Score, want)
			}
		}
	})

	t.Run("lists are bounded and deduplicated", func(t *testing.T) {
		var sigs strings.Builder
		for i := 0; i < 1000; i++ {
			if i > 0 {
				sigs.WriteString(",")
			}
			sigs.WriteString(`{"name": "sig`)
			sigs.WriteString(strconv.Itoa(i))
			sigs.WriteString(`"}`)
		}
		raw := `{"signatures": [` + sigs.String() + `]}`
		report, err := normalizeSandboxReport(json.RawMessage(raw))
		if err != nil {
			t.Fatalf("normalize: %v", err)
		}
		if len(report.Signatures) != maxSandboxSignatures {
			t.Errorf("signatures = %d, want %d", len(report.Signatures), maxSandboxSignatures)
		}

		dupes := `{"signatures": [{"name":"a"},{"name":"A"},{"name":"a"}]}`
		report, err = normalizeSandboxReport(json.RawMessage(dupes))
		if err != nil {
			t.Fatalf("normalize: %v", err)
		}
		if len(report.Signatures) != 1 {
			t.Errorf("deduplicated signatures = %v, want one", report.Signatures)
		}
	})

	t.Run("strings are truncated by rune and stay valid UTF-8", func(t *testing.T) {
		longUnicode := strings.Repeat("é", 2000)
		raw, err := json.Marshal(map[string]any{
			"signatures": []any{map[string]any{"name": longUnicode}},
			"behavior": map[string]any{
				"processes": []any{map[string]any{"process": map[string]any{"process_name": longUnicode}}},
			},
			"network": map[string]any{"domains": []any{longUnicode}},
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		report, err := normalizeSandboxReport(raw)
		if err != nil {
			t.Fatalf("normalize: %v", err)
		}
		for name, got := range map[string]struct {
			value string
			max   int
		}{
			"signature": {report.Signatures[0], maxSandboxStringLen},
			"process":   {report.Processes[0], maxSandboxProcessLen},
			"host":      {report.ContactedHosts[0], maxSandboxHostLen},
		} {
			if !utf8.ValidString(got.value) {
				t.Errorf("%s is not valid UTF-8", name)
			}
			if runes := len([]rune(got.value)); runes > got.max {
				t.Errorf("%s has %d runes, want <= %d", name, runes, got.max)
			}
		}
	})

	t.Run("invalid target hash is dropped", func(t *testing.T) {
		for _, raw := range []string{
			`{"target": {"file": {"sha256": "XYZ"}}}`,
			`{"target": {"file": {"sha256": 42}}}`,
			`{"target": "file"}`,
		} {
			report, err := normalizeSandboxReport(json.RawMessage(raw))
			if err != nil {
				t.Fatalf("%s: %v", raw, err)
			}
			if report.SHA256 != "" {
				t.Errorf("%s: SHA256 = %q, want empty", raw, report.SHA256)
			}
		}
	})

	t.Run("malformed JSON is an error", func(t *testing.T) {
		if _, err := normalizeSandboxReport(json.RawMessage(`{not json`)); err == nil || !strings.Contains(err.Error(), "decode") {
			t.Fatalf("err = %v, want decode error", err)
		}
	})
}

func TestHTTPSandboxStatusValues(t *testing.T) {
	cases := []struct {
		status string
		want   string
	}{
		{"reported", "reported"},
		{"completed", "reported"},
		{"finished", "reported"},
		{"failed_analysis", "failed"},
		{"failed_processing", "failed"},
		{"failed_reporting", "failed"},
		{"pending", "pending"},
		{"running", "pending"},
		{"queued", "pending"},
	}
	for _, tc := range cases {
		t.Run(tc.status, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/status/") {
					_, _ = io.WriteString(w, `{"status":"`+tc.status+`"}`)
					return
				}
				_, _ = io.WriteString(w, `{"score": 1}`)
			}))
			defer srv.Close()
			s := NewHTTPSandbox(sandboxTestConfig(srv.URL), newTestLogger())
			v, err := s.Result(context.Background(), "1")
			if err != nil {
				t.Fatalf("Result: %v", err)
			}
			if v.Status != tc.want {
				t.Errorf("status = %q, want %q", v.Status, tc.want)
			}
		})
	}
}

func TestHTTPSandboxHTTPErrorStatuses(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(code)
			}))
			defer srv.Close()
			s := NewHTTPSandbox(sandboxTestConfig(srv.URL), newTestLogger())
			_, err := s.Result(context.Background(), "1")
			if err == nil || !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Fatalf("err = %v, want HTTP %d", err, code)
			}
		})
	}
}

func TestHTTPSandboxGarbageReportDoesNotPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/status/") {
			_, _ = io.WriteString(w, `{"status":"reported"}`)
			return
		}
		_, _ = io.WriteString(w, `{"signatures": "garbage", "network": [], "behavior": null, "target": {"file": []}}`)
	}))
	defer srv.Close()
	s := NewHTTPSandbox(sandboxTestConfig(srv.URL), newTestLogger())
	v, err := s.Result(context.Background(), "1")
	if err != nil {
		t.Fatalf("Result: %v", err)
	}
	if v.Status != "reported" || v.Verdict != "clean" || v.Score != 0 {
		t.Fatalf("verdict = %+v, want reported/clean 0", v)
	}
}

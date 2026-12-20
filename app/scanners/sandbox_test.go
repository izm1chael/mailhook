package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

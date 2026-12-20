package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/izm1chael/mailhook/util"
	"golang.org/x/time/rate"
)

// ErrSandboxDisabled is returned when no sandbox provider is configured.
var ErrSandboxDisabled = errors.New("sandbox: provider not configured")

// SandboxArtifact is the attachment (or URL set) submitted for detonation.
type SandboxArtifact struct {
	Filename    string
	ContentType string
	Data        []byte
	SHA256      string
	URLs        []string
}

// SandboxVerdict is the provider-neutral result of a detonation.
type SandboxVerdict struct {
	ID         string   `json:"id"`
	Status     string   `json:"status"`  // pending | reported | failed
	Verdict    string   `json:"verdict"` // malicious | suspicious | clean | unknown
	Score      float64  `json:"score"`   // provider score, normalised to 0–10
	ReportURL  string   `json:"report_url,omitempty"`
	Signatures []string `json:"signatures,omitempty"`
	Detail     string   `json:"detail,omitempty"`
}

// SandboxProvider is the provider-agnostic detonation interface. Submit
// queues an artifact and returns a provider task id; Result polls it.
type SandboxProvider interface {
	Submit(ctx context.Context, artifact SandboxArtifact) (string, error)
	Result(ctx context.Context, id string) (*SandboxVerdict, error)
	Enabled() bool
}

// SandboxConfig configures the generic HTTP provider. Zero values are
// replaced by the defaults documented on each field.
type SandboxConfig struct {
	// BaseURL is the sandbox API root, e.g. https://cape.internal. Empty
	// disables the provider (Submit/Result become no-ops).
	BaseURL string
	// APIKey is sent in APIKeyHeader (default Authorization) with
	// APIKeyPrefix (default "Bearer " when the header is Authorization).
	APIKey       string
	APIKeyHeader string
	APIKeyPrefix string
	// API paths; %s is replaced with the URL-escaped task id.
	SubmitPath string // default /apiv2/tasks/create/file/
	StatusPath string // default /apiv2/tasks/status/%s/
	ReportPath string // default /apiv2/tasks/report/%s/
	// PollInterval is how often Wait polls (default 2s). Timeout bounds
	// every HTTP request (default 60s).
	PollInterval time.Duration
	Timeout      time.Duration
	// RateLimit (requests/second) and RateBurst bound outbound API calls
	// (defaults 1 and 1).
	RateLimit float64
	RateBurst int
	// MaxFileBytes caps a submitted artifact (default 32 MiB).
	MaxFileBytes int64
	// AllowPrivateHosts opts specific hostnames/IPs out of the SSRF guard
	// for self-hosted sandboxes on a LAN.
	AllowPrivateHosts []string
}

// HTTPSandbox is a generic CAPE-like JSON-over-HTTP sandbox provider.
type HTTPSandbox struct {
	cfg     SandboxConfig
	enabled atomic.Bool
	client  *http.Client
	limiter *rate.Limiter
	log     *slog.Logger
	allowed map[string]struct{}
}

// NewHTTPSandbox creates a provider. With an empty BaseURL it is a no-op:
// Enabled reports false and Submit/Result return ErrSandboxDisabled.
func NewHTTPSandbox(cfg SandboxConfig, log *slog.Logger) *HTTPSandbox {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	if cfg.APIKeyHeader == "" {
		cfg.APIKeyHeader = "Authorization"
	}
	if cfg.APIKeyPrefix == "" && strings.EqualFold(cfg.APIKeyHeader, "Authorization") {
		cfg.APIKeyPrefix = "Bearer "
	}
	if cfg.SubmitPath == "" {
		cfg.SubmitPath = "/apiv2/tasks/create/file/"
	}
	if cfg.StatusPath == "" {
		cfg.StatusPath = "/apiv2/tasks/status/%s/"
	}
	if cfg.ReportPath == "" {
		cfg.ReportPath = "/apiv2/tasks/report/%s/"
	}
	if cfg.RateLimit <= 0 {
		cfg.RateLimit = 1
	}
	if cfg.RateBurst <= 0 {
		cfg.RateBurst = 1
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = 32 << 20
	}

	s := &HTTPSandbox{
		cfg:     cfg,
		limiter: rate.NewLimiter(rate.Limit(cfg.RateLimit), cfg.RateBurst),
		log:     log,
		allowed: make(map[string]struct{}, len(cfg.AllowPrivateHosts)),
	}
	for _, host := range cfg.AllowPrivateHosts {
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			s.allowed[host] = struct{}{}
		}
	}
	s.client = s.newHTTPClient()
	s.enabled.Store(cfg.BaseURL != "")
	return s
}

// Enabled reports whether a sandbox API is configured.
func (s *HTTPSandbox) Enabled() bool { return s.enabled.Load() }

// SetEnabled toggles submission without discarding the configuration.
func (s *HTTPSandbox) SetEnabled(v bool) { s.enabled.Store(v) }

// Name identifies the provider in logs and scanner registration lists.
func (s *HTTPSandbox) Name() string { return "sandbox" }

// Submit uploads an artifact as multipart/form-data (field "file") and
// returns the provider task id.
func (s *HTTPSandbox) Submit(ctx context.Context, artifact SandboxArtifact) (string, error) {
	if !s.Enabled() {
		return "", ErrSandboxDisabled
	}
	if len(artifact.Data) == 0 {
		return "", errors.New("sandbox: empty artifact")
	}
	if int64(len(artifact.Data)) > s.cfg.MaxFileBytes {
		return "", fmt.Errorf("sandbox: artifact is %d bytes, limit is %d", len(artifact.Data), s.cfg.MaxFileBytes)
	}

	filename := sandboxFilename(artifact.Filename)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		return "", fmt.Errorf("sandbox: build multipart: %w", err)
	}
	if _, err := part.Write(artifact.Data); err != nil {
		return "", fmt.Errorf("sandbox: write multipart: %w", err)
	}
	if err := mw.Close(); err != nil {
		return "", fmt.Errorf("sandbox: close multipart: %w", err)
	}

	var resp sandboxSubmitResponse
	if err := s.do(ctx, http.MethodPost, s.cfg.SubmitPath, &body, mw.FormDataContentType(), &resp); err != nil {
		return "", err
	}
	id := resp.firstID()
	if id == "" {
		return "", errors.New("sandbox: submit response did not contain a task id")
	}
	return id, nil
}

// Result polls one task. A task still queued or running returns a verdict
// with Status "pending" and no error; a finished task fetches the report and
// maps its score to malicious/suspicious/clean.
func (s *HTTPSandbox) Result(ctx context.Context, id string) (*SandboxVerdict, error) {
	if !s.Enabled() {
		return nil, ErrSandboxDisabled
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("sandbox: empty task id")
	}
	escaped := url.PathEscape(id)

	var status sandboxStatusResponse
	if err := s.do(ctx, http.MethodGet, fmt.Sprintf(s.cfg.StatusPath, escaped), nil, "", &status); err != nil {
		return nil, err
	}
	v := &SandboxVerdict{ID: id, Status: strings.ToLower(strings.TrimSpace(status.Status))}
	switch v.Status {
	case "reported", "completed", "complete", "finished":
		var report sandboxReportResponse
		if err := s.do(ctx, http.MethodGet, fmt.Sprintf(s.cfg.ReportPath, escaped), nil, "", &report); err != nil {
			return nil, err
		}
		v.Status = "reported"
		v.Score = report.finalScore()
		v.Verdict = sandboxClassify(v.Score)
		v.ReportURL = s.cfg.BaseURL + fmt.Sprintf(s.cfg.ReportPath, escaped)
		for i, sig := range report.Signatures {
			if i >= 32 {
				break
			}
			if sig.Name != "" {
				v.Signatures = append(v.Signatures, sig.Name)
			}
		}
		if v.Score > 0 {
			v.Detail = fmt.Sprintf("sandbox score %.1f/10", v.Score)
		}
	case "failed_analysis", "failed", "error":
		v.Status = "failed"
		v.Verdict = "unknown"
		v.Detail = "analysis failed"
	default:
		v.Status = "pending"
		v.Verdict = "unknown"
	}
	return v, nil
}

// Wait polls Result until the task is reported, fails, the context expires,
// or the provider reports a permanent error.
func (s *HTTPSandbox) Wait(ctx context.Context, id string) (*SandboxVerdict, error) {
	ticker := time.NewTicker(s.cfg.PollInterval)
	defer ticker.Stop()
	for {
		v, err := s.Result(ctx, id)
		if err != nil {
			return nil, err
		}
		switch v.Status {
		case "reported":
			return v, nil
		case "failed":
			return v, fmt.Errorf("sandbox: analysis %s failed", id)
		}
		select {
		case <-ctx.Done():
			return v, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (s *HTTPSandbox) do(ctx context.Context, method, path string, body io.Reader, contentType string, out any) error {
	if !s.Enabled() {
		return ErrSandboxDisabled
	}
	if err := s.limiter.Wait(ctx); err != nil {
		return fmt.Errorf("sandbox: rate limiter: %w", err)
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	reqCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, s.cfg.BaseURL+path, body)
	if err != nil {
		return fmt.Errorf("sandbox: build request: %w", err)
	}
	if s.cfg.APIKey != "" {
		req.Header.Set(s.cfg.APIKeyHeader, s.cfg.APIKeyPrefix+s.cfg.APIKey)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "MailHook-Sandbox/1.0")

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("sandbox: request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("sandbox: %s %s returned HTTP %d", method, path, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		return fmt.Errorf("sandbox: decode response: %w", err)
	}
	return nil
}

// newHTTPClient builds an SSRF-safe client: DNS is resolved once, the IP is
// validated (unless allowlisted), and the connection is pinned to it.
func (s *HTTPSandbox) newHTTPClient() *http.Client {
	timeout := s.cfg.Timeout
	dialer := &net.Dialer{Timeout: timeout}
	allowed := s.allowed
	allowHost := func(host string) bool {
		_, ok := allowed[strings.ToLower(host)]
		return ok
	}
	transport := &http.Transport{
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("sandbox ssrf: invalid addr %q: %w", addr, err)
			}
			ips, err := net.DefaultResolver.LookupHost(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("sandbox ssrf: cannot resolve %q: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("sandbox ssrf: %q resolved to no addresses", host)
			}
			allowPrivate := allowHost(host)
			chosen := ""
			for _, candidate := range ips {
				ip := net.ParseIP(candidate)
				if ip == nil {
					continue
				}
				if allowPrivate || allowHost(candidate) || util.IsPublicIP(ip) {
					chosen = candidate
					break
				}
			}
			if chosen == "" {
				return nil, fmt.Errorf("sandbox ssrf: %q resolves to non-public address %s", host, strings.Join(ips, ", "))
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(chosen, port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// sandboxClassify maps a 0–10 provider score to a verdict.
func sandboxClassify(score float64) string {
	switch {
	case score >= 8:
		return "malicious"
	case score >= 4:
		return "suspicious"
	default:
		return "clean"
	}
}

func sandboxFilename(name string) string {
	name = strings.TrimSpace(filepath.Base(strings.ReplaceAll(name, "\\", "/")))
	name = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '.', r == '-', r == '_':
			return r
		}
		return '_'
	}, name)
	name = strings.Trim(name, "._")
	if name == "" {
		return "sample.bin"
	}
	if len(name) > 120 {
		name = name[:120]
	}
	return name
}

// sandboxTaskID accepts either a JSON string or number for provider ids.
type sandboxTaskID string

func (t *sandboxTaskID) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*t = ""
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*t = sandboxTaskID(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*t = sandboxTaskID(n.String())
	return nil
}

type sandboxSubmitResponse struct {
	TaskID  sandboxTaskID   `json:"task_id"`
	TaskIDs []sandboxTaskID `json:"task_ids"`
	ID      sandboxTaskID   `json:"id"`
}

func (r sandboxSubmitResponse) firstID() string {
	if r.TaskID != "" {
		return string(r.TaskID)
	}
	for _, id := range r.TaskIDs {
		if id != "" {
			return string(id)
		}
	}
	return string(r.ID)
}

type sandboxStatusResponse struct {
	Status string `json:"status"`
}

type sandboxReportResponse struct {
	Malscore float64 `json:"malscore"`
	Score    float64 `json:"score"`
	Info     struct {
		Score float64 `json:"score"`
	} `json:"info"`
	Signatures []struct {
		Name string `json:"name"`
	} `json:"signatures"`
}

func (r sandboxReportResponse) finalScore() float64 {
	score := r.Malscore
	if r.Score > score {
		score = r.Score
	}
	if r.Info.Score > score {
		score = r.Info.Score
	}
	if score > 10 {
		score = 10
	}
	return score
}

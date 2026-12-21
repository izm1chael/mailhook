package scanners

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/izm1chael/mailhook/util"
	"golang.org/x/time/rate"
)

// ErrSandboxDisabled is returned when no sandbox provider is configured.
var ErrSandboxDisabled = errors.New("sandbox: provider not configured")

// Sandbox API presets. A preset only supplies defaults for the submit/status/
// report paths and the API-key prefix; every value stays overridable so an
// operator can correct a path for a different CAPE or Cuckoo release.
const (
	SandboxProviderGeneric = "generic"
	SandboxProviderCAPE    = "cape"
	SandboxProviderCuckoo  = "cuckoo"
)

// Bounds for values copied out of a provider report. Reports are untrusted
// JSON from another host, so every list and string is capped before it reaches
// the verdict stored on a scan.
const (
	maxSandboxSignatures = 32
	maxSandboxHosts      = 64
	maxSandboxFiles      = 64
	maxSandboxProcesses  = 32
	maxSandboxStringLen  = 300
	maxSandboxHostLen    = 253
	maxSandboxPathLen    = 512
	maxSandboxProcessLen = 400
)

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
	// ContactedHosts and DroppedFiles are extracted from the provider report
	// (network indicators and files the sample wrote), bounded in length.
	ContactedHosts []string `json:"contacted_hosts,omitempty"`
	DroppedFiles   []string `json:"dropped_files,omitempty"`
	// SHA256 is the sample hash as reported by the sandbox, when present.
	SHA256 string `json:"sha256,omitempty"`
	// Processes lists process names with their command lines, bounded.
	Processes []string `json:"processes,omitempty"`
	Detail    string   `json:"detail,omitempty"`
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
	// Provider selects the API shape preset: "generic" (default), "cape" or
	// "cuckoo". It only supplies defaults; every explicit field below wins.
	Provider string
	// BaseURL is the sandbox API root, e.g. https://cape.internal. Empty
	// disables the provider (Submit/Result become no-ops).
	BaseURL string
	// APIKey is sent in APIKeyHeader (default Authorization) with
	// APIKeyPrefix (preset default: "Bearer " for generic/CAPE, "Token " for
	// Cuckoo, and only when the header is Authorization).
	APIKey       string
	APIKeyHeader string
	APIKeyPrefix string
	// API paths; %s is replaced with the URL-escaped task id. Explicit values
	// always win over the provider preset.
	SubmitPath string // preset default: CAPE /apiv2/tasks/create/file/, Cuckoo /tasks/create/file/
	StatusPath string // preset default: CAPE /apiv2/tasks/status/%s/, Cuckoo /tasks/status/%s
	ReportPath string // preset default: CAPE /apiv2/tasks/report/%s/, Cuckoo /tasks/report/%s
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
	cfg.Provider = normalizeSandboxProvider(cfg.Provider)
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	// Explicit path/header/prefix values always win over the preset.
	preset := sandboxPresetFor(cfg.Provider)
	if cfg.SubmitPath == "" {
		cfg.SubmitPath = preset.submitPath
	}
	if cfg.StatusPath == "" {
		cfg.StatusPath = preset.statusPath
	}
	if cfg.ReportPath == "" {
		cfg.ReportPath = preset.reportPath
	}
	if cfg.APIKeyHeader == "" {
		cfg.APIKeyHeader = "Authorization"
	}
	if cfg.APIKeyPrefix == "" && strings.EqualFold(cfg.APIKeyHeader, "Authorization") {
		cfg.APIKeyPrefix = preset.apiKeyPrefix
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
	if log == nil {
		log = slog.Default()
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
		var raw json.RawMessage
		if err := s.do(ctx, http.MethodGet, fmt.Sprintf(s.cfg.ReportPath, escaped), nil, "", &raw); err != nil {
			return nil, err
		}
		report, err := normalizeSandboxReport(raw)
		if err != nil {
			return nil, err
		}
		v.Status = "reported"
		v.Score = report.Score
		v.Verdict = sandboxClassify(v.Score)
		v.ReportURL = s.cfg.BaseURL + fmt.Sprintf(s.cfg.ReportPath, escaped)
		v.Signatures = report.Signatures
		v.ContactedHosts = report.ContactedHosts
		v.DroppedFiles = report.DroppedFiles
		v.SHA256 = report.SHA256
		v.Processes = report.Processes
		if v.Score > 0 {
			v.Detail = fmt.Sprintf("sandbox score %.1f/10", v.Score)
		}
	case "failed_analysis", "failed_processing", "failed_reporting", "failed", "error":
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

// sandboxPreset is the API shape of one supported sandbox family: the three
// endpoint paths and the Authorization prefix.
type sandboxPreset struct {
	submitPath   string
	statusPath   string
	reportPath   string
	apiKeyPrefix string
}

// sandboxPresetFor returns the defaults for a provider. CAPE and generic share
// the CAPEv2 API shape; Cuckoo 2/3 uses the older /tasks/... short paths.
func sandboxPresetFor(provider string) sandboxPreset {
	if provider == SandboxProviderCuckoo {
		return sandboxPreset{
			submitPath:   "/tasks/create/file/",
			statusPath:   "/tasks/status/%s",
			reportPath:   "/tasks/report/%s",
			apiKeyPrefix: "Token ",
		}
	}
	return sandboxPreset{
		submitPath:   "/apiv2/tasks/create/file/",
		statusPath:   "/apiv2/tasks/status/%s/",
		reportPath:   "/apiv2/tasks/report/%s/",
		apiKeyPrefix: "Bearer ",
	}
}

// normalizeSandboxProvider canonicalises a provider name. An unknown name
// falls back to generic here; config validation rejects it at startup.
func normalizeSandboxProvider(provider string) string {
	switch p := strings.ToLower(strings.TrimSpace(provider)); p {
	case SandboxProviderCAPE, SandboxProviderCuckoo:
		return p
	default:
		return SandboxProviderGeneric
	}
}

// sandboxReport is the provider-neutral payload extracted from a CAPE or
// Cuckoo report. Every field is bounded.
type sandboxReport struct {
	Score          float64
	Signatures     []string
	ContactedHosts []string
	DroppedFiles   []string
	Processes      []string
	SHA256         string
}

// normalizeSandboxReport parses a CAPE or Cuckoo report JSON document. The two
// families overlap heavily (signatures, target.file, behavior.summary,
// network.*), so one tolerant walker handles both. Valid JSON with unexpected
// shapes yields whatever could be understood, never an error or a panic; only
// malformed JSON is an error.
func normalizeSandboxReport(raw json.RawMessage) (sandboxReport, error) {
	var root any
	dec := json.NewDecoder(bytes.NewReader(raw))
	// UseNumber keeps absurdly large numbers as text instead of failing the
	// whole report; sandboxNumber then ignores anything it cannot use.
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return sandboxReport{}, fmt.Errorf("sandbox: decode report: %w", err)
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return sandboxReport{}, nil
	}
	return sandboxReport{
		Score:          sandboxReportScore(obj),
		Signatures:     sandboxReportSignatures(obj),
		ContactedHosts: sandboxReportHosts(obj),
		DroppedFiles:   sandboxReportFiles(obj),
		Processes:      sandboxReportProcesses(obj),
		SHA256:         sandboxReportSHA256(obj),
	}, nil
}

// sandboxReportScore takes the largest of CAPE's malscore/score/info.score and
// Cuckoo's score, clamped to the 0–10 range. NaN and infinities become 0 so the
// verdict always marshals.
func sandboxReportScore(root map[string]any) float64 {
	var score float64
	for _, candidate := range []any{root["malscore"], root["score"], sandboxMap(root["info"])["score"]} {
		if n, ok := sandboxNumber(candidate); ok && n > score {
			score = n
		}
	}
	switch {
	case math.IsNaN(score), math.IsInf(score, 0), score < 0:
		return 0
	case score > 10:
		return 10
	}
	return score
}

func sandboxReportSignatures(root map[string]any) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, item := range sandboxSlice(root["signatures"]) {
		name := ""
		switch sig := item.(type) {
		case string:
			name = sig
		case map[string]any:
			name = sandboxFirstString(sig, "name", "description")
		}
		out = sandboxAppend(out, seen, name, maxSandboxSignatures, maxSandboxStringLen)
	}
	return out
}

// sandboxReportHosts collects contacted indicators from both report layouts:
// network.{domains,hosts,http,dns} (Cuckoo and CAPE) and
// behavior.summary.{resolve,domains,dns,http,hosts} (Cuckoo 2 and CAPE).
func sandboxReportHosts(root map[string]any) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(v any) {
		out = sandboxAppend(out, seen, sandboxHostFrom(v), maxSandboxHosts, maxSandboxHostLen)
	}
	network := sandboxMap(root["network"])
	for _, key := range []string{"domains", "hosts", "http", "dns", "tcp", "udp"} {
		for _, item := range sandboxSlice(network[key]) {
			add(item)
		}
	}
	summary := sandboxMap(sandboxMap(root["behavior"])["summary"])
	for _, key := range []string{"resolve", "domains", "dns", "http", "hosts", "tcp", "udp"} {
		for _, item := range sandboxSlice(summary[key]) {
			add(item)
		}
	}
	return out
}

// sandboxReportFiles collects written/dropped files from behavior.summary.files
// (CAPE and Cuckoo), behavior.dropped/procdump and a top-level dropped list.
func sandboxReportFiles(root map[string]any) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(v any) {
		out = sandboxAppend(out, seen, sandboxFileFrom(v), maxSandboxFiles, maxSandboxPathLen)
	}
	behavior := sandboxMap(root["behavior"])
	summary := sandboxMap(behavior["summary"])
	for _, key := range []string{"files", "files_written"} {
		for _, item := range sandboxSlice(summary[key]) {
			add(item)
		}
	}
	for _, key := range []string{"dropped", "procdump"} {
		for _, item := range sandboxSlice(behavior[key]) {
			add(item)
		}
	}
	for _, item := range sandboxSlice(root["dropped"]) {
		add(item)
	}
	return out
}

// sandboxReportProcesses extracts "name: command line" from CAPE/Cuckoo
// behavior.processes entries.
func sandboxReportProcesses(root map[string]any) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, item := range sandboxSlice(sandboxMap(root["behavior"])["processes"]) {
		out = sandboxAppend(out, seen, sandboxProcessFrom(item), maxSandboxProcesses, maxSandboxProcessLen)
	}
	return out
}

// sandboxReportSHA256 reads target.file.sha256 (both families) and keeps it
// only when it is a real 64-character hex digest.
func sandboxReportSHA256(root map[string]any) string {
	file := sandboxMap(sandboxMap(root["target"])["file"])
	sha := strings.ToLower(strings.TrimSpace(sandboxFirstString(file, "sha256", "sha256sum")))
	if len(sha) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(sha); err != nil {
		return ""
	}
	return sha
}

// sandboxMap returns v as an object, or an empty map so callers can index it
// without nil checks.
func sandboxMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

// sandboxSlice returns v as an array, or nil.
func sandboxSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func sandboxFirstString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if s, ok := m[key].(string); ok {
			if s = strings.TrimSpace(s); s != "" {
				return s
			}
		}
	}
	return ""
}

// sandboxNumber accepts the JSON number shapes and numeric strings that
// providers use for scores.
func sandboxNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	}
	return 0, false
}

// sandboxHostFrom extracts a hostname or IP from a network indicator entry,
// which may be a plain string or an object with provider-specific keys.
func sandboxHostFrom(v any) string {
	switch entry := v.(type) {
	case string:
		return sandboxHost(entry)
	case map[string]any:
		for _, key := range []string{"host", "hostname", "domain", "request", "name", "ip", "address", "dst", "uri", "url"} {
			if s, ok := entry[key].(string); ok {
				if host := sandboxHost(s); host != "" {
					return host
				}
			}
		}
	}
	return ""
}

// sandboxHost reduces a URL, host:port or bare name to a lowercase hostname
// without a trailing dot.
func sandboxHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		if u, err := url.Parse(value); err == nil {
			value = u.Hostname()
		}
	} else if strings.ContainsAny(value, "/?#") {
		if u, err := url.Parse("//" + value); err == nil && u.Hostname() != "" {
			value = u.Hostname()
		} else if i := strings.IndexAny(value, "/?#"); i >= 0 {
			value = value[:i]
		}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	return sandboxTruncate(value, maxSandboxHostLen)
}

// sandboxFileFrom extracts a path from a dropped-file entry (string or object).
func sandboxFileFrom(v any) string {
	switch entry := v.(type) {
	case string:
		return sandboxTruncate(entry, maxSandboxPathLen)
	case map[string]any:
		return sandboxTruncate(sandboxFirstString(entry, "path", "filepath", "name", "file"), maxSandboxPathLen)
	}
	return ""
}

// sandboxProcessFrom renders a process entry (CAPE nests it under "process").
func sandboxProcessFrom(v any) string {
	switch entry := v.(type) {
	case string:
		return sandboxTruncate(entry, maxSandboxProcessLen)
	case map[string]any:
		proc := sandboxMap(entry["process"])
		if len(proc) == 0 {
			proc = entry
		}
		name := sandboxFirstString(proc, "process_name", "name")
		cmd := sandboxFirstString(proc, "command_line", "commandline", "cmd")
		switch {
		case name != "" && cmd != "":
			return sandboxTruncate(name+": "+cmd, maxSandboxProcessLen)
		case name != "":
			return sandboxTruncate(name, maxSandboxProcessLen)
		case cmd != "":
			return sandboxTruncate(cmd, maxSandboxProcessLen)
		}
	}
	return ""
}

// sandboxAppend truncates and deduplicates one value, respecting a list cap.
func sandboxAppend(dst []string, seen map[string]struct{}, value string, limit, maxLen int) []string {
	if len(dst) >= limit {
		return dst
	}
	value = sandboxTruncate(value, maxLen)
	if value == "" {
		return dst
	}
	key := strings.ToLower(value)
	if _, ok := seen[key]; ok {
		return dst
	}
	seen[key] = struct{}{}
	return append(dst, value)
}

// sandboxTruncate trims a string and cuts it to max runes (never bytes, so
// multi-byte text stays valid UTF-8).
func sandboxTruncate(value string, max int) string {
	value = strings.TrimSpace(value)
	if max <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max])
}

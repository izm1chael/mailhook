package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/util"
)

const (
	// maxMultipartOverhead covers boundaries and part headers around the file.
	maxMultipartOverhead int64 = 1 << 20
	// maxTasks bounds the in-memory task store; the oldest finished task is
	// dropped first.
	maxTasks = 128

	apiKeyHeader = "Authorization"
	apiKeyPrefix = "Bearer "

	submitPath = "/apiv2/tasks/create/file"
	statusPath = "/apiv2/tasks/status/"
	reportPath = "/apiv2/tasks/report/"
)

// serverConfig is the HTTP-side configuration of msbsandbox.
type serverConfig struct {
	APIKey          string
	MaxFileBytes    int64
	MaxConcurrent   int
	Image           string
	Network         string
	AnalysisCommand string
	// RedactRoots are host paths scrubbed from stored reports.
	RedactRoots []string
}

// task is one submitted artifact and its (eventual) report. All fields are
// guarded by server.mu.
type task struct {
	id        int64
	filename  string
	size      int
	md5       string
	sha1      string
	sha256    string
	kind      artifactKind
	host      string
	submitted time.Time
	status    string // pending | reported | failed
	report    *reportResponse
	detail    string
}

// server speaks the same CAPE-like API as cmd/mocksandbox, but each artifact
// is detonated in its own microVM by the executor.
type server struct {
	cfg    serverConfig
	exec   executor
	log    *slog.Logger
	ctx    context.Context
	budget time.Duration
	now    func() time.Time
	redact func(string) string

	wg sync.WaitGroup
	// sem bounds concurrent detonations; each one is a full microVM.
	sem chan struct{}

	mu     sync.Mutex
	tasks  map[string]*task
	order  []string
	nextID int64
}

func newServer(ctx context.Context, cfg serverConfig, exec executor, budget time.Duration, log *slog.Logger) *server {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = slog.Default()
	}
	if budget <= 0 {
		budget = sandboxBootTimeout + time.Minute
	}
	concurrency := cfg.MaxConcurrent
	if concurrency <= 0 {
		concurrency = 2
	}
	return &server{
		cfg:    cfg,
		exec:   exec,
		log:    log,
		ctx:    ctx,
		budget: budget,
		sem:    make(chan struct{}, concurrency),
		now:    time.Now,
		redact: newRedactor(cfg.RedactRoots...),
		tasks:  make(map[string]*task),
	}
}

// Wait blocks until every in-flight detonation has finished or ctx expires.
func (s *server) Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *server) handler() http.Handler {
	return s.logRequests(http.HandlerFunc(s.route))
}

func (s *server) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}

	if path == "/healthz" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"sandbox": "msbsandbox",
			"image":   s.cfg.Image,
			"network": s.cfg.Network,
		})
		return
	}
	if !strings.HasPrefix(path, "/apiv2/") {
		writeAPIError(w, http.StatusNotFound, "not found")
		return
	}
	if !s.authorized(r) {
		writeAPIError(w, http.StatusUnauthorized, "invalid or missing API key")
		return
	}

	switch {
	case path == submitPath:
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleSubmit(w, r)
	case strings.HasPrefix(path, statusPath):
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleStatus(w, strings.TrimPrefix(path, statusPath))
	case strings.HasPrefix(path, reportPath):
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleReport(w, strings.TrimPrefix(path, reportPath))
	default:
		writeAPIError(w, http.StatusNotFound, "not found")
	}
}

// authorized requires exactly the header MailHook's HTTPSandbox sends with
// its default configuration: Authorization: Bearer <key>.
func (s *server) authorized(r *http.Request) bool {
	if s.cfg.APIKey == "" {
		return true
	}
	want := apiKeyPrefix + s.cfg.APIKey
	got := r.Header.Get(apiKeyHeader)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (s *server) handleSubmit(w http.ResponseWriter, r *http.Request) {
	limit := s.cfg.MaxFileBytes
	r.Body = http.MaxBytesReader(w, r.Body, limit+maxMultipartOverhead)
	mr, err := r.MultipartReader()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "expected multipart/form-data")
		return
	}

	var (
		data     []byte
		filename string
	)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.writeReadError(w, err)
			return
		}
		if part.FormName() != "file" {
			_, _ = io.Copy(io.Discard, part)
			_ = part.Close()
			continue
		}
		filename = cleanFilename(part.FileName())
		data, err = io.ReadAll(io.LimitReader(part, limit+1))
		_ = part.Close()
		if err != nil {
			s.writeReadError(w, err)
			return
		}
		break // first file part wins
	}
	if len(data) == 0 {
		writeAPIError(w, http.StatusBadRequest, `missing or empty multipart field "file"`)
		return
	}
	if int64(len(data)) > limit {
		writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("artifact exceeds %d MiB", limit>>20))
		return
	}

	t := &task{
		filename:  filename,
		size:      len(data),
		md5:       md5Hex(data),
		sha1:      sha1Hex(data),
		sha256:    sha256Hex(data),
		kind:      sniffKind(filename, data),
		host:      r.Host,
		submitted: s.now(),
		status:    "pending",
	}
	id := s.store(t)
	if id == 0 {
		writeAPIError(w, http.StatusTooManyRequests, "too many queued detonations")
		return
	}

	s.log.Info("submitted artifact",
		"task", id, "filename", util.LogSafe(filename), "size", len(data),
		"sha256", t.sha256, "kind", util.LogSafe(string(t.kind)))

	s.wg.Add(1)
	go s.run(t, data)

	writeJSON(w, http.StatusOK, submitResponse{TaskID: id, TaskIDs: []int64{id}})
}

func (s *server) writeReadError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("artifact exceeds %d MiB", s.cfg.MaxFileBytes>>20))
		return
	}
	writeAPIError(w, http.StatusBadRequest, "malformed multipart body")
}

// run detonates one artifact and stores its report. It always finishes the
// task, even when the microVM cannot be created.
func (s *server) run(t *task, data []byte) {
	defer s.wg.Done()

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-s.ctx.Done():
		s.finish(t, execResult{}, 0, []string{"analysis_failed"}, "server shutting down")
		return
	}

	plan := buildPlan(t.kind, s.cfg.AnalysisCommand)
	start := s.now()

	var (
		res execResult
		err error
	)
	if plan.Action == planExecute {
		ctx, cancel := context.WithTimeout(s.ctx, s.budget)
		defer cancel()
		res, err = s.exec.Run(ctx, execRequest{
			Filename: t.filename,
			Data:     data,
			Kind:     t.kind,
			Plan:     plan,
		})
	} else {
		res = execResult{
			Image:   s.cfg.Image,
			Network: s.cfg.Network,
			Error:   plan.Reason,
		}
	}
	if err != nil {
		detail := s.redact(err.Error())
		s.log.Warn("detonation failed", "task", t.id, "err", detail)
		s.finish(t, res, 0, []string{"analysis_failed"}, detail)
		return
	}

	var (
		score float64
		sigs  []string
	)
	if plan.Action == planStaticOnly {
		score = 0
		if t.kind != kindText {
			score = 2
		}
		sigs = []string{"static_only"}
	} else {
		output := res.Stdout + "\n" + res.Stderr
		score, sigs = scoreBehavior(behaviorFacts{
			Executed:      res.Executed,
			ShellSpawned:  t.kind == kindShell || plan.Cmd == "sh",
			TimedOut:      res.TimedOut,
			ExecFailed:    !res.Executed && res.Error != "",
			ExitCode:      res.ExitCode,
			CreatedFiles:  len(res.Files),
			NetworkDenied: detectNetworkAttempt(output),
			Suspicious:    detectSuspicious(output),
		})
	}
	s.finish(t, res, score, sigs, "")
	s.log.Info("detonation finished",
		"task", t.id, "kind", string(t.kind), "score", score,
		"verdict", classifyScore(score), "signatures", sigs,
		"duration", s.now().Sub(start).String())
}

// finish stores the terminal report for a task.
func (s *server) finish(t *task, res execResult, score float64, sigs []string, failure string) {
	status := "reported"
	if failure != "" {
		status = "failed"
	}
	report := s.buildReport(t, res, score, sigs, failure)

	s.mu.Lock()
	t.status = status
	t.report = &report
	t.detail = failure
	s.mu.Unlock()
}

func (s *server) buildReport(t *task, res execResult, score float64, sigs []string, failure string) reportResponse {
	stdout := s.redact(res.Stdout)
	stdout, stdoutCut := boundOutput(stdout)
	stderr := s.redact(res.Stderr)
	stderr, stderrCut := boundOutput(stderr)

	signatures := make([]reportSignature, 0, len(sigs))
	for _, name := range sigs {
		signatures = append(signatures, reportSignature{Name: name, Description: signatureDescription(name)})
	}

	behavior := &msbReport{
		Sandbox:         res.Sandbox,
		Image:           res.Image,
		Network:         res.Network,
		Executed:        res.Executed,
		Command:         res.Command,
		ExitCode:        res.ExitCode,
		TimedOut:        res.TimedOut,
		DurationMS:      res.Duration.Milliseconds(),
		Stdout:          stdout,
		Stderr:          stderr,
		StdoutTruncated: stdoutCut,
		StderrTruncated: stderrCut,
		Files:           res.Files,
		Error:           s.redact(res.Error),
	}
	if failure != "" {
		behavior.Error = failure
	}

	return reportResponse{
		TaskID:   t.id,
		MalScore: score,
		Score:    score,
		Info: reportInfo{
			ID:      t.id,
			Score:   score,
			Sandbox: "msbsandbox",
		},
		Target: reportTarget{File: reportFile{
			Name:   t.filename,
			Size:   t.size,
			Type:   t.kind.label(),
			MD5:    t.md5,
			SHA1:   t.sha1,
			SHA256: t.sha256,
		}},
		Signatures: signatures,
		ReportURL:  reportURL(t.host, t.id),
		MSBSandbox: behavior,
	}
}

func (s *server) handleStatus(w http.ResponseWriter, id string) {
	s.mu.Lock()
	t := s.tasks[id]
	status := "pending"
	var taskID int64
	if t != nil {
		taskID = t.id
		switch t.status {
		case "reported":
			status = "reported"
		case "failed":
			status = "failed_analysis"
		}
	}
	s.mu.Unlock()
	if t == nil {
		writeAPIError(w, http.StatusNotFound, "unknown task id")
		return
	}
	writeJSON(w, http.StatusOK, statusResponse{TaskID: taskID, Status: status})
}

func (s *server) handleReport(w http.ResponseWriter, id string) {
	s.mu.Lock()
	t := s.tasks[id]
	var report *reportResponse
	if t != nil {
		report = t.report
	}
	s.mu.Unlock()
	if t == nil {
		writeAPIError(w, http.StatusNotFound, "unknown task id")
		return
	}
	if report == nil {
		writeAPIError(w, http.StatusNotFound, "report not ready")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

// store assigns an id and drops the oldest finished task beyond maxTasks. It
// returns 0 when maxTasks detonations are already queued or running, so a
// flood cannot pile up unbounded goroutines and pending artifacts.
func (s *server) store(t *task) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := 0
	for _, key := range s.order {
		if existing := s.tasks[key]; existing != nil && existing.status == "pending" {
			pending++
		}
	}
	if pending >= maxTasks {
		return 0
	}
	s.nextID++
	t.id = s.nextID
	key := strconv.FormatInt(t.id, 10)
	s.tasks[key] = t
	s.order = append(s.order, key)
	for len(s.order) > maxTasks {
		oldest := s.order[0]
		if existing := s.tasks[oldest]; existing != nil && existing.status == "pending" {
			break // never drop a running detonation
		}
		s.order = s.order[1:]
		delete(s.tasks, oldest)
	}
	return t.id
}

// ---- JSON contract (identical to cmd/mocksandbox plus the msbsandbox block) ----

type submitResponse struct {
	Error   bool    `json:"error"`
	TaskID  int64   `json:"task_id"`
	TaskIDs []int64 `json:"task_ids"`
}

type statusResponse struct {
	TaskID int64  `json:"task_id"`
	Status string `json:"status"`
	Error  bool   `json:"error"`
}

type reportResponse struct {
	TaskID     int64             `json:"task_id"`
	MalScore   float64           `json:"malscore"`
	Score      float64           `json:"score"`
	Info       reportInfo        `json:"info"`
	Target     reportTarget      `json:"target"`
	Signatures []reportSignature `json:"signatures"`
	ReportURL  string            `json:"report_url"`
	// MSBSandbox is an extension: CAPE-like consumers ignore unknown fields.
	MSBSandbox *msbReport `json:"msbsandbox,omitempty"`
}

type reportInfo struct {
	ID      int64   `json:"id"`
	Score   float64 `json:"score"`
	Sandbox string  `json:"sandbox"`
}

type reportTarget struct {
	File reportFile `json:"file"`
}

type reportFile struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	Type   string `json:"type"`
	MD5    string `json:"md5"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

type reportSignature struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// msbReport carries the captured microVM execution evidence.
type msbReport struct {
	Sandbox         string      `json:"sandbox,omitempty"`
	Image           string      `json:"image,omitempty"`
	Network         string      `json:"network,omitempty"`
	Executed        bool        `json:"executed"`
	Command         []string    `json:"command,omitempty"`
	ExitCode        int         `json:"exit_code"`
	TimedOut        bool        `json:"timed_out"`
	DurationMS      int64       `json:"duration_ms"`
	Stdout          string      `json:"stdout,omitempty"`
	Stderr          string      `json:"stderr,omitempty"`
	StdoutTruncated bool        `json:"stdout_truncated,omitempty"`
	StderrTruncated bool        `json:"stderr_truncated,omitempty"`
	Files           []guestFile `json:"files,omitempty"`
	Error           string      `json:"error,omitempty"`
}

type apiError struct {
	Error bool   `json:"error"`
	Value string `json:"error_value"`
}

func signatureDescription(name string) string {
	switch {
	case name == "executed":
		return "Artifact was executed inside the microVM"
	case name == "shell_spawned":
		return "A shell interpreted the artifact"
	case name == "created_files":
		return "Execution created files in the guest work directory"
	case name == "network_denied":
		return "The artifact attempted network access and was blocked"
	case name == "timeout":
		return "Execution exceeded the configured timeout and was killed"
	case name == "process_crashed":
		return "The executed process exited non-zero"
	case name == "exec_failed":
		return "The artifact could not be started inside the guest"
	case name == "static_only":
		return "Artifact was not executed; no analysis command is configured"
	case name == "analysis_failed":
		return "The microVM analysis failed before producing behaviour"
	case strings.HasPrefix(name, "suspicious_strings:"):
		return "Output contains a suspicious command or indicator"
	default:
		return "Behavioural signature"
	}
}

func reportURL(host string, id int64) string {
	if host == "" {
		host = "localhost" + defaultAddr
	}
	return fmt.Sprintf("http://%s%s%d/", host, reportPath, id)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, apiError{Error: true, Value: message})
}

func methodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
}

// statusRecorder captures the response status for request logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (s *server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.Debug("request", "method", util.LogSafe(r.Method), "path", util.LogSafe(r.URL.Path), "status", util.LogSafe(strconv.Itoa(rec.status)), "duration", time.Since(start).Round(time.Millisecond))
	})
}

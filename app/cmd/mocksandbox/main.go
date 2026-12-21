// Command mocksandbox is a tiny, deterministic CAPE-like sandbox API double
// used to wiring-test MailHook's sandbox integration (see
// docker-compose.sandbox.yml and docs/SANDBOX.md). It never executes a
// sample: "analysis" is a handful of content cues, and every score is a
// constant chosen from those cues. Do not use it as a real sandbox.
package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/izm1chael/mailhook/util"
)

const (
	defaultAddr = ":8090"

	// maxArtifactBytes mirrors MailHook's default
	// MAILHOOK_SANDBOX_MAX_FILE_BYTES (25 MiB).
	maxArtifactBytes int64 = 25 << 20
	// maxMultipartOverhead covers boundaries and part headers around the file.
	maxMultipartOverhead int64 = 1 << 20
	// maxTasks and maxRetainedBytes keep the in-memory sample store bounded.
	maxTasks               = 64
	maxRetainedBytes int64 = 128 << 20

	apiKeyHeader = "Authorization"
	apiKeyPrefix = "Bearer "

	submitPath = "/apiv2/tasks/create/file"
	statusPath = "/apiv2/tasks/status/"
	reportPath = "/apiv2/tasks/report/"
)

// config holds the mock's knobs. Zero values for pendingPolls and
// scoreDelay are valid (report immediately).
type config struct {
	addr         string
	apiKey       string
	pendingPolls int
	scoreDelay   time.Duration
	// now is injectable so tests can advance the clock for scoreDelay.
	now func() time.Time
}

// task is one submitted artifact and its precomputed fake analysis.
type task struct {
	id         int64
	filename   string
	size       int
	md5        string
	sha1       string
	sha256     string
	kind       string
	score      float64
	signatures []string
	submitted  time.Time
	polls      int
	data       []byte
}

type mockServer struct {
	cfg config
	log *log.Logger

	mu       sync.Mutex
	tasks    map[string]*task
	order    []string
	retained int64
	nextID   int64
}

func newServer(cfg config, logger *log.Logger) *mockServer {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	return &mockServer{
		cfg:   cfg,
		log:   logger,
		tasks: make(map[string]*task),
	}
}

func (s *mockServer) handler() http.Handler {
	return s.logRequests(http.HandlerFunc(s.route))
}

func (s *mockServer) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}

	if path == "/healthz" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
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
		s.handleStatus(w, r, strings.TrimPrefix(path, statusPath))
	case strings.HasPrefix(path, reportPath):
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleReport(w, r, strings.TrimPrefix(path, reportPath))
	default:
		writeAPIError(w, http.StatusNotFound, "not found")
	}
}

// authorized requires exactly the header MailHook's HTTPSandbox sends with
// its default configuration: Authorization: Bearer <key>.
func (s *mockServer) authorized(r *http.Request) bool {
	if s.cfg.apiKey == "" {
		return true
	}
	want := apiKeyPrefix + s.cfg.apiKey
	got := r.Header.Get(apiKeyHeader)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (s *mockServer) handleSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxArtifactBytes+maxMultipartOverhead)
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
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("artifact exceeds %d MiB", maxArtifactBytes>>20))
				return
			}
			writeAPIError(w, http.StatusBadRequest, "malformed multipart body")
			return
		}
		if part.FormName() != "file" {
			_, _ = io.Copy(io.Discard, part)
			_ = part.Close()
			continue
		}
		filename = cleanFilename(part.FileName())
		data, err = io.ReadAll(io.LimitReader(part, maxArtifactBytes+1))
		_ = part.Close()
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("artifact exceeds %d MiB", maxArtifactBytes>>20))
				return
			}
			writeAPIError(w, http.StatusBadRequest, "cannot read multipart file")
			return
		}
		break // first file part wins
	}
	if len(data) == 0 {
		writeAPIError(w, http.StatusBadRequest, `missing or empty multipart field "file"`)
		return
	}
	if int64(len(data)) > maxArtifactBytes {
		writeAPIError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("artifact exceeds %d MiB", maxArtifactBytes>>20))
		return
	}

	a := analyze(data)
	t := &task{
		filename:   filename,
		size:       len(data),
		md5:        hexSum(md5.New(), data),
		sha1:       hexSum(sha1.New(), data),
		sha256:     hexSum(sha256.New(), data),
		kind:       a.kind,
		score:      a.score,
		signatures: a.signatures,
		submitted:  s.cfg.now(),
		data:       data,
	}
	s.store(t)

	s.log.Printf("submitted %q (%d bytes, sha256 %s) as task %d: score %.0f signatures %v",
		t.filename, t.size, t.sha256, t.id, t.score, t.signatures)
	writeJSON(w, http.StatusOK, submitResponse{
		TaskID:  t.id,
		TaskIDs: []int64{t.id},
	})
}

func (s *mockServer) handleStatus(w http.ResponseWriter, r *http.Request, id string) {
	s.mu.Lock()
	t := s.tasks[id]
	if t == nil {
		s.mu.Unlock()
		writeAPIError(w, http.StatusNotFound, "unknown task id")
		return
	}
	t.polls++
	status := "pending"
	if t.polls > s.cfg.pendingPolls && (s.cfg.scoreDelay <= 0 || s.cfg.now().Sub(t.submitted) >= s.cfg.scoreDelay) {
		status = "reported"
	}
	taskID := t.id
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, statusResponse{TaskID: taskID, Status: status})
}

func (s *mockServer) handleReport(w http.ResponseWriter, r *http.Request, id string) {
	s.mu.Lock()
	t := s.tasks[id]
	s.mu.Unlock()
	if t == nil {
		writeAPIError(w, http.StatusNotFound, "unknown task id")
		return
	}

	sigs := make([]reportSignature, 0, len(t.signatures))
	for _, name := range t.signatures {
		sigs = append(sigs, reportSignature{Name: name, Description: signatureDescription(name)})
	}
	writeJSON(w, http.StatusOK, reportResponse{
		TaskID:   t.id,
		MalScore: t.score,
		Score:    t.score,
		Info: reportInfo{
			ID:      t.id,
			Score:   t.score,
			Sandbox: "mocksandbox",
		},
		Target: reportTarget{File: reportFile{
			Name:   t.filename,
			Size:   t.size,
			Type:   t.kind,
			MD5:    t.md5,
			SHA1:   t.sha1,
			SHA256: t.sha256,
		}},
		Signatures: sigs,
		ReportURL:  reportURL(r, t.id),
	})
}

// store keeps the newest tasks and drops the oldest once the count or total
// artifact bytes exceed the caps, so a demo instance cannot grow unbounded.
func (s *mockServer) store(t *task) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	t.id = s.nextID
	key := strconv.FormatInt(t.id, 10)
	s.tasks[key] = t
	s.order = append(s.order, key)
	s.retained += int64(len(t.data))
	for len(s.order) > maxTasks || s.retained > maxRetainedBytes {
		oldest := s.order[0]
		s.order = s.order[1:]
		if old := s.tasks[oldest]; old != nil {
			s.retained -= int64(len(old.data))
			delete(s.tasks, oldest)
		}
	}
}

// analysis is the fake verdict derived from content cues.
type analysis struct {
	kind       string
	score      float64
	signatures []string
}

func (a *analysis) add(signature string, score float64) {
	for _, existing := range a.signatures {
		if existing == signature {
			if score > a.score {
				a.score = score
			}
			return
		}
	}
	a.signatures = append(a.signatures, signature)
	if score > a.score {
		a.score = score
	}
}

// analyze maps simple, inspectable cues to a CAPE-style score:
//
//	EICAR test string                     -> static:executable, 10
//	PE with suspicious imported strings   -> static:executable, 8
//	PDF containing JavaScript             -> static:pdf_js, 6
func analyze(data []byte) analysis {
	var a analysis
	switch {
	case isPE(data):
		a.kind = "PE32 executable"
		if containsAnyFold(data, peSuspiciousStrings) {
			a.add("static:executable", 8)
		}
	case isPDF(data):
		a.kind = "PDF document"
		if bytes.Contains(data, []byte("/JavaScript")) || bytes.Contains(data, []byte("/JS")) {
			a.add("static:pdf_js", 6)
		}
	default:
		a.kind = "data"
	}
	if bytes.Contains(data, []byte("EICAR")) {
		a.add("static:executable", 10)
	}
	return a
}

// peSuspiciousStrings are API/command names commonly seen in malicious PE
// files. Matching is case-insensitive.
var peSuspiciousStrings = []string{
	"VirtualAllocEx",
	"WriteProcessMemory",
	"CreateRemoteThread",
	"URLDownloadToFile",
	"WinExec",
	"powershell",
	"mshta",
	"schtasks",
	"CurrentVersion\\Run",
}

func isPE(data []byte) bool {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return false
	}
	off := uint64(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if off+4 > uint64(len(data)) {
		return false
	}
	return bytes.Equal(data[off:off+4], []byte{'P', 'E', 0, 0})
}

func isPDF(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("%PDF-"))
}

func containsAnyFold(data []byte, needles []string) bool {
	lower := bytes.ToLower(data)
	for _, needle := range needles {
		if bytes.Contains(lower, []byte(strings.ToLower(needle))) {
			return true
		}
	}
	return false
}

func cleanFilename(name string) string {
	name = strings.TrimSpace(filepath.Base(strings.ReplaceAll(name, "\\", "/")))
	if name == "" || name == "." || name == "/" {
		return "sample.bin"
	}
	return name
}

func hexSum(h hash.Hash, data []byte) string {
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func signatureDescription(name string) string {
	switch name {
	case "static:executable":
		return "Static content matches executable or malware-test cues"
	case "static:pdf_js":
		return "PDF contains JavaScript"
	default:
		return "Static content cue"
	}
}

func reportURL(r *http.Request, id int64) string {
	host := r.Host
	if host == "" {
		host = "localhost" + defaultAddr
	}
	return fmt.Sprintf("http://%s%s%d/", host, reportPath, id)
}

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

type apiError struct {
	Error bool   `json:"error"`
	Value string `json:"error_value"`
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

func (s *mockServer) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.Printf("%s %s -> %s (%s)", util.LogSafe(r.Method), util.LogSafe(r.URL.Path), util.LogSafe(strconv.Itoa(rec.status)), time.Since(start).Round(time.Millisecond))
	})
}

func main() {
	var cfg config
	flag.StringVar(&cfg.addr, "addr", defaultAddr, "listen address")
	flag.StringVar(&cfg.apiKey, "api-key", "", `require Authorization: Bearer <key> on API requests (empty disables auth)`)
	flag.IntVar(&cfg.pendingPolls, "pending-polls", 1, `status polls answered "pending" before a task is reported`)
	flag.DurationVar(&cfg.scoreDelay, "score-delay", 0, "minimum time after submission before a task is reported")
	flag.Parse()

	if cfg.pendingPolls < 0 {
		log.Fatalf("mocksandbox: -pending-polls must be >= 0")
	}
	if cfg.scoreDelay < 0 {
		log.Fatalf("mocksandbox: -score-delay must be >= 0")
	}

	logger := log.New(os.Stderr, "mocksandbox: ", log.LstdFlags)
	srv := &http.Server{
		Addr:              cfg.addr,
		Handler:           newServer(cfg, logger).handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Printf("wiring double only - no samples are executed; listening on %s (auth %s)",
		cfg.addr, map[bool]string{true: "enabled", false: "disabled"}[cfg.apiKey != ""])
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatalf("listen: %v", err)
	}
}

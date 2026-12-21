// Command ocrsidecar runs Tesseract behind a tiny HTTP API for MailHook's
// headless screenshot analysis. MailHook POSTs one screenshot to /ocr; the
// sidecar writes it to a private temp file, runs
//
//	tesseract <file> stdout -l <lang>
//
// with a context timeout and returns {"text": ..., "language": ...}.
//
// It never shells out: exec.Command receives the argument list directly, so a
// language or path can never be interpreted as a command. Images are checked
// by magic bytes (PNG/JPEG/TIFF/WebP), capped in size, and the temp file is
// 0600 and removed after the run. GET /healthz reports liveness.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	defaultAddr     = ":8080"
	defaultLang     = "eng"
	defaultMaxBytes = int64(2 << 20)
	defaultTimeout  = 10 * time.Second
	// maxTextBytes mirrors the MailHook client's response text cap.
	maxTextBytes = 64 << 10
	// maxConcurrent bounds simultaneous tesseract processes.
	maxConcurrent = 2
	// Default token bucket: 5 OCR requests per second with a burst of 10.
	defaultRate  = 5
	defaultBurst = 10
)

var langPattern = regexp.MustCompile(`^[A-Za-z0-9_+.-]+$`)

// normalizeLang accepts MailHook's comma-separated language list and turns it
// into Tesseract's plus-separated form ("eng, deu" -> "eng+deu").
func normalizeLang(value string) string {
	var parts []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, "+")
}

// imageKind is what the magic bytes say the body is.
type imageKind struct {
	contentType string
	extension   string
}

// detectImage recognises the formats Tesseract reads from a file, by magic
// bytes only: the Content-Type header is not trusted.
func detectImage(data []byte) (imageKind, bool) {
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		return imageKind{"image/png", ".png"}, true
	case bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}):
		return imageKind{"image/jpeg", ".jpg"}, true
	case bytes.HasPrefix(data, []byte("II*\x00")), bytes.HasPrefix(data, []byte("MM\x00*")):
		return imageKind{"image/tiff", ".tiff"}, true
	case len(data) >= 12 && bytes.HasPrefix(data, []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return imageKind{"image/webp", ".webp"}, true
	}
	return imageKind{}, false
}

// limiter is a minimal token bucket: burst requests may arrive at once and
// tokens refill continuously at rate per second.
type limiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newLimiter(ratePerSecond float64, burst int) *limiter {
	return &limiter{
		rate:   ratePerSecond,
		burst:  float64(burst),
		tokens: float64(burst),
		last:   time.Now(),
	}
}

func (l *limiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rate <= 0 || l.burst <= 0 {
		return false
	}
	if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
		l.tokens += elapsed * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// serverConfig holds the sidecar's runtime knobs. Zero values are replaced by
// defaults in newServer; tests set them directly.
type serverConfig struct {
	tesseract string
	lang      string
	maxBytes  int64
	timeout   time.Duration
	limiter   *limiter
	slots     chan struct{}
}

type server struct {
	cfg serverConfig
}

func newServer(cfg serverConfig) *server {
	if cfg.lang == "" {
		cfg.lang = defaultLang
	}
	if cfg.maxBytes <= 0 {
		cfg.maxBytes = defaultMaxBytes
	}
	if cfg.timeout <= 0 {
		cfg.timeout = defaultTimeout
	}
	if cfg.limiter == nil {
		cfg.limiter = newLimiter(defaultRate, defaultBurst)
	}
	if cfg.slots == nil {
		cfg.slots = make(chan struct{}, maxConcurrent)
	}
	return &server{cfg: cfg}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/ocr", s.handleOCR)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) handleOCR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.cfg.limiter.allow(time.Now()) {
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.maxBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("image exceeds %d bytes", s.cfg.maxBytes))
			return
		}
		writeJSONError(w, http.StatusBadRequest, "read image: "+err.Error())
		return
	}
	if len(body) == 0 {
		writeJSONError(w, http.StatusBadRequest, "empty image")
		return
	}
	kind, ok := detectImage(body)
	if !ok {
		writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported image: want PNG, JPEG, TIFF or WebP")
		return
	}
	lang := s.cfg.lang
	if requested := normalizeLang(r.URL.Query().Get("lang")); requested != "" {
		if !langPattern.MatchString(requested) {
			writeJSONError(w, http.StatusBadRequest, "invalid language")
			return
		}
		lang = requested
	}

	// Hold a tesseract slot only for the actual OCR work, not while reading a
	// slow request body.
	select {
	case s.cfg.slots <- struct{}{}:
		defer func() { <-s.cfg.slots }()
	case <-r.Context().Done():
		writeJSONError(w, http.StatusRequestTimeout, "request cancelled")
		return
	}

	text, err := s.runTesseract(r.Context(), body, kind.extension, lang)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": text, "language": lang})
}

// runTesseract writes the image to a 0600 temp file and runs the configured
// binary with an argument list (never a shell). The temp file is always
// removed.
func (s *server) runTesseract(parent context.Context, image []byte, extension, lang string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, s.cfg.timeout)
	defer cancel()

	tmp, err := os.CreateTemp("", "mailhook-ocr-*"+extension)
	if err != nil {
		return "", fmt.Errorf("create temp image: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) //nolint:errcheck
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", fmt.Errorf("chmod temp image: %w", err)
	}
	if _, err := tmp.Write(image); err != nil {
		tmp.Close()
		return "", fmt.Errorf("write temp image: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close temp image: %w", err)
	}

	cmd := exec.CommandContext(ctx, s.cfg.tesseract, name, "stdout", "-l", lang)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("tesseract timed out after %s: %w", s.cfg.timeout, ctx.Err())
		}
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		return "", fmt.Errorf("tesseract: %s", truncateText(detail, 300))
	}
	return truncateText(stdout.String(), maxTextBytes), nil
}

// truncateText cuts s to max bytes without splitting a UTF-8 rune.
func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// resolveTesseract accepts an absolute/relative path or a PATH lookup name.
func resolveTesseract(path string) (string, error) {
	if strings.ContainsRune(path, os.PathSeparator) {
		info, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		if info.IsDir() {
			return "", fmt.Errorf("%s is a directory", path)
		}
		return path, nil
	}
	return exec.LookPath(path)
}

// healthcheckURL turns a listen address into a loopback URL for -healthcheck.
func healthcheckURL(addr string) string {
	switch {
	case strings.HasPrefix(addr, ":"):
		addr = "127.0.0.1" + addr
	case strings.HasPrefix(addr, "0.0.0.0:"):
		addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
	case strings.HasPrefix(addr, "[::]:"):
		addr = "127.0.0.1:" + strings.TrimPrefix(addr, "[::]:")
	}
	return "http://" + addr + "/healthz"
}

// runHealthcheck probes /healthz and returns an exit code.
func runHealthcheck(addr string) int {
	// No proxy: the check is always loopback inside the container.
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get(healthcheckURL(addr))
	if err != nil {
		log.Printf("healthcheck: %v", err)
		return 1
	}
	defer resp.Body.Close() //nolint:errcheck
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		log.Printf("healthcheck: %s", resp.Status)
		return 1
	}
	return 0
}

func main() {
	addr := flag.String("addr", defaultAddr, "listen address")
	lang := flag.String("lang", defaultLang, "default Tesseract language(s), e.g. eng or eng+deu")
	maxBytes := flag.Int64("max-bytes", defaultMaxBytes, "maximum image size in bytes")
	tesseract := flag.String("tesseract", "tesseract", "path to the tesseract binary")
	timeout := flag.Duration("timeout", defaultTimeout, "per-image OCR timeout")
	healthcheck := flag.Bool("healthcheck", false, "probe /healthz and exit instead of serving")
	flag.Parse()

	if *healthcheck {
		os.Exit(runHealthcheck(*addr))
	}
	*lang = normalizeLang(*lang)
	if !langPattern.MatchString(*lang) {
		log.Fatalf("invalid -lang %q", *lang)
	}
	if *maxBytes <= 0 {
		log.Fatalf("-max-bytes must be greater than zero")
	}
	binary, err := resolveTesseract(*tesseract)
	if err != nil {
		log.Fatalf("tesseract %q: %v", *tesseract, err)
	}

	srv := &http.Server{
		Addr: *addr,
		Handler: newServer(serverConfig{
			tesseract: binary,
			lang:      *lang,
			maxBytes:  *maxBytes,
			timeout:   *timeout,
		}).routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("ocrsidecar listening on %s (lang=%s, max-bytes=%d, timeout=%s, tesseract=%s)",
		*addr, *lang, *maxBytes, *timeout, binary)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("ocrsidecar: %v", err)
	}
}

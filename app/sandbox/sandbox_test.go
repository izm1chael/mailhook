package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/scanners"
	"github.com/izm1chael/mailhook/testdb"
	"github.com/izm1chael/mailhook/util"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestQueue(t *testing.T) (*Queue, *db.DB) {
	t.Helper()
	dir := t.TempDir()
	gdb, err := testdb.OpenPath(t, filepath.Join(dir, "sandbox.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	q, err := NewQueue(gdb, dir, 1<<20, testLogger())
	if err != nil {
		t.Fatalf("NewQueue: %v", err)
	}
	return q, gdb
}

// TestStaleWorkerCannotCompleteOrHeartbeat: once the lease expired and another
// worker reclaimed the job, the old worker's writes are rejected by the
// lease_owner fence instead of overwriting the new owner's result.
func TestStaleWorkerCannotCompleteOrHeartbeat(t *testing.T) {
	q, gdb := newTestQueue(t)
	q.SetLeaseOwner("worker-a")
	q.SetLease(20 * time.Millisecond)

	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	if n := enqueue(t, q, scan, "sample.bin", []byte("stale-lease")); n != 1 {
		t.Fatalf("enqueued = %d, want 1", n)
	}
	job := claimOne(t, q)
	if job.LeaseOwner != "worker-a" {
		t.Fatalf("claimed LeaseOwner = %q, want worker-a", job.LeaseOwner)
	}

	// Let the lease expire and reclaim the job as a second worker.
	time.Sleep(60 * time.Millisecond)
	q2, err := NewQueue(gdb, filepath.Dir(q.ArtifactDir()), 1<<20, testLogger())
	if err != nil {
		t.Fatalf("NewQueue: %v", err)
	}
	q2.SetLeaseOwner("worker-b")
	reclaimed := claimOne(t, q2)
	if reclaimed.ID != job.ID {
		t.Fatalf("reclaimed job %d, want %d", reclaimed.ID, job.ID)
	}

	if err := q.Heartbeat(&job); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale heartbeat err = %v, want ErrLeaseLost", err)
	}
	verdict := &scanners.SandboxVerdict{Status: "reported", Verdict: "clean", Score: 0}
	if _, err := q.Complete(&job, verdict); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale complete err = %v, want ErrLeaseLost", err)
	}
	if err := q.Fail(&job, errors.New("stale")); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale fail err = %v, want ErrLeaseLost", err)
	}
	if err := q.Release(job.ID, "stale"); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale release err = %v, want ErrLeaseLost", err)
	}
	// The new owner still completes normally.
	if _, err := q2.Complete(&reclaimed, verdict); err != nil {
		t.Fatalf("new owner complete: %v", err)
	}
}

// TestHeartbeatExtendsLease: a live owner renews lease_until, so its job is not
// reclaimable while it is working.
func TestHeartbeatExtendsLease(t *testing.T) {
	q, gdb := newTestQueue(t)
	q.SetLeaseOwner("worker-a")
	q.SetLease(150 * time.Millisecond)

	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	if n := enqueue(t, q, scan, "sample.bin", []byte("heartbeat")); n != 1 {
		t.Fatalf("enqueued = %d, want 1", n)
	}
	job := claimOne(t, q)
	before := *job.LeaseUntil
	time.Sleep(100 * time.Millisecond)
	if err := q.Heartbeat(&job); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if !job.LeaseUntil.After(before) {
		t.Fatalf("lease_until = %v, want after %v", job.LeaseUntil, before)
	}
	if jobs, err := q.Claim(10); err != nil || len(jobs) != 0 {
		t.Fatalf("renewed job reclaimed: jobs=%v err=%v", jobs, err)
	}
}

func newScan(t *testing.T, gdb *db.DB, status, verdict string) *db.Scan {
	t.Helper()
	scan := &db.Scan{
		OrganizationID: 1,
		Provider:       "imap",
		AccountName:    "account",
		AccountUID:     "account:INBOX:1",
		IMAPUID:        1,
		IMAPMailbox:    "INBOX",
		Status:         status,
		Verdict:        verdict,
		Subject:        "suspicious attachment",
		From:           "sender@example.test",
		To:             "victim@example.test",
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func enqueue(t *testing.T, q *Queue, scan *db.Scan, filename string, data []byte) int {
	t.Helper()
	n, err := q.EnqueueScan(context.Background(), scan.ID, scan.OrganizationID, []pipeline.SandboxCandidate{{
		Filename:    filename,
		ContentType: "application/octet-stream",
		Data:        data,
		SHA256:      util.SHA256Hex(data),
	}})
	if err != nil {
		t.Fatalf("EnqueueScan: %v", err)
	}
	return n
}

// startSandboxAPI runs a CAPE-like fake. statuses are returned in order and the
// last one repeats; an empty list reports immediately. reportJSON is the report
// body. statusDelay delays every status response (for timeout tests).
func startSandboxAPI(t *testing.T, reportJSON string, statusDelay time.Duration, statuses ...string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var polls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/apiv2/tasks/create/file/", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if _, _, err := r.FormFile("file"); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, `{"task_id": 42}`)
	})
	mux.HandleFunc("/apiv2/tasks/status/42/", func(w http.ResponseWriter, _ *http.Request) {
		if statusDelay > 0 {
			time.Sleep(statusDelay)
		}
		n := int(polls.Add(1))
		status := "reported"
		if n <= len(statuses) {
			status = statuses[n-1]
		}
		_, _ = fmt.Fprintf(w, `{"status":%q}`, status)
	})
	mux.HandleFunc("/apiv2/tasks/report/42/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, reportJSON)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &polls
}

func testProvider(t *testing.T, baseURL string, timeout time.Duration) *scanners.HTTPSandbox {
	t.Helper()
	return scanners.NewHTTPSandbox(scanners.SandboxConfig{
		BaseURL:           baseURL,
		PollInterval:      5 * time.Millisecond,
		Timeout:           timeout,
		RateLimit:         100,
		RateBurst:         10,
		AllowPrivateHosts: []string{"127.0.0.1"},
	}, testLogger())
}

func claimOne(t *testing.T, q *Queue) db.SandboxJob {
	t.Helper()
	jobs, err := q.Claim(1)
	if err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if len(jobs) != 1 {
		t.Fatalf("claimed %d jobs, want 1", len(jobs))
	}
	return jobs[0]
}

type recordingHub struct {
	mu     sync.Mutex
	events [][]byte
}

func (h *recordingHub) Broadcast(data []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, append([]byte(nil), data...))
}

func (h *recordingHub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.events)
}

type recordingNotifier struct {
	mu       sync.Mutex
	emails   []*pipeline.Email
	verdicts []pipeline.VerdictDecision
}

func (n *recordingNotifier) Send(_ context.Context, _ *db.Scan, email *pipeline.Email, vd pipeline.VerdictDecision) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.emails = append(n.emails, email)
	n.verdicts = append(n.verdicts, vd)
}

func (n *recordingNotifier) NotifyEngineDown(string) {}

func (n *recordingNotifier) sent() ([]*pipeline.Email, []pipeline.VerdictDecision) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.emails, n.verdicts
}

func TestWorkerSubmitsPollsAndStoresVerdict(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	if n := enqueue(t, q, scan, "invoice.exe", []byte("payload")); n != 1 {
		t.Fatalf("enqueued = %d, want 1", n)
	}
	// Same content again: deduped by sha256.
	if n := enqueue(t, q, scan, "invoice-copy.exe", []byte("payload")); n != 0 {
		t.Fatalf("second enqueue = %d, want 0 (dedup by sha256)", n)
	}

	srv, polls := startSandboxAPI(t, `{"malscore": 2.0, "signatures": [{"name": "packed"}]}`, 0, "running")
	provider := testProvider(t, srv.URL, time.Second)
	worker := NewWorker(q, provider, nil, nil, nil, testLogger())
	worker.SetTiming(5*time.Millisecond, 2*time.Second)

	job := claimOne(t, q)
	worker.process(context.Background(), job)

	var stored db.SandboxJob
	if err := gdb.First(&stored, job.ID).Error; err != nil {
		t.Fatalf("load job: %v", err)
	}
	if stored.Status != db.SandboxJobCompleted {
		t.Fatalf("status = %q, want completed (err %q)", stored.Status, stored.LastError)
	}
	if stored.Verdict != "clean" || stored.Score != 2.0 || stored.SandboxTaskID != "42" {
		t.Fatalf("stored verdict = %+v", stored)
	}
	if polls.Load() < 2 {
		t.Errorf("polls = %d, want at least 2 (running then reported)", polls.Load())
	}

	var updated db.Scan
	if err := gdb.First(&updated, scan.ID).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	var results []db.SandboxResult
	if err := json.Unmarshal(updated.SandboxResults, &results); err != nil {
		t.Fatalf("decode sandbox results %q: %v", updated.SandboxResults, err)
	}
	if len(results) != 1 || results[0].TaskID != "42" || results[0].Filename != "invoice.exe" || results[0].Verdict != "clean" {
		t.Fatalf("sandbox results = %+v", results)
	}
	if updated.Verdict != db.VerdictClean {
		t.Errorf("scan verdict = %q, want unchanged CLEAN", updated.Verdict)
	}

	// Artifact bytes live on disk, 0600, not in SQLite.
	abs := filepath.Join(q.ArtifactDir(), util.SHA256Hex([]byte("payload"))[:2], util.SHA256Hex([]byte("payload")))
	info, err := os.Stat(abs)
	if err != nil {
		t.Fatalf("stat artifact: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("artifact mode = %o, want 600", info.Mode().Perm())
	}
	if data, err := os.ReadFile(abs); err != nil || string(data) != "payload" {
		t.Errorf("artifact content = %q err=%v", data, err)
	}

	var audits int64
	gdb.Model(&db.AuditLog{}).Count(&audits)
	if audits != 0 {
		t.Errorf("audit rows = %d, want 0 for a clean verdict", audits)
	}
}

func TestWorkerMaliciousVerdictEscalatesAndAudits(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	enqueue(t, q, scan, "macro.docm", []byte("malicious-doc"))

	srv, _ := startSandboxAPI(t, `{"malscore": 9.5, "signatures": [{"name": "steal_creds"}]}`, 0)
	provider := testProvider(t, srv.URL, time.Second)
	hub := &recordingHub{}
	notifier := &recordingNotifier{}
	worker := NewWorker(q, provider, hub, notifier, nil, testLogger())
	worker.SetTiming(5*time.Millisecond, 2*time.Second)

	worker.process(context.Background(), claimOne(t, q))

	var updated db.Scan
	if err := gdb.First(&updated, scan.ID).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	if updated.Verdict != db.VerdictMalware {
		t.Fatalf("verdict = %q, want MALWARE", updated.Verdict)
	}
	if updated.Status != db.StatusInbox {
		t.Errorf("status = %q, want INBOX", updated.Status)
	}
	if updated.VerdictReason == "" || updated.SandboxResults == nil {
		t.Errorf("reason/results not recorded: %q / %q", updated.VerdictReason, updated.SandboxResults)
	}

	var audits []db.AuditLog
	if err := gdb.Where("action = ?", db.ActionSandboxMalicious).Find(&audits).Error; err != nil {
		t.Fatalf("load audits: %v", err)
	}
	if len(audits) != 1 || audits[0].ScanID != scan.ID {
		t.Fatalf("audits = %+v, want one SANDBOX_MALICIOUS for scan %d", audits, scan.ID)
	}
	if hub.count() != 1 {
		t.Errorf("SSE broadcasts = %d, want 1", hub.count())
	}
	emails, verdicts := notifier.sent()
	if len(emails) != 1 || len(verdicts) != 1 || verdicts[0].Verdict != db.VerdictMalware {
		t.Fatalf("notifications = %d/%d, want one MALWARE", len(emails), len(verdicts))
	}
	if emails[0].Subject != scan.Subject || emails[0].From != scan.From {
		t.Errorf("notification email = %+v", emails[0])
	}
}

func TestWorkerProviderTimeoutRetriesThenDeadLetter(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	enqueue(t, q, scan, "hang.exe", []byte("hang"))
	q.SetRetryPolicy(2, time.Millisecond)

	// Status responses sleep well past the provider's per-request timeout.
	srv, _ := startSandboxAPI(t, `{}`, 100*time.Millisecond, "running")
	provider := testProvider(t, srv.URL, 20*time.Millisecond)
	worker := NewWorker(q, provider, nil, nil, nil, testLogger())
	worker.SetTiming(5*time.Millisecond, 2*time.Second)

	job := claimOne(t, q)
	worker.process(context.Background(), job)

	var failed db.SandboxJob
	if err := gdb.First(&failed, job.ID).Error; err != nil {
		t.Fatalf("load job: %v", err)
	}
	if failed.Status != db.SandboxJobFailed || failed.Attempts != 1 || failed.LeaseUntil == nil {
		t.Fatalf("after first timeout = %+v, want failed attempt 1 with a retry lease", failed)
	}
	if failed.LastError == "" {
		t.Error("last_error is empty after a provider timeout")
	}

	// Make the retry lease due and run the second (final) attempt.
	if err := gdb.Model(&db.SandboxJob{}).Where("id = ?", job.ID).Update("lease_until", time.Now().Add(-time.Second)).Error; err != nil {
		t.Fatalf("expire retry lease: %v", err)
	}
	worker.process(context.Background(), claimOne(t, q))

	var dead db.SandboxJob
	if err := gdb.First(&dead, job.ID).Error; err != nil {
		t.Fatalf("load job: %v", err)
	}
	if dead.Status != db.SandboxJobDeadLetter || dead.Attempts != 2 {
		t.Fatalf("after second timeout = status %q attempts %d, want dead_letter/2", dead.Status, dead.Attempts)
	}
}

func TestQueueReclaimsExpiredLease(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	enqueue(t, q, scan, "sample.bin", []byte("sample"))
	q.SetLease(time.Minute)

	first := claimOne(t, q)
	if first.Status != db.SandboxJobRunning || first.Attempts != 1 {
		t.Fatalf("first claim = %+v", first)
	}
	if jobs, err := q.Claim(10); err != nil || len(jobs) != 0 {
		t.Fatalf("fresh lease reclaimed: jobs=%v err=%v", jobs, err)
	}

	// Simulate a crashed worker: the lease is in the past.
	if err := gdb.Model(&db.SandboxJob{}).Where("id = ?", first.ID).
		Update("lease_until", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatalf("expire lease: %v", err)
	}
	reclaimed := claimOne(t, q)
	if reclaimed.ID != first.ID || reclaimed.Attempts != 2 {
		t.Fatalf("reclaimed = %+v, want id %d attempts 2", reclaimed, first.ID)
	}
}

func TestWorkerShutdownMidPollReleasesJob(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	enqueue(t, q, scan, "slow.exe", []byte("slow"))

	firstPoll := make(chan struct{})
	var once sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/apiv2/tasks/create/file/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"task_id": 42}`)
	})
	mux.HandleFunc("/apiv2/tasks/status/42/", func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() { close(firstPoll) })
		_, _ = io.WriteString(w, `{"status":"running"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	provider := testProvider(t, srv.URL, time.Second)
	worker := NewWorker(q, provider, nil, nil, nil, testLogger())
	worker.SetTiming(5*time.Millisecond, time.Minute)
	worker.SetIdleInterval(2 * time.Millisecond)
	worker.SetConcurrency(1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		worker.Run(ctx)
		close(done)
	}()

	select {
	case <-firstPoll:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never polled the sandbox")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop after shutdown")
	}

	var stored db.SandboxJob
	if err := gdb.First(&stored).Error; err != nil {
		t.Fatalf("load job: %v", err)
	}
	if stored.Status != db.SandboxJobPending || stored.LeaseUntil != nil {
		t.Fatalf("job after shutdown = %+v, want pending with no lease", stored)
	}
	// Shutdown is not an attempt: a restart must not inch the job toward
	// dead_letter.
	if stored.Attempts != 0 {
		t.Errorf("attempts = %d, want 0 after a shutdown release", stored.Attempts)
	}
}

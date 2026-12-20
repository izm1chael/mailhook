package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/scanners"
)

const (
	// workerConcurrency bounds how many samples are in flight at once. The
	// provider's own rate limiter bounds the actual API request rate.
	workerConcurrency = 2
	// maxPollBackoff caps the exponential poll delay between status checks for
	// a single detonation.
	maxPollBackoff = time.Minute
)

// Worker drains the durable detonation queue in the background. It claims jobs
// with a lease, submits them to the provider, polls with backoff, stores the
// verdict and escalates malicious results. A job claimed before a crash is
// reclaimed after its lease expires, so nothing is lost on restart.
type Worker struct {
	queue        *Queue
	provider     scanners.SandboxProvider
	hub          pipeline.SSEBroadcaster
	notifier     pipeline.Notifier
	log          *slog.Logger
	timeout      time.Duration
	pollInterval time.Duration
	idleInterval time.Duration
	concurrency  int
}

// NewWorker creates a worker. cfg may be nil in tests; defaults match the
// scanner's own (10s poll, 5m job timeout).
func NewWorker(queue *Queue, provider scanners.SandboxProvider, hub pipeline.SSEBroadcaster, notifier pipeline.Notifier, cfg *config.Config, log *slog.Logger) *Worker {
	if log == nil {
		log = slog.Default()
	}
	w := &Worker{
		queue:        queue,
		provider:     provider,
		hub:          hub,
		notifier:     notifier,
		log:          log,
		timeout:      5 * time.Minute,
		pollInterval: 10 * time.Second,
		idleInterval: 5 * time.Second,
		concurrency:  workerConcurrency,
	}
	if cfg != nil {
		if cfg.SandboxTimeout > 0 {
			w.timeout = cfg.SandboxTimeout
		}
		if cfg.SandboxPollInterval > 0 {
			w.pollInterval = cfg.SandboxPollInterval
		}
	}
	return w
}

// SetTiming overrides the job timeout and poll interval (tests).
func (w *Worker) SetTiming(pollInterval, timeout time.Duration) {
	if pollInterval > 0 {
		w.pollInterval = pollInterval
	}
	if timeout > 0 {
		w.timeout = timeout
	}
}

// SetIdleInterval overrides how often the worker checks for new jobs.
func (w *Worker) SetIdleInterval(d time.Duration) {
	if d > 0 {
		w.idleInterval = d
	}
}

// SetConcurrency overrides how many jobs may run at once.
func (w *Worker) SetConcurrency(n int) {
	if n > 0 {
		w.concurrency = n
	}
}

// Run blocks until ctx is cancelled, then waits for in-flight detonations to
// release their jobs. Jobs are returned to pending on shutdown, never failed.
func (w *Worker) Run(ctx context.Context) {
	if w.queue == nil || w.provider == nil || !w.provider.Enabled() {
		w.log.Info("sandbox worker disabled: no provider configured")
		return
	}
	w.log.Info("sandbox worker started", "concurrency", w.concurrency, "timeout", w.timeout.String())

	ticker := time.NewTicker(w.idleInterval)
	defer ticker.Stop()

	var wg sync.WaitGroup
	sem := make(chan struct{}, w.concurrency)
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			w.log.Info("sandbox worker stopped")
			return
		case <-ticker.C:
		}
		if ctx.Err() != nil {
			continue // next iteration takes the ctx.Done branch
		}
		free := cap(sem) - len(sem)
		if free <= 0 {
			continue
		}
		jobs, err := w.queue.Claim(free)
		if err != nil {
			w.log.Warn("sandbox claim failed", "err", err)
			continue
		}
		for i := range jobs {
			job := jobs[i]
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				w.process(ctx, job)
			}()
		}
	}
}

// process handles one claimed job. The job context is bounded by the configured
// timeout; the parent context only matters for shutdown.
func (w *Worker) process(ctx context.Context, job db.SandboxJob) {
	log := w.log.With("sandbox_job", job.ID, "scan_id", job.ScanID, "sha256", shortSHA(job.SHA256))
	if ctx.Err() != nil {
		if err := w.queue.Release(job.ID, "worker shutdown"); err != nil {
			log.Warn("sandbox release failed", "err", err)
		}
		return
	}

	data, err := w.queue.ReadArtifact(job.ArtifactPath)
	if err != nil {
		w.fail(&job, fmt.Errorf("read artifact: %w", err))
		return
	}

	jobCtx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()

	taskID := job.SandboxTaskID
	if taskID == "" {
		taskID, err = w.provider.Submit(jobCtx, scanners.SandboxArtifact{
			Filename:    job.Filename,
			ContentType: job.ContentType,
			Data:        data,
			SHA256:      job.SHA256,
		})
		if err != nil {
			w.failOrRelease(ctx, &job, fmt.Errorf("submit: %w", err))
			return
		}
		if err := w.queue.SetTaskID(job.ID, taskID); err != nil {
			w.failOrRelease(ctx, &job, fmt.Errorf("persist task id: %w", err))
			return
		}
		log = log.With("task_id", taskID)
	}

	verdict, err := w.waitForVerdict(jobCtx, taskID)
	if err != nil {
		w.failOrRelease(ctx, &job, err)
		return
	}

	escalation, err := w.queue.Complete(&job, verdict)
	if err != nil {
		w.fail(&job, fmt.Errorf("store verdict: %w", err))
		return
	}
	log.Info("sandbox verdict stored", "verdict", verdict.Verdict, "score", verdict.Score)
	if escalation != nil {
		w.announce(escalation)
	}
}

// waitForVerdict polls Result until reported/failed or the job context ends.
// The delay doubles from the configured poll interval up to one minute.
func (w *Worker) waitForVerdict(ctx context.Context, taskID string) (*scanners.SandboxVerdict, error) {
	delay := w.pollInterval
	if delay <= 0 {
		delay = 10 * time.Second
	}
	for {
		verdict, err := w.provider.Result(ctx, taskID)
		if err != nil {
			return nil, fmt.Errorf("poll task %s: %w", taskID, err)
		}
		switch verdict.Status {
		case "reported":
			return verdict, nil
		case "failed":
			return nil, fmt.Errorf("sandbox task %s failed: %s", taskID, verdict.Detail)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		if delay < maxPollBackoff {
			delay *= 2
			if delay > maxPollBackoff {
				delay = maxPollBackoff
			}
		}
	}
}

// failOrRelease distinguishes a provider failure from shutdown: during
// shutdown the job goes back to pending instead of consuming an attempt.
func (w *Worker) failOrRelease(ctx context.Context, job *db.SandboxJob, cause error) {
	if ctx.Err() != nil {
		if err := w.queue.Release(job.ID, "worker shutdown"); err != nil {
			w.log.Warn("sandbox release failed", "sandbox_job", job.ID, "err", err)
		}
		return
	}
	w.fail(job, cause)
}

func (w *Worker) fail(job *db.SandboxJob, cause error) {
	if err := w.queue.Fail(job, cause); err != nil {
		w.log.Warn("sandbox job failure record failed", "sandbox_job", job.ID, "err", err)
		return
	}
	w.log.Warn("sandbox job attempt failed", "sandbox_job", job.ID, "attempts", job.Attempts, "err", cause)
}

// announce pushes an escalated scan to the dashboard and the notifier. It runs
// after the verdict transaction committed, so failures here cannot lose data.
func (w *Worker) announce(escalation *Escalation) {
	scan := &escalation.Scan
	if w.hub != nil {
		if data, err := json.Marshal(scan); err == nil {
			w.hub.Broadcast(data)
		}
	}
	if w.notifier == nil {
		return
	}
	email := &pipeline.Email{
		Ref: connectors.MessageRef{
			OrganizationID: scan.OrganizationID,
			ConnectorID:    scan.ConnectorID,
			MailboxID:      scan.MailboxID,
			Provider:       scan.Provider,
			ExternalID:     scan.ProviderMessageID,
			FolderID:       scan.ProviderFolderID,
		},
		AccountName: scan.AccountName,
		MessageID:   scan.MessageID,
		Subject:     scan.Subject,
		From:        scan.From,
		To:          scan.To,
	}
	decision := "quarantine"
	if scan.Verdict == db.VerdictSuspicious {
		decision = "flag"
	}
	// Detached context: a notification must not be dropped because the job
	// context expired at the same moment the verdict arrived.
	w.notifier.Send(context.Background(), email, pipeline.VerdictDecision{
		Verdict:    scan.Verdict,
		Decision:   decision,
		Reason:     scan.VerdictReason,
		Confidence: 0.9,
	})
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

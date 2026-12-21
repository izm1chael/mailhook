// Package sandbox wires MailHook's dynamic-analysis client into a durable
// detonation queue and background worker. MailHook never executes a sample:
// an independently operated CAPE-like sandbox does, and this package only
// submits, polls, and records the verdict.
package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/scanners"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	// maxJobsPerMessage mirrors the pipeline's selection cap as defence in
	// depth for callers that bypass sandboxCandidates.
	maxJobsPerMessage = 5
	// artifactDir is the DataDir subdirectory holding samples.
	artifactDir = "sandbox"
)

// Escalation describes a stored verdict that raised a scan's verdict. The
// worker uses it to broadcast SSE and notify after the transaction commits.
type Escalation struct {
	Scan    db.Scan
	Verdict scanners.SandboxVerdict
}

// Queue is the durable detonation queue. Artifact bytes are written to
// DataDir/sandbox/<sha256> with 0600 permissions and only the relative path is
// stored in SQLite: samples can be up to the configured cap (25 MiB default),
// and keeping them out of the database avoids bloating WAL checkpoints,
// backups and the secure_delete rewrite cost, while the content-addressed file
// still deduplicates identical attachments. Reading the stored EML back is not
// enough because clean EMLs are deleted by retention and the attachment may
// have been truncated at parse time.
type Queue struct {
	gdb          *db.DB
	dataDir      string
	maxFileBytes int64
	lease        time.Duration
	maxAttempts  int
	retryBase    time.Duration
	log          *slog.Logger
	// owner is this queue instance's lease identity. Every job write is
	// fenced on it, so a worker whose lease expired and was reclaimed cannot
	// overwrite the new owner's outcome.
	owner string
}

// ErrLeaseLost means this worker no longer owns the job: its lease expired and
// another worker reclaimed it. The stale worker must discard its result.
var ErrLeaseLost = errors.New("sandbox job lease lost")

// NewQueue creates the queue and its private artifact directory.
func NewQueue(gdb *db.DB, dataDir string, maxFileBytes int64, log *slog.Logger) (*Queue, error) {
	if gdb == nil {
		return nil, errors.New("sandbox queue: database is required")
	}
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("sandbox queue: data directory is required")
	}
	if maxFileBytes <= 0 {
		maxFileBytes = 25 << 20
	}
	if log == nil {
		log = slog.Default()
	}
	if err := os.MkdirAll(filepath.Join(dataDir, artifactDir), 0o700); err != nil {
		return nil, fmt.Errorf("create sandbox artifact dir: %w", err)
	}
	return &Queue{
		gdb:          gdb,
		dataDir:      dataDir,
		maxFileBytes: maxFileBytes,
		lease:        15 * time.Minute,
		maxAttempts:  5,
		retryBase:    time.Minute,
		log:          log,
		owner:        db.WorkLeaseOwner(),
	}, nil
}

// SetLease overrides how long a claimed job is reserved for one worker.
func (q *Queue) SetLease(d time.Duration) {
	if d > 0 {
		q.lease = d
	}
}

// SetLeaseOwner overrides the worker identity stored on claimed jobs (tests
// use two queues with distinct owners to simulate a reclaimed lease).
func (q *Queue) SetLeaseOwner(owner string) {
	if owner != "" {
		q.owner = owner
	}
}

// Lease returns the configured job lease duration.
func (q *Queue) Lease() time.Duration { return q.lease }

// SetRetryPolicy overrides the attempt limit and first retry delay.
func (q *Queue) SetRetryPolicy(maxAttempts int, retryBase time.Duration) {
	if maxAttempts > 0 {
		q.maxAttempts = maxAttempts
	}
	if retryBase > 0 {
		q.retryBase = retryBase
	}
}

// ArtifactDir returns the absolute sandbox artifact directory (tests).
func (q *Queue) ArtifactDir() string {
	return filepath.Join(q.dataDir, artifactDir)
}

// EnqueueScan persists candidates for one scan. It implements
// pipeline.SandboxEnqueuer and is called after the scan row exists.
// Identical content already queued (or already detonated) for the same
// organization is skipped: one detonation per sha256. A unique (scan_id,
// sha256) index also makes a repeated pipeline run idempotent.
func (q *Queue) EnqueueScan(ctx context.Context, scanID, organizationID uint, candidates []pipeline.SandboxCandidate) (int, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if scanID == 0 {
		return 0, errors.New("sandbox enqueue: scan id is required")
	}
	if len(candidates) == 0 {
		return 0, nil
	}

	type prepared struct {
		candidate pipeline.SandboxCandidate
		sha       string
		relPath   string
	}
	ready := make([]prepared, 0, maxJobsPerMessage)
	seen := make(map[string]struct{}, len(candidates))
	for _, c := range candidates {
		if len(ready) >= maxJobsPerMessage {
			break
		}
		if len(c.Data) == 0 || int64(len(c.Data)) > q.maxFileBytes {
			continue
		}
		sha := strings.ToLower(strings.TrimSpace(c.SHA256))
		if sha == "" {
			sum := sha256.Sum256(c.Data)
			sha = hex.EncodeToString(sum[:])
		}
		if !validSHA256(sha) {
			q.log.Warn("sandbox enqueue: invalid sha256", "sha256", c.SHA256, "filename", c.Filename)
			continue
		}
		if _, dup := seen[sha]; dup {
			continue
		}
		seen[sha] = struct{}{}
		relPath, err := q.SaveArtifact(sha, c.Data)
		if err != nil {
			q.log.Warn("sandbox enqueue: artifact write failed", "filename", c.Filename, "err", err)
			continue
		}
		ready = append(ready, prepared{candidate: c, sha: sha, relPath: relPath})
	}
	if len(ready) == 0 {
		return 0, nil
	}

	enqueued := 0
	err := q.gdb.Write(func(tx *gorm.DB) error {
		for _, p := range ready {
			var existing int64
			if err := tx.Model(&db.SandboxJob{}).
				Where("sha256 = ? AND organization_id = ? AND status IN ?", p.sha, organizationID,
					[]string{db.SandboxJobPending, db.SandboxJobRunning, db.SandboxJobFailed, db.SandboxJobCompleted}).
				Count(&existing).Error; err != nil {
				return err
			}
			if existing > 0 {
				continue
			}
			job := db.SandboxJob{
				ScanID:         scanID,
				OrganizationID: organizationID,
				SHA256:         p.sha,
				Filename:       p.candidate.Filename,
				ContentType:    p.candidate.ContentType,
				Size:           int64(len(p.candidate.Data)),
				ArtifactPath:   p.relPath,
				Status:         db.SandboxJobPending,
			}
			res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&job)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 1 {
				enqueued++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return enqueued, nil
}

// Claim atomically reserves due jobs for one worker. Rows left "running" by a
// crashed worker are reclaimed once their lease expires. On Postgres the
// candidates are locked with FOR UPDATE SKIP LOCKED so parallel workers never
// block on each other; SQLite has no SKIP LOCKED, so the serialized write
// transaction provides mutual exclusion.
func (q *Queue) Claim(limit int) ([]db.SandboxJob, error) {
	if limit <= 0 {
		return nil, nil
	}
	if limit > 100 {
		limit = 100
	}
	now := time.Now()
	leaseUntil := now.Add(q.lease)
	var jobs []db.SandboxJob
	err := q.gdb.Write(func(tx *gorm.DB) error {
		claim := tx.Where(
			"(status IN ? AND (lease_until IS NULL OR lease_until <= ?)) OR (status = ? AND lease_until <= ?)",
			[]string{db.SandboxJobPending, db.SandboxJobFailed}, now, db.SandboxJobRunning, now,
		)
		if q.gdb.Dialect().Name() == db.PostgresDriver {
			claim = claim.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"})
		}
		if err := claim.Order("id").Limit(limit).Find(&jobs).Error; err != nil {
			return err
		}
		if len(jobs) == 0 {
			return nil
		}
		ids := make([]uint, 0, len(jobs))
		for i := range jobs {
			ids = append(ids, jobs[i].ID)
		}
		if err := tx.Model(&db.SandboxJob{}).Where("id IN ?", ids).Updates(map[string]any{
			"status":      db.SandboxJobRunning,
			"attempts":    gorm.Expr("attempts + 1"),
			"lease_until": leaseUntil,
			"lease_owner": q.owner,
			"updated_at":  now,
		}).Error; err != nil {
			return err
		}
		for i := range jobs {
			jobs[i].Status = db.SandboxJobRunning
			jobs[i].Attempts++
			jobs[i].LeaseUntil = &leaseUntil
			jobs[i].LeaseOwner = q.owner
		}
		return nil
	})
	return jobs, err
}

// Heartbeat extends a claimed job's lease. It returns ErrLeaseLost when the
// job was reclaimed by another worker (or is no longer running), so the
// worker can stop before it wastes a detonation.
func (q *Queue) Heartbeat(job *db.SandboxJob) error {
	if job == nil {
		return errors.New("sandbox heartbeat: job is required")
	}
	now := time.Now()
	leaseUntil := now.Add(q.lease)
	res := q.gdb.Model(&db.SandboxJob{}).
		Where("id = ? AND lease_owner = ? AND status = ?", job.ID, q.owner, db.SandboxJobRunning).
		Updates(map[string]any{"lease_until": leaseUntil, "updated_at": now})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrLeaseLost
	}
	job.LeaseUntil = &leaseUntil
	return nil
}

// SetTaskID records the provider task id so a retry resumes polling instead of
// submitting the sample a second time. It is fenced on the lease owner: a
// worker that lost the job must not rewrite its task id.
func (q *Queue) SetTaskID(id uint, taskID string) error {
	return q.gdb.Write(func(tx *gorm.DB) error {
		res := tx.Model(&db.SandboxJob{}).Where("id = ? AND lease_owner = ?", id, q.owner).
			Updates(map[string]any{"sandbox_task_id": taskID, "updated_at": time.Now()})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrLeaseLost
		}
		return nil
	})
}

// Complete stores a finished verdict, appends it to the scan's SandboxResults
// and escalates the scan when the sample is malicious and the message is still
// INBOX. Everything is one transaction so a verdict can never be recorded
// without its audit entry.
func (q *Queue) Complete(job *db.SandboxJob, verdict *scanners.SandboxVerdict) (*Escalation, error) {
	if job == nil || verdict == nil {
		return nil, errors.New("sandbox complete: job and verdict are required")
	}
	now := time.Now()
	details, err := json.Marshal(verdict)
	if err != nil {
		return nil, fmt.Errorf("encode sandbox verdict: %w", err)
	}
	var escalation *Escalation
	err = q.gdb.Write(func(tx *gorm.DB) error {
		updates := map[string]any{
			"status":       db.SandboxJobCompleted,
			"verdict":      verdict.Verdict,
			"score":        verdict.Score,
			"report_url":   verdict.ReportURL,
			"details":      datatypes.JSON(details),
			"lease_until":  nil,
			"last_error":   "",
			"completed_at": now,
			"updated_at":   now,
		}
		if verdict.ID != "" {
			updates["sandbox_task_id"] = verdict.ID
		}
		res := tx.Model(&db.SandboxJob{}).Where("id = ? AND lease_owner = ?", job.ID, q.owner).Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrLeaseLost
		}

		var scan db.Scan
		if err := tx.First(&scan, job.ScanID).Error; err != nil {
			return fmt.Errorf("load scan %d: %w", job.ScanID, err)
		}
		appended := appendResult(&scan, db.SandboxResult{
			SHA256:      job.SHA256,
			Filename:    job.Filename,
			TaskID:      verdict.ID,
			Status:      verdict.Status,
			Verdict:     verdict.Verdict,
			Score:       verdict.Score,
			ReportURL:   verdict.ReportURL,
			Signatures:  verdict.Signatures,
			Detail:      verdict.Detail,
			CompletedAt: now.UTC(),
		})
		// A retried or duplicated completion of the same task already stored
		// this result, so it must not escalate (or act) a second time.
		if appended {
			var escErr error
			escalation, escErr = escalateTx(tx, &scan, job, verdict, now)
			if escErr != nil {
				return escErr
			}
		}
		return tx.Model(&db.Scan{}).Where("id = ?", scan.ID).Updates(map[string]any{
			"sandbox_results": scan.SandboxResults,
			"verdict":         scan.Verdict,
			"verdict_reason":  scan.VerdictReason,
			"updated_at":      now,
		}).Error
	})
	if err != nil {
		return nil, err
	}
	job.Status = db.SandboxJobCompleted
	job.Verdict = verdict.Verdict
	job.Score = verdict.Score
	job.ReportURL = verdict.ReportURL
	job.Details = datatypes.JSON(details)
	job.CompletedAt = &now
	job.LeaseUntil = nil
	return escalation, nil
}

// ClaimQuarantine atomically claims an INBOX scan for the sandbox quarantine
// follow-through. It returns the fresh scan and true only for the caller that
// won the INBOX→QUARANTINED transition: a message already quarantined,
// released, deleted or learned is left untouched, and two detonation jobs for
// the same scan can never both act. The escalated verdict is never changed.
func (q *Queue) ClaimQuarantine(scanID uint) (db.Scan, bool, error) {
	var scan db.Scan
	if scanID == 0 {
		return scan, false, nil
	}
	claimed := false
	err := q.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.First(&scan, scanID).Error; err != nil {
			return err
		}
		if scan.Status != db.StatusInbox {
			return nil
		}
		now := time.Now()
		res := tx.Model(&db.Scan{}).
			Where("id = ? AND status = ?", scanID, db.StatusInbox).
			Updates(map[string]any{"status": db.StatusQuarantined, "updated_at": now})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return nil
		}
		scan.Status = db.StatusQuarantined
		scan.UpdatedAt = now
		claimed = true
		return nil
	})
	return scan, claimed, err
}

// AbandonQuarantine reverts a quarantine claim after the provider move failed.
// The escalated verdict is kept: only the lifecycle status returns to INBOX,
// and only while it is still QUARANTINED, so a concurrent analyst release or
// delete is never undone. The failure is recorded in the audit chain.
func (q *Queue) AbandonQuarantine(scanID uint, cause error) error {
	if scanID == 0 {
		return nil
	}
	note := "sandbox quarantine failed; message left in INBOX"
	if cause != nil {
		note += ": " + cause.Error()
	}
	now := time.Now()
	return q.gdb.Write(func(tx *gorm.DB) error {
		var scan db.Scan
		if err := tx.First(&scan, scanID).Error; err != nil {
			return err
		}
		res := tx.Model(&db.Scan{}).
			Where("id = ? AND status = ?", scanID, db.StatusQuarantined).
			Updates(map[string]any{"status": db.StatusInbox, "updated_at": now})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return nil
		}
		return db.AppendAuditTx(tx, &db.AuditLog{
			OrganizationID: scan.OrganizationID,
			ScanID:         scanID,
			Action:         AuditActionQuarantine,
			Actor:          "auto",
			Note:           note,
			CreatedAt:      now,
		})
	})
}

// Fail records an attempt failure. Jobs retry with exponential backoff through
// LeaseUntil and become dead_letter after maxAttempts.
func (q *Queue) Fail(job *db.SandboxJob, cause error) error {
	if job == nil {
		return errors.New("sandbox fail: job is required")
	}
	if cause == nil {
		cause = errors.New("unknown sandbox failure")
	}
	attempts := job.Attempts
	if attempts < 1 {
		attempts = 1
	}
	status := db.SandboxJobFailed
	var retryAt *time.Time
	if attempts >= q.maxAttempts {
		status = db.SandboxJobDeadLetter
	} else {
		delay := q.retryBase
		for i := 1; i < attempts && delay < time.Hour; i++ {
			delay *= 2
		}
		if delay > time.Hour {
			delay = time.Hour
		}
		next := time.Now().Add(delay)
		retryAt = &next
	}
	message := cause.Error()
	if len(message) > 2048 {
		message = message[:2048]
	}
	return q.gdb.Write(func(tx *gorm.DB) error {
		res := tx.Model(&db.SandboxJob{}).Where("id = ? AND lease_owner = ?", job.ID, q.owner).Updates(map[string]any{
			"status":      status,
			"lease_until": retryAt,
			"last_error":  message,
			"updated_at":  time.Now(),
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrLeaseLost
		}
		return nil
	})
}

// Release returns a claimed job to pending without consuming an attempt. It is
// used when the worker itself is shutting down, not when the provider failed,
// so a restart does not inch a job toward dead_letter.
func (q *Queue) Release(id uint, reason string) error {
	if len(reason) > 2048 {
		reason = reason[:2048]
	}
	return q.gdb.Write(func(tx *gorm.DB) error {
		res := tx.Model(&db.SandboxJob{}).Where("id = ? AND lease_owner = ? AND status = ?", id, q.owner, db.SandboxJobRunning).Updates(map[string]any{
			"status":      db.SandboxJobPending,
			"lease_until": nil,
			"last_error":  reason,
			"attempts":    gorm.Expr("CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END"),
			"updated_at":  time.Now(),
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrLeaseLost
		}
		return nil
	})
}

// Replay errors distinguish "not yours / does not exist" (the caller must see
// 404, never another organization's job) from "exists but is not replayable".
var (
	ErrJobNotFound      = errors.New("sandbox job not found")
	ErrJobNotReplayable = errors.New("sandbox job is not dead-lettered")
)

// Audit actions recorded by the sandbox follow-through.
const (
	// AuditActionReplay is recorded when an operator requeues a dead-letter
	// sandbox job.
	AuditActionReplay = "SANDBOX_REPLAY"
	// AuditActionQuarantine is recorded when an escalated message is moved to
	// quarantine by the provider action registry (or when that move fails).
	AuditActionQuarantine = "SANDBOX_QUARANTINE"
)

// ReplayJob resets a dead-letter job owned by orgID back to pending with its
// attempt counter cleared. The organization predicate is part of the lookup and
// the update, so a foreign job is indistinguishable from a missing one.
func (q *Queue) ReplayJob(id, orgID uint) error {
	return ReplaySandboxJob(q.gdb, id, orgID, "system")
}

// ReplaySandboxJob is the queue-independent form of ReplayJob used by the admin
// UI, which supplies the authenticated operator as the audit actor.
func ReplaySandboxJob(gdb *db.DB, id, orgID uint, actor string) error {
	if gdb == nil {
		return errors.New("sandbox replay: database is required")
	}
	if id == 0 {
		return ErrJobNotFound
	}
	if actor == "" {
		actor = "system"
	}
	return gdb.Write(func(tx *gorm.DB) error {
		var job db.SandboxJob
		if err := tx.Where("id = ? AND organization_id = ?", id, orgID).First(&job).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrJobNotFound
			}
			return err
		}
		if job.Status != db.SandboxJobDeadLetter {
			return ErrJobNotReplayable
		}
		now := time.Now()
		res := tx.Model(&db.SandboxJob{}).
			Where("id = ? AND organization_id = ? AND status = ?", id, orgID, db.SandboxJobDeadLetter).
			Updates(map[string]any{
				"status":          db.SandboxJobPending,
				"attempts":        0,
				"lease_until":     nil,
				"last_error":      "",
				"sandbox_task_id": "",
				"updated_at":      now,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrJobNotFound
		}
		return db.AppendAuditTx(tx, &db.AuditLog{
			OrganizationID: orgID,
			ScanID:         job.ScanID,
			Action:         AuditActionReplay,
			Actor:          actor,
			Note:           fmt.Sprintf("sandbox job %d (%s) replayed", job.ID, job.SHA256),
			CreatedAt:      now,
		})
	})
}

// SaveArtifact stores sample bytes once, content-addressed, with 0600
// permissions. An existing file is left untouched (same hash = same bytes).
func (q *Queue) SaveArtifact(sha string, data []byte) (string, error) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !validSHA256(sha) {
		return "", errors.New("sandbox artifact: invalid sha256")
	}
	if len(data) == 0 {
		return "", errors.New("sandbox artifact: empty sample")
	}
	relPath := filepath.Join(artifactDir, sha[:2], sha)
	absPath, err := q.artifactAbs(relPath)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return "", fmt.Errorf("create artifact dir: %w", err)
	}
	f, err := os.OpenFile(absPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- absPath is validated by artifactAbs
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return relPath, nil
		}
		return "", fmt.Errorf("write artifact: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return "", fmt.Errorf("write artifact: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", fmt.Errorf("sync artifact: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close artifact: %w", err)
	}
	return relPath, nil
}

// ReadArtifact loads a stored sample.
func (q *Queue) ReadArtifact(relPath string) ([]byte, error) {
	absPath, err := q.artifactAbs(relPath)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(absPath) // #nosec G304 -- absPath is validated by artifactAbs
}

// artifactAbs confines a relative artifact path to DataDir/sandbox.
func (q *Queue) artifactAbs(relPath string) (string, error) {
	relPath = filepath.Clean(relPath)
	root := filepath.Join(q.dataDir, artifactDir)
	if relPath != artifactDir && !strings.HasPrefix(relPath, artifactDir+string(filepath.Separator)) {
		return "", fmt.Errorf("sandbox artifact path %q is outside the sandbox store", relPath)
	}
	absPath := filepath.Join(q.dataDir, relPath)
	if absPath != root && !strings.HasPrefix(absPath, root+string(filepath.Separator)) {
		return "", fmt.Errorf("sandbox artifact path %q escapes the sandbox store", relPath)
	}
	return absPath, nil
}

func validSHA256(sha string) bool {
	if len(sha) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(sha)
	return err == nil
}

// appendResult appends a verdict to the scan's JSON array, skipping an
// identical task so a retried completion cannot duplicate it. It reports
// whether a new result was stored.
func appendResult(scan *db.Scan, result db.SandboxResult) bool {
	var results []db.SandboxResult
	if len(scan.SandboxResults) > 0 {
		_ = json.Unmarshal(scan.SandboxResults, &results)
	}
	for _, existing := range results {
		if existing.SHA256 == result.SHA256 && existing.TaskID == result.TaskID {
			return false
		}
	}
	results = append(results, result)
	// Bound the JSON column even if many artifacts are detonated over time.
	if len(results) > 20 {
		results = results[len(results)-20:]
	}
	data, err := json.Marshal(results)
	if err != nil {
		return false
	}
	scan.SandboxResults = datatypes.JSON(data)
	return true
}

// escalateTx raises an INBOX scan's verdict after a malicious detonation and
// appends the SANDBOX_MALICIOUS audit entry. A medium score is recorded as
// SUSPICIOUS instead of MALWARE.
func escalateTx(tx *gorm.DB, scan *db.Scan, job *db.SandboxJob, v *scanners.SandboxVerdict, now time.Time) (*Escalation, error) {
	if v.Verdict != "malicious" {
		return nil, nil
	}
	if scan.Status != db.StatusInbox {
		return nil, nil
	}
	target := db.VerdictMalware
	if v.Score < 8 {
		target = db.VerdictSuspicious
	}
	reason := fmt.Sprintf("sandbox detonation of %s: %s (score %.1f/10)", job.Filename, v.Verdict, v.Score)
	if v.Detail != "" {
		reason += " — " + v.Detail
	}
	if verdictRank(target) > verdictRank(scan.Verdict) {
		scan.Verdict = target
	}
	if scan.VerdictReason == "" {
		scan.VerdictReason = reason
	} else if !strings.Contains(scan.VerdictReason, reason) {
		scan.VerdictReason += "; " + reason
	}
	if err := db.AppendAuditTx(tx, &db.AuditLog{
		OrganizationID: scan.OrganizationID,
		ScanID:         scan.ID,
		Action:         db.ActionSandboxMalicious,
		Actor:          "auto",
		Note:           reason,
		CreatedAt:      now,
	}); err != nil {
		return nil, fmt.Errorf("append sandbox audit: %w", err)
	}
	escalated := *scan
	escalated.UpdatedAt = now
	return &Escalation{Scan: escalated, Verdict: *v}, nil
}

// verdictRank orders verdicts so escalation never downgrades one.
func verdictRank(verdict string) int {
	switch verdict {
	case db.VerdictMalware:
		return 4
	case db.VerdictPhish:
		return 3
	case db.VerdictSpam:
		return 2
	case db.VerdictSuspicious:
		return 1
	case db.VerdictClean:
		return 0
	default:
		return 0
	}
}

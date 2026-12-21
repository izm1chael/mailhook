package sandbox

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
)

func deadLetterJob(t *testing.T, gdb *db.DB, scan *db.Scan, status string) *db.SandboxJob {
	t.Helper()
	lease := time.Now().Add(time.Minute)
	job := &db.SandboxJob{
		ScanID:         scan.ID,
		OrganizationID: scan.OrganizationID,
		SHA256:         strings.Repeat("ab", 32),
		Filename:       "sample.exe",
		ArtifactPath:   "sandbox/ab/" + strings.Repeat("ab", 32),
		Status:         status,
		Attempts:       5,
		LeaseUntil:     &lease,
		SandboxTaskID:  "42",
		LastError:      "provider timeout",
	}
	if err := gdb.Create(job).Error; err != nil {
		t.Fatalf("create sandbox job: %v", err)
	}
	return job
}

func TestReplayJobResetsDeadLetterAndAudits(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	job := deadLetterJob(t, gdb, scan, db.SandboxJobDeadLetter)

	if err := q.ReplayJob(job.ID, scan.OrganizationID); err != nil {
		t.Fatalf("ReplayJob: %v", err)
	}

	var replayed db.SandboxJob
	if err := gdb.First(&replayed, job.ID).Error; err != nil {
		t.Fatalf("reload job: %v", err)
	}
	if replayed.Status != db.SandboxJobPending || replayed.Attempts != 0 || replayed.LeaseUntil != nil ||
		replayed.SandboxTaskID != "" || replayed.LastError != "" {
		t.Fatalf("replayed job = %+v, want pending with attempts reset and no lease/task", replayed)
	}

	var audits []db.AuditLog
	if err := gdb.Where("action = ?", AuditActionReplay).Find(&audits).Error; err != nil {
		t.Fatalf("load audit: %v", err)
	}
	if len(audits) != 1 || audits[0].ScanID != scan.ID || audits[0].OrganizationID != scan.OrganizationID {
		t.Fatalf("audit = %+v, want one SANDBOX_REPLAY for scan %d", audits, scan.ID)
	}
}

func TestReplayJobIsOrganizationScoped(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	job := deadLetterJob(t, gdb, scan, db.SandboxJobDeadLetter)

	if err := q.ReplayJob(job.ID, scan.OrganizationID+1); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("foreign replay error = %v, want ErrJobNotFound", err)
	}
	if err := q.ReplayJob(job.ID+999, scan.OrganizationID); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("missing replay error = %v, want ErrJobNotFound", err)
	}

	var stored db.SandboxJob
	if err := gdb.First(&stored, job.ID).Error; err != nil {
		t.Fatalf("reload job: %v", err)
	}
	if stored.Status != db.SandboxJobDeadLetter || stored.Attempts != 5 {
		t.Fatalf("foreign job = %+v, want unchanged dead_letter/5", stored)
	}
}

func TestReplayJobRejectsNonDeadLetter(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	job := deadLetterJob(t, gdb, scan, db.SandboxJobFailed)

	if err := q.ReplayJob(job.ID, scan.OrganizationID); !errors.Is(err, ErrJobNotReplayable) {
		t.Fatalf("replay error = %v, want ErrJobNotReplayable", err)
	}
	var stored db.SandboxJob
	if err := gdb.First(&stored, job.ID).Error; err != nil {
		t.Fatalf("reload job: %v", err)
	}
	if stored.Status != db.SandboxJobFailed {
		t.Fatalf("status = %q, want unchanged failed", stored.Status)
	}
}

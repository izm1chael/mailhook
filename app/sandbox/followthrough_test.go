package sandbox

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/scanners"
)

// fakeProvider reports a malicious verdict immediately, without any network.
type fakeProvider struct {
	mu      sync.Mutex
	submits int
}

func (f *fakeProvider) Enabled() bool { return true }

func (f *fakeProvider) Submit(context.Context, scanners.SandboxArtifact) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.submits++
	return "42", nil
}

func (f *fakeProvider) Result(_ context.Context, id string) (*scanners.SandboxVerdict, error) {
	return &scanners.SandboxVerdict{ID: id, Status: "reported", Verdict: "malicious", Score: 9.5, Detail: "steals credentials"}, nil
}

// fakeActioner records the scans the worker asks to quarantine and can fail on
// demand.
type fakeActioner struct {
	mu    sync.Mutex
	calls []db.Scan
	err   error
}

func (f *fakeActioner) Quarantine(_ context.Context, scan db.Scan, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, scan)
	return f.err
}

func (f *fakeActioner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func newWorkerWithActioner(t *testing.T, q *Queue, a MessageActioner) *Worker {
	t.Helper()
	w := NewWorker(q, &fakeProvider{}, nil, nil, nil, testLogger())
	w.SetActioner(a)
	return w
}

func loadScan(t *testing.T, gdb *db.DB, id uint) db.Scan {
	t.Helper()
	var scan db.Scan
	if err := gdb.First(&scan, id).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	return scan
}

func countAudits(t *testing.T, gdb *db.DB, action string) int64 {
	t.Helper()
	var n int64
	if err := gdb.Model(&db.AuditLog{}).Where("action = ?", action).Count(&n).Error; err != nil {
		t.Fatalf("count %s audits: %v", action, err)
	}
	return n
}

func TestWorkerMaliciousVerdictQuarantinesOnce(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	enqueue(t, q, scan, "macro.docm", []byte("malicious-doc"))

	actioner := &fakeActioner{}
	worker := newWorkerWithActioner(t, q, actioner)
	worker.process(context.Background(), claimOne(t, q))

	updated := loadScan(t, gdb, scan.ID)
	if updated.Status != db.StatusQuarantined {
		t.Fatalf("status = %q, want QUARANTINED", updated.Status)
	}
	if updated.Verdict != db.VerdictMalware {
		t.Fatalf("verdict = %q, want MALWARE", updated.Verdict)
	}
	if actioner.count() != 1 {
		t.Fatalf("quarantine calls = %d, want 1", actioner.count())
	}
	if got := countAudits(t, gdb, db.ActionSandboxMalicious); got != 1 {
		t.Fatalf("SANDBOX_MALICIOUS audits = %d, want 1", got)
	}
}

func TestWorkerQuarantineFailureKeepsVerdictAndInbox(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	enqueue(t, q, scan, "dropper.exe", []byte("malicious-exe"))

	actioner := &fakeActioner{err: errors.New("provider unavailable")}
	worker := newWorkerWithActioner(t, q, actioner)
	worker.process(context.Background(), claimOne(t, q))

	updated := loadScan(t, gdb, scan.ID)
	if updated.Status != db.StatusInbox {
		t.Fatalf("status = %q, want INBOX after a provider failure", updated.Status)
	}
	if updated.Verdict != db.VerdictMalware {
		t.Fatalf("verdict = %q, want the escalated MALWARE kept", updated.Verdict)
	}
	if actioner.count() != 1 {
		t.Fatalf("quarantine calls = %d, want 1", actioner.count())
	}
	if got := countAudits(t, gdb, db.ActionSandboxMalicious); got != 1 {
		t.Fatalf("SANDBOX_MALICIOUS audits = %d, want 1", got)
	}
	if got := countAudits(t, gdb, AuditActionQuarantine); got != 1 {
		t.Fatalf("SANDBOX_QUARANTINE audits = %d, want one failure record", got)
	}
}

func TestClaimQuarantineSkipsActionedMessages(t *testing.T) {
	q, gdb := newTestQueue(t)
	for i, status := range []string{db.StatusQuarantined, db.StatusReleased, db.StatusDeleted, db.StatusLearnedHam} {
		scan := &db.Scan{
			OrganizationID: 1,
			Provider:       "imap",
			AccountName:    "account",
			AccountUID:     fmt.Sprintf("account:INBOX:%d", i+1),
			IMAPUID:        uint32(i + 1),
			IMAPMailbox:    "INBOX",
			Status:         status,
			Verdict:        db.VerdictMalware,
		}
		if err := gdb.Create(scan).Error; err != nil {
			t.Fatalf("create scan: %v", err)
		}
		_, claimed, err := q.ClaimQuarantine(scan.ID)
		if err != nil {
			t.Fatalf("ClaimQuarantine(%s): %v", status, err)
		}
		if claimed {
			t.Errorf("status %q was claimed, want skipped", status)
		}
		if got := loadScan(t, gdb, scan.ID).Status; got != status {
			t.Errorf("status = %q, want untouched %q", got, status)
		}
	}
}

func TestClaimQuarantineActsOnceConcurrently(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictMalware)

	const workers = 8
	var wg sync.WaitGroup
	claimed := make(chan bool, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, ok, err := q.ClaimQuarantine(scan.ID)
			if err != nil {
				t.Errorf("ClaimQuarantine: %v", err)
				return
			}
			claimed <- ok
		}()
	}
	close(start)
	wg.Wait()
	close(claimed)
	winners := 0
	for ok := range claimed {
		if ok {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("claim winners = %d, want exactly 1", winners)
	}
	if got := loadScan(t, gdb, scan.ID).Status; got != db.StatusQuarantined {
		t.Fatalf("status = %q, want QUARANTINED", got)
	}
}

func TestWorkerConcurrentDuplicateCompletionActsOnce(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	enqueue(t, q, scan, "same-sample.exe", []byte("same-sample"))

	actioner := &fakeActioner{}
	worker := newWorkerWithActioner(t, q, actioner)
	job := claimOne(t, q)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			worker.process(context.Background(), job)
		}()
	}
	close(start)
	wg.Wait()

	if actioner.count() != 1 {
		t.Fatalf("quarantine calls = %d, want 1 for a duplicated completion", actioner.count())
	}
	var stored db.SandboxJob
	if err := gdb.First(&stored, job.ID).Error; err != nil {
		t.Fatalf("load job: %v", err)
	}
	if stored.Status != db.SandboxJobCompleted {
		t.Fatalf("job status = %q, want completed", stored.Status)
	}
	if updated := loadScan(t, gdb, scan.ID); updated.Verdict != db.VerdictMalware || updated.Status != db.StatusQuarantined {
		t.Fatalf("scan = %s/%s, want MALWARE/QUARANTINED", updated.Verdict, updated.Status)
	}
}

func TestWorkerLaterJobAfterEscalationDoesNotActAgain(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	enqueue(t, q, scan, "first.docm", []byte("first-sample"))

	actioner := &fakeActioner{}
	worker := newWorkerWithActioner(t, q, actioner)
	worker.process(context.Background(), claimOne(t, q))

	// A second attachment of the same message is detonated after the first
	// escalation. The message already left INBOX, so it must not be moved or
	// downgraded again.
	enqueue(t, q, scan, "second.docm", []byte("second-sample"))
	worker.process(context.Background(), claimOne(t, q))

	if actioner.count() != 1 {
		t.Fatalf("quarantine calls = %d, want 1", actioner.count())
	}
	updated := loadScan(t, gdb, scan.ID)
	if updated.Status != db.StatusQuarantined || updated.Verdict != db.VerdictMalware {
		t.Fatalf("scan = %s/%s, want MALWARE/QUARANTINED", updated.Verdict, updated.Status)
	}
	if got := countAudits(t, gdb, db.ActionSandboxMalicious); got != 1 {
		t.Fatalf("SANDBOX_MALICIOUS audits = %d, want 1", got)
	}
}

func TestWorkerRetriesQuarantineAfterProviderFailure(t *testing.T) {
	q, gdb := newTestQueue(t)
	scan := newScan(t, gdb, db.StatusInbox, db.VerdictClean)
	enqueue(t, q, scan, "retry.docm", []byte("retry-sample"))

	actioner := &fakeActioner{err: errors.New("temporary provider outage")}
	worker := newWorkerWithActioner(t, q, actioner)
	worker.process(context.Background(), claimOne(t, q))
	if got := loadScan(t, gdb, scan.ID).Status; got != db.StatusInbox {
		t.Fatalf("status after failure = %q, want INBOX", got)
	}

	// A later detonation of the same message finds it still in INBOX and
	// retries the move instead of being suppressed by the earlier escalation.
	actioner.err = nil
	enqueue(t, q, scan, "retry2.docm", []byte("retry-sample-2"))
	worker.process(context.Background(), claimOne(t, q))

	if actioner.count() != 2 {
		t.Fatalf("quarantine calls = %d, want 2", actioner.count())
	}
	if got := loadScan(t, gdb, scan.ID).Status; got != db.StatusQuarantined {
		t.Fatalf("status after retry = %q, want QUARANTINED", got)
	}
}

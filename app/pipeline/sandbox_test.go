package pipeline

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

func sandboxTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestSandboxCandidatesSelectsRiskyAttachments(t *testing.T) {
	email := &Email{Attachments: []Attachment{
		{Filename: "dropper.exe", Raw: []byte("exe"), IsDangerous: true},
		{Filename: "macro.docm", Raw: []byte("macro")},
		{Filename: "report.pdf", Raw: []byte("pdf")},
		{Filename: "bundle.zip", Raw: []byte("zip")},
		{Filename: "truncated.exe", Raw: []byte("trunc"), IsDangerous: true, Truncated: true},
		{Filename: "plain.txt", Raw: []byte("plain")},
	}}
	results := []ScanResult{
		{Scanner: "oleinspect", Verdict: "suspicious", Matches: json.RawMessage(`[{"filename":"macro.docm","token":"ooxml_macro"}]`)},
		{Scanner: "pdfinspect", Verdict: "suspicious", Matches: json.RawMessage(`[{"filename":"report.pdf","token":"pdf_javascript"}]`)},
		{Scanner: "archiveinspect", Verdict: "suspicious", Matches: json.RawMessage(`[{"filename":"bundle.zip","type":"dangerous_archive_member"}]`)},
		// Benign findings must not trigger detonation.
		{Scanner: "pdfinspect", Verdict: "clean", Matches: json.RawMessage(`[{"filename":"plain.txt","token":"pdf_uri"}]`)},
	}

	got := sandboxCandidates(email, results, 1<<20)
	want := []string{"dropper.exe", "macro.docm", "report.pdf", "bundle.zip"}
	if len(got) != len(want) {
		t.Fatalf("candidates = %+v, want %v", got, want)
	}
	for i := range want {
		if got[i].Filename != want[i] {
			t.Errorf("candidate[%d] = %q, want %q", i, got[i].Filename, want[i])
		}
	}
}

func TestSandboxCandidatesCapsPerMessage(t *testing.T) {
	var attachments []Attachment
	for i := 0; i < sandboxMaxJobsPerMessage+3; i++ {
		attachments = append(attachments, Attachment{Filename: "evil.exe", Raw: []byte{byte(i)}, IsDangerous: true})
	}
	got := sandboxCandidates(&Email{Attachments: attachments}, nil, 1<<20)
	if len(got) != sandboxMaxJobsPerMessage {
		t.Fatalf("candidates = %d, want cap %d", len(got), sandboxMaxJobsPerMessage)
	}
}

type recordingEnqueuer struct {
	scanID         uint
	organizationID uint
	candidates     []SandboxCandidate
}

func (r *recordingEnqueuer) EnqueueScan(_ context.Context, scanID, organizationID uint, candidates []SandboxCandidate) (int, error) {
	r.scanID = scanID
	r.organizationID = organizationID
	r.candidates = candidates
	return len(candidates), nil
}

// TestEnqueueSandboxJobsResolvesScanID covers the upsert path where GORM's
// ON CONFLICT DO UPDATE leaves the in-memory scan id at zero.
func TestEnqueueSandboxJobsResolvesScanID(t *testing.T) {
	dir := t.TempDir()
	gdb, err := testdb.OpenPath(t, filepath.Join(dir, "sandbox.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	if err := gdb.AutoMigrate(&db.Scan{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	scan := &db.Scan{
		OrganizationID: 7,
		AccountName:    "account",
		AccountUID:     "account:INBOX:9",
		IMAPUID:        9,
		Status:         db.StatusInbox,
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}

	rec := &recordingEnqueuer{}
	p := &Pipeline{
		gdb:     gdb,
		cfg:     &config.Config{SandboxMaxFileBytes: 1 << 20},
		sandbox: rec,
		log:     sandboxTestLogger(),
	}
	// Simulate the upsert result: identity is known but ID was not populated.
	record := &db.Scan{OrganizationID: 7, AccountUID: "account:INBOX:9", IMAPUID: 9}
	email := &Email{Attachments: []Attachment{{Filename: "evil.exe", Raw: []byte("x"), IsDangerous: true}}}
	p.enqueueSandboxJobs(context.Background(), record, email, nil, p.log)

	if rec.scanID != scan.ID {
		t.Fatalf("enqueued scan id = %d, want %d", rec.scanID, scan.ID)
	}
	if rec.organizationID != 7 {
		t.Errorf("organization id = %d, want 7", rec.organizationID)
	}
	if len(rec.candidates) != 1 || rec.candidates[0].Filename != "evil.exe" {
		t.Errorf("candidates = %+v", rec.candidates)
	}
}

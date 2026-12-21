package pipeline

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/testdb"
)

// originTestActions simulates an IMAP server that assigns a new UID whenever a
// message is moved between folders.
type originTestActions struct {
	quarantineUID uint32
	inboxUID      uint32
}

func (a *originTestActions) MoveToQuarantine(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	ref.FolderID = "Quarantine"
	ref.LegacyUID = a.quarantineUID
	ref.ExternalID = "101"
	return ref, nil
}

func (a *originTestActions) ReleaseToInbox(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	ref.FolderID = "INBOX"
	ref.LegacyUID = a.inboxUID
	ref.ExternalID = "202"
	return ref, nil
}

func (a *originTestActions) DeleteMessage(context.Context, connectors.MessageRef) error { return nil }
func (a *originTestActions) FlagMessage(context.Context, connectors.MessageRef) error   { return nil }
func (a *originTestActions) BulkReleaseToInbox(context.Context, []connectors.MessageRef) error {
	return nil
}
func (a *originTestActions) BulkDeleteMessages(context.Context, []connectors.MessageRef) error {
	return nil
}

func newOriginTestPipeline(t *testing.T, cfg *config.Config, actions connectors.Actions, notifiers ...Notifier) (*Pipeline, *db.DB, *storage.Store) {
	t.Helper()
	dir := t.TempDir()
	gdb, err := testdb.OpenPath(t, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, err := storage.New(dir, log)
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	cfg.DataDir = dir
	var notifier Notifier
	if len(notifiers) > 0 {
		notifier = notifiers[0]
	}
	return New(nil, store, gdb, actions, nil, notifier, cfg, log, nil), gdb, store
}

// TestPipelineOriginSurvivesQuarantineAndRelease verifies that the INBOX origin
// identity is never overwritten when a message is quarantined and released.
func TestPipelineOriginSurvivesQuarantineAndRelease(t *testing.T) {
	cfg := hotConfig(config.Hot{SpamScore: 5.0, RejectScore: 15.0, EMLCleanRetain: true})
	actions := &originTestActions{quarantineUID: 101, inboxUID: 202}
	p, gdb, _ := newOriginTestPipeline(t, cfg, actions)

	// A blocklisted sender is quarantined without running any scanner.
	if err := gdb.Create(&db.Blocklist{Entry: "bad@evil.example", EntryType: "address"}).Error; err != nil {
		t.Fatalf("seed blocklist: %v", err)
	}
	raw := []byte("From: bad@evil.example\r\n" +
		"To: victim@corp.example\r\n" +
		"Subject: origin test\r\n" +
		"Message-ID: <origin-test@example.com>\r\n" +
		"\r\n" +
		"body\r\n")

	p.Process(context.Background(), "acct", raw, 42, "INBOX")

	var scan db.Scan
	if err := gdb.First(&scan).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	if scan.AccountUID != "acct:Quarantine:101" || scan.IMAPUID != 101 || scan.IMAPMailbox != "Quarantine" {
		t.Fatalf("current identity after quarantine = %q/%d/%q", scan.AccountUID, scan.IMAPUID, scan.IMAPMailbox)
	}
	if scan.OriginAccountUID != "acct:INBOX:42" || scan.OriginIMAPUID != 42 || scan.OriginIMAPMailbox != "INBOX" {
		t.Fatalf("origin identity after quarantine = %q/%d/%q",
			scan.OriginAccountUID, scan.OriginIMAPUID, scan.OriginIMAPMailbox)
	}

	// Simulate the release action: the provider moves the message back to INBOX
	// and assigns yet another UID.
	releaseRef := connectors.MessageRef{
		Provider:    connectors.ProviderIMAP,
		AccountName: "acct",
		FolderID:    "INBOX",
		ExternalID:  "202",
		LegacyUID:   202,
	}
	if err := p.updateMessageRef(&scan, releaseRef); err != nil {
		t.Fatalf("updateMessageRef(release): %v", err)
	}

	var released db.Scan
	if err := gdb.First(&released, scan.ID).Error; err != nil {
		t.Fatalf("reload scan: %v", err)
	}
	if released.AccountUID != "acct:INBOX:202" || released.IMAPUID != 202 || released.IMAPMailbox != "INBOX" {
		t.Errorf("current identity after release = %q/%d/%q",
			released.AccountUID, released.IMAPUID, released.IMAPMailbox)
	}
	if released.OriginAccountUID != "acct:INBOX:42" || released.OriginIMAPUID != 42 ||
		released.OriginIMAPMailbox != "INBOX" || released.OriginProviderFolderID != "INBOX" {
		t.Errorf("origin identity after release = %q/%d/%q/%q",
			released.OriginAccountUID, released.OriginIMAPUID,
			released.OriginIMAPMailbox, released.OriginProviderFolderID)
	}
}

// alreadyCanceledContext reports a canceled Err() while Done() stays nil, so
// the semaphore acquisition still succeeds deterministically. It models a
// caller context that expired before the quarantine side-effect.
type alreadyCanceledContext struct{ context.Context }

func (alreadyCanceledContext) Done() <-chan struct{} { return nil }
func (alreadyCanceledContext) Err() error            { return context.Canceled }

type ctxErrRecordingActions struct{ ctxErr error }

func (a *ctxErrRecordingActions) MoveToQuarantine(ctx context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	a.ctxErr = ctx.Err()
	ref.FolderID = "Quarantine"
	return ref, nil
}
func (a *ctxErrRecordingActions) ReleaseToInbox(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	return ref, nil
}
func (a *ctxErrRecordingActions) DeleteMessage(context.Context, connectors.MessageRef) error {
	return nil
}
func (a *ctxErrRecordingActions) FlagMessage(context.Context, connectors.MessageRef) error {
	return nil
}
func (a *ctxErrRecordingActions) BulkReleaseToInbox(context.Context, []connectors.MessageRef) error {
	return nil
}
func (a *ctxErrRecordingActions) BulkDeleteMessages(context.Context, []connectors.MessageRef) error {
	return nil
}

type failingActions struct{ attempts int }

var errPermanentProvider = errors.New("provider permanently rejected the request")

func (a *failingActions) MoveToQuarantine(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	a.attempts++
	return ref, errPermanentProvider
}
func (a *failingActions) ReleaseToInbox(_ context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	a.attempts++
	return ref, errPermanentProvider
}
func (a *failingActions) DeleteMessage(context.Context, connectors.MessageRef) error {
	a.attempts++
	return errPermanentProvider
}
func (a *failingActions) FlagMessage(context.Context, connectors.MessageRef) error {
	a.attempts++
	return errPermanentProvider
}
func (a *failingActions) BulkReleaseToInbox(context.Context, []connectors.MessageRef) error {
	return errPermanentProvider
}
func (a *failingActions) BulkDeleteMessages(context.Context, []connectors.MessageRef) error {
	return errPermanentProvider
}

type recordingNotifier struct{ sent int }

func (n *recordingNotifier) Send(context.Context, *db.Scan, *Email, VerdictDecision) { n.sent++ }
func (n *recordingNotifier) NotifyEngineDown(string)                                 {}

// TestParseFailureQuarantineUsesFreshContext verifies the unparseable-message
// path does not hand the possibly-expired caller context to the provider action.
func TestParseFailureQuarantineUsesFreshContext(t *testing.T) {
	cfg := hotConfig(config.Hot{SpamScore: 5.0, RejectScore: 15.0})
	actions := &ctxErrRecordingActions{}
	p, gdb, _ := newOriginTestPipeline(t, cfg, actions)

	// A malformed header makes ParseMessage fail, entering the quarantine path.
	malformed := []byte("From: a@b.c\r\nBroken-Header\r\n\r\nbody\r\n")
	p.Process(alreadyCanceledContext{Context: context.Background()}, "acct", malformed, 7, "INBOX")

	if actions.ctxErr != nil {
		t.Errorf("parse-failure provider action received canceled context: %v", actions.ctxErr)
	}
	var scan db.Scan
	if err := gdb.First(&scan).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	if scan.Status != db.StatusQuarantined {
		t.Errorf("status = %q, want QUARANTINED", scan.Status)
	}
}

// TestProviderFailureDoesNotReportVerdict verifies a failed provider action
// suppresses the notifier and daily stats for the original verdict.
func TestProviderFailureDoesNotReportVerdict(t *testing.T) {
	cfg := hotConfig(config.Hot{SpamScore: 5.0, RejectScore: 15.0}, func(c *config.Config) { c.TrustedAuthservID = "mx.example.com" })
	actions := &failingActions{}
	notifier := &recordingNotifier{}
	p, gdb, _ := newOriginTestPipeline(t, cfg, actions, notifier)

	raw := []byte("From: alice@example.com\r\n" +
		"To: bob@example.com\r\n" +
		"Subject: provider fail\r\n" +
		"Message-ID: <provider-fail@example.com>\r\n" +
		"Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\r\n" +
		"\r\nbody\r\n")
	p.Process(context.Background(), "acct", raw, 88, "INBOX")

	var scan db.Scan
	if err := gdb.First(&scan).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	if scan.Status != db.StatusInbox {
		t.Errorf("status = %q, want INBOX after provider failure", scan.Status)
	}
	if notifier.sent != 0 {
		t.Errorf("notifier sent %d notifications for a failed action, want 0", notifier.sent)
	}
	var stats int64
	if err := gdb.Model(&db.DailyStat{}).Count(&stats).Error; err != nil {
		t.Fatalf("count daily stats: %v", err)
	}
	if stats != 0 {
		t.Errorf("daily stats recorded %d rows for a failed action, want 0", stats)
	}
}

func TestTakeMessageActionDoesNotRetryPermanentError(t *testing.T) {
	actions := &failingActions{}
	p := &Pipeline{actions: actions, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	_, err := p.takeMessageAction(context.Background(), "quarantine", connectors.MessageRef{
		Provider: connectors.ProviderIMAP, AccountName: "acct", FolderID: "INBOX", ExternalID: "1", LegacyUID: 1,
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if actions.attempts != 1 {
		t.Errorf("attempts = %d, want 1 (non-idempotent action must not retry a permanent error)", actions.attempts)
	}
}

func TestIsTransientProviderError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"permanent", errors.New("mailbox not found"), false},
		{"canceled", context.Canceled, false},
		{"deadline", context.DeadlineExceeded, false},
		{"dial", &net.OpError{Op: "dial", Err: errors.New("connection refused")}, true},
		{"read", &net.OpError{Op: "read", Err: errors.New("connection reset")}, false},
		{"dns", &net.DNSError{Err: "no such host", Name: "example.com"}, true},
	}
	for _, tc := range cases {
		if got := isTransientProviderError(tc.err); got != tc.want {
			t.Errorf("%s: isTransientProviderError = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestWhitelistBypassRecordsSourceAndAudit verifies the bypass path persists
// bookkeeping (source, audit) like the main path instead of silently dropping it.
type recordingSSE struct{ events int }

func (s *recordingSSE) Broadcast([]byte) { s.events++ }

func TestWhitelistBypassRecordsSourceAndAudit(t *testing.T) {
	cfg := hotConfig(config.Hot{SpamScore: 5.0, RejectScore: 15.0}, func(c *config.Config) { c.TrustedAuthservID = "mx.example.com" })
	p, gdb, _ := newOriginTestPipeline(t, cfg, nil)
	sse := &recordingSSE{}
	p.hub = sse
	if err := gdb.Create(&db.Whitelist{Entry: "friend@example.com", EntryType: "address", BypassScan: true}).Error; err != nil {
		t.Fatalf("seed whitelist: %v", err)
	}

	raw := []byte("From: friend@example.com\r\n" +
		"To: bob@example.com\r\n" +
		"Subject: bypass\r\n" +
		"Message-ID: <bypass@example.com>\r\n" +
		"Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\r\n" +
		"\r\nhello\r\n")
	p.ProcessBackfill(context.Background(), "acct", raw, 55, "INBOX")

	var scan db.Scan
	if err := gdb.First(&scan).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	if scan.Verdict != db.VerdictClean {
		t.Fatalf("verdict = %q, want CLEAN", scan.Verdict)
	}
	if scan.Source != db.SourceBackfill {
		t.Errorf("source = %q, want %q", scan.Source, db.SourceBackfill)
	}
	var audits []db.AuditLog
	if err := gdb.Where("scan_id = ?", scan.ID).Find(&audits).Error; err != nil {
		t.Fatalf("query audits: %v", err)
	}
	if len(audits) != 1 || audits[0].Action != db.ActionBackfill {
		t.Errorf("audit entries = %+v, want exactly one BACKFILL entry", audits)
	}
	if sse.events == 0 {
		t.Error("whitelist bypass did not broadcast an SSE event")
	}
}

func TestAuditQuarantineDesync(t *testing.T) {
	cfg := &config.Config{}
	p, gdb, _ := newOriginTestPipeline(t, cfg, nil)
	rec := &db.Scan{
		AccountName: "acct", AccountUID: "acct:INBOX:1", IMAPUID: 1,
		Provider: connectors.ProviderIMAP, Status: db.StatusQuarantined,
	}
	if err := gdb.Create(rec).Error; err != nil {
		t.Fatalf("seed scan: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	p.auditQuarantineDesync(rec, log, nil)
	var audits int64
	gdb.Model(&db.AuditLog{}).Where("scan_id = ?", rec.ID).Count(&audits)
	if audits != 0 {
		t.Errorf("nil error wrote %d audit entries, want 0", audits)
	}

	p.auditQuarantineDesync(rec, log, errors.New("persist failed"))
	gdb.Model(&db.AuditLog{}).Where("scan_id = ? AND action = ?", rec.ID, "QUAR_DESYNC").Count(&audits)
	if audits != 1 {
		t.Errorf("QUAR_DESYNC audit entries = %d, want 1", audits)
	}
}

// TestScanUpsertColumnsRefreshScannerData guards the rescan upsert column list:
// every scanner-derived column must be refreshed, and immutable origin columns
// must never be overwritten.
func TestScanUpsertColumnsRefreshScannerData(t *testing.T) {
	required := []string{
		"scanned_urls", "attachments", "attachment_count",
		// GORM maps Scan.YARAMatches to "ya_ramatches".
		"vt_results", "mb_results", "ya_ramatches",
		"html_smuggling_hits", "hidden_text_hits", "ip_reputation",
		"sending_ip", "source",
	}
	have := make(map[string]bool, len(scanUpsertColumns))
	for _, col := range scanUpsertColumns {
		have[col] = true
		if strings.HasPrefix(col, "origin_") {
			t.Errorf("immutable origin column %q must never be upserted", col)
		}
	}
	for _, col := range required {
		if !have[col] {
			t.Errorf("scanUpsertColumns is missing %q (rescan would keep stale data)", col)
		}
	}
}

// TestScanUpsertColumnsExistInSchema catches a column-name typo or a GORM
// naming mismatch (e.g. YARAMatches -> ya_ramatches) before it breaks every
// upsert at runtime.
func TestScanUpsertColumnsExistInSchema(t *testing.T) {
	_, gdb, _ := newOriginTestPipeline(t, &config.Config{}, nil)
	cols, err := gdb.Migrator().ColumnTypes(&db.Scan{})
	if err != nil {
		t.Fatalf("column types: %v", err)
	}
	have := make(map[string]bool, len(cols))
	for _, c := range cols {
		have[c.Name()] = true
	}
	for _, col := range scanUpsertColumns {
		if !have[col] {
			t.Errorf("upsert column %q does not exist in the scans table", col)
		}
	}
}

// TestPipelineCleanEMLRetention verifies clean mail is retained by default (so a
// later AV/feed update can rescan it) and deleted only when explicitly disabled.
func TestPipelineCleanEMLRetention(t *testing.T) {
	cases := []struct {
		name       string
		retain     bool
		wantStored bool
	}{
		{"retained by default", true, true},
		{"explicitly discarded", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := hotConfig(config.Hot{SpamScore: 5.0, RejectScore: 15.0, EMLCleanRetain: tc.retain})
			p, gdb, store := newOriginTestPipeline(t, cfg, nil)
			raw := []byte("From: alice@example.com\r\n" +
				"To: bob@example.com\r\n" +
				"Subject: hello\r\n" +
				"Message-ID: <clean-retention@example.com>\r\n" +
				"\r\n" +
				"Hi Bob!\r\n")

			p.Process(context.Background(), "acct", raw, 5, "INBOX")

			var scan db.Scan
			if err := gdb.First(&scan).Error; err != nil {
				t.Fatalf("load scan: %v", err)
			}
			if scan.Verdict != db.VerdictClean {
				t.Fatalf("verdict = %q, want CLEAN", scan.Verdict)
			}
			if tc.wantStored {
				if scan.EMLPath == "" {
					t.Fatal("clean EML was deleted despite retention being enabled")
				}
				if _, err := store.Read(context.Background(), scan.EMLPath); err != nil {
					t.Fatalf("retained EML is not readable: %v", err)
				}
				return
			}
			if scan.EMLPath != "" {
				t.Errorf("EMLPath = %q, want empty when retention is disabled", scan.EMLPath)
			}
			if size, err := store.DirSize(context.Background()); err != nil || size != 0 {
				t.Errorf("EML store size = %d (err %v), want 0", size, err)
			}
		})
	}
}

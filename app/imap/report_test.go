package imap

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/imap/testserver"
)

// fakeReportSink records ingested reports and can fail the first attempts.
type fakeReportSink struct {
	mu        sync.Mutex
	attempts  int
	failFirst int
	reports   []ReportMessage
}

func (s *fakeReportSink) IngestReport(_ context.Context, msg ReportMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempts++
	if s.attempts <= s.failFirst {
		return errors.New("sink unavailable")
	}
	s.reports = append(s.reports, msg)
	return nil
}

func (s *fakeReportSink) snapshot() (int, []ReportMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts, append([]ReportMessage(nil), s.reports...)
}

func shortReportPoll(t *testing.T) {
	t.Helper()
	old := reportPollInterval
	reportPollInterval = 50 * time.Millisecond
	t.Cleanup(func() { reportPollInterval = old })
}

func TestReportWatcherIngestsReportFolder(t *testing.T) {
	shortReportPoll(t)
	srv := newInternalTestServerWithOptions(t, testserver.Options{})
	acfg := internalTestAccount(srv, "report-folder-test")
	raw := "From: Alice <alice@example.com>\r\n" +
		"Message-ID: <report-1@example.com>\r\n" +
		"Subject: phishing report\r\n\r\nbody\r\n"
	srv.DeliverTo("Reports", []byte(raw))
	uid := srv.MessagesIn("Reports")[0].UID

	sink := &fakeReportSink{}
	watcher := NewReportWatcher(acfg, "Reports", sink, discardLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watcher.Run(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for {
		_, reports := sink.snapshot()
		if len(reports) == 1 {
			got := reports[0]
			if got.AccountName != acfg.Name || got.Mailbox != "Reports" || got.UID != uint32(uid) {
				t.Fatalf("report identity = %+v", got)
			}
			if got.ReporterEmail != "alice@example.com" || got.ReporterName != "Alice" {
				t.Fatalf("reporter = %q <%q>", got.ReporterName, got.ReporterEmail)
			}
			if got.MessageID != "report-1@example.com" {
				t.Fatalf("message id = %q", got.MessageID)
			}
			if string(got.Raw) != raw {
				t.Fatalf("raw payload mismatch")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("report was not ingested")
		}
		time.Sleep(20 * time.Millisecond)
	}

	for !srv.MessageSeenIn("Reports", uid) {
		if time.Now().After(deadline) {
			t.Fatal("accepted report was not marked \\Seen")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestReportWatcherRetriesFailedIngest(t *testing.T) {
	shortReportPoll(t)
	srv := newInternalTestServerWithOptions(t, testserver.Options{})
	acfg := internalTestAccount(srv, "report-retry-test")
	srv.DeliverTo("Reports", []byte("From: bob@example.com\r\nMessage-ID: <retry@example.com>\r\n\r\nbody\r\n"))
	uid := srv.MessagesIn("Reports")[0].UID

	sink := &fakeReportSink{failFirst: 1}
	watcher := NewReportWatcher(acfg, "Reports", sink, discardLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watcher.Run(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for {
		attempts, reports := sink.snapshot()
		if attempts >= 2 && len(reports) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("attempts=%d reports=%d, want a retry after the failed ingest", attempts, len(reports))
		}
		time.Sleep(20 * time.Millisecond)
	}
	for !srv.MessageSeenIn("Reports", uid) {
		if time.Now().After(deadline) {
			t.Fatal("retried report was not marked \\Seen")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestParseReportMessageToleratesMalformedHeaders(t *testing.T) {
	msg := parseReportMessage("acct", "Reports", 3, []byte("not a header"))
	if msg.AccountName != "acct" || msg.UID != 3 || msg.ReporterEmail != "" || msg.MessageID != "" {
		t.Fatalf("malformed parse = %+v", msg)
	}
}

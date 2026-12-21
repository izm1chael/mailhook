package imap

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/izm1chael/mailhook/config"
)

// reportPollInterval is how often the report folder is polled. Reports are
// user-driven and low volume, so a dedicated IDLE connection is not worth it.
// It is a variable so tests can shorten it.
var reportPollInterval = 2 * time.Minute

// reportBatchSize bounds how many reported messages one poll handles, so a
// flooded folder cannot pin memory or the connection indefinitely.
const reportBatchSize = 50

// ReportMessage is one message found in an account's report folder, already
// parsed for the fields the intake needs.
type ReportMessage struct {
	AccountName   string
	Mailbox       string
	UID           uint32
	Raw           []byte
	ReporterEmail string
	ReporterName  string
	MessageID     string
}

// ReportSink ingests one reported message. Returning an error leaves the
// message UNSEEN so the next poll retries it; implementations must be
// idempotent because a retry can resubmit the same message.
type ReportSink interface {
	IngestReport(ctx context.Context, msg ReportMessage) error
}

// ReportWatcher polls one IMAP folder for unseen messages and hands them to a
// ReportSink. It is deliberately separate from Listener: the report folder is
// not the delivery inbox and its messages must not enter the scan pipeline.
type ReportWatcher struct {
	account config.AccountConfig
	folder  string
	sink    ReportSink
	log     *slog.Logger
	opts    options
	budget  *byteBudget
}

// NewReportWatcher creates a watcher for folder on account. An empty folder or
// nil sink disables Run.
func NewReportWatcher(account config.AccountConfig, folder string, sink ReportSink, log *slog.Logger, opts ...Option) *ReportWatcher {
	o := applyOptions(opts)
	return &ReportWatcher{
		account: account,
		folder:  strings.TrimSpace(folder),
		sink:    sink,
		log:     log,
		opts:    o,
		budget:  newByteBudget(o.maxInFlight()),
	}
}

// Run polls until ctx is cancelled. Connection errors back off on the poll
// interval instead of spinning.
func (w *ReportWatcher) Run(ctx context.Context) {
	if w.sink == nil || w.folder == "" {
		return
	}
	w.log.Info("IMAP report folder watcher starting", "account", w.account.Name, "folder", w.folder)
	ticker := time.NewTicker(reportPollInterval)
	defer ticker.Stop()
	for {
		if err := w.runOnce(ctx); err != nil && ctx.Err() == nil {
			w.log.Warn("IMAP report folder poll failed", "account", w.account.Name, "folder", w.folder, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// runOnce fetches the unseen messages of one connection and acknowledges only
// those the sink accepted.
func (w *ReportWatcher) runOnce(ctx context.Context) error {
	c, err := dialAccount(ctx, w.account, &imapclient.Options{})
	if err != nil {
		return err
	}
	defer c.Logout()

	if _, err := c.Select(w.folder, nil).Wait(); err != nil {
		return fmt.Errorf("select report folder %q: %w", w.folder, err)
	}
	searchData, err := c.UIDSearch(&imap.SearchCriteria{NotFlag: []imap.Flag{imap.FlagSeen}}, nil).Wait()
	if err != nil {
		return fmt.Errorf("search report folder: %w", err)
	}
	uids := searchData.AllUIDs()
	if len(uids) > reportBatchSize {
		uids = uids[:reportBatchSize]
	}
	if len(uids) == 0 {
		return nil
	}

	maxBytes := w.opts.maxMessage()
	fetchOptions := &imap.FetchOptions{
		UID:         true,
		BodySection: []*imap.FetchItemBodySection{{Peek: true}},
	}
	var accepted []imap.UID
	for _, chunk := range uidSetChunks(uids) {
		cmd := c.Fetch(chunk, fetchOptions)
		for {
			data := cmd.Next()
			if data == nil {
				break
			}
			uid, raw, held, readErr := readFetchedMessage(ctx, data, w.budget, maxBytes)
			if readErr != nil {
				w.budget.release(held)
				if ctx.Err() != nil {
					cmd.Close() //nolint:errcheck
					return nil
				}
				w.log.Warn("report message fetch failed", "account", w.account.Name, "uid", uid, "err", readErr)
				continue
			}
			if uid == 0 || len(raw) == 0 {
				w.budget.release(held)
				continue
			}
			msg := parseReportMessage(w.account.Name, w.folder, uid, raw)
			ingestErr := w.sink.IngestReport(ctx, msg)
			w.budget.release(held)
			if ingestErr != nil {
				// Leave the message UNSEEN: the next poll retries it and the
				// intake deduplicates anything that was already persisted.
				w.log.Warn("report ingest failed; leaving message unseen",
					"account", w.account.Name, "uid", uid, "err", ingestErr)
				continue
			}
			accepted = append(accepted, imap.UID(uid))
		}
		if err := cmd.Close(); err != nil {
			return fmt.Errorf("fetch report folder: %w", err)
		}
	}
	if len(accepted) == 0 {
		return nil
	}
	storeData := &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagSeen}, Silent: true}
	for _, chunk := range uidSetChunks(accepted) {
		if err := c.Store(chunk, storeData, nil).Close(); err != nil {
			return fmt.Errorf("mark report seen: %w", err)
		}
	}
	return nil
}

// parseReportMessage extracts the reporter and Message-ID. A malformed header
// is not fatal: the raw message still reaches the intake, which can dedupe on
// whatever identity is present.
func parseReportMessage(accountName, mailbox string, uid uint32, raw []byte) ReportMessage {
	msg := ReportMessage{AccountName: accountName, Mailbox: mailbox, UID: uid, Raw: raw}
	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return msg
	}
	if from, err := parsed.Header.AddressList("From"); err == nil && len(from) > 0 {
		msg.ReporterEmail = strings.ToLower(strings.TrimSpace(from[0].Address))
		msg.ReporterName = strings.TrimSpace(from[0].Name)
	}
	msg.MessageID = strings.Trim(strings.TrimSpace(parsed.Header.Get("Message-ID")), "<>")
	return msg
}

package imap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
)

// BackfillScanner performs a one-shot historical scan of an IMAP mailbox.
// It fetches all messages (Seen and Unseen) within the configured window,
// skips any already recorded in the DB, and dispatches each unknown message
// through the backfill pipeline (no IMAP actions, observe-only).
type BackfillScanner struct {
	account         config.AccountConfig
	gdb             *db.DB
	onEmail         OnEmailFn
	log             *slog.Logger
	dispatchSem     chan struct{}
	maxMessageBytes int64
	budget          *byteBudget
}

// NewBackfillScanner creates a BackfillScanner for the given account.
func NewBackfillScanner(account config.AccountConfig, gdb *db.DB, onEmail OnEmailFn, log *slog.Logger, opts ...Option) *BackfillScanner {
	o := applyOptions(opts)
	return &BackfillScanner{
		account:         account,
		gdb:             gdb,
		onEmail:         onEmail,
		log:             log,
		dispatchSem:     make(chan struct{}, 50),
		maxMessageBytes: o.maxMessage(),
		budget:          newByteBudget(o.maxInFlight()),
	}
}

// Run executes the backfill scan once and returns. Designed to be called as a goroutine.
func (b *BackfillScanner) Run(ctx context.Context) {
	days := b.account.BackfillDays
	if days == 0 {
		return
	}

	var since string
	if days > 0 {
		since = fmt.Sprintf("last %d days", days)
	} else {
		since = "all time"
	}
	b.log.Info("backfill scanner starting",
		"account", b.account.Name, "window", since)

	if err := b.scan(ctx); err != nil {
		b.log.Warn("backfill scan failed", "account", b.account.Name, "err", err)
		return
	}
	b.log.Info("backfill scan complete", "account", b.account.Name)
}

func (b *BackfillScanner) scan(ctx context.Context) error {
	if b.account.TLSSkipVerify {
		b.log.Warn("TLS certificate verification disabled for IMAP backfill", "account", b.account.Name)
	}
	c, err := dialAccount(ctx, b.account, nil)
	if err != nil {
		return err
	}
	defer c.Logout()
	selectData, err := c.Select(b.account.Mailbox, nil).Wait()
	if err != nil {
		return fmt.Errorf("select: %w", err)
	}

	// Build search criteria: all messages (Seen + Unseen) within the window.
	criteria := &imap.SearchCriteria{}
	if b.account.BackfillDays > 0 {
		since := time.Now().AddDate(0, 0, -b.account.BackfillDays)
		criteria.Since = since
	}
	// BackfillDays == -1: empty criteria → SEARCH ALL (no date restriction).

	searchData, err := c.UIDSearch(criteria, nil).Wait()
	if err != nil {
		return fmt.Errorf("uid search: %w", err)
	}
	allUIDs := searchData.AllUIDs()
	if len(allUIDs) == 0 {
		b.log.Info("backfill: no messages in window", "account", b.account.Name)
		return nil
	}
	b.log.Info("backfill: found messages in window",
		"account", b.account.Name, "total", len(allUIDs))

	// Load all existing account_uids from the DB for this account+mailbox so we
	// can dedup without an individual query per message. After a UIDVALIDITY
	// change the stored UIDs belong to the previous mailbox generation and
	// skipping by them could silently drop new mail, so dedup is disabled.
	knownUIDs := make(map[uint32]struct{})
	if previous, changed := uidValidity.observe(b.account.Name, b.account.Mailbox, selectData.UIDValidity); changed {
		b.log.Warn("backfill: IMAP UIDVALIDITY changed; ignoring stored UID dedup",
			"account", b.account.Name, "mailbox", b.account.Mailbox, "previous", previous, "current", selectData.UIDValidity)
		persistUIDValidity(b.gdb, b.account.Name, b.account.Mailbox, selectData.UIDValidity, b.log)
	} else {
		var existing []struct{ IMAPUID uint32 }
		if err := b.gdb.Model(&db.Scan{}).
			Select("imap_uid").
			Where("account_name = ? AND imap_mailbox = ?", b.account.Name, b.account.Mailbox).
			Find(&existing).Error; err != nil {
			return fmt.Errorf("db uid lookup: %w", err)
		}
		for _, e := range existing {
			knownUIDs[e.IMAPUID] = struct{}{}
		}
	}

	var newUIDs []imap.UID
	for _, uid := range allUIDs {
		if _, seen := knownUIDs[uint32(uid)]; !seen {
			newUIDs = append(newUIDs, uid)
		}
	}
	if len(newUIDs) == 0 {
		b.log.Info("backfill: all messages already scanned", "account", b.account.Name)
		return nil
	}
	b.log.Info("backfill: scanning new messages",
		"account", b.account.Name, "count", len(newUIDs))

	// Stream message bodies one at a time with PEEK (never mutates \Seen).
	// Streaming via Next() instead of Collect() keeps memory proportional to
	// the byte budget rather than the full mailbox size, which matters for
	// backfill_days: -1 on a large inbox.
	// UID sets are chunked so no FETCH command line exceeds the server limit.
	var wg sync.WaitGroup
	for _, chunk := range uidSetChunks(newUIDs) {
		// Size pre-check: skip messages that can never be processed whole
		// instead of transferring their body first.
		sizes, err := fetchMessageSizes(c, chunk)
		if err != nil {
			wg.Wait()
			return fmt.Errorf("backfill sizes: %w", err)
		}
		chunkUIDs, _ := chunk.Nums()
		allowed := make([]imap.UID, 0, len(chunkUIDs))
		for _, uid := range chunkUIDs {
			if size, known := sizes[uid]; known && b.maxMessageBytes > 0 && size > b.maxMessageBytes {
				b.log.Warn("backfill: message exceeds size limit; skipping",
					"account", b.account.Name, "uid", uid, "size", size, "limit", b.maxMessageBytes)
				continue
			}
			allowed = append(allowed, uid)
		}
		if len(allowed) == 0 {
			continue
		}

		fetchCmd := c.Fetch(imap.UIDSetNum(allowed...), &imap.FetchOptions{
			UID:         true,
			BodySection: []*imap.FetchItemBodySection{{Peek: true}},
		})

		for {
			msgData := fetchCmd.Next()
			if msgData == nil {
				break
			}

			uid, raw, held, err := readFetchedMessage(ctx, msgData, b.budget, b.maxMessageBytes)
			if err != nil {
				b.budget.release(held)
				if errors.Is(err, errMessageTooLarge) {
					b.log.Warn("backfill: message body exceeds size limit; skipping",
						"account", b.account.Name, "uid", uid, "limit", b.maxMessageBytes)
					continue
				}
				fetchCmd.Close() //nolint:errcheck
				wg.Wait()
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("backfill fetch: %w", err)
			}
			if uid == 0 {
				b.budget.release(held)
				continue
			}
			if len(raw) == 0 {
				b.budget.release(held)
				b.log.Warn("backfill: empty message body", "account", b.account.Name, "uid", uid)
				continue
			}

			// Acquire dispatch slot or abort cleanly on context cancellation.
			// Must return (not break) so the goroutine is never launched without
			// a slot — a bare break only exits the select and falls into wg.Add.
			select {
			case b.dispatchSem <- struct{}{}:
			case <-ctx.Done():
				b.budget.release(held)
				fetchCmd.Close() //nolint:errcheck
				wg.Wait()
				return nil
			}

			wg.Add(1)
			go func(raw []byte, uid uint32, held int64) {
				defer wg.Done()
				defer func() { <-b.dispatchSem }()
				defer b.budget.release(held)
				b.onEmail(ctx, b.account.Name, raw, uid, b.account.Mailbox)
			}(raw, uid, held)
		}
		if err := fetchCmd.Close(); err != nil {
			wg.Wait()
			return fmt.Errorf("backfill fetch: %w", err)
		}
	}
	wg.Wait()
	return nil
}

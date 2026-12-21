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

// Recovery periodically searches for UNSEEN messages that may have arrived while
// the listener was offline or between IDLE reconnects, and dispatches any that
// were not already processed.
type Recovery struct {
	account         config.AccountConfig
	gdb             *db.DB
	onEmail         OnEmailFn
	log             *slog.Logger
	dispatchSem     chan struct{}
	maxMessageBytes int64
	budget          *byteBudget
}

// NewRecovery creates a Recovery for the given account.
func NewRecovery(account config.AccountConfig, gdb *db.DB, onEmail OnEmailFn, log *slog.Logger, opts ...Option) *Recovery {
	o := applyOptions(opts)
	return &Recovery{
		account:         account,
		gdb:             gdb,
		onEmail:         onEmail,
		log:             log,
		dispatchSem:     make(chan struct{}, 50),
		maxMessageBytes: o.maxMessage(),
		budget:          newByteBudget(o.maxInFlight()),
	}
}

// Run starts a ticker that fires every 15 minutes to scan for missed messages.
// Blocks until ctx is cancelled.
func (r *Recovery) Run(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			r.log.Debug("running recovery scan", "account", r.account.Name)
			if err := r.scan(ctx); err != nil {
				r.log.Warn("recovery scan failed", "account", r.account.Name, "err", err)
			}
		case <-ctx.Done():
			return
		}
	}
}

func (r *Recovery) scan(ctx context.Context) error {
	if r.account.TLSSkipVerify {
		r.log.Warn("TLS certificate verification disabled for IMAP recovery", "account", r.account.Name)
	}
	c, err := dialAccount(ctx, r.account, nil)
	if err != nil {
		return err
	}
	defer c.Logout()

	selectData, err := c.Select(r.account.Mailbox, nil).Wait()
	if err != nil {
		return fmt.Errorf("select: %w", err)
	}
	// UIDs stored by a previous mailbox generation cannot be trusted for
	// dedup: after a UIDVALIDITY change they may skip genuinely new messages.
	dedupByUID := true
	if previous, changed := uidValidity.observe(r.account.Name, r.account.Mailbox, selectData.UIDValidity); changed {
		r.log.Warn("recovery: IMAP UIDVALIDITY changed; ignoring stored UID dedup",
			"account", r.account.Name, "mailbox", r.account.Mailbox, "previous", previous, "current", selectData.UIDValidity)
		persistUIDValidity(r.gdb, r.account.Name, r.account.Mailbox, selectData.UIDValidity, r.log)
		dedupByUID = false
	}

	// UID SEARCH/UID FETCH: sequence numbers shift when the listener or another
	// client expunges concurrently, which could fetch (and re-process) the
	// wrong message. UIDs are stable for the mailbox generation.
	criteria := &imap.SearchCriteria{NotFlag: []imap.Flag{imap.FlagSeen}}
	searchData, err := c.UIDSearch(criteria, nil).Wait()
	if err != nil {
		return fmt.Errorf("uid search: %w", err)
	}
	uids := searchData.AllUIDs()
	if len(uids) == 0 {
		return nil
	}

	var unknownUIDs []imap.UID
	for _, uid := range uids {
		if !dedupByUID {
			unknownUIDs = append(unknownUIDs, uid)
			continue
		}
		accountUID := db.MakeAccountUID(r.account.Name, r.account.Mailbox, uint32(uid))
		var count int64
		// A message that was quarantined has its current account_uid rewritten to
		// the destination identity; the origin column still identifies the INBOX
		// UID so recovery does not treat it as unprocessed.
		r.gdb.Model(&db.Scan{}).
			Where("account_uid = ? OR origin_account_uid = ?", accountUID, accountUID).
			Count(&count)
		if count == 0 {
			unknownUIDs = append(unknownUIDs, uid)
		}
	}

	if len(unknownUIDs) == 0 {
		return nil
	}

	r.log.Info("recovery found unprocessed messages",
		"account", r.account.Name, "count", len(unknownUIDs))

	var wg sync.WaitGroup
	var dispatchedUIDs []imap.UID

	// Fetch full RFC822 for unknown messages only, in UID-set chunks so no
	// command line exceeds the server limit, streaming one body at a time.
	// Peek: true — do NOT auto-mark \Seen on FETCH; we mark explicitly below.
	for _, chunk := range uidSetChunks(unknownUIDs) {
		// Size pre-check: never transfer a body that cannot be processed whole.
		sizes, err := fetchMessageSizes(c, chunk)
		if err != nil {
			wg.Wait()
			return fmt.Errorf("fetch sizes: %w", err)
		}
		chunkUIDs, _ := chunk.Nums()
		allowed := make([]imap.UID, 0, len(chunkUIDs))
		for _, uid := range chunkUIDs {
			if size, known := sizes[uid]; known && r.maxMessageBytes > 0 && size > r.maxMessageBytes {
				r.log.Warn("recovery: message exceeds size limit; skipping",
					"account", r.account.Name, "uid", uid, "size", size, "limit", r.maxMessageBytes)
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
			data := fetchCmd.Next()
			if data == nil {
				break
			}
			uid, raw, held, err := readFetchedMessage(ctx, data, r.budget, r.maxMessageBytes)
			if err != nil {
				r.budget.release(held)
				if errors.Is(err, errMessageTooLarge) {
					r.log.Warn("recovery: message body exceeds size limit; skipping",
						"account", r.account.Name, "uid", uid, "limit", r.maxMessageBytes)
					continue
				}
				fetchCmd.Close() //nolint:errcheck
				wg.Wait()
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("fetch messages: %w", err)
			}
			if uid == 0 || len(raw) == 0 {
				r.budget.release(held)
				continue
			}
			select {
			case r.dispatchSem <- struct{}{}:
			case <-ctx.Done():
				r.budget.release(held)
				fetchCmd.Close() //nolint:errcheck
				wg.Wait()
				return nil
			}
			wg.Add(1)
			dispatchedUIDs = append(dispatchedUIDs, imap.UID(uid))
			go func(raw []byte, uid uint32, held int64) {
				defer wg.Done()
				defer func() { <-r.dispatchSem }()
				defer r.budget.release(held)
				r.onEmail(ctx, r.account.Name, raw, uid, r.account.Mailbox)
			}(raw, uid, held)
		}
		if err := fetchCmd.Close(); err != nil {
			wg.Wait()
			return fmt.Errorf("fetch messages: %w", err)
		}
	}

	// Wait for all dispatched goroutines to finish before marking \Seen,
	// so a crash during processing leaves the message UNSEEN for retry.
	wg.Wait()
	storeData := &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Flags:  []imap.Flag{imap.FlagSeen},
		Silent: true,
	}
	for _, chunk := range uidSetChunks(dispatchedUIDs) {
		if err := c.Store(chunk, storeData, nil).Close(); err != nil {
			r.log.Warn("recovery: batch \\Seen store failed", "account", r.account.Name, "err", err)
			break
		}
	}

	return nil
}

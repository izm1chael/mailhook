package imap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/metrics"
)

// OnEmailFn is called for each new email received. raw is the full RFC822 message.
// The function is invoked in a goroutine — implementations must be safe to call
// concurrently for different UIDs.
type OnEmailFn func(ctx context.Context, accountName string, raw []byte, uid uint32, mailbox string)

// Listener monitors one IMAP account via IDLE and dispatches new messages.
type Listener struct {
	account config.AccountConfig
	onEmail OnEmailFn
	gdb     *db.DB
	log     *slog.Logger

	backoff reconnectBackoff
	// dispatchSem limits how many goroutines wait at the pipeline semaphore at
	// once, preventing memory exhaustion when connecting to a large existing inbox.
	dispatchSem chan struct{}
	// dispatchWG tracks running dispatch goroutines so fetchUnseen can wait for
	// the last batch before draining its \Seen marks.
	dispatchWG sync.WaitGroup
	// seenCh carries UIDs that have been fully processed and should be marked
	// \Seen on the server. Populated by dispatch goroutines after onEmail returns,
	// drained in the main poll loop so STORE commands stay on one goroutine.
	// A UID leaves the in-flight set only after its \Seen STORE succeeded, so a
	// completion racing with the drain can never cause a re-dispatch.
	seenCh chan uint32
	// inFlight tracks UIDs dispatched but not yet confirmed \Seen. Scoped to the
	// listener (not per-fetchUnseen call) so dedup persists across the connect-time
	// fetch and subsequent IDLE-triggered fetches within the same connection (F-055).
	// Reset at the start of each runOnce so reconnects start with a clean slate.
	inFlight map[uint32]struct{}
	// skipped tracks UIDs fetched in this connection that cannot be processed
	// (e.g. an empty body). SEARCH UNSEEN keeps returning them, so they are
	// excluded for the rest of the connection instead of looping forever.
	skipped map[uint32]struct{}
	// lastUIDValidity is the mailbox generation reported by the last SELECT.
	lastUIDValidity uint32
	// maxMessageBytes is the largest body fetched (0 = unlimited).
	maxMessageBytes int64
	// budget bounds the total body bytes held by dispatched messages, so
	// backpressure is measured in memory and not only in goroutine count.
	budget *byteBudget
}

var reconnectDelays = []time.Duration{
	5 * time.Second,
	10 * time.Second,
	30 * time.Second,
	60 * time.Second,
	2 * time.Minute,
	5 * time.Minute,
}

// reconnectBackoff tracks consecutive failed connection attempts. attempts is
// reset as soon as a connection is established again, so an outage that has
// already recovered does not inherit the long delays of an earlier one.
type reconnectBackoff struct {
	attempts int
}

// next returns the delay before the next attempt and advances the sequence.
// Delays grow up to the last reconnectDelays entry and carry up to 25% jitter
// so many accounts do not reconnect in lockstep after a shared outage.
func (b *reconnectBackoff) next() time.Duration {
	base := reconnectDelays[min(b.attempts, len(reconnectDelays)-1)]
	b.attempts++
	return base + rand.N(base/4+1) // #nosec G404 -- non-security use: reconnect backoff jitter
}

func (b *reconnectBackoff) reset() { b.attempts = 0 }

// NewListener creates a Listener for the given account. gdb may be nil in
// tests; when set it is used to verify that a message was persisted before the
// listener acknowledges it with \Seen.
func NewListener(account config.AccountConfig, gdb *db.DB, onEmail OnEmailFn, log *slog.Logger, opts ...Option) *Listener {
	o := applyOptions(opts)
	return &Listener{
		account:         account,
		onEmail:         onEmail,
		gdb:             gdb,
		log:             log,
		dispatchSem:     make(chan struct{}, 50),
		seenCh:          make(chan uint32, 256),
		inFlight:        make(map[uint32]struct{}),
		skipped:         make(map[uint32]struct{}),
		maxMessageBytes: o.maxMessage(),
		budget:          newByteBudget(o.maxInFlight()),
	}
}

// Run is the main loop. Connects, enters IDLE, dispatches new messages.
// Reconnects with exponential backoff on error. Blocks until ctx is cancelled.
func (l *Listener) Run(ctx context.Context) {
	l.log.Info("IMAP listener starting", "account", l.account.Name, "user", l.account.User)

	for {
		if ctx.Err() != nil {
			return
		}
		if err := l.runOnce(ctx); err != nil && ctx.Err() == nil {
			delay := l.backoff.next()
			l.log.Warn("IMAP connection lost, reconnecting",
				"account", l.account.Name,
				"err", err,
				"delay", delay,
				"attempt", l.backoff.attempts,
			)
			metrics.IMAPReconnectsTotal.Inc()
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
		}
	}
}

func (l *Listener) runOnce(ctx context.Context) error {
	// Reset per-connection dedup state. Dispatch goroutines from a previous
	// connection may still be finishing; they only publish to seenCh, whose
	// marks are harmless for the same mailbox generation and are dropped when
	// UIDVALIDITY changes.
	l.inFlight = make(map[uint32]struct{})
	l.skipped = make(map[uint32]struct{})

	// newMailCh is signalled by the UnilateralDataHandler when NumMessages changes.
	newMailCh := make(chan struct{}, 1)

	opts := &imapclient.Options{
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Mailbox: func(data *imapclient.UnilateralDataMailbox) {
				if data.NumMessages != nil {
					select {
					case newMailCh <- struct{}{}:
					default:
					}
				}
			},
		},
	}

	c, err := l.dial(ctx, opts)
	if err != nil {
		return err
	}
	defer c.Logout()

	selectData, err := c.Select(l.account.Mailbox, nil).Wait()
	if err != nil {
		return fmt.Errorf("select %s: %w", l.account.Mailbox, err)
	}

	// Login and SELECT succeeded, so the connection is healthy again: the next
	// unexpected disconnect starts at the shortest backoff instead of
	// inheriting attempts from an outage that has already recovered.
	l.backoff.reset()
	l.observeUIDValidity(selectData.UIDValidity)

	l.log.Info("IMAP connected", "account", l.account.Name, "mailbox", l.account.Mailbox)

	if err := l.fetchUnseen(ctx, c); err != nil {
		l.log.Warn("initial UNSEEN fetch failed", "account", l.account.Name, "err", err)
	}

	return l.idleLoop(ctx, c, newMailCh)
}

func (l *Listener) idleLoop(ctx context.Context, c *imapclient.Client, newMailCh <-chan struct{}) error {
	if !c.Caps().Has(imap.CapIdle) {
		// RFC 2177: IDLE is optional. Polling keeps the account working on
		// servers without it instead of erroring into a reconnect storm.
		l.log.Info("IMAP server does not advertise IDLE; polling instead", "account", l.account.Name)
		return l.pollLoop(ctx, c)
	}

	idleCmd, err := c.Idle()
	if err != nil {
		return fmt.Errorf("IDLE: %w", err)
	}

	// RFC 2177: re-issue IDLE at least every 29 minutes so NAT gateways and
	// network middleboxes don't silently drop the idle TCP connection.
	keepalive := time.NewTicker(20 * time.Minute)
	defer keepalive.Stop()

	for {
		select {
		case <-ctx.Done():
			idleCmd.Close() //nolint:errcheck
			return nil

		case <-newMailCh:
			keepalive.Reset(20 * time.Minute)
			if err := idleCmd.Close(); err != nil {
				return fmt.Errorf("close IDLE: %w", err)
			}
			if err := l.fetchUnseen(ctx, c); err != nil {
				l.log.Warn("fetchUnseen after IDLE notify failed", "account", l.account.Name, "err", err)
			}
			idleCmd, err = c.Idle()
			if err != nil {
				return fmt.Errorf("restart IDLE: %w", err)
			}

		case <-keepalive.C:
			if err := idleCmd.Close(); err != nil {
				return fmt.Errorf("close IDLE for keepalive: %w", err)
			}
			idleCmd, err = c.Idle()
			if err != nil {
				return fmt.Errorf("restart IDLE after keepalive: %w", err)
			}
			l.log.Debug("IDLE keepalive", "account", l.account.Name)
		}
	}
}

// imapPollInterval is how often accounts on servers without IDLE are polled.
// It is a variable so tests can shorten it.
var imapPollInterval = time.Minute

// pollLoop is the RFC 2177 fallback for servers that do not advertise IDLE.
// NOOP makes the server report EXISTS changes (handled by the unilateral data
// handler) and the periodic fetchUnseen covers servers that stay silent.
func (l *Listener) pollLoop(ctx context.Context, c *imapclient.Client) error {
	ticker := time.NewTicker(imapPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := c.Noop().Wait(); err != nil {
				return fmt.Errorf("poll NOOP: %w", err)
			}
			if err := l.fetchUnseen(ctx, c); err != nil {
				l.log.Warn("poll fetch failed", "account", l.account.Name, "err", err)
			}
		}
	}
}

// fetchUnseen searches for UNSEEN messages and dispatches each one. It loops
// until SEARCH UNSEEN returns zero results, so messages that arrive while a
// FETCH is in flight are not missed before the caller re-enters IDLE.
// Uses l.inFlight (listener-scoped) so dedup persists across consecutive
// fetchUnseen calls within the same connection — e.g. the connect-time fetch
// and a subsequent IDLE-triggered fetch (F-029, F-055).
func (l *Listener) fetchUnseen(ctx context.Context, c *imapclient.Client) error {
	for {
		if ctx.Err() != nil {
			return nil
		}

		// Drain \Seen completions before searching so the next SEARCH UNSEEN
		// reflects messages that finished processing in the previous iteration.
		// A UID is retired from the in-flight set only once the server has
		// acknowledged its \Seen flag: retiring it earlier opens a window where
		// SEARCH still returns it and it is dispatched a second time.
		for _, uid := range l.drainSeen(c) {
			delete(l.inFlight, uid)
		}

		criteria := &imap.SearchCriteria{
			NotFlag: []imap.Flag{imap.FlagSeen},
		}
		// UID SEARCH returns UIDs directly — stable identifiers unaffected by EXPUNGE.
		// Using sequence numbers here would break dedup because seq nums shift when
		// messages are expunged, causing l.inFlight (keyed by UID) misses (F-055).
		searchData, err := c.UIDSearch(criteria, nil).Wait()
		if err != nil {
			return fmt.Errorf("SEARCH UNSEEN: %w", err)
		}
		allUIDs := searchData.AllUIDs()
		// Pre-filter: skip UIDs already in-flight or permanently skipped for
		// this connection to avoid re-fetching message bodies.
		newUIDs := allUIDs[:0]
		for _, uid := range allUIDs {
			u := uint32(uid)
			if _, active := l.inFlight[u]; active {
				continue
			}
			if _, skip := l.skipped[u]; skip {
				continue
			}
			newUIDs = append(newUIDs, uid)
		}
		if len(newUIDs) == 0 {
			// Nothing left to fetch: wait for the last dispatched batch so its
			// \Seen marks are queued, then drain them now instead of leaving the
			// messages UNSEEN until the next IDLE event.
			l.waitDispatched(ctx)
			for _, uid := range l.drainSeen(c) {
				delete(l.inFlight, uid)
			}
			return nil
		}

		fetchOptions := &imap.FetchOptions{
			UID: true,
			// Peek: true — do NOT auto-mark \Seen on FETCH. We mark \Seen explicitly
			// via drainSeen() after onEmail returns, so a crash before processing
			// completes leaves the message UNSEEN and eligible for retry.
			BodySection: []*imap.FetchItemBodySection{{Peek: true}},
		}

		// Split the UID set so no FETCH command line exceeds the servers' limit.
		for _, chunk := range uidSetChunks(newUIDs) {
			// Size pre-check: RFC822.SIZE is cheap and lets oversized messages be
			// skipped without ever transferring (or buffering) their body.
			sizes, err := fetchMessageSizes(c, chunk)
			if err != nil {
				return fmt.Errorf("FETCH sizes: %w", err)
			}
			chunkUIDs, _ := chunk.Nums()
			allowed := make([]imap.UID, 0, len(chunkUIDs))
			for _, uid := range chunkUIDs {
				size, known := sizes[uid]
				if known && l.maxMessageBytes > 0 && size > l.maxMessageBytes {
					l.skipped[uint32(uid)] = struct{}{}
					l.log.Warn("message exceeds size limit; skipping UID for this connection",
						"account", l.account.Name, "uid", uid, "size", size, "limit", l.maxMessageBytes)
					continue
				}
				allowed = append(allowed, uid)
			}
			if len(allowed) == 0 {
				continue
			}

			// Stream one message at a time: FetchCommand.Next hands over a
			// message only when its body literal can be read, so bodies are
			// never all buffered like Collect() did.
			fetched := make(map[uint32]struct{}, len(allowed))
			fetchCmd := c.Fetch(imap.UIDSetNum(allowed...), fetchOptions)
			for {
				data := fetchCmd.Next()
				if data == nil {
					break
				}
				uid, raw, held, err := readFetchedMessage(ctx, data, l.budget, l.maxMessageBytes)
				if err != nil {
					l.budget.release(held)
					if errors.Is(err, errMessageTooLarge) {
						l.skipped[uid] = struct{}{}
						l.log.Warn("message body exceeds size limit; skipping UID for this connection",
							"account", l.account.Name, "uid", uid, "limit", l.maxMessageBytes)
						continue
					}
					fetchCmd.Close() //nolint:errcheck
					if ctx.Err() != nil {
						return nil
					}
					return fmt.Errorf("FETCH: %w", err)
				}
				if uid == 0 {
					// A response without a UID cannot be addressed or deduplicated.
					l.budget.release(held)
					continue
				}
				fetched[uid] = struct{}{}

				if len(raw) == 0 {
					// A zero-length message can never be processed, and SEARCH
					// UNSEEN keeps returning it. Remember the UID so this
					// connection gives up on it deterministically instead of
					// spinning in this loop forever.
					l.skipped[uid] = struct{}{}
					l.budget.release(held)
					l.log.Warn("empty message body; skipping UID for this connection", "account", l.account.Name, "uid", uid)
					continue
				}

				// Secondary dedup: guard against servers that return extra UIDs in a
				// UID FETCH response (should not happen, but defensive).
				if _, active := l.inFlight[uid]; active {
					l.budget.release(held)
					continue
				}
				l.inFlight[uid] = struct{}{}

				// Block until a dispatch slot is free or context is cancelled.
				// Limits how many goroutines are queued at the pipeline semaphore,
				// preventing memory exhaustion when connecting to a large existing inbox.
				select {
				case l.dispatchSem <- struct{}{}:
				case <-ctx.Done():
					l.budget.release(held)
					return nil
				}

				l.log.Debug("dispatching message", "account", l.account.Name, "uid", uid)
				l.dispatchWG.Add(1)
				go func(raw []byte, uid uint32, held int64) {
					defer l.dispatchWG.Done()
					defer func() { <-l.dispatchSem }()
					// The body stays referenced until processing finishes, so the
					// budget is only returned here.
					defer l.budget.release(held)
					if !l.process(ctx, raw, uid) {
						// Leave the UID UNSEEN and in-flight: it is retried after
						// the next reconnect instead of being acknowledged.
						return
					}
					// Signal that this UID is fully processed and ready to be marked \Seen.
					// Non-blocking: if the buffer is full the mark is deferred to the next
					// drain cycle rather than blocking the goroutine.
					select {
					case l.seenCh <- uid:
					default:
						l.log.Warn("seenCh full — \\Seen mark deferred to next poll cycle",
							"account", l.account.Name, "uid", uid)
					}
				}(raw, uid, held)
			}
			if err := fetchCmd.Close(); err != nil {
				return fmt.Errorf("FETCH: %w", err)
			}
			// UIDs the server did not return can never be fetched on this
			// connection: remember them instead of re-searching forever.
			for _, uid := range allowed {
				if _, ok := fetched[uint32(uid)]; !ok {
					l.skipped[uint32(uid)] = struct{}{}
				}
			}
		}
		// Loop: re-search to catch messages that arrived during the fetch.
	}
}

// waitDispatched waits for every dispatch goroutine started so far, or until
// ctx is cancelled (shutdown must not be held back by a slow scan).
func (l *Listener) waitDispatched(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		l.dispatchWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// process runs onEmail for one message and reports whether it is safe to mark
// the message \Seen. OnEmailFn has no error result, so success is verified
// against the scan record the callback must persist: a panic or a callback
// that stored nothing leaves the UID UNSEEN so it is retried after reconnect.
func (l *Listener) process(ctx context.Context, raw []byte, uid uint32) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			l.log.Error("email callback panicked", "account", l.account.Name, "uid", uid, "panic", r)
			ok = false
		}
	}()
	l.onEmail(ctx, l.account.Name, raw, uid, l.account.Mailbox)
	if l.gdb == nil {
		return true
	}
	accountUID := db.MakeAccountUID(l.account.Name, l.account.Mailbox, uid)
	var count int64
	// Match the immutable origin as well: a quarantined message's account_uid is
	// rewritten to the destination identity, but origin_account_uid still holds
	// the INBOX identity this UID was received under.
	if err := l.gdb.Model(&db.Scan{}).
		Where("account_uid = ? OR origin_account_uid = ?", accountUID, accountUID).
		Count(&count).Error; err != nil {
		l.log.Warn("could not verify message processing; leaving \\Seen unset", "account", l.account.Name, "uid", uid, "err", err)
		return false
	}
	if count > 0 {
		return true
	}
	// Legacy rows created before origin tracking may still only be findable by Message-ID.
	if messageID := rawMessageID(raw); messageID != "" {
		if err := l.gdb.Model(&db.Scan{}).Where("account_name = ? AND message_id = ?", l.account.Name, messageID).Count(&count).Error; err != nil {
			l.log.Warn("could not verify message processing; leaving \\Seen unset", "account", l.account.Name, "uid", uid, "err", err)
			return false
		}
		if count > 0 {
			return true
		}
	}
	l.log.Warn("message processing persisted no scan record; leaving \\Seen unset for retry", "account", l.account.Name, "uid", uid)
	return false
}

func rawMessageID(raw []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	return strings.Trim(strings.TrimSpace(msg.Header.Get("Message-Id")), "<>")
}

// dropPendingSeen discards acknowledgements queued for the previous mailbox
// generation. Their UIDs no longer identify the same messages, so applying
// them after a UIDVALIDITY change could mark unrelated mail \Seen.
func (l *Listener) dropPendingSeen() {
	for {
		select {
		case <-l.seenCh:
		default:
			return
		}
	}
}

// observeUIDValidity records the mailbox generation reported by SELECT. UIDs
// are only comparable while UIDVALIDITY is unchanged: a new value means the
// mailbox was rebuilt and every known UID refers to a different message.
func (l *Listener) observeUIDValidity(value uint32) {
	if value == 0 {
		return
	}
	previous, changed := uidValidity.observe(l.account.Name, l.account.Mailbox, value)
	l.lastUIDValidity = value
	if !changed {
		return
	}
	l.log.Warn("IMAP UIDVALIDITY changed; resetting UID dedup state",
		"account", l.account.Name, "mailbox", l.account.Mailbox, "previous", previous, "current", value)
	l.inFlight = make(map[uint32]struct{})
	l.skipped = make(map[uint32]struct{})
	l.dropPendingSeen()
	persistUIDValidity(l.gdb, l.account.Name, l.account.Mailbox, value, l.log)
}

// drainSeen pulls all pending UIDs from seenCh and issues a single batch
// UID STORE +FLAGS \Seen command. It returns the UIDs the server acknowledged,
// so the caller can retire exactly those from the in-flight set. Must be called
// from the goroutine that owns the IMAP connection c.
func (l *Listener) drainSeen(c *imapclient.Client) []uint32 {
	var uids []uint32
loop:
	for {
		select {
		case uid := <-l.seenCh:
			uids = append(uids, uid)
		default:
			break loop
		}
	}
	if len(uids) == 0 {
		return nil
	}
	uidList := make([]imap.UID, len(uids))
	for i, uid := range uids {
		uidList[i] = imap.UID(uid)
	}
	storeData := &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Flags:  []imap.Flag{imap.FlagSeen},
		Silent: true,
	}
	// Batch: a big UNSEEN backlog must not produce one overlong STORE line.
	var stored []uint32
	for _, chunk := range uidSetChunks(uidList) {
		if err := c.Store(chunk, storeData, nil).Close(); err != nil {
			l.log.Warn("batch \\Seen store failed", "account", l.account.Name, "err", err)
			// Keep the unacknowledged UIDs in flight: they are retried after
			// the next reconnect rather than re-dispatched on this connection.
			return stored
		}
		nums, _ := chunk.Nums()
		for _, n := range nums {
			stored = append(stored, uint32(n))
		}
	}
	return stored
}

func (l *Listener) dial(ctx context.Context, opts *imapclient.Options) (*imapclient.Client, error) {
	if l.account.TLSSkipVerify {
		l.log.Warn("TLS certificate verification disabled — susceptible to MITM attacks; enable verification in account settings",
			"account", l.account.Name, "host", l.account.Host)
	}
	return dialAccount(ctx, l.account, opts)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

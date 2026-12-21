package imap

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
)

// actionTimeout bounds a single IMAP action attempt (dial, SELECT and the
// mutation). It is a variable so tests can shorten it.
var actionTimeout = 60 * time.Second

// Actions performs IMAP mutations (move, delete, flag) on messages.
// Authenticated connections are reused through a small per-account pool, so
// the IDLE listener connection is never interrupted and each action does not
// pay for a fresh TLS handshake and LOGIN.
type Actions struct {
	account config.AccountConfig
	log     *slog.Logger
	opts    options
}

// NewActions returns an Actions bound to the given account.
func NewActions(account config.AccountConfig, log *slog.Logger, opts ...Option) *Actions {
	return &Actions{account: account, log: log, opts: applyOptions(opts)}
}

// pool returns the connection pool shared by all Actions of this account.
func (a *Actions) pool() *connPool { return actionPoolFor(a.account, a.opts) }

// Close closes the account's pooled action connections. A later Actions call
// for the same account gets a fresh pool.
func (a *Actions) Close() {
	key := actionPoolKey(a.account)
	actionPools.Lock()
	p := actionPools.m[key]
	delete(actionPools.m, key)
	actionPools.Unlock()
	if p != nil {
		p.close()
	}
}

func imapUID(ref connectors.MessageRef) (uint32, error) {
	if ref.Provider != "" && ref.Provider != connectors.ProviderIMAP {
		return 0, fmt.Errorf("imap actions cannot handle provider %q", ref.Provider)
	}
	if ref.LegacyUID > 0 {
		return ref.LegacyUID, nil
	}
	n, err := strconv.ParseUint(ref.ExternalID, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid imap uid %q", ref.ExternalID)
	}
	return uint32(n), nil
}

// MoveToQuarantine implements connectors.Actions.
func (a *Actions) MoveToQuarantine(ctx context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	uid, err := imapUID(ref)
	if err != nil {
		return ref, err
	}
	mailbox := ref.FolderID
	if mailbox == "" {
		mailbox = a.account.Mailbox
	}
	newUID, folder, err := a.moveToQuarantine(ctx, mailbox, uid)
	if err != nil {
		return ref, err
	}
	ref.FolderID = folder
	if newUID > 0 {
		ref.LegacyUID = newUID
		ref.ExternalID = strconv.FormatUint(uint64(newUID), 10)
	}
	return ref, nil
}

// ReleaseToInbox implements connectors.Actions.
func (a *Actions) ReleaseToInbox(ctx context.Context, ref connectors.MessageRef) (connectors.MessageRef, error) {
	uid, err := imapUID(ref)
	if err != nil {
		return ref, err
	}
	newUID, folder, err := a.releaseToInbox(ctx, uid)
	if err != nil {
		return ref, err
	}
	ref.FolderID = folder
	if newUID > 0 {
		ref.LegacyUID = newUID
		ref.ExternalID = strconv.FormatUint(uint64(newUID), 10)
	}
	return ref, nil
}

func (a *Actions) DeleteMessage(ctx context.Context, ref connectors.MessageRef) error {
	uid, err := imapUID(ref)
	if err != nil {
		return err
	}
	mailbox := ref.FolderID
	if mailbox == "" {
		mailbox = a.account.Mailbox
	}
	return a.deleteMessage(ctx, mailbox, uid)
}

func (a *Actions) FlagMessage(ctx context.Context, ref connectors.MessageRef) error {
	uid, err := imapUID(ref)
	if err != nil {
		return err
	}
	mailbox := ref.FolderID
	if mailbox == "" {
		mailbox = a.account.Mailbox
	}
	return a.flagMessage(ctx, mailbox, uid)
}

func (a *Actions) BulkReleaseToInbox(ctx context.Context, refs []connectors.MessageRef) error {
	uids := make([]uint32, 0, len(refs))
	for _, ref := range refs {
		uid, err := imapUID(ref)
		if err != nil {
			return err
		}
		uids = append(uids, uid)
	}
	return a.bulkReleaseToInbox(ctx, uids)
}

func (a *Actions) BulkDeleteMessages(ctx context.Context, refs []connectors.MessageRef) error {
	if len(refs) == 0 {
		return nil
	}
	mailbox := refs[0].FolderID
	uids := make([]uint32, 0, len(refs))
	for _, ref := range refs {
		if ref.FolderID != mailbox {
			return fmt.Errorf("bulk imap delete requires one mailbox")
		}
		uid, err := imapUID(ref)
		if err != nil {
			return err
		}
		uids = append(uids, uid)
	}
	return a.bulkDeleteMessages(ctx, mailbox, uids)
}

// MoveToQuarantine moves uid from mailbox to the configured quarantine folder.
// Returns the new UID assigned by the server in the quarantine folder, the
// quarantine folder name, and any error. Callers persist both to keep the DB in
// sync; on error the reference is left unchanged instead of pointing at the
// source UID inside the destination folder.
func (a *Actions) moveToQuarantine(ctx context.Context, mailbox string, uid uint32) (newUID uint32, newMailbox string, err error) {
	err = withRetry(ctx, 3, 500*time.Millisecond, func() error {
		return a.withSelectedMailbox(ctx, mailbox, func(c *imapclient.Client) error {
			destUIDs, moveErr := a.moveUIDs(c, mailbox, imap.UIDSetNum(imap.UID(uid)), a.account.Quarantine, true)
			if moveErr != nil {
				return moveErr
			}
			if len(destUIDs) == 0 {
				return fmt.Errorf("move to %q returned no destination UID", a.account.Quarantine)
			}
			newUID = uint32(destUIDs[0].Start)
			return nil
		})
	})
	if err != nil {
		return 0, "", err
	}
	return newUID, a.account.Quarantine, nil
}

// moveUIDs moves uids from the selected mailbox to dest and returns the UIDs
// assigned in the destination when the server reports them.
//
// It never lets go-imap's MOVE fallback run: when MOVE is not supported,
// go-imap falls back to COPY + STORE \Deleted + EXPUNGE even if COPY failed,
// deleting mail that was never copied (emersion/go-imap#809). Instead COPY is
// issued first and the source is only flagged and expunged after it succeeded.
// A plain EXPUNGE is never used because it would also delete unrelated
// \Deleted messages, so the move is refused when UIDPLUS is unavailable.
func (a *Actions) moveUIDs(c *imapclient.Client, source string, uids imap.UIDSet, dest string, requireDestUIDs bool) (imap.UIDSet, error) {
	// COPYUID is only guaranteed with UIDPLUS/IMAP4rev2. When it may be absent,
	// remember Message-IDs so a copied message can be located in dest instead
	// of persisting the source UID as if it were a destination UID.
	var messageIDs map[imap.UID]string
	if !c.Caps().Has(imap.CapUIDPlus) && !c.Caps().Has(imap.CapIMAP4rev2) {
		messageIDs = a.messageIDs(c, uids)
	}

	if c.Caps().Has(imap.CapMove) {
		data, err := c.Move(uids, dest).Wait()
		if err != nil {
			return nil, err
		}
		destUIDs := numSetToUIDSet(data.DestUIDs)
		if len(destUIDs) == 0 && requireDestUIDs {
			found, err := a.relocateCopied(c, source, dest, uids, messageIDs)
			if err != nil {
				return nil, err
			}
			if len(found) == 0 {
				return nil, fmt.Errorf("server moved the message to %q without reporting a destination UID", dest)
			}
			return found, nil
		}
		return destUIDs, nil
	}

	if !c.Caps().Has(imap.CapUIDPlus) {
		return nil, fmt.Errorf("server supports neither MOVE nor UIDPLUS; refusing to move messages because a plain EXPUNGE could delete unrelated mail")
	}

	copyData, err := c.Copy(uids, dest).Wait()
	if err != nil {
		// The source is untouched: nothing is stored \Deleted or expunged.
		return nil, fmt.Errorf("copy to %q: %w", dest, err)
	}
	destUIDs := numSetToUIDSet(copyData.DestUIDs)
	if len(destUIDs) == 0 && requireDestUIDs {
		found, err := a.relocateCopied(c, source, dest, uids, messageIDs)
		if err != nil {
			return nil, err
		}
		if len(found) == 0 {
			// Keep the source intact rather than deleting a message whose copy
			// cannot be addressed in the destination.
			return nil, fmt.Errorf("copy to %q succeeded without a destination UID; source left untouched", dest)
		}
		destUIDs = found
	}

	storeData := &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Flags:  []imap.Flag{imap.FlagDeleted},
		Silent: true,
	}
	if err := c.Store(uids, storeData, nil).Close(); err != nil {
		return nil, fmt.Errorf("mark source \\Deleted: %w", err)
	}
	if err := c.UIDExpunge(uids).Close(); err != nil {
		return nil, fmt.Errorf("uid expunge source: %w", err)
	}
	return destUIDs, nil
}

// messageIDs fetches the Message-ID of each UID, used to find copied messages
// when the server does not return COPYUID.
func (a *Actions) messageIDs(c *imapclient.Client, uids imap.UIDSet) map[imap.UID]string {
	ids := make(map[imap.UID]string)
	messages, err := c.Fetch(uids, &imap.FetchOptions{UID: true, Envelope: true}).Collect()
	if err != nil {
		a.log.Debug("could not fetch Message-IDs before move", "account", a.account.Name, "err", err)
		return ids
	}
	for _, msg := range messages {
		if msg.Envelope != nil && msg.Envelope.MessageID != "" {
			ids[msg.UID] = msg.Envelope.MessageID
		}
	}
	return ids
}

// relocateCopied finds copied messages in dest by Message-ID and re-selects
// source so the caller can continue with STORE/EXPUNGE.
func (a *Actions) relocateCopied(c *imapclient.Client, source, dest string, sourceUIDs imap.UIDSet, messageIDs map[imap.UID]string) (imap.UIDSet, error) {
	if len(messageIDs) == 0 {
		return nil, nil
	}
	if _, err := c.Select(dest, nil).Wait(); err != nil {
		return nil, fmt.Errorf("select %q to locate copied message: %w", dest, err)
	}
	var found imap.UIDSet
	for _, messageID := range messageIDs {
		criteria := &imap.SearchCriteria{
			Header: []imap.SearchCriteriaHeaderField{{Key: "Message-ID", Value: messageID}},
		}
		data, err := c.UIDSearch(criteria, nil).Wait()
		if err != nil {
			return nil, fmt.Errorf("search %q for copied message: %w", dest, err)
		}
		for _, uid := range data.AllUIDs() {
			// Defensive: a destination search must never resolve to the
			// source message itself, which would persist the source UID.
			if sourceUIDs.Contains(uid) {
				continue
			}
			found.AddNum(uid)
		}
	}
	if _, err := c.Select(source, nil).Wait(); err != nil {
		return nil, fmt.Errorf("re-select %q: %w", source, err)
	}
	return found, nil
}

// numSetToUIDSet normalises a COPYUID/MOVEUID response set to a UIDSet.
func numSetToUIDSet(set imap.NumSet) imap.UIDSet {
	switch s := set.(type) {
	case imap.UIDSet:
		return s
	case imap.SeqSet:
		var out imap.UIDSet
		for _, r := range s {
			out.AddRange(imap.UID(r.Start), imap.UID(r.Stop))
		}
		return out
	}
	return nil
}

// MessageExists reports whether uid is present in mailbox.
// Exported so integration tests can verify the helper independently.
func (a *Actions) MessageExists(ctx context.Context, mailbox string, uid uint32) (bool, error) {
	var found bool
	err := a.withSelectedMailbox(ctx, mailbox, func(c *imapclient.Client) error {
		uidSet := imap.UIDSetNum(imap.UID(uid))
		criteria := &imap.SearchCriteria{UID: []imap.UIDSet{uidSet}}
		data, searchErr := c.UIDSearch(criteria, nil).Wait()
		if searchErr != nil {
			return searchErr
		}
		found = len(data.AllUIDs()) > 0
		return nil
	})
	return found, err
}

// releaseToInbox moves uid from the quarantine folder back to INBOX.
func (a *Actions) releaseToInbox(ctx context.Context, uid uint32) (newUID uint32, newMailbox string, err error) {
	err = withRetry(ctx, 3, 500*time.Millisecond, func() error {
		return a.withSelectedMailbox(ctx, a.account.Quarantine, func(c *imapclient.Client) error {
			destUIDs, moveErr := a.moveUIDs(c, a.account.Quarantine, imap.UIDSetNum(imap.UID(uid)), a.account.Mailbox, true)
			if moveErr != nil {
				return moveErr
			}
			if len(destUIDs) == 0 {
				return fmt.Errorf("move to %q returned no destination UID", a.account.Mailbox)
			}
			newUID = uint32(destUIDs[0].Start)
			return nil
		})
	})
	if err != nil {
		return 0, "", err
	}
	return newUID, a.account.Mailbox, nil
}

// DeleteMessage permanently removes uid from mailbox via \Deleted + UID EXPUNGE.
// UID EXPUNGE (RFC 4315 UIDPLUS) scopes the expunge to the target UID only,
// preventing accidental deletion of other \Deleted messages in the mailbox.
func (a *Actions) deleteMessage(ctx context.Context, mailbox string, uid uint32) error {
	return withRetry(ctx, 3, 500*time.Millisecond, func() error {
		return a.withSelectedMailbox(ctx, mailbox, func(c *imapclient.Client) error {
			return a.expungeUIDs(c, []imap.UID{imap.UID(uid)})
		})
	})
}

// FlagMessage sets the \Flagged flag on uid without moving it.
func (a *Actions) flagMessage(ctx context.Context, mailbox string, uid uint32) error {
	return withRetry(ctx, 3, 500*time.Millisecond, func() error {
		return a.withSelectedMailbox(ctx, mailbox, func(c *imapclient.Client) error {
			uidSet := imap.UIDSetNum(imap.UID(uid))
			flags := &imap.StoreFlags{
				Op:     imap.StoreFlagsAdd,
				Flags:  []imap.Flag{imap.FlagFlagged},
				Silent: true,
			}
			return c.Store(uidSet, flags, nil).Close()
		})
	})
}

// BulkReleaseToInbox moves all uids from the quarantine folder to INBOX in a single
// authenticated IMAP session, amortizing the TLS handshake + LOGIN cost.
func (a *Actions) bulkReleaseToInbox(ctx context.Context, uids []uint32) error {
	if len(uids) == 0 {
		return nil
	}
	uidList := make([]imap.UID, len(uids))
	for i, uid := range uids {
		uidList[i] = imap.UID(uid)
	}
	return withRetry(ctx, 3, 500*time.Millisecond, func() error {
		return a.withSelectedMailbox(ctx, a.account.Quarantine, func(c *imapclient.Client) error {
			for _, chunk := range uidSetChunks(uidList) {
				if _, err := a.moveUIDs(c, a.account.Quarantine, chunk, a.account.Mailbox, false); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

// BulkDeleteMessages flags all uids in mailbox as \Deleted and UID EXPUNGEs them
// in a single authenticated IMAP session.
func (a *Actions) bulkDeleteMessages(ctx context.Context, mailbox string, uids []uint32) error {
	if len(uids) == 0 {
		return nil
	}
	uidList := make([]imap.UID, len(uids))
	for i, uid := range uids {
		uidList[i] = imap.UID(uid)
	}
	return withRetry(ctx, 3, 500*time.Millisecond, func() error {
		return a.withSelectedMailbox(ctx, mailbox, func(c *imapclient.Client) error {
			return a.expungeUIDs(c, uidList)
		})
	})
}

// expungeUIDs marks uids \Deleted and removes exactly those messages, batching
// both commands so a large selection never produces an overlong command line.
func (a *Actions) expungeUIDs(c *imapclient.Client, uids []imap.UID) error {
	flags := &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Flags:  []imap.Flag{imap.FlagDeleted},
		Silent: true,
	}
	for _, chunk := range uidSetChunks(uids) {
		if err := c.Store(chunk, flags, nil).Close(); err != nil {
			return fmt.Errorf("store \\Deleted: %w", err)
		}
	}
	for _, chunk := range uidSetChunks(uids) {
		if err := c.UIDExpunge(chunk).Close(); err != nil {
			return err
		}
	}
	return nil
}

// EnsureFolderExists creates the quarantine folder if it does not exist.
func (a *Actions) EnsureFolderExists(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	pc, err := a.pool().acquire(ctx)
	if err != nil {
		return err
	}
	reusable := false
	defer func() { a.pool().release(pc, reusable) }()

	listData, err := pc.client.List("", a.account.Quarantine, nil).Collect()
	if err != nil {
		return fmt.Errorf("list folders: %w", err)
	}
	for _, mb := range listData {
		if mb.Mailbox == a.account.Quarantine {
			reusable = true
			return nil // already exists
		}
	}

	a.log.Info("creating quarantine folder", "account", a.account.Name, "folder", a.account.Quarantine)
	if err := pc.client.Create(a.account.Quarantine, nil).Wait(); err != nil {
		return err
	}
	reusable = true
	return nil
}

// withRetry calls fn up to attempts times, waiting delay*2^i between failures.
// It honors ctx: if cancelled during a backoff sleep it returns ctx.Err() immediately.
func withRetry(ctx context.Context, attempts int, delay time.Duration, fn func() error) error {
	var err error
	for i := 0; i < attempts; i++ {
		if err = fn(); err == nil {
			return nil
		}
		if i < attempts-1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay * (1 << uint(i))):
			}
		}
	}
	return err
}

// withSelectedMailbox borrows a pooled connection, selects mailbox, runs fn,
// then returns the connection for reuse (or closes it when the attempt failed).
func (a *Actions) withSelectedMailbox(ctx context.Context, mailbox string, fn func(*imapclient.Client) error) error {
	ctx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	pc, err := a.pool().acquire(ctx)
	if err != nil {
		return err
	}
	reusable := false
	defer func() { a.pool().release(pc, reusable) }()

	selectData, err := pc.client.Select(mailbox, nil).Wait()
	if err != nil {
		return fmt.Errorf("select %s: %w", mailbox, err)
	}
	// UIDs stored in the database are only valid for the generation they were
	// observed in. After a UIDVALIDITY change they may address completely
	// different messages, so refuse the action instead of moving or deleting
	// the wrong mail.
	if previous, changed := uidValidity.observe(a.account.Name, mailbox, selectData.UIDValidity); changed {
		a.log.Error("IMAP UIDVALIDITY changed; refusing UID-based action",
			"account", a.account.Name, "mailbox", mailbox, "previous", previous, "current", selectData.UIDValidity)
		return fmt.Errorf("uidvalidity for %q changed (%d -> %d); refusing UID-based action", mailbox, previous, selectData.UIDValidity)
	}
	if err := fn(pc.client); err != nil {
		return err
	}
	reusable = true
	return nil
}

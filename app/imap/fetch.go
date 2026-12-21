package imap

import (
	"context"
	"errors"
	"io"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

// errMessageTooLarge is returned when a message body exceeds the configured
// limit. The body has been drained from the connection, so the FETCH command
// can continue with the next message.
var errMessageTooLarge = errors.New("message exceeds the configured size limit")

// fetchMessageSizes streams RFC822.SIZE for every message in set. No body
// literal is requested, so memory stays proportional to the UID count. Sizes
// allow callers to skip oversized messages before fetching their bodies.
func fetchMessageSizes(c *imapclient.Client, set imap.UIDSet) (map[imap.UID]int64, error) {
	sizes := make(map[imap.UID]int64)
	cmd := c.Fetch(set, &imap.FetchOptions{UID: true, RFC822Size: true})
	for {
		data := cmd.Next()
		if data == nil {
			break
		}
		msg, err := data.Collect()
		if err != nil {
			cmd.Close() //nolint:errcheck
			return nil, err
		}
		if msg.UID != 0 {
			sizes[msg.UID] = msg.RFC822Size
		}
	}
	return sizes, cmd.Close()
}

// readFetchedMessage consumes one message from a FETCH response, returning its
// UID and the body section bytes. The body is read at most limit bytes (0 =
// unlimited) and at most the budget's capacity is reserved before reading.
// held is the number of budget bytes the caller must release once the body is
// no longer referenced, also when err is non-nil.
//
// The whole message is always consumed so FetchCommand.Next can advance.
func readFetchedMessage(ctx context.Context, data *imapclient.FetchMessageData, budget *byteBudget, limit int64) (uid uint32, raw []byte, held int64, err error) {
	var gotBody bool
	for {
		item := data.Next()
		if item == nil {
			return uid, raw, held, nil
		}
		switch item := item.(type) {
		case imapclient.FetchItemDataUID:
			uid = uint32(item.UID)
		case imapclient.FetchItemDataBodySection:
			if gotBody {
				continue // only the first section was requested
			}
			gotBody = true
			if item.Literal == nil {
				continue
			}
			size := item.Literal.Size()
			if limit > 0 && size > limit {
				// Never buffer an oversized body: discard it off the wire.
				io.Copy(io.Discard, item.Literal) //nolint:errcheck
				return uid, nil, held, errMessageTooLarge
			}
			if acquireErr := budget.acquire(ctx, size); acquireErr != nil {
				io.Copy(io.Discard, item.Literal) //nolint:errcheck
				return uid, nil, held, acquireErr
			}
			held = size
			raw, err = readLiteral(item.Literal, limit)
			if err != nil {
				return uid, nil, held, err
			}
		}
	}
}

// readLiteral reads lit, enforcing limit (0 = unlimited). On overflow the rest
// of the literal is drained and errMessageTooLarge is returned.
func readLiteral(lit imap.LiteralReader, limit int64) ([]byte, error) {
	var r io.Reader = lit
	if limit > 0 {
		r = io.LimitReader(lit, limit+1)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if limit > 0 && int64(len(raw)) > limit {
		io.Copy(io.Discard, lit) //nolint:errcheck
		return nil, errMessageTooLarge
	}
	return raw, nil
}

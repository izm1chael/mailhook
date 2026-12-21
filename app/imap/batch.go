package imap

import (
	"strconv"

	"github.com/emersion/go-imap/v2"
)

// maxUIDSetBytes bounds the UID-set portion of a single command line. RFC 7162
// §4 allows servers to reject long command lines, and Gmail, Exchange, Dovecot
// and MDaemon do so with BAD once a command exceeds their limit (commonly
// 8 KiB). Splitting keeps every UID FETCH/STORE/EXPUNGE well below that.
const maxUIDSetBytes = 8 * 1024

// uidSetChunks splits uids into UID sets whose wire form stays within
// maxUIDSetBytes. Consecutive UIDs are compressed into ranges by UIDSet, so the
// conservative per-UID estimate can only over-split, never produce an overlong
// command.
func uidSetChunks(uids []imap.UID) []imap.UIDSet {
	if len(uids) == 0 {
		return nil
	}
	var (
		chunks []imap.UIDSet
		cur    imap.UIDSet
		size   int
	)
	for _, uid := range uids {
		// Upper bound of this UID's encoded contribution: its digits plus a
		// separator. Merging it into an existing range only makes it shorter.
		n := len(strconv.FormatUint(uint64(uid), 10)) + 1
		if size > 0 && size+n > maxUIDSetBytes {
			chunks = append(chunks, cur)
			cur, size = nil, 0
		}
		cur.AddNum(uid)
		size += n
	}
	return append(chunks, cur)
}

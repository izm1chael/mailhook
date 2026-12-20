package imap

import (
	"math/rand/v2"
	"testing"

	"github.com/emersion/go-imap/v2"
)

// TestUIDSetChunksSmallInput checks that ordinary UID lists stay in one chunk.
func TestUIDSetChunksSmallInput(t *testing.T) {
	if got := uidSetChunks(nil); got != nil {
		t.Fatalf("uidSetChunks(nil) = %v, want nil", got)
	}
	uids := []imap.UID{3, 1, 2, 10}
	chunks := uidSetChunks(uids)
	if len(chunks) != 1 {
		t.Fatalf("got %d chunks for a small input, want 1", len(chunks))
	}
	if got, want := chunks[0].String(), imap.UIDSetNum(uids...).String(); got != want {
		t.Fatalf("chunk = %q, want %q", got, want)
	}
}

// TestUIDSetChunksBoundsCommandLine verifies every chunk fits the 8 KiB budget
// and that no UID is lost or duplicated when splitting.
func TestUIDSetChunksBoundsCommandLine(t *testing.T) {
	cases := map[string][]imap.UID{
		"sequential": func() []imap.UID {
			uids := make([]imap.UID, 100_000)
			for i := range uids {
				uids[i] = imap.UID(i + 1)
			}
			return uids
		}(),
		"sparse": func() []imap.UID {
			rng := rand.New(rand.NewPCG(1, 2))
			uids := make([]imap.UID, 50_000)
			for i := range uids {
				uids[i] = imap.UID(rng.Uint32N(1<<31-1) + 1)
			}
			return uids
		}(),
	}

	for name, uids := range cases {
		t.Run(name, func(t *testing.T) {
			chunks := uidSetChunks(uids)
			if len(chunks) < 2 {
				t.Fatalf("got %d chunk(s); expected the input to be split", len(chunks))
			}
			var total int
			for i, chunk := range chunks {
				if n := len(chunk.String()); n > maxUIDSetBytes {
					t.Fatalf("chunk %d is %d bytes, exceeds the %d byte budget", i, n, maxUIDSetBytes)
				}
				nums, ok := chunk.Nums()
				if !ok {
					t.Fatalf("chunk %d contains dynamic numbers", i)
				}
				total += len(nums)
			}
			if total != len(uids) {
				t.Fatalf("split lost UIDs: %d across chunks, want %d", total, len(uids))
			}
		})
	}
}

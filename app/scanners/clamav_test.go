package scanners

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/pipeline"
)

// startFakeClamd runs a minimal clamd lookalike. handle is called per
// connection with a 1-based connection number.
func startFakeClamd(t *testing.T, handle func(conn net.Conn, n int)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	var count atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n := int(count.Add(1))
			go func() {
				defer conn.Close()
				handle(conn, n)
			}()
		}
	}()
	return ln.Addr().String()
}

// serveClamdStream consumes the zINSTREAM command and its framing
// ([4-byte len][data]...[0]) and replies with the given NUL-terminated line.
func serveClamdStream(c net.Conn, reply string) error {
	br := bufio.NewReader(c)
	if _, err := br.ReadString('\x00'); err != nil { // zINSTREAM command
		return err
	}
	for {
		var n uint32
		if err := binary.Read(br, binary.BigEndian, &n); err != nil {
			return err
		}
		if n == 0 {
			break
		}
		if _, err := io.CopyN(io.Discard, br, int64(n)); err != nil {
			return err
		}
	}
	_, err := fmt.Fprint(c, reply)
	return err
}

func TestClamAV_AttachmentScanErrorPropagates(t *testing.T) {
	addr := startFakeClamd(t, func(conn net.Conn, n int) {
		if n != 1 {
			// Second connection (attachment): hang up without a response.
			return
		}
		serveClamdStream(conn, "stream: OK\x00") //nolint:errcheck
	})

	c := NewClamAV(addr, newTestLogger())
	email := &pipeline.Email{
		Raw: []byte("raw message"),
		Attachments: []pipeline.Attachment{
			{Filename: "payload.exe", Raw: []byte("payload")},
		},
	}
	res := c.Scan(context.Background(), email)
	if res.Verdict != "error" {
		t.Errorf("Verdict = %q, want \"error\" when an attachment cannot be scanned", res.Verdict)
	}
}

func TestClamAV_DialDeadlineFromContext(t *testing.T) {
	// The server accepts and then stalls. The connection deadline must come
	// from ctx, not a fresh 30s per-connection budget.
	addr := startFakeClamd(t, func(conn net.Conn, n int) {
		io.Copy(io.Discard, conn) //nolint:errcheck
	})

	c := NewClamAV(addr, newTestLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	res := c.Scan(ctx, &pipeline.Email{Raw: []byte("raw message")})
	elapsed := time.Since(start)

	if elapsed > 5*time.Second {
		t.Errorf("scan took %v; connection deadline should follow the context", elapsed)
	}
	if res.Verdict != "error" {
		t.Errorf("Verdict = %q, want \"error\" after deadline", res.Verdict)
	}
}

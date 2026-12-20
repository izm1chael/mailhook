package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// ─── Minimal in-process SMTP server ─────────────────────────────────────────

type receivedMail struct {
	from string
	to   []string
	data []byte
}

type testSMTPServer struct {
	ln   net.Listener
	mu   sync.Mutex
	msgs []receivedMail
	wg   sync.WaitGroup
}

func startTestSMTPServer(t *testing.T) *testSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &testSMTPServer{ln: ln}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.handle(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *testSMTPServer) addr() string { return s.ln.Addr().String() }

func (s *testSMTPServer) messages() []receivedMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]receivedMail(nil), s.msgs...)
}

func envelopeAddress(line string) string {
	if i := strings.Index(line, "<"); i >= 0 {
		if j := strings.Index(line[i:], ">"); j >= 0 {
			return line[i+1 : i+j]
		}
	}
	if i := strings.Index(line, ":"); i >= 0 {
		return strings.TrimSpace(line[i+1:])
	}
	return ""
}

// handle speaks just enough SMTP for net/smtp: EHLO/HELO, MAIL, RCPT, DATA, QUIT.
func (s *testSMTPServer) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)
	reply := func(line string) {
		_, _ = bw.WriteString(line + "\r\n")
		_ = bw.Flush()
	}

	reply("220 mailsim.test ESMTP")
	var cur receivedMail
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO"):
			_, _ = bw.WriteString("250-mailsim.test\r\n250-SIZE 10485760\r\n250 HELP\r\n")
			_ = bw.Flush()
		case strings.HasPrefix(upper, "HELO"):
			reply("250 mailsim.test")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			cur = receivedMail{from: envelopeAddress(line)}
			reply("250 2.1.0 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			cur.to = append(cur.to, envelopeAddress(line))
			reply("250 2.1.5 OK")
		case upper == "DATA":
			reply("354 End data with <CR><LF>.<CR><LF>")
			var data bytes.Buffer
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" || l == ".\n" {
					break
				}
				if strings.HasPrefix(l, "..") {
					l = l[1:] // undo dot-stuffing
				}
				data.WriteString(l)
			}
			cur.data = data.Bytes()
			s.mu.Lock()
			s.msgs = append(s.msgs, cur)
			s.mu.Unlock()
			reply("250 2.0.0 OK queued")
		case upper == "RSET":
			cur = receivedMail{}
			reply("250 OK")
		case upper == "NOOP":
			reply("250 OK")
		case upper == "QUIT":
			reply("221 2.0.0 Bye")
			return
		default:
			reply("250 OK")
		}
	}
}

// ─── Tests ─────────────────────────────────────────────────────────────────

func TestSendToInProcessSMTPServer(t *testing.T) {
	srv := startTestSMTPServer(t)
	var stdout, stderr bytes.Buffer

	code := run(context.Background(), []string{
		"-smtp", srv.addr(),
		"-from", "sim@example.com",
		"-to", "user1@localhost",
		"-n", "4",
		"-seed", "11",
		"-category", "clean",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code %d, stderr:\n%s", code, stderr.String())
	}

	msgs := srv.messages()
	if len(msgs) != 4 {
		t.Fatalf("server received %d messages, want 4", len(msgs))
	}
	ids := make(map[string]bool)
	for i, m := range msgs {
		if m.from != "sim@example.com" {
			t.Errorf("message %d envelope from %q", i, m.from)
		}
		if len(m.to) != 1 || m.to[0] != "user1@localhost" {
			t.Errorf("message %d envelope to %v", i, m.to)
		}
		text := string(m.data)
		if !strings.Contains(text, "Subject: ") || !strings.Contains(text, "Message-ID: ") {
			t.Errorf("message %d is missing core headers:\n%s", i, text)
		}
		id := headerOf(text, "Message-ID")
		if id == "" || ids[id] {
			t.Errorf("message %d has missing/duplicate Message-ID %q", i, id)
		}
		ids[id] = true
	}
	if !strings.Contains(stdout.String(), "mailsim summary") {
		t.Errorf("summary missing from stdout:\n%s", stdout.String())
	}
}

func headerOf(raw, name string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(strings.ToLower(line), strings.ToLower(name)+":") {
			return strings.TrimSpace(line[len(name)+1:])
		}
	}
	return ""
}

func TestRateLimiting(t *testing.T) {
	srv := startTestSMTPServer(t)
	var stdout, stderr bytes.Buffer

	start := time.Now()
	code := run(context.Background(), []string{
		"-smtp", srv.addr(),
		"-n", "4",
		"-rate", "20", // 4 messages => 3 gaps of 50ms
		"-seed", "3",
		"-category", "bec",
	}, &stdout, &stderr)
	elapsed := time.Since(start)

	if code != 0 {
		t.Fatalf("exit code %d, stderr:\n%s", code, stderr.String())
	}
	// Lower bound only: slow CI can make this longer, but never shorter when
	// pacing is applied.
	if elapsed < 100*time.Millisecond {
		t.Fatalf("rate limiting not applied: 4 msgs at 20/s took %s", elapsed)
	}
	if got := len(srv.messages()); got != 4 {
		t.Fatalf("server received %d messages, want 4", got)
	}
}

func TestDryRunDoesNotConnect(t *testing.T) {
	// Reserve an ephemeral port, then close it so any connection attempt fails.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"-dry-run",
		"-smtp", addr,
		"-n", "3",
		"-seed", "7",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("dry run tried to connect (exit %d), stderr:\n%s", code, stderr.String())
	}

	out := stdout.String()
	if got := strings.Count(out, "── message "); got != 3 {
		t.Errorf("printed %d EMLs, want 3", got)
	}
	for _, want := range []string{"From: ", "Subject: ", "Message-ID: ", "mailsim summary", "seed:       7"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run output missing %q", want)
		}
	}
}

func TestDryRunJSONSummary(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"-dry-run", "-json", "-n", "5", "-seed", "21", "-category", "dmarc-report",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code %d, stderr:\n%s", code, stderr.String())
	}

	var got summary
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", err, stdout.String())
	}
	if !got.DryRun || got.Seed != 21 || got.Requested != 5 || got.Processed != 5 || got.Sent != 0 {
		t.Fatalf("unexpected summary: %+v", got)
	}
	if got.Categories[CatDMARC] == nil || got.Categories[CatDMARC].Generated != 5 {
		t.Fatalf("category counts missing: %+v", got.Categories)
	}
}

func TestSendFailureExitsNonZero(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"-smtp", addr, "-n", "2", "-seed", "1", "-category", "dga",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit code %d, want 1 (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "failed") {
		t.Errorf("summary does not report failures:\n%s", stdout.String())
	}
}

// TestSendContextCancellation verifies that a cancelled context aborts an
// in-flight SMTP conversation instead of waiting for the per-message timeout.
func TestSendContextCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		<-release // hold the connection open without speaking SMTP
	}()
	t.Cleanup(func() {
		close(release)
		_ = ln.Close()
		<-done
	})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	code := run(ctx, []string{
		"-smtp", ln.Addr().String(), "-n", "1", "-seed", "1", "-timeout", "10s",
	}, io.Discard, io.Discard)
	elapsed := time.Since(start)

	if code != 130 {
		t.Fatalf("exit code %d, want 130 (interrupted)", code)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("cancellation took %s; context was not honored during the send", elapsed)
	}
}

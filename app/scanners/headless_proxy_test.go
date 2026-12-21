package scanners

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ── helpers ─────────────────────────────────────────────────────────────────

func testProxySettings() headlessProxySettings {
	return headlessProxySettings{Log: newTestLogger()}
}

// proxyConnect sends a CONNECT and returns the connection, the buffered reader
// positioned after the response headers, and the status line.
func proxyConnect(t *testing.T, proxyAddr, authority string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT status: %v", err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	return conn, br, strings.TrimSpace(status)
}

// startEchoListener accepts connections and echoes every byte back.
func startEchoListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln
}

// startPushListener accepts connections and immediately writes n bytes.
func startPushListener(t *testing.T, n int) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen push: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = conn.Write(make([]byte, n))
				time.Sleep(2 * time.Second)
			}()
		}
	}()
	return ln
}

type recordingResolver struct {
	mu      sync.Mutex
	calls   []string
	answers map[string][][]net.IP // host -> answer per call
	err     error
}

func (r *recordingResolver) resolve(_ context.Context, host string) ([]net.IP, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, host)
	if r.err != nil {
		return nil, r.err
	}
	answers := r.answers[host]
	if len(answers) == 0 {
		return nil, errors.New("no answer")
	}
	answer := answers[0]
	if len(answers) > 1 {
		r.answers[host] = answers[1:]
	}
	return answer, nil
}

func (r *recordingResolver) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

type recordingDialer struct {
	mu    sync.Mutex
	addrs []string
}

func (d *recordingDialer) dial(_ context.Context, _, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	return nil, errors.New("dial refused by test")
}

func (d *recordingDialer) recorded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

func mustParseIPs(t *testing.T, values ...string) []net.IP {
	t.Helper()
	ips := make([]net.IP, len(values))
	for i, value := range values {
		ips[i] = net.ParseIP(value)
		if ips[i] == nil {
			t.Fatalf("bad IP %q", value)
		}
	}
	return ips
}

// ── tests ───────────────────────────────────────────────────────────────────

func TestHeadlessProxy_LoopbackRejectedByDefault(t *testing.T) {
	p, err := newHeadlessProxy(testProxySettings())
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	_, _, status := proxyConnect(t, p.Addr(), "127.0.0.1:80")
	if !strings.Contains(status, "403") {
		t.Fatalf("status = %q, want 403 for loopback", status)
	}
}

func TestHeadlessProxy_AllowlistedLoopbackTunnelEchoes(t *testing.T) {
	echo := startEchoListener(t)
	settings := testProxySettings()
	settings.AllowedHosts = map[string]struct{}{"127.0.0.1": {}}
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	conn, br, status := proxyConnect(t, p.Addr(), echo.Addr().String())
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q, want 200", status)
	}
	if _, err := conn.Write([]byte("hello tunnel")); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	want := "hello tunnel"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read through tunnel: %v", err)
	}
	if string(got) != want {
		t.Fatalf("echo = %q, want %q", got, want)
	}
}

func TestHeadlessProxy_NonPublicLiteralRejected(t *testing.T) {
	p, err := newHeadlessProxy(testProxySettings())
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	for _, authority := range []string{
		"169.254.169.254:80",
		"10.0.0.1:443",
		"[::1]:80",
		"192.168.1.1:443",
	} {
		t.Run(authority, func(t *testing.T) {
			_, _, status := proxyConnect(t, p.Addr(), authority)
			if !strings.Contains(status, "403") {
				t.Fatalf("status = %q, want 403", status)
			}
		})
	}
}

func TestHeadlessProxy_DialsResolvedIPOnce(t *testing.T) {
	resolver := &recordingResolver{answers: map[string][][]net.IP{
		"evil.test": {mustParseIPs(t, "8.8.8.8")},
	}}
	dialer := &recordingDialer{}
	settings := testProxySettings()
	settings.Resolve = resolver.resolve
	settings.Dial = dialer.dial
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	_, _, status := proxyConnect(t, p.Addr(), "evil.test:443")
	if !strings.Contains(status, "502") {
		t.Fatalf("status = %q, want 502 after the test dialer refuses", status)
	}
	if got := resolver.callCount(); got != 1 {
		t.Fatalf("resolver calls = %d, want exactly 1", got)
	}
	addrs := dialer.recorded()
	if len(addrs) != 1 || addrs[0] != "8.8.8.8:443" {
		t.Fatalf("dialed %v, want [8.8.8.8:443] (the IP, never the hostname)", addrs)
	}
}

func TestHeadlessProxy_DNSRebindingNeverSecondResolution(t *testing.T) {
	// The second answer would be private: if the proxy resolved again after
	// validation (the classic rebinding window) the dial would hit it.
	resolver := &recordingResolver{answers: map[string][][]net.IP{
		"rebind.test": {
			mustParseIPs(t, "8.8.8.8"),
			mustParseIPs(t, "10.0.0.1"),
		},
	}}
	dialer := &recordingDialer{}
	settings := testProxySettings()
	settings.Resolve = resolver.resolve
	settings.Dial = dialer.dial
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	_, _, _ = proxyConnect(t, p.Addr(), "rebind.test:443")
	if got := resolver.callCount(); got != 1 {
		t.Fatalf("resolver calls = %d, want 1 (no rebinding window)", got)
	}
	addrs := dialer.recorded()
	if len(addrs) != 1 || addrs[0] != "8.8.8.8:443" {
		t.Fatalf("dialed %v, want the first validated answer", addrs)
	}
}

func TestHeadlessProxy_MixedPublicPrivateAnswerRejected(t *testing.T) {
	resolver := &recordingResolver{answers: map[string][][]net.IP{
		"mixed.test": {mustParseIPs(t, "8.8.8.8", "10.0.0.1")},
	}}
	dialer := &recordingDialer{}
	settings := testProxySettings()
	settings.Resolve = resolver.resolve
	settings.Dial = dialer.dial
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	_, _, status := proxyConnect(t, p.Addr(), "mixed.test:443")
	if !strings.Contains(status, "403") {
		t.Fatalf("status = %q, want 403: every resolved address must be public", status)
	}
	if addrs := dialer.recorded(); len(addrs) != 0 {
		t.Fatalf("dialed %v, want no dial for a mixed answer", addrs)
	}
}

func TestHeadlessProxy_PortPolicy(t *testing.T) {
	resolver := &recordingResolver{answers: map[string][][]net.IP{
		"example.com": {mustParseIPs(t, "8.8.8.8")},
	}}
	dialer := &recordingDialer{}
	settings := testProxySettings()
	settings.Resolve = resolver.resolve
	settings.Dial = dialer.dial
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	// Non-standard port on a non-allowlisted host: rejected before resolution.
	_, _, status := proxyConnect(t, p.Addr(), "example.com:8080")
	if !strings.Contains(status, "403") {
		t.Fatalf("status = %q, want 403 for port 8080", status)
	}
	if got := resolver.callCount(); got != 0 {
		t.Fatalf("resolver calls = %d, want 0: the port check runs first", got)
	}

	// Port 80 is the default and passes.
	_, _, status = proxyConnect(t, p.Addr(), "example.com:80")
	if !strings.Contains(status, "502") {
		t.Fatalf("status = %q, want 502 (dial refused by test)", status)
	}
	addrs := dialer.recorded()
	if len(addrs) != 1 || addrs[0] != "8.8.8.8:80" {
		t.Fatalf("dialed %v, want [8.8.8.8:80]", addrs)
	}
}

func TestHeadlessProxy_AllowlistedHostBypassesPortPolicy(t *testing.T) {
	echo := startEchoListener(t)
	settings := testProxySettings()
	settings.AllowedHosts = map[string]struct{}{"127.0.0.1": {}}
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	_, port, err := net.SplitHostPort(echo.Addr().String())
	if err != nil {
		t.Fatalf("split echo addr: %v", err)
	}
	if port == "80" || port == "443" {
		t.Skip("ephemeral port happened to be 80/443")
	}
	_, _, status := proxyConnect(t, p.Addr(), echo.Addr().String())
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q, want 200: allowlisted hosts bypass the port policy", status)
	}
}

func TestHeadlessProxy_MalformedAuthority(t *testing.T) {
	p, err := newHeadlessProxy(testProxySettings())
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	for _, authority := range []string{":443", "example.com:notaport", "[::1", "user@example.com:443"} {
		t.Run(authority, func(t *testing.T) {
			_, _, status := proxyConnect(t, p.Addr(), authority)
			if !strings.Contains(status, "400") {
				t.Fatalf("status = %q, want 400", status)
			}
		})
	}
}

func TestHeadlessProxy_OversizedHeadersRejected(t *testing.T) {
	p, err := newHeadlessProxy(testProxySettings())
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	conn, err := net.DialTimeout("tcp", p.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Big: %s\r\n\r\n",
		strings.Repeat("a", headlessProxyMaxHeaderBytes+4096))
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(status, "431") {
		t.Fatalf("status = %q, want 431", status)
	}
}

func TestHeadlessProxy_PageByteBudgetCutoff(t *testing.T) {
	push := startPushListener(t, 4096)
	settings := testProxySettings()
	settings.AllowedHosts = map[string]struct{}{"127.0.0.1": {}}
	settings.PageBudget = 10
	settings.TunnelBudget = 1 << 20
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	_, br, status := proxyConnect(t, p.Addr(), push.Addr().String())
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q, want 200", status)
	}
	data, _ := io.ReadAll(br)
	if len(data) != 10 {
		t.Fatalf("read %d bytes, want exactly the 10-byte page budget", len(data))
	}
}

func TestHeadlessProxy_TunnelByteBudgetCutoff(t *testing.T) {
	push := startPushListener(t, 4096)
	settings := testProxySettings()
	settings.AllowedHosts = map[string]struct{}{"127.0.0.1": {}}
	settings.PageBudget = 1 << 20
	settings.TunnelBudget = 7
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	_, br, status := proxyConnect(t, p.Addr(), push.Addr().String())
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q, want 200", status)
	}
	data, _ := io.ReadAll(br)
	if len(data) != 7 {
		t.Fatalf("read %d bytes, want exactly the 7-byte tunnel budget", len(data))
	}
}

func TestHeadlessProxy_BlockedHostsBounded(t *testing.T) {
	p, err := newHeadlessProxy(testProxySettings())
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	for i := 0; i < 15; i++ {
		p.recordBlocked(fmt.Sprintf("host%d.test", i), "test")
	}
	p.recordBlocked("host0.test", "duplicate")
	blocked := p.BlockedHosts()
	if len(blocked) != headlessProxyMaxBlockedHosts {
		t.Fatalf("blocked hosts = %d, want %d", len(blocked), headlessProxyMaxBlockedHosts)
	}
	if blocked[0] != "host0.test" {
		t.Fatalf("first blocked host = %q, want host0.test", blocked[0])
	}
}

func TestHeadlessProxy_PeerCheck(t *testing.T) {
	for _, tc := range []struct {
		peer string
		want bool
	}{
		{"127.0.0.1:1234", true},
		{"[::1]:1234", true},
		{"192.0.2.10:1234", false},
		{"not-an-address", false},
	} {
		if got := headlessPeerAllowed(tc.peer); got != tc.want {
			t.Errorf("headlessPeerAllowed(%q) = %v, want %v", tc.peer, got, tc.want)
		}
	}
}

func TestHeadlessProxy_ForwardAbsoluteURI(t *testing.T) {
	var gotProxyAuth, gotKeep atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProxyAuth.Store(r.Header.Get("Proxy-Authorization"))
		gotKeep.Store(r.Header.Get("X-Keep"))
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("forwarded"))
	}))
	t.Cleanup(srv.Close)

	settings := testProxySettings()
	settings.AllowedHosts = map[string]struct{}{"127.0.0.1": {}}
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	conn, err := net.DialTimeout("tcp", p.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	fmt.Fprintf(conn, "GET http://127.0.0.1:%s/hello HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nX-Keep: yes\r\nProxy-Authorization: secret\r\n\r\n", port, port)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "forwarded" {
		t.Fatalf("response = %d %q, want 200 forwarded", resp.StatusCode, body)
	}
	if got := gotProxyAuth.Load(); got != "" {
		t.Errorf("Proxy-Authorization leaked upstream: %v", got)
	}
	if got := gotKeep.Load(); got != "yes" {
		t.Errorf("X-Keep = %v, want yes", got)
	}
}

func TestHeadlessProxy_ForwardPrivateHostRejected(t *testing.T) {
	settings := testProxySettings()
	resolver := &recordingResolver{answers: map[string][][]net.IP{
		"internal.test": {mustParseIPs(t, "10.0.0.1")},
	}}
	settings.Resolve = resolver.resolve
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	conn, err := net.DialTimeout("tcp", p.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET http://internal.test/ HTTP/1.1\r\nHost: internal.test\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

func TestHeadlessProxy_IdleTunnelClosed(t *testing.T) {
	echo := startEchoListener(t)
	settings := testProxySettings()
	settings.AllowedHosts = map[string]struct{}{"127.0.0.1": {}}
	settings.IdleTimeout = 150 * time.Millisecond
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	conn, br, status := proxyConnect(t, p.Addr(), echo.Addr().String())
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q, want 200", status)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("idle tunnel stayed open")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("idle tunnel closed after %v, want ~150ms", elapsed)
	}
}

func TestHeadlessProxy_TunnelLifetimeClosed(t *testing.T) {
	echo := startEchoListener(t)
	settings := testProxySettings()
	settings.AllowedHosts = map[string]struct{}{"127.0.0.1": {}}
	settings.IdleTimeout = 5 * time.Second
	settings.TunnelLifetime = 150 * time.Millisecond
	p, err := newHeadlessProxy(settings)
	if err != nil {
		t.Fatalf("newHeadlessProxy: %v", err)
	}
	defer p.Close()

	conn, br, status := proxyConnect(t, p.Addr(), echo.Addr().String())
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q, want 200", status)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("tunnel outlived its absolute lifetime")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("tunnel closed after %v, want ~150ms", elapsed)
	}
}

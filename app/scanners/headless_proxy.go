package scanners

// SSRF-guarding HTTP proxy for the headless browser.
//
// The browser is confined to a loopback-only CONNECT/forward proxy and is
// given --host-resolver-rules="MAP * ~NOTFOUND", so it can never resolve or
// connect to anything itself: every outbound connection is made by this
// process after the target hostname has been resolved exactly once and every
// resolved address validated with util.IsPublicIP. An exact-host allowlist
// (tests, self-hosted pages) exempts a host from the address and port checks.
//
// The proxy also bounds the damage a hostile page can do: 32 concurrent
// tunnels, a 16 MiB budget per tunnel, a 64 MiB budget per page, a 64 KiB
// header limit, a 5 s idle deadline per direction and a 15 s absolute tunnel
// lifetime. Blocked hosts are logged at most 10 times per page.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/izm1chael/mailhook/util"
)

const (
	headlessProxyMaxHeaderBytes  = 64 << 10
	headlessProxyMaxTunnels      = 32
	headlessProxyTunnelBudget    = 16 << 20
	headlessProxyPageBudget      = 64 << 20
	headlessProxyIdleTimeout     = 5 * time.Second
	headlessProxyTunnelLifetime  = 15 * time.Second
	headlessProxyMaxBlockedHosts = 10
	headlessProxyReadBuffer      = 32 << 10
)

// headlessResolver resolves a hostname to its addresses. It is injectable so
// tests can prove the proxy resolves exactly once and never trusts a second
// answer (DNS rebinding).
type headlessResolver func(ctx context.Context, host string) ([]net.IP, error)

// headlessDialer opens the TCP connection to an already validated address.
type headlessDialer func(ctx context.Context, network, addr string) (net.Conn, error)

// headlessProxySettings configures one proxy instance. Zero values fall back
// to the production defaults.
type headlessProxySettings struct {
	AllowedHosts   map[string]struct{}
	Log            *slog.Logger
	Resolve        headlessResolver
	Dial           headlessDialer
	PageBudget     int64
	TunnelBudget   int64
	MaxTunnels     int
	IdleTimeout    time.Duration
	TunnelLifetime time.Duration
}

func (s *headlessProxySettings) applyDefaults() {
	if s.Resolve == nil {
		s.Resolve = func(ctx context.Context, host string) ([]net.IP, error) {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			ips := make([]net.IP, 0, len(addrs))
			for _, addr := range addrs {
				ips = append(ips, addr.IP)
			}
			return ips, nil
		}
	}
	if s.Dial == nil {
		dialer := &net.Dialer{}
		s.Dial = dialer.DialContext
	}
	if s.PageBudget <= 0 {
		s.PageBudget = headlessProxyPageBudget
	}
	if s.TunnelBudget <= 0 {
		s.TunnelBudget = headlessProxyTunnelBudget
	}
	if s.MaxTunnels <= 0 {
		s.MaxTunnels = headlessProxyMaxTunnels
	}
	if s.IdleTimeout <= 0 {
		s.IdleTimeout = headlessProxyIdleTimeout
	}
	if s.TunnelLifetime <= 0 {
		s.TunnelLifetime = headlessProxyTunnelLifetime
	}
	if s.AllowedHosts == nil {
		s.AllowedHosts = map[string]struct{}{}
	}
}

// headlessProxy is a loopback-only forward/CONNECT proxy.
type headlessProxy struct {
	settings   headlessProxySettings
	listener   net.Listener
	server     *http.Server
	tunnels    chan struct{}
	pageBudget atomic.Int64
	transport  *http.Transport

	blockedMu  sync.Mutex
	blocked    []string
	blockedSet map[string]struct{}

	closeOnce sync.Once
}

// newHeadlessProxy starts the listener on 127.0.0.1:0. The caller must Close
// it.
func newHeadlessProxy(settings headlessProxySettings) (*headlessProxy, error) {
	settings.applyDefaults()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("headless proxy listen: %w", err)
	}
	p := &headlessProxy{
		settings:   settings,
		listener:   ln,
		tunnels:    make(chan struct{}, settings.MaxTunnels),
		blockedSet: make(map[string]struct{}),
	}
	p.pageBudget.Store(settings.PageBudget)
	p.transport = &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 10 * time.Second,
		ForceAttemptHTTP2:     false,
		DialContext:           p.dialResolved,
	}
	p.server = &http.Server{
		Handler:           p,
		MaxHeaderBytes:    headlessProxyMaxHeaderBytes,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		if err := p.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && settings.Log != nil {
			settings.Log.Debug("headless proxy stopped", "err", err)
		}
	}()
	return p, nil
}

// Addr is the loopback host:port the browser is pointed at.
func (p *headlessProxy) Addr() string {
	if p == nil || p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// Close stops the listener and every idle upstream connection.
func (p *headlessProxy) Close() error {
	if p == nil {
		return nil
	}
	var err error
	p.closeOnce.Do(func() {
		err = p.server.Close()
		if p.transport != nil {
			p.transport.CloseIdleConnections()
		}
	})
	return err
}

// refillPageBudget resets the per-page byte budget (used when a browser
// restarts and the old budget no longer applies).
func (p *headlessProxy) refillPageBudget(n int64) {
	if n > 0 {
		p.pageBudget.Store(n)
	}
}

// BlockedHosts returns the bounded list of hosts this proxy refused, in the
// order they were first seen.
func (p *headlessProxy) BlockedHosts() []string {
	p.blockedMu.Lock()
	defer p.blockedMu.Unlock()
	return append([]string(nil), p.blocked...)
}

// recordBlocked logs a refused host at most once and at most
// headlessProxyMaxBlockedHosts entries per page, so a page that references
// thousands of private hosts cannot flood the log or the scan record.
func (p *headlessProxy) recordBlocked(host, reason string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	if len(host) > 255 {
		host = host[:255]
	}
	p.blockedMu.Lock()
	if _, seen := p.blockedSet[host]; seen || len(p.blocked) >= headlessProxyMaxBlockedHosts {
		p.blockedMu.Unlock()
		return
	}
	p.blockedSet[host] = struct{}{}
	p.blocked = append(p.blocked, host)
	p.blockedMu.Unlock()
	if p.settings.Log != nil {
		p.settings.Log.Warn("headless proxy blocked host", "host", util.LogSafe(host), "reason", util.LogSafe(reason))
	}
}

// ServeHTTP serves both CONNECT tunnels and absolute-URI forwarded requests.
func (p *headlessProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !headlessPeerAllowed(r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleForward(w, r)
}

// headlessPeerAllowed reports whether a peer address is loopback. The
// listener is already loopback-only; this is defence in depth.
func headlessPeerAllowed(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (p *headlessProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	ip, host, port, err := p.authorize(r.Context(), r.Host, "443")
	if err != nil {
		http.Error(w, "blocked: "+err.Error(), headlessProxyErrorStatus(err))
		return
	}
	select {
	case p.tunnels <- struct{}{}:
		defer func() { <-p.tunnels }()
	default:
		http.Error(w, "too many tunnels", http.StatusServiceUnavailable)
		return
	}
	target, err := p.settings.Dial(r.Context(), "tcp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		if p.settings.Log != nil {
			p.settings.Log.Debug("headless proxy upstream dial failed", "host", host, "err", err)
		}
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = target.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = target.Close()
		return
	}
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	p.tunnel(client, buffered.Reader, target)
}

// tunnel copies bytes in both directions under the idle, lifetime and byte
// budgets. The first hard failure tears the tunnel down.
func (p *headlessProxy) tunnel(client net.Conn, clientReader io.Reader, target net.Conn) {
	defer client.Close() //nolint:errcheck
	defer target.Close() //nolint:errcheck
	tunnelBudget := &atomic.Int64{}
	tunnelBudget.Store(p.settings.TunnelBudget)
	lifetime := time.AfterFunc(p.settings.TunnelLifetime, func() {
		_ = client.Close()
		_ = target.Close()
	})
	defer lifetime.Stop()

	var (
		once sync.Once
		wg   sync.WaitGroup
	)
	closeBoth := func() {
		once.Do(func() {
			_ = client.Close()
			_ = target.Close()
		})
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := p.copyDirection(target, client, clientReader, tunnelBudget); err != nil {
			closeBoth()
		}
	}()
	go func() {
		defer wg.Done()
		if err := p.copyDirection(client, target, target, tunnelBudget); err != nil {
			closeBoth()
		}
	}()
	wg.Wait()
}

// copyDirection copies srcReader -> dst with an idle deadline refreshed on
// every read/write and with shared page/tunnel byte budgets.
func (p *headlessProxy) copyDirection(dst net.Conn, src net.Conn, srcReader io.Reader, tunnelBudget *atomic.Int64) error {
	buf := make([]byte, headlessProxyReadBuffer)
	for {
		_ = src.SetReadDeadline(time.Now().Add(p.settings.IdleTimeout))
		n, readErr := srcReader.Read(buf)
		if n > 0 {
			allowed := p.takeBytes(tunnelBudget, int64(n))
			if allowed > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(p.settings.IdleTimeout))
				if _, writeErr := dst.Write(buf[:allowed]); writeErr != nil {
					return writeErr
				}
			}
			if allowed < int64(n) {
				return errHeadlessBudgetExhausted
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				closeWrite(dst)
				return nil
			}
			return readErr
		}
	}
}

var errHeadlessBudgetExhausted = errors.New("headless proxy byte budget exhausted")

// errHeadlessMalformedAuthority marks a bad proxy target (400) as opposed to
// a policy rejection (403).
var errHeadlessMalformedAuthority = errors.New("malformed authority")

// takeBytes reserves up to want bytes from both budgets and returns how many
// were granted.
func (p *headlessProxy) takeBytes(tunnelBudget *atomic.Int64, want int64) int64 {
	granted := takeBudget(&p.pageBudget, want)
	if granted == 0 {
		return 0
	}
	return takeBudget(tunnelBudget, granted)
}

// takeBudget atomically removes up to want from b and returns the amount
// actually removed.
func takeBudget(b *atomic.Int64, want int64) int64 {
	for {
		current := b.Load()
		if current <= 0 {
			return 0
		}
		take := want
		if take > current {
			take = current
		}
		if b.CompareAndSwap(current, current-take) {
			return take
		}
	}
}

func closeWrite(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}

type headlessResolvedKey struct{}

type headlessResolvedTarget struct {
	ip   net.IP
	port string
}

// handleForward proxies an absolute-URI http(s) request.
func (p *headlessProxy) handleForward(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() || r.URL.Host == "" {
		http.Error(w, "proxy requires an absolute URI", http.StatusBadRequest)
		return
	}
	if r.URL.User != nil {
		http.Error(w, "userinfo in proxy target is not allowed", http.StatusBadRequest)
		return
	}
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		http.Error(w, "unsupported scheme", http.StatusForbidden)
		return
	}
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	ip, host, port, err := p.authorize(r.Context(), r.URL.Host, defaultPort)
	if err != nil {
		http.Error(w, "blocked: "+err.Error(), headlessProxyErrorStatus(err))
		return
	}
	select {
	case p.tunnels <- struct{}{}:
		defer func() { <-p.tunnels }()
	default:
		http.Error(w, "too many tunnels", http.StatusServiceUnavailable)
		return
	}

	removeHopByHopHeaders(r.Header)
	r.Header.Del("Proxy-Authorization")
	r.RequestURI = ""
	r.Header.Set("Via", "1.1 mailhook-headless-proxy")

	ctx := context.WithValue(r.Context(), headlessResolvedKey{}, headlessResolvedTarget{ip: ip, port: port})
	outReq := r.Clone(ctx)
	// The absolute-URI authority is authoritative, not a client-supplied
	// Host header.
	outReq.Host = r.URL.Host
	if r.Body != nil {
		outReq.Body = io.NopCloser(io.LimitReader(r.Body, p.settings.TunnelBudget))
	}
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		if p.settings.Log != nil {
			p.settings.Log.Debug("headless proxy forward failed", "host", util.LogSafe(host), "err", util.LogSafe(err.Error()))
		}
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close() //nolint:errcheck
	removeHopByHopHeaders(resp.Header)
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	tunnelBudget := &atomic.Int64{}
	tunnelBudget.Store(p.settings.TunnelBudget)
	_, _ = io.Copy(&headlessBudgetWriter{dst: w, proxy: p, budget: tunnelBudget}, resp.Body)
}

// dialResolved is the Transport DialContext. The forward handler stashes the
// single validated resolution in the request context; anything else is
// refused rather than silently re-resolved.
func (p *headlessProxy) dialResolved(ctx context.Context, network, addr string) (net.Conn, error) {
	target, ok := ctx.Value(headlessResolvedKey{}).(headlessResolvedTarget)
	if !ok {
		return nil, fmt.Errorf("headless proxy: refusing unresolved dial to %q", addr)
	}
	return p.settings.Dial(ctx, network, net.JoinHostPort(target.ip.String(), target.port))
}

// headlessBudgetWriter stops a forwarded response at the tunnel/page budget.
type headlessBudgetWriter struct {
	dst    io.Writer
	proxy  *headlessProxy
	budget *atomic.Int64
}

func (w *headlessBudgetWriter) Write(data []byte) (int, error) {
	allowed := w.proxy.takeBytes(w.budget, int64(len(data)))
	if allowed == 0 {
		return 0, errHeadlessBudgetExhausted
	}
	n, err := w.dst.Write(data[:allowed])
	if err != nil {
		return n, err
	}
	if allowed < int64(len(data)) {
		return n, errHeadlessBudgetExhausted
	}
	return n, nil
}

// authorize parses an authority, applies the port policy, resolves the host
// exactly once and validates every answer. It returns the address to dial.
func (p *headlessProxy) authorize(ctx context.Context, authority, defaultPort string) (net.IP, string, string, error) {
	host, port, err := splitHeadlessAuthority(authority, defaultPort)
	if err != nil {
		return nil, "", "", err
	}
	_, allowed := p.settings.AllowedHosts[host]
	if !allowed && port != "80" && port != "443" {
		p.recordBlocked(host, "port "+port+" is not allowed")
		return nil, "", "", fmt.Errorf("port %s is not allowed for %q", port, host)
	}
	// IP literals never hit the resolver; they are validated directly.
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		ip := net.IP(addr.Unmap().AsSlice())
		if !allowed && !util.IsPublicIP(ip) {
			p.recordBlocked(host, "non-public address")
			return nil, "", "", fmt.Errorf("%q is not a public address", host)
		}
		return ip, host, port, nil
	}
	ips, err := p.settings.Resolve(ctx, host)
	if err != nil {
		p.recordBlocked(host, "resolution failed")
		return nil, "", "", fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		p.recordBlocked(host, "no addresses")
		return nil, "", "", fmt.Errorf("%q resolved to no address", host)
	}
	for _, ip := range ips {
		if ip == nil {
			p.recordBlocked(host, "invalid address")
			return nil, "", "", fmt.Errorf("%q resolved to an invalid address", host)
		}
		if !allowed && !util.IsPublicIP(ip) {
			p.recordBlocked(host, "resolves to non-public address "+ip.String())
			return nil, "", "", fmt.Errorf("%q resolves to non-public address %s", host, ip)
		}
	}
	return ips[0], host, port, nil
}

// splitHeadlessAuthority parses "host", "host:port" or "[v6]:port". A missing
// port becomes defaultPort; malformed input is rejected.
func splitHeadlessAuthority(authority, defaultPort string) (host, port string, err error) {
	authority = strings.TrimSpace(authority)
	if authority == "" {
		return "", "", fmt.Errorf("%w: missing", errHeadlessMalformedAuthority)
	}
	if strings.Contains(authority, "@") {
		return "", "", fmt.Errorf("%w %q", errHeadlessMalformedAuthority, authority)
	}
	host, port, splitErr := net.SplitHostPort(authority)
	if splitErr != nil {
		switch {
		case strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]"):
			host, port = strings.TrimSuffix(strings.TrimPrefix(authority, "["), "]"), defaultPort
		case strings.Contains(authority, ":"):
			return "", "", fmt.Errorf("%w %q", errHeadlessMalformedAuthority, authority)
		default:
			host, port = authority, defaultPort
		}
	}
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if host == "" || strings.ContainsAny(host, "%/\\") {
		return "", "", fmt.Errorf("%w %q", errHeadlessMalformedAuthority, authority)
	}
	portNumber, convErr := strconv.Atoi(port)
	if convErr != nil || portNumber < 1 || portNumber > 65535 {
		return "", "", fmt.Errorf("%w %q: bad port", errHeadlessMalformedAuthority, authority)
	}
	return host, strconv.Itoa(portNumber), nil
}

// headlessProxyErrorStatus maps a proxy target error to an HTTP status.
func headlessProxyErrorStatus(err error) int {
	if errors.Is(err, errHeadlessMalformedAuthority) {
		return http.StatusBadRequest
	}
	return http.StatusForbidden
}

// removeHopByHopHeaders strips the headers a proxy must not forward.
func removeHopByHopHeaders(header http.Header) {
	for _, connection := range header.Values("Connection") {
		for _, name := range strings.Split(connection, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		header.Del(name)
	}
}

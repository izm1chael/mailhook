// Package testserver provides a fake IMAP server for integration testing.
// It uses the go-imap/v2 imapserver package (already a project dependency) to
// present a minimal TLS-IMAP server that the real Listener and Manager code can
// connect to without a live mail server.
package testserver

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	netmail "net/mail"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-sasl"
)

// Message is a fake email delivered to the server inbox.
type Message struct {
	Raw     []byte // full RFC822 bytes
	UID     imap.UID
	Seen    bool
	Deleted bool
}

// Options tunes the fake server's protocol behaviour for a test.
type Options struct {
	// Caps is the capability set to advertise. nil means DefaultCaps().
	// Removing CapIdle makes the server hide IDLE (go-imap always advertises
	// it otherwise), removing CapMove/CapUIDPlus disables those extensions.
	Caps imap.CapSet
	// UIDValidity is the mailbox generation reported by SELECT/STATUS.
	// 0 means 1. Use SetUIDValidity to change it while running.
	UIDValidity uint32
	// CopyFail makes COPY return an error, like a server rejecting the copy.
	CopyFail bool
	// CopyNoUID makes COPY succeed without returning a COPYUID response,
	// like servers with a malformed COPYUID implementation.
	CopyNoUID bool
	// OnFetch runs at the start of every FETCH (no locks held), e.g. to
	// expunge a message while a client is fetching.
	OnFetch func(*Server)
	// StartTLS serves plaintext IMAP that is upgraded with STARTTLS instead of
	// implicit TLS.
	StartTLS bool
	// RecordCommands keeps every client command line (ID, ENABLE, ...) so
	// tests can assert what the client sent. See Server.Commands.
	RecordCommands bool
}

// DefaultCaps is the capability set used by New: IMAP4rev1 with IDLE and
// UIDPLUS but without MOVE, so the safe COPY fallback is exercised by default.
func DefaultCaps() imap.CapSet {
	return imap.CapSet{
		imap.CapIMAP4rev1: {},
		imap.CapIdle:      {},
		imap.CapUIDPlus:   {},
	}
}

// Server is a minimal TLS IMAP server for testing.
type Server struct {
	mu           sync.RWMutex
	mailboxes    map[string][]*Message
	sessions     []*session
	notify       chan struct{} // closed + replaced each time a message is delivered
	nextUID      imap.UID
	fetchHits    map[imap.UID]int // per-UID FETCH count, for loop/stall assertions
	bodyHits     map[imap.UID]int // per-UID body FETCH count (RFC822.SIZE only doesn't count)
	idleSessions int              // sessions currently blocked in IDLE
	commands     []string         // client command lines, when RecordCommands is set
	uidValidity  uint32
	copyFail     bool
	copyNoUID    bool

	caps           imap.CapSet
	onFetch        func(*Server)
	startTLS       bool
	recordCommands bool

	srv      *imapserver.Server
	listener net.Listener
	tlsCert  *tls.Certificate // kept for TLSClientConfig
	done     chan struct{}
}

// New starts a fake IMAP server on a random loopback port with a self-signed TLS cert.
// Call Close() when done.
func New(username, password string) (*Server, error) {
	return NewWithOptions(username, password, Options{})
}

// NewWithOptions is New with per-test protocol behaviour.
func NewWithOptions(username, password string, opts Options) (*Server, error) {
	cert, tlsCfg, err := selfSignedTLS()
	if err != nil {
		return nil, fmt.Errorf("testserver: TLS setup: %w", err)
	}

	caps := opts.Caps
	if caps == nil {
		caps = DefaultCaps()
	}

	var ln net.Listener
	if opts.StartTLS {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	} else {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	}
	if err != nil {
		return nil, fmt.Errorf("testserver: listen: %w", err)
	}

	fs := &Server{
		notify:         make(chan struct{}),
		mailboxes:      map[string][]*Message{"INBOX": nil},
		nextUID:        1,
		done:           make(chan struct{}),
		tlsCert:        cert,
		fetchHits:      map[imap.UID]int{},
		bodyHits:       map[imap.UID]int{},
		uidValidity:    opts.UIDValidity,
		copyFail:       opts.CopyFail,
		copyNoUID:      opts.CopyNoUID,
		caps:           caps,
		onFetch:        opts.OnFetch,
		startTLS:       opts.StartTLS,
		recordCommands: opts.RecordCommands,
	}
	if fs.uidValidity == 0 {
		fs.uidValidity = 1
	}
	// go-imap's server always advertises IDLE for IMAP4rev1 regardless of the
	// configured caps, so hide it at the wire level when a test asks for a
	// server without IDLE. The same wire tap adds ID to CAPABILITY (the server
	// has no ID support) and records client commands for assertions.
	insecureAuth := false
	if !opts.StartTLS && (!caps.Has(imap.CapIdle) || caps.Has(imap.CapID) || opts.RecordCommands) {
		ln = &tapListener{
			Listener: ln,
			srv:      fs,
			hideIdle: !caps.Has(imap.CapIdle),
			hideUTF8: !caps.Has(imap.CapUTF8Accept),
			addID:    caps.Has(imap.CapID),
			record:   opts.RecordCommands,
		}
		// The wrapper hides the concrete *tls.Conn from imapserver, which then
		// thinks the connection is cleartext. It is not: TLS is underneath, so
		// allowing auth here is safe.
		insecureAuth = true
	}

	srv := imapserver.New(&imapserver.Options{
		NewSession: func(c *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			s := &session{server: fs, username: username, password: password}
			fs.mu.Lock()
			fs.sessions = append(fs.sessions, s)
			fs.mu.Unlock()
			return s, nil, nil
		},
		Caps:      caps,
		TLSConfig: tlsCfg,
		// Only set for the capability-filtering wrapper, where TLS is still
		// present underneath.
		InsecureAuth: insecureAuth,
	})

	fs.srv = srv
	fs.listener = ln

	go func() {
		srv.Serve(ln) //nolint:errcheck
		close(fs.done)
	}()
	return fs, nil
}

// Addr returns "host:port" the server is listening on.
func (fs *Server) Addr() string { return fs.listener.Addr().String() }

// Host returns just the host part of the listen address.
func (fs *Server) Host() string {
	host, _, _ := net.SplitHostPort(fs.listener.Addr().String())
	return host
}

// Port returns the listen port as an int.
func (fs *Server) Port() int {
	_, portStr, _ := net.SplitHostPort(fs.listener.Addr().String())
	var p int
	fmt.Sscan(portStr, &p)
	return p
}

// canonicalMailbox normalises the one mailbox name IMAP treats
// case-insensitively. Every other name is kept verbatim: the hierarchy
// separator differs per server, so INBOX.Quarantine and Quarantine are
// distinct mailboxes, exactly as they are on a real server.
func canonicalMailbox(name string) string {
	if strings.EqualFold(name, "INBOX") {
		return "INBOX"
	}
	return name
}

// mailboxLocked returns the message list of name, creating the mailbox if it
// does not exist. Caller holds fs.mu for writing.
func (fs *Server) mailboxLocked(name string) []*Message {
	name = canonicalMailbox(name)
	if _, ok := fs.mailboxes[name]; !ok {
		fs.mailboxes[name] = nil
	}
	return fs.mailboxes[name]
}

// Deliver injects a raw RFC822 message into the INBOX and notifies any IDLing sessions.
func (fs *Server) Deliver(raw []byte) { fs.DeliverTo("INBOX", raw) }

// DeliverTo injects a raw RFC822 message into mailbox, creating it if needed,
// and notifies any IDLing sessions.
func (fs *Server) DeliverTo(mailbox string, raw []byte) {
	fs.mu.Lock()
	name := canonicalMailbox(mailbox)
	uid := fs.nextUID
	fs.nextUID++
	fs.mailboxLocked(name)
	fs.mailboxes[name] = append(fs.mailboxes[name], &Message{Raw: raw, UID: uid})
	old := fs.notify
	fs.notify = make(chan struct{})
	fs.mu.Unlock()
	close(old) // wakes all sessions currently in Idle()
}

// DeliverEmpty injects a message with a zero-length body, which can never be
// processed and must not make the client spin.
func (fs *Server) DeliverEmpty() { fs.Deliver(nil) }

// Messages returns a snapshot of the INBOX messages.
func (fs *Server) Messages() []*Message { return fs.MessagesIn("INBOX") }

// MessagesIn returns a snapshot of the messages in mailbox.
func (fs *Server) MessagesIn(mailbox string) []*Message {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	msgs := fs.mailboxes[canonicalMailbox(mailbox)]
	out := make([]*Message, len(msgs))
	copy(out, msgs)
	return out
}

// Mailboxes returns the names of all existing mailboxes, INBOX first.
func (fs *Server) Mailboxes() []string {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	out := make([]string, 0, len(fs.mailboxes))
	for name := range fs.mailboxes {
		out = append(out, name)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i] == "INBOX" {
			return true
		}
		if out[j] == "INBOX" {
			return false
		}
		return out[i] < out[j]
	})
	return out
}

// CreateMailbox registers an empty mailbox.
func (fs *Server) CreateMailbox(name string) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.mailboxLocked(name)
}

// Commands returns the client command lines recorded so far (without tags),
// e.g. `ENABLE UTF8=ACCEPT`. Empty unless Options.RecordCommands is set.
func (fs *Server) Commands() []string {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	out := make([]string, len(fs.commands))
	copy(out, fs.commands)
	return out
}

// CommandSent reports whether a client command whose name (first word) is
// name was recorded, e.g. CommandSent("ID") or CommandSent("ENABLE").
func (fs *Server) CommandSent(name string) bool {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	for _, cmd := range fs.commands {
		if strings.EqualFold(strings.Fields(cmd + " ")[0], name) {
			return true
		}
	}
	return false
}

func (fs *Server) recordCommand(line string) {
	_, name, args, ok := splitCommand(line)
	if !ok {
		return
	}
	cmd := name
	if args != "" {
		cmd += " " + args
	}
	fs.mu.Lock()
	fs.commands = append(fs.commands, cmd)
	fs.mu.Unlock()
}

// FetchCount returns how many times the given UID has been fetched. A tight
// retry loop shows up as a rapidly growing count.
func (fs *Server) FetchCount(uid imap.UID) int {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return fs.fetchHits[uid]
}

// BodyFetchCount returns how many times the given UID's body was fetched
// (RFC822.SIZE-only fetches are not counted), for size pre-check assertions.
func (fs *Server) BodyFetchCount(uid imap.UID) int {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return fs.bodyHits[uid]
}

// MessageSeen reports whether the message with the given UID is flagged \Seen.
func (fs *Server) MessageSeen(uid imap.UID) bool {
	return fs.messageFlag(uid, func(m *Message) bool { return m.Seen })
}

// MessageSeenIn reports whether the message with the given UID in mailbox is
// flagged \Seen.
func (fs *Server) MessageSeenIn(mailbox string, uid imap.UID) bool {
	return fs.messageFlagIn(mailbox, uid, func(m *Message) bool { return m.Seen })
}

// MessageDeleted reports whether the message with the given UID is flagged
// \Deleted (and therefore still exists).
func (fs *Server) MessageDeleted(uid imap.UID) bool {
	return fs.messageFlag(uid, func(m *Message) bool { return m.Deleted })
}

// HasMessage reports whether a message with the given UID exists in any mailbox.
func (fs *Server) HasMessage(uid imap.UID) bool {
	return fs.messageFlag(uid, func(*Message) bool { return true })
}

// HasMessageIn reports whether a message with the given UID exists in mailbox.
func (fs *Server) HasMessageIn(mailbox string, uid imap.UID) bool {
	return fs.messageFlagIn(mailbox, uid, func(*Message) bool { return true })
}

func (fs *Server) messageFlag(uid imap.UID, flag func(*Message) bool) bool {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	for _, msgs := range fs.mailboxes {
		for _, m := range msgs {
			if m.UID == uid {
				return flag(m)
			}
		}
	}
	return false
}

func (fs *Server) messageFlagIn(mailbox string, uid imap.UID, flag func(*Message) bool) bool {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	for _, m := range fs.mailboxes[canonicalMailbox(mailbox)] {
		if m.UID == uid {
			return flag(m)
		}
	}
	return false
}

// Connections returns how many IMAP sessions have been accepted so far. It is
// used to assert that a missing IDLE capability does not cause reconnects and
// that actions reuse a pooled connection.
func (fs *Server) Connections() int {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return len(fs.sessions)
}

// IdleSessions returns how many sessions are currently blocked in IDLE. It is
// the assertion for "exactly one listener" when several replicas manage the
// same account.
func (fs *Server) IdleSessions() int {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return fs.idleSessions
}

// SetUIDValidity changes the mailbox generation reported by SELECT, simulating
// a server-side mailbox rebuild.
func (fs *Server) SetUIDValidity(v uint32) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.uidValidity = v
}

// SetCopyFail toggles COPY failure injection.
func (fs *Server) SetCopyFail(fail bool) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.copyFail = fail
}

// Expunge removes the message with the given UID from every mailbox, as
// another client would.
func (fs *Server) Expunge(uid imap.UID) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for name, msgs := range fs.mailboxes {
		kept := msgs[:0]
		for _, m := range msgs {
			if m.UID != uid {
				kept = append(kept, m)
			}
		}
		fs.mailboxes[name] = kept
	}
}

// Close shuts down the server.
func (fs *Server) Close() error {
	fs.listener.Close()
	<-fs.done
	return nil
}

// TLSClientConfig returns a *tls.Config that trusts the server's self-signed cert.
func (fs *Server) TLSClientConfig() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(fs.tlsCert.Leaf)
	return &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
}

// CACertPEM returns the server's self-signed certificate in PEM form, for
// tests that exercise tls_ca_file.
func (fs *Server) CACertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fs.tlsCert.Leaf.Raw})
}

// ---- wire tap ----

// tapListener wraps accepted connections so CAPABILITY responses can be
// rewritten (go-imap's server always advertises IDLE for IMAP4rev1 and has no
// ID support) and client commands can be recorded. It sits above TLS in
// implicit-TLS mode, so it sees plaintext IMAP; it must never be used with
// STARTTLS, where line buffering would corrupt the upgrade.
type tapListener struct {
	net.Listener
	srv      *Server
	hideIdle bool
	hideUTF8 bool
	addID    bool
	record   bool
}

func (l *tapListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tapConn{
		Conn:     c,
		br:       bufio.NewReader(c),
		srv:      l.srv,
		hideIdle: l.hideIdle,
		hideUTF8: l.hideUTF8,
		addID:    l.addID,
		record:   l.record,
	}, nil
}

// tapConn rewrites server CAPABILITY lines, answers ID commands the go-imap
// server does not implement, and records client commands.
type tapConn struct {
	net.Conn
	br       *bufio.Reader
	out      bytes.Buffer
	srv      *Server
	hideIdle bool
	hideUTF8 bool
	addID    bool
	record   bool
	literal  int64 // remaining literal payload bytes to pass through untouched

	writeBuf  bytes.Buffer
	writeSkip int64
}

func (c *tapConn) Read(p []byte) (int, error) {
	for c.out.Len() == 0 {
		if c.literal > 0 {
			n := int64(len(p))
			if n > c.literal {
				n = c.literal
			}
			buf := make([]byte, n)
			m, err := io.ReadFull(c.br, buf)
			if m > 0 {
				c.out.Write(buf[:m])
				c.literal -= int64(m)
			}
			if err != nil {
				if c.out.Len() > 0 {
					break
				}
				return 0, err
			}
			continue
		}

		line, err := c.br.ReadString('\n')
		if line != "" {
			if c.record {
				c.srv.recordCommand(line)
			}
			tag, name, _, isCmd := splitCommand(line)
			if isCmd && name == "ID" {
				// imapserver has no ID support (RFC 2971): answer it here so
				// the client gets a tagged OK instead of BAD.
				c.Conn.Write([]byte(tag + " OK ID completed\r\n")) //nolint:errcheck
			} else {
				c.out.WriteString(line)
				if n, ok := literalLength(line); ok {
					c.literal = n
				}
			}
		}
		if err != nil {
			if c.out.Len() > 0 {
				break
			}
			return 0, err
		}
	}
	return c.out.Read(p)
}

// Write rewrites CAPABILITY lines in server responses before they reach the
// client (go-imap always advertises IDLE/UTF8=ACCEPT and never ID). Literal
// payloads are forwarded untouched.
func (c *tapConn) Write(p []byte) (int, error) {
	total := len(p)
	c.writeBuf.Write(p)
	for {
		if c.writeSkip > 0 {
			buffered := c.writeBuf.Bytes()
			if len(buffered) == 0 {
				break
			}
			n := int64(len(buffered))
			if n > c.writeSkip {
				n = c.writeSkip
			}
			if _, err := c.Conn.Write(buffered[:n]); err != nil {
				return 0, err
			}
			c.writeBuf.Next(int(n))
			c.writeSkip -= n
			continue
		}
		line, err := c.writeBuf.ReadString('\n')
		if err != nil {
			c.writeBuf.WriteString(line) // incomplete line: keep for the next call
			break
		}
		line = rewriteCapabilities(line, c.hideIdle, c.hideUTF8, c.addID)
		if _, err := c.Conn.Write([]byte(line)); err != nil {
			return 0, err
		}
		if n, ok := literalLength(line); ok {
			c.writeSkip = n
		}
	}
	return total, nil
}

// splitCommand splits an IMAP command line into tag, upper-case command name
// and arguments.
func splitCommand(line string) (tag, name, args string, ok bool) {
	parts := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", false
	}
	if len(parts) == 3 {
		args = parts[2]
	}
	return parts[0], strings.ToUpper(parts[1]), args, true
}

// literalLength returns the size of a trailing IMAP literal ({N} or {N+}).
func literalLength(line string) (int64, bool) {
	body := strings.TrimRight(line, "\r\n")
	if !strings.HasSuffix(body, "}") {
		return 0, false
	}
	open := strings.LastIndexByte(body, '{')
	if open < 0 {
		return 0, false
	}
	spec := strings.TrimSuffix(body[open+1:len(body)-1], "+")
	n, err := strconv.ParseInt(spec, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// rewriteCapabilities removes IDLE/UTF8=ACCEPT and/or adds ID to a CAPABILITY
// response line (untagged or in a status response code).
func rewriteCapabilities(line string, hideIdle, hideUTF8, addID bool) string {
	if !hideIdle && !hideUTF8 && !addID {
		return line
	}
	body := strings.TrimRight(line, "\r\n")
	suffix := line[len(body):]

	var prefix, rest string
	var tokens []string
	if start := strings.Index(body, "[CAPABILITY "); start >= 0 {
		end := strings.Index(body[start:], "]")
		if end < 0 {
			return line
		}
		end += start
		prefix = body[:start+len("[CAPABILITY")]
		tokens = strings.Fields(body[start+len("[CAPABILITY") : end])
		rest = body[end:]
	} else if strings.HasPrefix(body, "* CAPABILITY") {
		prefix = "* CAPABILITY"
		tokens = strings.Fields(body[len(prefix):])
	} else {
		return line
	}

	kept := tokens[:0]
	for _, tok := range tokens {
		if hideIdle && strings.EqualFold(tok, "IDLE") {
			continue
		}
		if hideUTF8 && strings.EqualFold(tok, "UTF8=ACCEPT") {
			continue
		}
		kept = append(kept, tok)
	}
	if addID {
		kept = append(kept, "ID")
	}
	out := prefix
	if len(kept) > 0 {
		out += " " + strings.Join(kept, " ")
	}
	return out + rest + suffix
}

// ---- session ----

type session struct {
	server   *Server
	username string
	password string
	selected string // currently selected mailbox, "" when none
}

func (s *session) Close() error { return nil }

func (s *session) Login(username, password string) error {
	if username == s.username && password == s.password {
		return nil
	}
	return imapserver.ErrAuthFailed
}

// AuthenticateMechanisms implements imapserver.SessionSASL so the client's
// XOAUTH2 path can be exercised. In tests the bearer token is the account
// password.
func (s *session) AuthenticateMechanisms() []string { return []string{"XOAUTH2", "PLAIN"} }

func (s *session) Authenticate(mech string) (sasl.Server, error) {
	switch mech {
	case "XOAUTH2":
		return &xoauth2Server{session: s}, nil
	case "PLAIN":
		return sasl.NewPlainServer(func(identity, username, password string) error {
			return s.Login(username, password)
		}), nil
	}
	return nil, &imap.Error{Type: imap.StatusResponseTypeNo, Text: "SASL mechanism not supported"}
}

// xoauth2Server validates the XOAUTH2 initial response
// "user=<user>\x01auth=Bearer <token>\x01\x01".
type xoauth2Server struct {
	session *session
}

func (x *xoauth2Server) Next(response []byte) ([]byte, bool, error) {
	want := "user=" + x.session.username + "\x01auth=Bearer " + x.session.password + "\x01\x01"
	if string(response) != want {
		return nil, true, &imap.Error{Type: imap.StatusResponseTypeNo, Text: "invalid XOAUTH2 token"}
	}
	return nil, true, nil
}

func (s *session) Select(mailbox string, _ *imap.SelectOptions) (*imap.SelectData, error) {
	name := canonicalMailbox(mailbox)
	s.server.mu.Lock()
	// SELECT on a missing mailbox creates it, like the single-mailbox server
	// this fake replaces did implicitly.
	n := uint32(len(s.server.mailboxLocked(name)))
	uidValidity := s.server.uidValidity
	uidNext := s.server.nextUID
	s.server.mu.Unlock()
	s.selected = name
	return &imap.SelectData{
		Flags:          []imap.Flag{imap.FlagSeen, imap.FlagAnswered, imap.FlagFlagged, imap.FlagDeleted},
		PermanentFlags: []imap.Flag{imap.FlagSeen},
		NumMessages:    n,
		UIDValidity:    uidValidity,
		UIDNext:        uidNext,
	}, nil
}

func (s *session) Create(mailbox string, _ *imap.CreateOptions) error {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	s.server.mailboxLocked(mailbox)
	return nil
}

func (s *session) Delete(mailbox string) error {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	delete(s.server.mailboxes, canonicalMailbox(mailbox))
	return nil
}

func (s *session) Rename(mailbox, newName string, _ *imap.RenameOptions) error {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	old := canonicalMailbox(mailbox)
	s.server.mailboxes[canonicalMailbox(newName)] = s.server.mailboxes[old]
	delete(s.server.mailboxes, old)
	return nil
}

func (s *session) Subscribe(_ string) error   { return nil }
func (s *session) Unsubscribe(_ string) error { return nil }

func (s *session) List(w *imapserver.ListWriter, _ string, patterns []string, _ *imap.ListOptions) error {
	s.server.mu.RLock()
	names := make([]string, 0, len(s.server.mailboxes))
	for name := range s.server.mailboxes {
		names = append(names, name)
	}
	s.server.mu.RUnlock()
	sort.Strings(names)

	if len(patterns) == 0 {
		patterns = []string{"*"}
	}
	for _, name := range names {
		for _, pattern := range patterns {
			if matchListPattern(pattern, name) {
				if err := w.WriteList(&imap.ListData{Mailbox: name, Delim: '/'}); err != nil {
					return err
				}
				break
			}
		}
	}
	return nil
}

// matchListPattern is a minimal LIST wildcard matcher: '%' and '*' both match
// anything, exact patterns are compared case-insensitively (the fake server is
// deliberately lenient; the real mailbox map stays case-sensitive).
func matchListPattern(pattern, name string) bool {
	if pattern == "" || pattern == "*" || pattern == "%" {
		return true
	}
	if strings.HasSuffix(pattern, "*") || strings.HasSuffix(pattern, "%") {
		return strings.HasPrefix(strings.ToLower(name), strings.ToLower(pattern[:len(pattern)-1]))
	}
	return strings.EqualFold(pattern, name)
}

func (s *session) Status(mailbox string, opts *imap.StatusOptions) (*imap.StatusData, error) {
	s.server.mu.RLock()
	n := uint32(len(s.server.mailboxes[canonicalMailbox(mailbox)]))
	uidValidity := s.server.uidValidity
	uidNext := s.server.nextUID
	s.server.mu.RUnlock()
	d := &imap.StatusData{Mailbox: mailbox}
	if opts.NumMessages {
		d.NumMessages = &n
	}
	if opts.UIDNext {
		d.UIDNext = uidNext
	}
	if opts.UIDValidity {
		d.UIDValidity = uidValidity
	}
	return d, nil
}

func (s *session) Append(mailbox string, r imap.LiteralReader, _ *imap.AppendOptions) (*imap.AppendData, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	s.server.DeliverTo(mailbox, raw)
	s.server.mu.RLock()
	msgs := s.server.mailboxes[canonicalMailbox(mailbox)]
	uid := msgs[len(msgs)-1].UID
	uidValidity := s.server.uidValidity
	s.server.mu.RUnlock()
	return &imap.AppendData{UID: uid, UIDValidity: uidValidity}, nil
}

func (s *session) Poll(w *imapserver.UpdateWriter, _ bool) error {
	s.server.mu.RLock()
	n := uint32(len(s.server.mailboxes[s.selected]))
	s.server.mu.RUnlock()
	return w.WriteNumMessages(n)
}

func (s *session) Idle(w *imapserver.UpdateWriter, stop <-chan struct{}) error {
	s.server.mu.Lock()
	s.server.idleSessions++
	s.server.mu.Unlock()
	defer func() {
		s.server.mu.Lock()
		s.server.idleSessions--
		s.server.mu.Unlock()
	}()
	for {
		s.server.mu.RLock()
		notifyCh := s.server.notify
		s.server.mu.RUnlock()

		select {
		case <-stop:
			return nil
		case <-notifyCh:
			s.server.mu.RLock()
			n := uint32(len(s.server.mailboxes[s.selected]))
			s.server.mu.RUnlock()
			if err := w.WriteNumMessages(n); err != nil {
				return err
			}
		}
	}
}

func (s *session) Unselect() error { s.selected = ""; return nil }

func (s *session) Expunge(_ *imapserver.ExpungeWriter, uidSet *imap.UIDSet) error {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()

	msgs := s.server.mailboxes[s.selected]
	kept := msgs[:0]
	for _, m := range msgs {
		if !m.Deleted {
			kept = append(kept, m)
			continue
		}
		// If a UID set was provided (UID EXPUNGE), only remove those UIDs.
		if uidSet != nil && !uidSet.Contains(m.UID) {
			kept = append(kept, m)
		}
	}
	s.server.mailboxes[s.selected] = kept
	return nil
}

func (s *session) Search(numKind imapserver.NumKind, criteria *imap.SearchCriteria, _ *imap.SearchOptions) (*imap.SearchData, error) {
	s.server.mu.RLock()
	msgs := append([]*Message(nil), s.server.mailboxes[s.selected]...)
	s.server.mu.RUnlock()

	wantUnseen := false
	for _, f := range criteria.NotFlag {
		if f == imap.FlagSeen {
			wantUnseen = true
		}
	}

	match := func(m *Message) bool {
		if wantUnseen && m.Seen {
			return false
		}
		// If the criteria includes a UID filter, check all sets (AND semantics).
		for _, us := range criteria.UID {
			if !us.Contains(m.UID) {
				return false
			}
		}
		for _, h := range criteria.Header {
			value := messageHeader(m.Raw, h.Key)
			if !strings.Contains(strings.ToLower(value), strings.ToLower(h.Value)) {
				return false
			}
		}
		return true
	}

	if numKind == imapserver.NumKindUID {
		var uids []imap.UID
		for _, m := range msgs {
			if match(m) {
				uids = append(uids, m.UID)
			}
		}
		return &imap.SearchData{All: imap.UIDSetNum(uids...)}, nil
	}

	var seqNums []uint32
	for i, m := range msgs {
		if match(m) {
			seqNums = append(seqNums, uint32(i+1))
		}
	}
	return &imap.SearchData{All: imap.SeqSetNum(seqNums...)}, nil
}

func (s *session) Fetch(w *imapserver.FetchWriter, numSet imap.NumSet, options *imap.FetchOptions) error {
	if s.server.onFetch != nil {
		s.server.onFetch(s.server)
	}
	s.server.mu.RLock()
	msgs := append([]*Message(nil), s.server.mailboxes[s.selected]...)
	s.server.mu.RUnlock()

	for i, m := range msgs {
		seqNum := uint32(i + 1)
		if !numSetContains(numSet, m.UID, seqNum) {
			continue
		}
		s.server.mu.Lock()
		s.server.fetchHits[m.UID]++
		if len(options.BodySection) > 0 {
			s.server.bodyHits[m.UID]++
		}
		s.server.mu.Unlock()
		rw := w.CreateMessage(seqNum)
		if options.UID {
			rw.WriteUID(m.UID)
		}
		if options.RFC822Size {
			rw.WriteRFC822Size(int64(len(m.Raw)))
		}
		if options.Envelope {
			rw.WriteEnvelope(&imap.Envelope{MessageID: messageHeader(m.Raw, "Message-Id")})
		}
		rw.WriteFlags(func() []imap.Flag {
			if m.Seen {
				return []imap.Flag{imap.FlagSeen}
			}
			return nil
		}())
		for _, bs := range options.BodySection {
			wc := rw.WriteBodySection(bs, int64(len(m.Raw)))
			wc.Write(m.Raw) //nolint:errcheck
			wc.Close()      //nolint:errcheck
		}
		rw.Close() //nolint:errcheck
	}
	return nil
}

func (s *session) Store(w *imapserver.FetchWriter, numSet imap.NumSet, flags *imap.StoreFlags, _ *imap.StoreOptions) error {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()

	applyFlags := func(m *Message) {
		for _, f := range flags.Flags {
			switch f {
			case imap.FlagSeen:
				m.Seen = flags.Op != imap.StoreFlagsDel
			case imap.FlagDeleted:
				m.Deleted = flags.Op != imap.StoreFlagsDel
			}
		}
	}

	for i, m := range s.server.mailboxes[s.selected] {
		if numSetContains(numSet, m.UID, uint32(i+1)) {
			applyFlags(m)
		}
	}
	return nil
}

func (s *session) Copy(numSet imap.NumSet, dest string) (*imap.CopyData, error) {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	if s.server.copyFail {
		return nil, fmt.Errorf("testserver: COPY failed (injected)")
	}
	if s.server.copyNoUID {
		return nil, nil
	}
	return s.server.copyLocked(s.server.mailboxes[s.selected], numSet, dest), nil
}

// copyLocked copies the messages addressed by numSet from src into dest,
// assigning new UIDs. It returns COPYUID data, or nil when nothing matched so
// the server sends a plain OK (an empty sequence set cannot be encoded).
// Caller holds fs.mu.
func (fs *Server) copyLocked(src []*Message, numSet imap.NumSet, dest string) *imap.CopyData {
	var srcUIDs, destUIDs imap.UIDSet
	var copied []*Message
	for i, m := range src {
		if !numSetContains(numSet, m.UID, uint32(i+1)) {
			continue
		}
		newUID := fs.nextUID
		fs.nextUID++
		srcUIDs.AddNum(m.UID)
		destUIDs.AddNum(newUID)
		copied = append(copied, &Message{
			Raw:  append([]byte(nil), m.Raw...),
			UID:  newUID,
			Seen: m.Seen,
		})
	}
	if len(copied) == 0 {
		return nil
	}
	name := canonicalMailbox(dest)
	fs.mailboxes[name] = append(fs.mailboxes[name], copied...)
	return &imap.CopyData{
		UIDValidity: fs.uidValidity,
		SourceUIDs:  srcUIDs,
		DestUIDs:    destUIDs,
	}
}

// Move implements imapserver.SessionMove for tests that advertise MOVE.
func (s *session) Move(w *imapserver.MoveWriter, numSet imap.NumSet, dest string) error {
	s.server.mu.Lock()
	if s.server.copyFail {
		s.server.mu.Unlock()
		return fmt.Errorf("testserver: MOVE failed (injected)")
	}
	src := s.server.mailboxes[s.selected]
	data := s.server.copyLocked(src, numSet, dest)
	var expunged []uint32
	kept := src[:0]
	for i, m := range src {
		if numSetContains(numSet, m.UID, uint32(i+1)) {
			expunged = append(expunged, uint32(i+1))
			continue
		}
		kept = append(kept, m)
	}
	s.server.mailboxes[s.selected] = kept
	s.server.mu.Unlock()

	if err := w.WriteCopyData(data); err != nil {
		return err
	}
	// Expunge responses must be sent in descending sequence order so earlier
	// sequence numbers stay valid while the client applies them.
	for i := len(expunged) - 1; i >= 0; i-- {
		if err := w.WriteExpunge(expunged[i]); err != nil {
			return err
		}
	}
	return nil
}

// numSetContains reports whether set addresses the message identified by uid
// and seqNum.
func numSetContains(set imap.NumSet, uid imap.UID, seqNum uint32) bool {
	switch s := set.(type) {
	case imap.UIDSet:
		return s.Contains(uid)
	case imap.SeqSet:
		return s.Contains(seqNum)
	}
	return false
}

// messageHeader returns a header value of a raw message, or "" when it cannot
// be parsed.
func messageHeader(raw []byte, key string) string {
	msg, err := netmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	return msg.Header.Get(key)
}

// ---- TLS helpers ----

func selfSignedTLS() (*tls.Certificate, *tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	pub := key.Public()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	cert.Leaf = leaf
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	return &cert, tlsCfg, nil
}

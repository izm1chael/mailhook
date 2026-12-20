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
	mu          sync.RWMutex
	msgs        []*Message
	sessions    []*session
	notify      chan struct{} // closed + replaced each time a message is delivered
	nextUID     imap.UID
	fetchHits   map[imap.UID]int // per-UID FETCH count, for loop/stall assertions
	uidValidity uint32
	copyFail    bool
	copyNoUID   bool

	caps     imap.CapSet
	onFetch  func(*Server)
	startTLS bool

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
		notify:      make(chan struct{}),
		nextUID:     1,
		done:        make(chan struct{}),
		tlsCert:     cert,
		fetchHits:   map[imap.UID]int{},
		uidValidity: opts.UIDValidity,
		copyFail:    opts.CopyFail,
		copyNoUID:   opts.CopyNoUID,
		caps:        caps,
		onFetch:     opts.OnFetch,
		startTLS:    opts.StartTLS,
	}
	if fs.uidValidity == 0 {
		fs.uidValidity = 1
	}
	// go-imap's server always advertises IDLE for IMAP4rev1 regardless of the
	// configured caps, so hide it at the wire level when a test asks for a
	// server without IDLE.
	insecureAuth := false
	if !caps.Has(imap.CapIdle) && !opts.StartTLS {
		ln = &capFilterListener{Listener: ln}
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

// Deliver injects a raw RFC822 message into the INBOX and notifies any IDLing sessions.
func (fs *Server) Deliver(raw []byte) {
	fs.mu.Lock()
	uid := fs.nextUID
	fs.nextUID++
	fs.msgs = append(fs.msgs, &Message{Raw: raw, UID: uid})
	old := fs.notify
	fs.notify = make(chan struct{})
	fs.mu.Unlock()
	close(old) // wakes all sessions currently in Idle()
}

// DeliverEmpty injects a message with a zero-length body, which can never be
// processed and must not make the client spin.
func (fs *Server) DeliverEmpty() { fs.Deliver(nil) }

// Messages returns a snapshot of all delivered messages.
func (fs *Server) Messages() []*Message {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	out := make([]*Message, len(fs.msgs))
	copy(out, fs.msgs)
	return out
}

// FetchCount returns how many times the given UID has been fetched. A tight
// retry loop shows up as a rapidly growing count.
func (fs *Server) FetchCount(uid imap.UID) int {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return fs.fetchHits[uid]
}

// MessageSeen reports whether the message with the given UID is flagged \Seen.
func (fs *Server) MessageSeen(uid imap.UID) bool {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	for _, m := range fs.msgs {
		if m.UID == uid {
			return m.Seen
		}
	}
	return false
}

// MessageDeleted reports whether the message with the given UID is flagged
// \Deleted (and therefore still exists).
func (fs *Server) MessageDeleted(uid imap.UID) bool {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	for _, m := range fs.msgs {
		if m.UID == uid {
			return m.Deleted
		}
	}
	return false
}

// HasMessage reports whether a message with the given UID still exists.
func (fs *Server) HasMessage(uid imap.UID) bool {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	for _, m := range fs.msgs {
		if m.UID == uid {
			return true
		}
	}
	return false
}

// Connections returns how many IMAP sessions have been accepted so far. It is
// used to assert that a missing IDLE capability does not cause reconnects.
func (fs *Server) Connections() int {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return len(fs.sessions)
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

// Expunge removes the message with the given UID, as another client would.
func (fs *Server) Expunge(uid imap.UID) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	kept := fs.msgs[:0]
	for _, m := range fs.msgs {
		if m.UID != uid {
			kept = append(kept, m)
		}
	}
	fs.msgs = kept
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

// ---- capability filtering ----

// capFilterListener wraps accepted connections so CAPABILITY responses can be
// rewritten (go-imap's server always advertises IDLE for IMAP4rev1).
type capFilterListener struct {
	net.Listener
}

func (l *capFilterListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &capFilterConn{Conn: c, br: bufio.NewReader(c)}, nil
}

// capFilterConn removes IDLE from CAPABILITY lines. It sits above TLS in
// implicit-TLS mode, so it sees plaintext IMAP.
type capFilterConn struct {
	net.Conn
	br  *bufio.Reader
	out bytes.Buffer
}

func (c *capFilterConn) Read(p []byte) (int, error) {
	for c.out.Len() == 0 {
		line, err := c.br.ReadString('\n')
		if line != "" {
			c.out.WriteString(stripIdleCap(line))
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

// stripIdleCap removes the IDLE token from a CAPABILITY response line.
func stripIdleCap(line string) string {
	body := strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(body, "* CAPABILITY") && !strings.HasPrefix(body, "* OK [CAPABILITY") {
		return line
	}
	return strings.ReplaceAll(body, " IDLE", "") + line[len(body):]
}

// ---- session ----

type session struct {
	server   *Server
	username string
	password string
	selected bool // INBOX selected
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
	s.selected = true
	s.server.mu.RLock()
	n := uint32(len(s.server.msgs))
	uidValidity := s.server.uidValidity
	uidNext := s.server.nextUID
	s.server.mu.RUnlock()
	return &imap.SelectData{
		Flags:          []imap.Flag{imap.FlagSeen, imap.FlagAnswered, imap.FlagFlagged, imap.FlagDeleted},
		PermanentFlags: []imap.Flag{imap.FlagSeen},
		NumMessages:    n,
		UIDValidity:    uidValidity,
		UIDNext:        uidNext,
	}, nil
}

func (s *session) Create(_ string, _ *imap.CreateOptions) error    { return nil }
func (s *session) Delete(_ string) error                           { return nil }
func (s *session) Rename(_, _ string, _ *imap.RenameOptions) error { return nil }
func (s *session) Subscribe(_ string) error                        { return nil }
func (s *session) Unsubscribe(_ string) error                      { return nil }

func (s *session) List(w *imapserver.ListWriter, _ string, patterns []string, _ *imap.ListOptions) error {
	return w.WriteList(&imap.ListData{Mailbox: "INBOX", Delim: '/'})
}

func (s *session) Status(mailbox string, opts *imap.StatusOptions) (*imap.StatusData, error) {
	s.server.mu.RLock()
	n := uint32(len(s.server.msgs))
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

func (s *session) Append(_ string, r imap.LiteralReader, _ *imap.AppendOptions) (*imap.AppendData, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	s.server.Deliver(raw)
	s.server.mu.RLock()
	uid := s.server.msgs[len(s.server.msgs)-1].UID
	uidValidity := s.server.uidValidity
	s.server.mu.RUnlock()
	return &imap.AppendData{UID: uid, UIDValidity: uidValidity}, nil
}

func (s *session) Poll(w *imapserver.UpdateWriter, _ bool) error {
	s.server.mu.RLock()
	n := uint32(len(s.server.msgs))
	s.server.mu.RUnlock()
	return w.WriteNumMessages(n)
}

func (s *session) Idle(w *imapserver.UpdateWriter, stop <-chan struct{}) error {
	for {
		s.server.mu.RLock()
		notifyCh := s.server.notify
		s.server.mu.RUnlock()

		select {
		case <-stop:
			return nil
		case <-notifyCh:
			s.server.mu.RLock()
			n := uint32(len(s.server.msgs))
			s.server.mu.RUnlock()
			if err := w.WriteNumMessages(n); err != nil {
				return err
			}
		}
	}
}

func (s *session) Unselect() error { s.selected = false; return nil }

func (s *session) Expunge(_ *imapserver.ExpungeWriter, uidSet *imap.UIDSet) error {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()

	kept := s.server.msgs[:0]
	for _, m := range s.server.msgs {
		if !m.Deleted {
			kept = append(kept, m)
			continue
		}
		// If a UID set was provided (UID EXPUNGE), only remove those UIDs.
		if uidSet != nil && !uidSet.Contains(m.UID) {
			kept = append(kept, m)
		}
	}
	s.server.msgs = kept
	return nil
}

func (s *session) Search(numKind imapserver.NumKind, criteria *imap.SearchCriteria, _ *imap.SearchOptions) (*imap.SearchData, error) {
	s.server.mu.RLock()
	msgs := append([]*Message(nil), s.server.msgs...)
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
	msgs := append([]*Message(nil), s.server.msgs...)
	s.server.mu.RUnlock()

	for i, m := range msgs {
		seqNum := uint32(i + 1)
		if !numSetContains(numSet, m.UID, seqNum) {
			continue
		}
		s.server.mu.Lock()
		s.server.fetchHits[m.UID]++
		s.server.mu.Unlock()
		rw := w.CreateMessage(seqNum)
		if options.UID {
			rw.WriteUID(m.UID)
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

	for i, m := range s.server.msgs {
		if numSetContains(numSet, m.UID, uint32(i+1)) {
			applyFlags(m)
		}
	}
	return nil
}

func (s *session) Copy(numSet imap.NumSet, _ string) (*imap.CopyData, error) {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	if s.server.copyFail {
		return nil, fmt.Errorf("testserver: COPY failed (injected)")
	}
	if s.server.copyNoUID {
		return nil, nil
	}
	// Assign a new UID to the copy so callers can capture the destination UID
	// from CopyData.DestUIDs (needed by MoveToQuarantine's UID capture logic).
	newUID := s.server.nextUID
	s.server.nextUID++

	srcUIDs := numSetUIDs(numSet, s.server.msgs)
	if len(srcUIDs) == 0 {
		// Both SourceUIDs and DestUIDs must be non-empty for the COPYUID
		// response code to encode correctly.
		srcUIDs = imap.UIDSetNum(newUID - 1)
	}

	return &imap.CopyData{
		UIDValidity: s.server.uidValidity,
		SourceUIDs:  srcUIDs,
		DestUIDs:    imap.UIDSetNum(newUID),
	}, nil
}

// Move implements imapserver.SessionMove for tests that advertise MOVE.
func (s *session) Move(w *imapserver.MoveWriter, numSet imap.NumSet, _ string) error {
	s.server.mu.Lock()
	if s.server.copyFail {
		s.server.mu.Unlock()
		return fmt.Errorf("testserver: MOVE failed (injected)")
	}
	newUID := s.server.nextUID
	s.server.nextUID++
	srcUIDs := numSetUIDs(numSet, s.server.msgs)
	if len(srcUIDs) == 0 {
		srcUIDs = imap.UIDSetNum(newUID - 1)
	}
	data := &imap.CopyData{
		UIDValidity: s.server.uidValidity,
		SourceUIDs:  srcUIDs,
		DestUIDs:    imap.UIDSetNum(newUID),
	}
	var expunged []uint32
	kept := s.server.msgs[:0]
	for i, m := range s.server.msgs {
		if numSetContains(numSet, m.UID, uint32(i+1)) {
			expunged = append(expunged, uint32(i+1))
			continue
		}
		kept = append(kept, m)
	}
	s.server.msgs = kept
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

// numSetUIDs resolves a NumSet to the UIDs of the matching messages.
func numSetUIDs(set imap.NumSet, msgs []*Message) imap.UIDSet {
	var uids imap.UIDSet
	for i, m := range msgs {
		if numSetContains(set, m.UID, uint32(i+1)) {
			uids.AddNum(m.UID)
		}
	}
	return uids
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

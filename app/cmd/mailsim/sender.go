package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"time"
)

// smtpSender delivers one message per connection. A fresh connection keeps
// failures isolated and makes per-message deadlines straightforward.
type smtpSender struct {
	addr        string
	host        string
	user        string
	pass        string
	implicitTLS bool
	insecure    bool
	timeout     time.Duration
}

func newSMTPSender(addr, user, pass string, implicitTLS, insecure bool, timeout time.Duration) (*smtpSender, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid -smtp address %q: %w", addr, err)
	}
	if host == "" {
		return nil, fmt.Errorf("invalid -smtp address %q: empty host", addr)
	}
	if timeout <= 0 {
		return nil, fmt.Errorf("-timeout must be positive")
	}
	return &smtpSender{
		addr:        addr,
		host:        host,
		user:        user,
		pass:        pass,
		implicitTLS: implicitTLS,
		insecure:    insecure,
		timeout:     timeout,
	}, nil
}

func (s *smtpSender) tlsConfig() *tls.Config {
	cfg := &tls.Config{
		ServerName: s.host,
		MinVersion: tls.VersionTLS12,
	}
	if s.insecure {
		// Explicit opt-in for self-signed test servers (GreenMail and friends).
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

// Send delivers one message. The context bounds dialing, TLS and the SMTP
// conversation; s.timeout bounds the whole exchange even without a deadline.
func (s *smtpSender) Send(ctx context.Context, from string, to []string, msg []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	deadline := time.Now().Add(s.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return fmt.Errorf("dial %s: %w", s.addr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set deadline: %w", err)
	}

	// Closing the connection is the only way to interrupt an in-flight SMTP
	// exchange; net.Conn is safe to Close concurrently with reads and writes.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatch:
		}
	}()

	err = s.send(conn, ctx, from, to, msg)
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (s *smtpSender) send(conn net.Conn, ctx context.Context, from string, to []string, msg []byte) error {
	var c *smtp.Client
	var err error
	if s.implicitTLS {
		tlsConn := tls.Client(conn, s.tlsConfig())
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("tls handshake: %w", err)
		}
		c, err = smtp.NewClient(tlsConn, s.host)
	} else {
		c, err = smtp.NewClient(conn, s.host)
	}
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	defer c.Close()

	if err := c.Hello("mailsim"); err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	if !s.implicitTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(s.tlsConfig()); err != nil {
				return fmt.Errorf("starttls: %w", err)
			}
		}
	}
	if s.user != "" {
		// PlainAuth refuses to send credentials in the clear except to
		// localhost, which is exactly the test-server case.
		if err := c.Auth(smtp.PlainAuth("", s.user, s.pass, s.host)); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("mail from: %w", err)
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("rcpt %s: %w", rcpt, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("data: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return fmt.Errorf("write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("finish body: %w", err)
	}
	// The message has been accepted by now; a failing QUIT is not a send failure.
	_ = c.Quit()
	return nil
}

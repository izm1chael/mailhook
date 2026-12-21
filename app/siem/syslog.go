package siem

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// syslogSink writes RFC 5424 messages over TCP, UDP or TLS. With cef set the
// MSG part is a CEF payload for ArcSight-style consumers instead of JSON.
type syslogSink struct {
	network     string
	addr        string
	insecureTLS bool
	facility    int
	cef         bool
	hostname    string
	timeout     time.Duration
}

func newSyslogSink(cfg Config, cef bool) *syslogSink {
	host, _ := os.Hostname()
	return &syslogSink{
		network:     cfg.SyslogNetwork,
		addr:        cfg.SyslogAddr,
		insecureTLS: cfg.SyslogInsecureTLS,
		facility:    cfg.SyslogFacility,
		cef:         cef,
		hostname:    host,
		timeout:     cfg.RequestTimeout,
	}
}

func (s *syslogSink) Name() string {
	if s.cef {
		return "cef"
	}
	return "syslog"
}

func (s *syslogSink) Send(ctx context.Context, ev Event) error {
	line := s.format(ev)
	conn, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
	} else if s.timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(s.timeout))
	}
	_, err = io.WriteString(conn, line+"\n")
	return err
}

func (s *syslogSink) dial(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{}
	switch s.network {
	case "udp":
		return dialer.DialContext(ctx, "udp", s.addr)
	case "tls":
		raw, err := dialer.DialContext(ctx, "tcp", s.addr)
		if err != nil {
			return nil, err
		}
		host, _, err := net.SplitHostPort(s.addr)
		if err != nil {
			host = s.addr
		}
		tlsConn := tls.Client(raw, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: s.insecureTLS, // #nosec G402 -- operator opt-in for self-signed syslog collectors; TLS verification is on by default
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return tlsConn, nil
	default:
		return dialer.DialContext(ctx, "tcp", s.addr)
	}
}

// format renders RFC 5424:
// <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
func (s *syslogSink) format(ev Event) string {
	pri := s.facility*8 + syslogSeverity(ev.Severity)
	ts := "-"
	if !ev.Time.IsZero() {
		ts = ev.Time.UTC().Format("2006-01-02T15:04:05.000Z07:00")
	}
	host := s.hostname
	if host == "" {
		host = "-"
	}
	var msg string
	if s.cef {
		msg = FormatCEF(ev)
	} else if data, err := json.Marshal(ev); err == nil {
		msg = string(data)
	}
	return fmt.Sprintf("<%d>1 %s %s mailhook - %s - %s", pri, ts, host, msgID(ev), msg)
}

// msgID is a short, header-safe identifier for the event family.
func msgID(ev Event) string {
	id := string(ev.Kind)
	if value := eventValue(ev); value != "" {
		id += "-" + value
	}
	id = strings.ToUpper(id)
	var b strings.Builder
	for _, r := range id {
		switch {
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 32 {
		out = out[:32]
	}
	if out == "" {
		return "-"
	}
	return out
}

// syslogSeverity maps a MailHook severity to the RFC 5424 severity number.
func syslogSeverity(severity string) int {
	switch severity {
	case SeverityCritical:
		return 2 // critical
	case SeverityHigh:
		return 3 // error
	case SeverityMedium:
		return 4 // warning
	case SeverityLow:
		return 5 // notice
	case SeverityInfo:
		return 6 // informational
	default:
		return 5
	}
}

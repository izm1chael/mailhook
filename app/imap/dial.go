package imap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/izm1chael/mailhook/config"
)

// dialAccount opens an authenticated IMAP connection for account.
//
// It keeps the historical defaults when the account does not configure
// tls_mode/auth: implicit TLS (port 993) and LOGIN with a password. Otherwise
// it honours:
//   - tls_mode: starttls (e.g. Proton Bridge on 127.0.0.1:1143, Exchange 143)
//     or implicit, plus an optional tls_ca_file for private CAs;
//   - auth: xoauth2 (Exchange Online/Microsoft 365, Gmail) using a static
//     access token or a token command.
func dialAccount(ctx context.Context, account config.AccountConfig, opts *imapclient.Options) (*imapclient.Client, error) {
	c, _, err := dialAccountConn(ctx, account, opts)
	return c, err
}

// dialAccountConn is dialAccount but also returns the underlying net.Conn, so
// pooled connections can set and clear per-command deadlines.
func dialAccountConn(ctx context.Context, account config.AccountConfig, opts *imapclient.Options) (*imapclient.Client, net.Conn, error) {
	if opts == nil {
		opts = &imapclient.Options{}
	}
	tlsCfg, err := accountTLSConfig(account)
	if err != nil {
		return nil, nil, err
	}
	opts.TLSConfig = tlsCfg

	addr := net.JoinHostPort(account.Host, strconv.Itoa(account.Port))
	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	// Propagate the caller's deadline to every read/write on the connection
	// (dial, TLS handshake, authentication and later commands).
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	var c *imapclient.Client
	if account.EffectiveTLSMode() == config.TLSModeStartTLS {
		c, err = imapclient.NewStartTLS(conn, opts)
		if err != nil {
			conn.Close() //nolint:errcheck
			return nil, nil, fmt.Errorf("starttls %s: %w", addr, err)
		}
	} else {
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close() //nolint:errcheck
			return nil, nil, fmt.Errorf("tls handshake %s: %w", addr, err)
		}
		c = imapclient.New(tlsConn, opts)
	}

	if err := loginAccount(ctx, c, account); err != nil {
		c.Close() //nolint:errcheck
		return nil, nil, err
	}
	identifyClient(c)
	return c, conn, nil
}

// identifyClient announces MailHook to the server (RFC 2971 ID) and enables
// UTF-8 mailbox names (RFC 6855) when advertised. Both are best-effort: if the
// server rejects them the connection keeps working, with go-imap falling back
// to mUTF-7 mailbox names.
func identifyClient(c *imapclient.Client) {
	if c.Caps().Has(imap.CapID) {
		// Gmail recommends ID and uses it to label sessions; a rejection is
		// never a reason to drop an otherwise healthy connection.
		_, _ = c.ID(&imap.IDData{Name: "MailHook", Vendor: "MailHook"}).Wait()
	}
	if c.Caps().Has(imap.CapUTF8Accept) && (c.Caps().Has(imap.CapEnable) || c.Caps().Has(imap.CapIMAP4rev2)) {
		// ENABLE is only attempted when the server advertises it; without it
		// mailbox names stay mUTF-7 encoded, which every IMAP4rev1 server
		// understands.
		_, _ = c.Enable(imap.CapUTF8Accept).Wait()
	}
}

// accountTLSConfig builds the TLS configuration for an account, including an
// optional operator-provided CA bundle.
func accountTLSConfig(account config.AccountConfig) (*tls.Config, error) {
	cfg := &tls.Config{
		ServerName: account.Host,
		MinVersion: tls.VersionTLS12,
		// Pin the post-quantum hybrid first so a future change to the Go
		// defaults (or a GODEBUG=tlsmlkem=0 in the environment) cannot
		// silently downgrade key exchange to a classical curve.
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		InsecureSkipVerify: account.TLSSkipVerify, // #nosec G402 -- per-account opt-in (TLSSkipVerify); MITM risk is warned about by callers
	}
	if account.TLSCAFile == "" {
		return cfg, nil
	}
	pemData, err := os.ReadFile(account.TLSCAFile) // #nosec G304 -- operator-provided CA path, never request input
	if err != nil {
		return nil, fmt.Errorf("read tls_ca_file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("tls_ca_file %q contains no PEM certificates", account.TLSCAFile)
	}
	cfg.RootCAs = pool
	return cfg, nil
}

// loginAccount authenticates c with the account's configured mechanism.
func loginAccount(ctx context.Context, c *imapclient.Client, account config.AccountConfig) error {
	if account.EffectiveAuth() != config.AuthXOAuth2 {
		if err := c.Login(account.User, account.Pass).Wait(); err != nil {
			return fmt.Errorf("login %s: %w", account.User, err)
		}
		return nil
	}

	token := account.OAuth2AccessToken
	if account.OAuth2TokenCommand != "" {
		// Bound the external command so a hung helper cannot wedge reconnects.
		tokenCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		out, err := runTokenCommand(tokenCtx, account.OAuth2TokenCommand)
		if err != nil {
			return err
		}
		token = out
	}
	if token == "" {
		return fmt.Errorf("auth xoauth2 for %s requires oauth2_access_token or oauth2_token_command", account.User)
	}
	if err := c.Authenticate(&xoauth2SASL{username: account.User, token: token}); err != nil {
		return fmt.Errorf("xoauth2 login %s: %w", account.User, err)
	}
	return nil
}

// xoauth2SASL implements the SASL client interface expected by
// imapclient.Authenticate. go-sasl has no XOAUTH2 client, so the mechanism is
// implemented here without adding a dependency.
type xoauth2SASL struct {
	username string
	token    string
}

func (x *xoauth2SASL) Start() (string, []byte, error) {
	return "XOAUTH2", []byte("user=" + x.username + "\x01auth=Bearer " + x.token + "\x01\x01"), nil
}

// Next answers the server's error challenge with an empty response so the
// server can finish the exchange with its real NO; Authenticate surfaces it.
func (x *xoauth2SASL) Next([]byte) ([]byte, error) { return []byte{}, nil }

// runTokenCommand executes a shell command and returns its trimmed stdout.
func runTokenCommand(ctx context.Context, command string) (string, error) {
	out, err := exec.CommandContext(ctx, "sh", "-c", command).Output() // #nosec G204 -- operator-configured command
	if err != nil {
		return "", fmt.Errorf("oauth2_token_command failed: %w", err)
	}
	token := strings.TrimSpace(string(out))
	if token == "" {
		return "", fmt.Errorf("oauth2_token_command returned an empty token")
	}
	return token, nil
}

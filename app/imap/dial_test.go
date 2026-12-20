package imap_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	imaplib "github.com/izm1chael/mailhook/imap"
	"github.com/izm1chael/mailhook/imap/testserver"
)

// TestManagerTestStartTLS covers the Proton Bridge / Exchange style setup:
// plaintext IMAP on 1143/143 upgraded with STARTTLS.
func TestManagerTestStartTLS(t *testing.T) {
	srv := newTestServerWithOptions(t, testserver.Options{StartTLS: true})
	acfg := testAccount(srv, "starttls-test")
	acfg.TLSMode = config.TLSModeStartTLS

	mgr := imaplib.NewManager(context.Background(), nil, testActionLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	if err := mgr.Test(ctx, acfg); err != nil {
		t.Fatalf("Test with STARTTLS: %v", err)
	}
}

// TestManagerTestTLSCAFile verifies a private CA bundle is honoured when
// certificate verification is enabled.
func TestManagerTestTLSCAFile(t *testing.T) {
	srv := newTestServer(t)
	acfg := testAccount(srv, "ca-file-test")
	acfg.TLSSkipVerify = false
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, srv.CACertPEM(), 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	acfg.TLSCAFile = caPath

	mgr := imaplib.NewManager(context.Background(), nil, testActionLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	if err := mgr.Test(ctx, acfg); err != nil {
		t.Fatalf("Test with tls_ca_file: %v", err)
	}

	// A CA bundle without the server certificate must fail verification.
	if err := os.WriteFile(caPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Test(ctx, acfg); err == nil {
		t.Fatal("Test succeeded with an invalid CA bundle")
	}
}

// TestManagerTestXOAuth2 covers Exchange Online / Microsoft 365 style auth
// with a static token and with a token command.
func TestManagerTestXOAuth2(t *testing.T) {
	srv := newTestServer(t)
	acfg := testAccount(srv, "xoauth2-test")
	acfg.Auth = config.AuthXOAuth2
	acfg.OAuth2AccessToken = "testpass"

	mgr := imaplib.NewManager(context.Background(), nil, testActionLogger())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	if err := mgr.Test(ctx, acfg); err != nil {
		t.Fatalf("Test with XOAUTH2 access token: %v", err)
	}

	acfg.OAuth2AccessToken = ""
	acfg.OAuth2TokenCommand = "printf testpass"
	if err := mgr.Test(ctx, acfg); err != nil {
		t.Fatalf("Test with XOAUTH2 token command: %v", err)
	}

	acfg.OAuth2TokenCommand = ""
	acfg.OAuth2AccessToken = "wrong-token"
	if err := mgr.Test(ctx, acfg); err == nil {
		t.Fatal("Test succeeded with an invalid XOAUTH2 token")
	}
}

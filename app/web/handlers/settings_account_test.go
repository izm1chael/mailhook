package handlers

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	imaplib "github.com/izm1chael/mailhook/imap"
)

// fakeAccountManager records the configs the settings handlers hand to the
// live IMAP manager so tests can assert the full auth/TLS wiring.
type fakeAccountManager struct {
	started   []config.AccountConfig
	restarted []config.AccountConfig
	tested    []config.AccountConfig
	running   map[string]bool
	testErr   error
}

func (f *fakeAccountManager) Start(account config.AccountConfig, _ imaplib.OnEmailFn) error {
	f.started = append(f.started, account)
	if f.running == nil {
		f.running = make(map[string]bool)
	}
	f.running[account.Name] = true
	return nil
}

func (f *fakeAccountManager) Stop(name string) { delete(f.running, name) }

func (f *fakeAccountManager) Restart(account config.AccountConfig, _ imaplib.OnEmailFn) error {
	f.restarted = append(f.restarted, account)
	if f.running == nil {
		f.running = make(map[string]bool)
	}
	f.running[account.Name] = true
	return nil
}

func (f *fakeAccountManager) IsRunning(name string) bool { return f.running[name] }

func (f *fakeAccountManager) Test(_ context.Context, account config.AccountConfig) error {
	f.tested = append(f.tested, account)
	return f.testErr
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// setTestEncryptionKey configures a deterministic keyring for EncryptedString
// writes in handler tests.
func setTestEncryptionKey(t *testing.T) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if err := db.SetEncryptionKey(key); err != nil {
		t.Fatalf("set encryption key: %v", err)
	}
	t.Cleanup(func() { _ = db.SetEncryptionKey(nil) })
}

func TestCreateAccountPersistsIMAPAuthSettings(t *testing.T) {
	gdb := newTestDB(t)
	setTestEncryptionKey(t)
	mgr := &fakeAccountManager{}
	h := &SettingsHandler{
		gdb:        gdb,
		cfg:        &config.Config{},
		accountMgr: mgr,
		makeEmail:  func(config.AccountConfig) imaplib.OnEmailFn { return nil },
		log:        testLogger(),
	}

	body := `{"name":"m365","host":"outlook.office365.com","port":993,"user":"u@example.com",` +
		`"tls_mode":"starttls","tls_ca_file":" /tmp/ca.pem ","auth_mode":"xoauth2","oauth2_access_token":"tok-123"}`
	req := httptest.NewRequest(http.MethodPost, "/api/settings/accounts", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.CreateAccount(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "tok-123") {
		t.Fatalf("response leaked the OAuth token: %s", rec.Body.String())
	}

	var acc db.Account
	if err := gdb.Where("name = ?", "m365").First(&acc).Error; err != nil {
		t.Fatalf("reload account: %v", err)
	}
	if acc.TLSMode != config.TLSModeStartTLS || acc.TLSCAFile != "/tmp/ca.pem" {
		t.Errorf("TLS fields = %q/%q", acc.TLSMode, acc.TLSCAFile)
	}
	if acc.AuthMode != config.AuthXOAuth2 || string(acc.OAuth2AccessToken) != "tok-123" {
		t.Errorf("auth fields = %q/%q", acc.AuthMode, acc.OAuth2AccessToken)
	}

	// The token must be stored encrypted, not as plaintext.
	stmt := &gorm.Statement{DB: gdb.DB}
	if err := stmt.Parse(&db.Account{}); err != nil {
		t.Fatalf("parse account schema: %v", err)
	}
	col := stmt.Schema.LookUpField("OAuth2AccessToken").DBName
	var raw string
	if err := gdb.Raw("SELECT "+col+" FROM accounts WHERE name = ?", "m365").Scan(&raw).Error; err != nil {
		t.Fatalf("read raw token column: %v", err)
	}
	if raw == "tok-123" || !strings.HasPrefix(raw, "enc:") {
		t.Errorf("token stored as %q, want encrypted envelope", raw)
	}

	if len(mgr.started) != 1 {
		t.Fatalf("manager Start calls = %d, want 1", len(mgr.started))
	}
	got := mgr.started[0]
	if got.TLSMode != config.TLSModeStartTLS || got.Auth != config.AuthXOAuth2 ||
		got.OAuth2AccessToken != "tok-123" || got.TLSCAFile != "/tmp/ca.pem" {
		t.Errorf("AccountConfig passed to manager = %+v", got)
	}
}

func TestCreateAccountValidatesIMAPAuthSettings(t *testing.T) {
	gdb := newTestDB(t)
	setTestEncryptionKey(t)
	h := &SettingsHandler{
		gdb: gdb, cfg: &config.Config{}, accountMgr: &fakeAccountManager{},
		makeEmail: func(config.AccountConfig) imaplib.OnEmailFn { return nil },
		log:       testLogger(),
	}
	cases := []struct {
		name string
		body string
	}{
		{"invalid tls mode", `{"name":"a","host":"h","user":"u","pass":"p","tls_mode":"opportunistic"}`},
		{"invalid auth mode", `{"name":"a","host":"h","user":"u","pass":"p","auth_mode":"magic"}`},
		{"xoauth2 without token", `{"name":"a","host":"h","user":"u","auth_mode":"xoauth2"}`},
		{"password without pass", `{"name":"a","host":"h","user":"u","auth_mode":"password"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/settings/accounts", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			h.CreateAccount(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestUpdateAccountPersistsIMAPAuthSettings(t *testing.T) {
	gdb := newTestDB(t)
	setTestEncryptionKey(t)
	seed := db.Account{
		Name: "acct", Host: "imap.example.com", Port: 993, User: "u@example.com",
		Pass: db.EncryptedString("old-pass"), Mailbox: "INBOX", Quarantine: "Quarantine",
	}
	if err := gdb.Create(&seed).Error; err != nil {
		t.Fatalf("seed account: %v", err)
	}
	mgr := &fakeAccountManager{}
	h := &SettingsHandler{
		gdb:        gdb,
		cfg:        &config.Config{},
		accountMgr: mgr,
		makeEmail:  func(config.AccountConfig) imaplib.OnEmailFn { return nil },
		log:        testLogger(),
	}

	body := `{"tls_mode":"starttls","tls_ca_file":"/tmp/bridge-ca.pem","auth_mode":"xoauth2","oauth2_access_token":"new-token"}`
	req := httptest.NewRequest(http.MethodPut, "/api/settings/accounts/acct", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.UpdateAccount(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "new-token") {
		t.Fatalf("response leaked the OAuth token: %s", rec.Body.String())
	}

	var acc db.Account
	if err := gdb.Where("name = ?", "acct").First(&acc).Error; err != nil {
		t.Fatalf("reload account: %v", err)
	}
	if acc.TLSMode != config.TLSModeStartTLS || acc.TLSCAFile != "/tmp/bridge-ca.pem" ||
		acc.AuthMode != config.AuthXOAuth2 || string(acc.OAuth2AccessToken) != "new-token" {
		t.Errorf("persisted account = %+v", acc)
	}
	if len(mgr.restarted) != 1 || mgr.restarted[0].OAuth2AccessToken != "new-token" ||
		mgr.restarted[0].TLSMode != config.TLSModeStartTLS || mgr.restarted[0].Auth != config.AuthXOAuth2 {
		t.Errorf("AccountConfig passed to manager = %+v", mgr.restarted)
	}
}

func TestTestAccountUsesStoredOAuthToken(t *testing.T) {
	gdb := newTestDB(t)
	setTestEncryptionKey(t)
	seed := db.Account{
		Name: "acct", Host: "imap.example.com", Port: 993, User: "u@example.com",
		Mailbox: "INBOX", Quarantine: "Quarantine", AuthMode: config.AuthXOAuth2,
		OAuth2AccessToken: db.EncryptedString("stored-token"),
	}
	if err := gdb.Create(&seed).Error; err != nil {
		t.Fatalf("seed account: %v", err)
	}
	mgr := &fakeAccountManager{}
	h := &SettingsHandler{gdb: gdb, accountMgr: mgr, log: testLogger()}

	body := `{"name":"acct","host":"imap.example.com","user":"u@example.com","auth_mode":"xoauth2"}`
	req := httptest.NewRequest(http.MethodPost, "/api/settings/accounts/test", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.TestAccount(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if len(mgr.tested) != 1 || mgr.tested[0].OAuth2AccessToken != "stored-token" ||
		mgr.tested[0].Auth != config.AuthXOAuth2 {
		t.Errorf("tested config = %+v", mgr.tested)
	}
}

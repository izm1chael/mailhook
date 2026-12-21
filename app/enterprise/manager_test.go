package enterprise

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/connectors/googleworkspace"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

func testGooglePrivateKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}

func newTestEnterpriseDB(t *testing.T) *db.DB {
	t.Helper()
	if err := db.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatalf("set encryption key: %v", err)
	}
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "enterprise-test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() {
		sqlDB, _ := gdb.DB.DB()
		_ = sqlDB.Close()
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return gdb
}

type nopProcessor struct{}

func (nopProcessor) ProcessMessage(context.Context, connectors.InboundMessage) {}

// TestStartConnectorSurvivesSingleMailboxTestFailure guards against one bad
// mailbox disabling a whole connector: the credential test targets a single
// mailbox and must not abort startup, while prepareMailbox skips only the
// mailbox that actually fails.
func TestStartConnectorSurvivesSingleMailboxTestFailure(t *testing.T) {
	gdb := newTestEnterpriseDB(t)
	org, err := gdb.EnsureOrganization("example", "Example")
	if err != nil {
		t.Fatal(err)
	}
	row := db.Connector{OrganizationID: org.ID, Provider: connectors.ProviderGoogle, Name: "gmail", Mode: "delegated", Enabled: true, Status: db.ConnectorStatusPending}
	if err := gdb.UpsertConnector(&row); err != nil {
		t.Fatal(err)
	}
	if row.ID == 0 {
		t.Fatal("connector id was not assigned")
	}
	cred := db.OAuthCredential{ConnectorID: row.ID, ClientID: "svc@example.iam.gserviceaccount.com", ClientSecret: db.EncryptedString(testGooglePrivateKey(t)), Metadata: db.EncryptedString(`{"private_key_id":"kid"}`)}
	if err := gdb.SaveOAuthCredential(&cred); err != nil {
		t.Fatal(err)
	}
	for i, address := range []string{"first@example.com", "second@example.com"} {
		if err := gdb.UpsertManagedMailbox(&db.ManagedMailbox{OrganizationID: org.ID, ConnectorID: row.ID, ExternalID: fmt.Sprintf("mailbox-%d", i), Address: address, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_, _ = io.WriteString(w, `{"access_token":"token","expires_in":3600}`)
		case strings.HasSuffix(r.URL.Path, "/users/first@example.com/profile"):
			http.Error(w, "mailbox unavailable", http.StatusForbidden)
		case strings.HasSuffix(r.URL.Path, "/users/second@example.com/profile"):
			_, _ = io.WriteString(w, `{"emailAddress":"second@example.com","historyId":"1"}`)
		case strings.HasSuffix(r.URL.Path, "/users/first@example.com/labels"):
			http.Error(w, "mailbox unavailable", http.StatusForbidden)
		case strings.HasSuffix(r.URL.Path, "/users/second@example.com/labels") && r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"labels":[]}`)
		case strings.HasSuffix(r.URL.Path, "/users/second@example.com/labels") && r.Method == http.MethodPost:
			_, _ = io.WriteString(w, `{"id":"Label_2"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	previous := newGoogleWorkspaceClient
	newGoogleWorkspaceClient = func(cfg googleworkspace.Config) (*googleworkspace.Client, error) {
		cfg.TokenURL = server.URL + "/token"
		cfg.GmailBaseURL = server.URL + "/gmail/v1"
		cfg.HTTPClient = server.Client()
		return googleworkspace.New(cfg)
	}
	defer func() { newGoogleWorkspaceClient = previous }()

	m := NewManager(gdb, slog.New(slog.NewTextHandler(io.Discard, nil)), ManagerConfig{
		PipelineFactory: func(db.Connector, connectors.Actions) Processor { return nopProcessor{} },
		Register:        func(string, connectors.Actions, Processor) {},
		Unregister:      func(string) {},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.startConnector(ctx, &row); err != nil {
		t.Fatalf("startConnector aborted on a single bad mailbox: %v", err)
	}
	m.mu.RLock()
	rt := m.runtimes[row.ID]
	m.mu.RUnlock()
	m.stopAll()
	m.Wait()
	if rt == nil {
		t.Fatal("connector runtime was not registered")
	}
	if len(rt.mailboxes) != 1 || rt.mailboxes[0].Address != "second@example.com" {
		t.Fatalf("prepared mailboxes = %+v, want only second@example.com", rt.mailboxes)
	}
}

// TestEnsureGoogleWatchDoesNotSeedSyncCursor is the regression test for the
// Gmail pre-seed bug: writing the watch's history ID into a fresh mailbox's
// sync cursor made googleworkspace.Sync decode it as history mode, so the
// initial INBOX listing never ran and pre-existing mail was never scanned.
func TestEnsureGoogleWatchDoesNotSeedSyncCursor(t *testing.T) {
	gdb := newTestEnterpriseDB(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_, _ = io.WriteString(w, `{"access_token":"token","expires_in":3600}`)
		case strings.HasSuffix(r.URL.Path, "/watch"):
			_, _ = fmt.Fprintf(w, `{"historyId":"101","expiration":"%d"}`, time.Now().Add(48*time.Hour).UnixMilli())
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	gc, err := googleworkspace.New(googleworkspace.Config{
		ServiceAccountEmail: "svc@example.iam.gserviceaccount.com",
		PrivateKeyPEM:       testGooglePrivateKey(t),
		TokenURL:            server.URL + "/token",
		GmailBaseURL:        server.URL + "/gmail/v1",
		TopicName:           "projects/p/topics/mail",
		TestMailbox:         "alice@example.com",
		HTTPClient:          server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	m := NewManager(gdb, slog.New(slog.NewTextHandler(io.Discard, nil)), ManagerConfig{})
	rt := &runtime{connector: db.Connector{ID: 3, Provider: connectors.ProviderGoogle}, google: gc}
	mailbox := db.ManagedMailbox{ID: 7, ConnectorID: 3, Address: "alice@example.com"}
	ctx := context.Background()

	if err := m.ensureGoogleWatch(ctx, rt, &mailbox, false); err != nil {
		t.Fatalf("ensureGoogleWatch: %v", err)
	}
	cursor, err := gdb.LoadSyncCursor(3, 7, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	if cursor != "" {
		t.Fatalf("watch seeded sync cursor %q; the initial INBOX listing would be skipped", cursor)
	}

	// A cursor written by the sync loop must never be replaced by a watch renewal.
	if err := gdb.SaveSyncCursor(3, 7, "inbox", "existing-history"); err != nil {
		t.Fatal(err)
	}
	if err := m.ensureGoogleWatch(ctx, rt, &mailbox, true); err != nil {
		t.Fatalf("ensureGoogleWatch renew: %v", err)
	}
	cursor, err = gdb.LoadSyncCursor(3, 7, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	if cursor != "existing-history" {
		t.Fatalf("watch renewal replaced cursor: got %q, want %q", cursor, "existing-history")
	}
}

// cursorFakeConnector returns one incremental page, but first moves the stored
// cursor like a second replica would while the page is in flight.
type cursorFakeConnector struct {
	gdb   *db.DB
	raced bool
}

func (c *cursorFakeConnector) Provider() string           { return connectors.ProviderGoogle }
func (c *cursorFakeConnector) Test(context.Context) error { return nil }
func (c *cursorFakeConnector) FetchMessage(context.Context, connectors.Mailbox, string) ([]byte, error) {
	return nil, errors.New("not used")
}
func (c *cursorFakeConnector) ListMailboxes(context.Context) ([]connectors.Mailbox, error) {
	return nil, nil
}
func (c *cursorFakeConnector) Sync(context.Context, connectors.Mailbox, string) (connectors.SyncPage, error) {
	if !c.raced {
		c.raced = true
		if _, err := c.gdb.CompareAndSwapSyncCursor(3, 7, "inbox", "", "intruder"); err != nil {
			return connectors.SyncPage{}, err
		}
	}
	return connectors.SyncPage{NextCursor: "page-1"}, nil
}
func (c *cursorFakeConnector) Actions() connectors.Actions { return nil }
func (c *cursorFakeConnector) Health() connectors.Health   { return connectors.Health{} }
func (c *cursorFakeConnector) Close() error                { return nil }

// TestSyncMailboxAbortsWhenCursorMoved: the cursor write is an optimistic CAS;
// when another replica advanced it, the page is aborted, never overwritten.
func TestSyncMailboxAbortsWhenCursorMoved(t *testing.T) {
	gdb := newTestEnterpriseDB(t)
	m := NewManager(gdb, slog.New(slog.NewTextHandler(io.Discard, nil)), ManagerConfig{})
	rt := &runtime{connector: db.Connector{ID: 3, Provider: connectors.ProviderGoogle}, client: &cursorFakeConnector{gdb: gdb}}
	mailbox := &db.ManagedMailbox{ID: 7, ConnectorID: 3, Address: "alice@example.com"}

	err := m.syncMailbox(context.Background(), rt, mailbox)
	if !errors.Is(err, errCursorLost) {
		t.Fatalf("syncMailbox err = %v, want errCursorLost", err)
	}
	cursor, loadErr := gdb.LoadSyncCursor(3, 7, "inbox")
	if loadErr != nil {
		t.Fatalf("load cursor: %v", loadErr)
	}
	if cursor != "intruder" {
		t.Fatalf("cursor = %q, want the other replica's %q", cursor, "intruder")
	}
}

// TestConnectorClientStateStableAcrossRuntimes: a fresh connector generates a
// state once; after a subscription persisted it, every later runtime reuses it
// instead of regenerating (which would break webhook validation).
func TestConnectorClientStateStableAcrossRuntimes(t *testing.T) {
	gdb := newTestEnterpriseDB(t)

	first, err := connectorClientState(gdb, 5)
	if err != nil || first == "" {
		t.Fatalf("first connectorClientState = %q, %v", first, err)
	}
	if err := gdb.SaveProviderSubscription(&db.ProviderSubscription{
		ConnectorID: 5, MailboxID: 6, ExternalID: "sub-1", Status: "active",
		ClientState: db.EncryptedString(first), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("save subscription: %v", err)
	}

	restarted, err := connectorClientState(gdb, 5)
	if err != nil {
		t.Fatalf("restarted connectorClientState: %v", err)
	}
	if restarted != first {
		t.Fatalf("client state changed across runtime restart: %q -> %q", first, restarted)
	}
}

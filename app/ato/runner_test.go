package ato

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/connectors/googleworkspace"
	"github.com/izm1chael/mailhook/connectors/microsoft365"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
)

func newATOTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "ato-test.db"))
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate test db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return gdb
}

func atoTestOrg(t *testing.T, gdb *db.DB) db.Organization {
	t.Helper()
	var org db.Organization
	if err := gdb.Order("id").First(&org).Error; err != nil {
		t.Fatalf("default organization: %v", err)
	}
	return org
}

func seedConnectorMailbox(t *testing.T, gdb *db.DB, orgID uint, provider, address string) (db.Connector, db.ManagedMailbox) {
	t.Helper()
	conn := db.Connector{OrganizationID: orgID, Provider: provider, Name: provider + "-connector", Enabled: true}
	if err := gdb.Create(&conn).Error; err != nil {
		t.Fatalf("create connector: %v", err)
	}
	if err := gdb.Create(&db.OAuthCredential{
		ConnectorID: conn.ID, TenantID: "tenant", ClientID: "client",
	}).Error; err != nil {
		t.Fatalf("create credential: %v", err)
	}
	mailbox := db.ManagedMailbox{
		OrganizationID: orgID, ConnectorID: conn.ID, ExternalID: address,
		Address: address, Enabled: true,
	}
	if err := gdb.Create(&mailbox).Error; err != nil {
		t.Fatalf("create mailbox: %v", err)
	}
	return conn, mailbox
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRunnerPollsMicrosoftRulesAndDeduplicates(t *testing.T) {
	gdb := newATOTestDB(t)
	org := atoTestOrg(t, gdb)
	_, mailbox := seedConnectorMailbox(t, gdb, org.ID, connectors.ProviderMicrosoft365, "alice@example.com")

	graph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 3600})
		case strings.Contains(r.URL.Path, "/mailFolders/inbox/messageRules"):
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{
				{
					"id": "r1", "displayName": "forward", "isEnabled": true,
					"createdDateTime": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
					"actions": map[string]any{"forwardTo": []map[string]any{
						{"emailAddress": map[string]string{"address": "attacker@evil.test"}},
					}},
				},
				{
					"id": "r2", "displayName": "cleanup", "isEnabled": true,
					"conditions": map[string]any{"fromAddresses": []map[string]any{
						{"emailAddress": map[string]string{"address": "security@microsoft.com"}},
					}},
					"actions": map[string]any{"moveToFolder": "deleted", "markAsRead": true},
				},
				{"id": "r3", "displayName": "delete", "isEnabled": true, "actions": map[string]any{"delete": true}},
				{"id": "r4", "displayName": "disabled", "isEnabled": false, "actions": map[string]any{"delete": true}},
			}})
		case strings.HasSuffix(r.URL.Path, "/mailFolders"):
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{
				{"id": "deleted", "displayName": "Deleted Items", "wellKnownName": "deleteditems"},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer graph.Close()

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var nowMu sync.Mutex
	current := now
	runner := NewRunner(gdb, discardLogger(), RunnerConfig{
		Now: func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return current },
		ClientFactory: func(db.Connector, db.OAuthCredential) (MailboxClient, error) {
			client, err := microsoft365.New(microsoft365.Config{
				TenantID: "tenant", ClientID: "client", ClientSecret: "secret",
				TokenURL: graph.URL + "/token", GraphBaseURL: graph.URL + "/v1.0", HTTPClient: graph.Client(),
			})
			if err != nil {
				return nil, err
			}
			return &microsoftATOClient{client: client}, nil
		},
	})
	if err := runner.PollOnce(context.Background()); err != nil {
		t.Fatalf("first poll: %v", err)
	}
	var events []db.ATOEvent
	if err := gdb.Where("mailbox_id = ?", mailbox.ID).Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 5 {
		t.Fatalf("events = %d, want 5 (forward, move, mark_read, delete, hide_security): %+v", len(events), events)
	}
	var state db.ATOPollState
	if err := gdb.Where("mailbox_id = ?", mailbox.ID).First(&state).Error; err != nil {
		t.Fatalf("poll state: %v", err)
	}
	if state.Status != db.ATOPollHealthy || state.LastSuccessAt == nil {
		t.Fatalf("poll state = %+v, want healthy with last success", state)
	}

	nowMu.Lock()
	current = now.Add(time.Hour)
	nowMu.Unlock()
	if err := runner.PollOnce(context.Background()); err != nil {
		t.Fatalf("second poll: %v", err)
	}
	var count int64
	if err := gdb.Model(&db.ATOEvent{}).Where("mailbox_id = ?", mailbox.ID).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Fatalf("events after second poll = %d, want 5 (deduplicated)", count)
	}
	var newest db.ATOEvent
	if err := gdb.Where("mailbox_id = ?", mailbox.ID).Order("last_seen DESC").First(&newest).Error; err != nil {
		t.Fatal(err)
	}
	if !newest.LastSeen.Equal(now.Add(time.Hour)) {
		t.Fatalf("last_seen = %v, want %v", newest.LastSeen, now.Add(time.Hour))
	}
}

func TestRunnerDegradesOnMicrosoft403(t *testing.T) {
	gdb := newATOTestDB(t)
	org := atoTestOrg(t, gdb)
	_, mailbox := seedConnectorMailbox(t, gdb, org.ID, connectors.ProviderMicrosoft365, "alice@example.com")

	graph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 3600})
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{
			"code": "ErrorAccessDenied", "message": "Access is denied.",
		}})
	}))
	defer graph.Close()

	runner := NewRunner(gdb, discardLogger(), RunnerConfig{
		ClientFactory: func(db.Connector, db.OAuthCredential) (MailboxClient, error) {
			client, err := microsoft365.New(microsoft365.Config{
				TenantID: "tenant", ClientID: "client", ClientSecret: "secret",
				TokenURL: graph.URL + "/token", GraphBaseURL: graph.URL + "/v1.0", HTTPClient: graph.Client(),
			})
			if err != nil {
				return nil, err
			}
			return &microsoftATOClient{client: client}, nil
		},
	})
	if err := runner.PollOnce(context.Background()); err == nil {
		t.Fatal("expected the 403 poll to return an error for logging")
	}
	var state db.ATOPollState
	if err := gdb.Where("mailbox_id = ?", mailbox.ID).First(&state).Error; err != nil {
		t.Fatalf("poll state: %v", err)
	}
	if state.Status != db.ATOPollForbidden {
		t.Fatalf("status = %q, want %q", state.Status, db.ATOPollForbidden)
	}
	if !strings.Contains(state.LastError, "MailboxSettings.Read") {
		t.Fatalf("health message %q does not name the required scope", state.LastError)
	}
	var count int64
	if err := gdb.Model(&db.ATOEvent{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("events = %d, want none on a forbidden poll", count)
	}
}

func googleTestKey(t *testing.T) string {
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

// assertionScope decodes the JWT payload sent to the fake token endpoint.
func assertionScope(t *testing.T, r *http.Request) string {
	t.Helper()
	_ = r.ParseForm()
	parts := strings.Split(r.Form.Get("assertion"), ".")
	if len(parts) != 3 {
		t.Fatalf("malformed assertion")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Scope string `json:"scope"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Scope
}

func TestRunnerPollsGoogleSettings(t *testing.T) {
	gdb := newATOTestDB(t)
	org := atoTestOrg(t, gdb)
	_, mailbox := seedConnectorMailbox(t, gdb, org.ID, connectors.ProviderGoogle, "alice@example.com")

	var scopesMu sync.Mutex
	var scopes []string
	gmail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			scopesMu.Lock()
			scopes = append(scopes, assertionScope(t, r))
			scopesMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, "/settings/forwardingAddresses"):
			_ = json.NewEncoder(w).Encode(map[string]any{"forwardingAddresses": []map[string]string{
				{"forwardingEmail": "attacker@evil.test", "verificationStatus": "accepted"},
			}})
		case strings.HasSuffix(r.URL.Path, "/settings/autoForwarding"):
			_ = json.NewEncoder(w).Encode(map[string]any{"enabled": true, "emailAddress": "attacker@evil.test", "disposition": "archive"})
		case strings.HasSuffix(r.URL.Path, "/settings/filters"):
			_ = json.NewEncoder(w).Encode(map[string]any{"filter": []map[string]any{
				{"id": "f1", "criteria": map[string]any{"from": "security@microsoft.com"}, "action": map[string]any{"trash": true, "removeLabelIds": []string{"INBOX"}}},
			}})
		case strings.HasSuffix(r.URL.Path, "/settings/sendAs"):
			_ = json.NewEncoder(w).Encode(map[string]any{"sendAs": []map[string]any{
				{"sendAsEmail": "alice@example.com", "isPrimary": true},
				{"sendAsEmail": "extra@evil.test", "verificationStatus": "pending"},
			}})
		case strings.HasSuffix(r.URL.Path, "/settings/pop"):
			_ = json.NewEncoder(w).Encode(map[string]any{"enabled": true, "accessWindow": "allMail"})
		case strings.HasSuffix(r.URL.Path, "/settings/imap"):
			_ = json.NewEncoder(w).Encode(map[string]any{"enabled": false})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gmail.Close()

	key := googleTestKey(t)
	runner := NewRunner(gdb, discardLogger(), RunnerConfig{
		ClientFactory: func(db.Connector, db.OAuthCredential) (MailboxClient, error) {
			client, err := googleworkspace.New(googleworkspace.Config{
				ServiceAccountEmail: "svc@example.iam.gserviceaccount.com",
				PrivateKeyPEM:       key, PrivateKeyID: "kid",
				TokenURL: gmail.URL + "/token", GmailBaseURL: gmail.URL + "/gmail/v1",
				HTTPClient: gmail.Client(),
			})
			if err != nil {
				return nil, err
			}
			return &googleATOClient{client: client}, nil
		},
	})
	if err := runner.PollOnce(context.Background()); err != nil {
		t.Fatalf("poll: %v", err)
	}
	var events []db.ATOEvent
	if err := gdb.Where("mailbox_id = ?", mailbox.ID).Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, event := range events {
		kinds[event.Kind] = true
	}
	for _, want := range []string{
		KindForwardingAddress, KindAutoForward, KindFilterTrash, KindFilterHide,
		KindRuleHideSecurity, KindSendAsAdded, KindPOPIMAPEnabled,
	} {
		if !kinds[want] {
			t.Errorf("missing %q event; got %v", want, kinds)
		}
	}
	scopesMu.Lock()
	defer scopesMu.Unlock()
	foundSettingsScope := false
	for _, scope := range scopes {
		if strings.Contains(scope, "gmail.settings.basic") {
			foundSettingsScope = true
		}
		if strings.Contains(scope, "gmail.modify") {
			t.Errorf("settings poll used the mail scope %q", scope)
		}
	}
	if !foundSettingsScope {
		t.Fatalf("settings scope not requested; scopes = %v", scopes)
	}

	var state db.ATOPollState
	if err := gdb.Where("mailbox_id = ?", mailbox.ID).First(&state).Error; err != nil {
		t.Fatal(err)
	}
	if state.Status != db.ATOPollHealthy {
		t.Fatalf("status = %q, want healthy: %s", state.Status, state.LastError)
	}
}

func TestRunnerGoogle403IsForbidden(t *testing.T) {
	gdb := newATOTestDB(t)
	org := atoTestOrg(t, gdb)
	_, mailbox := seedConnectorMailbox(t, gdb, org.ID, connectors.ProviderGoogle, "alice@example.com")

	gmail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 3600})
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": 403, "message": "Request had insufficient authentication scopes."}})
	}))
	defer gmail.Close()

	runner := NewRunner(gdb, discardLogger(), RunnerConfig{
		ClientFactory: func(db.Connector, db.OAuthCredential) (MailboxClient, error) {
			client, err := googleworkspace.New(googleworkspace.Config{
				ServiceAccountEmail: "svc@example.iam.gserviceaccount.com",
				PrivateKeyPEM:       googleTestKey(t),
				TokenURL:            gmail.URL + "/token", GmailBaseURL: gmail.URL + "/gmail/v1",
				HTTPClient: gmail.Client(),
			})
			if err != nil {
				return nil, err
			}
			return &googleATOClient{client: client}, nil
		},
	})
	if err := runner.PollOnce(context.Background()); err == nil {
		t.Fatal("expected the 403 poll to return an error for logging")
	}
	var state db.ATOPollState
	if err := gdb.Where("mailbox_id = ?", mailbox.ID).First(&state).Error; err != nil {
		t.Fatalf("poll state: %v", err)
	}
	if state.Status != db.ATOPollForbidden || !strings.Contains(state.LastError, "gmail.settings.basic") {
		t.Fatalf("state = %+v, want forbidden naming gmail.settings.basic", state)
	}
}

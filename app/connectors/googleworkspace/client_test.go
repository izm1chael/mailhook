package googleworkspace

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
)

func testPrivateKey(t *testing.T) string {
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
func TestTokenCacheSyncFetchActionsAndWatch(t *testing.T) {
	var tokenCalls atomic.Int32
	var modifyCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			tokenCalls.Add(1)
			_ = r.ParseForm()
			if r.Form.Get("assertion") == "" {
				t.Error("missing JWT assertion")
			}
			io.WriteString(w, `{"access_token":"token","expires_in":3600}`)
		case strings.HasSuffix(r.URL.Path, "/profile"):
			io.WriteString(w, `{"emailAddress":"alice@example.com","historyId":"100"}`)
		case strings.HasSuffix(r.URL.Path, "/messages") && r.Method == http.MethodGet:
			io.WriteString(w, `{"messages":[{"id":"m1"}]}`)
		case strings.HasSuffix(r.URL.Path, "/messages/m1") && r.URL.Query().Get("format") == "raw":
			raw := base64.RawURLEncoding.EncodeToString([]byte("From: sender@example.net\r\nTo: alice@example.com\r\nSubject: test\r\n\r\nhello"))
			fmt.Fprintf(w, `{"raw":%q}`, raw)
		case strings.HasSuffix(r.URL.Path, "/messages/m1/modify"):
			modifyCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/labels") && r.Method == http.MethodGet:
			io.WriteString(w, `{"labels":[]}`)
		case strings.HasSuffix(r.URL.Path, "/labels") && r.Method == http.MethodPost:
			io.WriteString(w, `{"id":"Label_1"}`)
		case strings.HasSuffix(r.URL.Path, "/watch"):
			fmt.Fprintf(w, `{"historyId":"101","expiration":"%d"}`, time.Now().Add(48*time.Hour).UnixMilli())
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer server.Close()
	client, err := New(Config{ServiceAccountEmail: "svc@example.iam.gserviceaccount.com", PrivateKeyPEM: testPrivateKey(t), PrivateKeyID: "kid", TokenURL: server.URL + "/token", GmailBaseURL: server.URL + "/gmail/v1", TopicName: "projects/p/topics/mail", TestMailbox: "alice@example.com", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Test(ctx); err != nil {
		t.Fatal(err)
	}
	mailbox := connectors.Mailbox{Address: "alice@example.com", SyncFrom: time.Now().Add(-time.Hour)}
	page, err := client.Sync(ctx, mailbox, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Messages) != 1 || page.Messages[0].ExternalID != "m1" || page.NextCursor != "100" {
		t.Fatalf("unexpected page: %+v", page)
	}
	raw, err := client.FetchMessage(ctx, mailbox, "m1")
	if err != nil || !strings.Contains(string(raw), "Subject: test") {
		t.Fatalf("fetch: %q %v", raw, err)
	}
	label, err := client.EnsureLabel(ctx, mailbox.Address, "MailHook/Quarantine")
	if err != nil || label != "Label_1" {
		t.Fatalf("label=%q err=%v", label, err)
	}
	ref := connectors.MessageRef{Provider: connectors.ProviderGoogle, ConnectorID: 1, MailboxID: 1, MailboxAddress: mailbox.Address, ExternalID: "m1", QuarantineFolderID: label}
	if _, err := client.MoveToQuarantine(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReleaseToInbox(ctx, ref); err != nil {
		t.Fatal(err)
	}
	watch, err := client.Watch(ctx, mailbox.Address)
	if err != nil || watch.HistoryID != "101" || watch.Expiry().Before(time.Now()) {
		t.Fatalf("watch=%+v err=%v", watch, err)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("token calls=%d, want one cached token", tokenCalls.Load())
	}
	if modifyCalls.Load() != 2 {
		t.Fatalf("modify calls=%d", modifyCalls.Load())
	}
}
func TestHistoryExpired(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
			return
		}
		if strings.Contains(r.URL.Path, "/history") {
			http.Error(w, `{"error":{"message":"historyId too old"}}`, http.StatusNotFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	client, err := New(Config{ServiceAccountEmail: "svc@example.com", PrivateKeyPEM: testPrivateKey(t), TokenURL: server.URL + "/token", GmailBaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Sync(context.Background(), connectors.Mailbox{Address: "alice@example.com"}, "123")
	if err != ErrHistoryExpired {
		t.Fatalf("err=%v", err)
	}
}

// TestFetchMessageAllowsRawPayloadAboveJSONLimit guards the Gmail raw MIME
// path: the 8 MiB JSON cap belongs to metadata endpoints only, otherwise
// ordinary messages larger than ~6 MiB are rejected before base64 decoding.
func TestFetchMessageAllowsRawPayloadAboveJSONLimit(t *testing.T) {
	raw := bytes.Repeat([]byte("A"), int(maxGoogleJSONResponse)+(1<<20))
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
		case strings.HasSuffix(r.URL.Path, "/messages/big") && r.URL.Query().Get("format") == "raw":
			fmt.Fprintf(w, `{"raw":%q}`, encoded)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := New(Config{ServiceAccountEmail: "svc@example.com", PrivateKeyPEM: testPrivateKey(t), TokenURL: server.URL + "/token", GmailBaseURL: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.FetchMessage(context.Background(), connectors.Mailbox{Address: "alice@example.com"}, "big")
	if err != nil {
		t.Fatalf("fetch %d-byte raw message: %v", len(raw), err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("fetched %d bytes, want %d", len(got), len(raw))
	}
}

func TestWatchRejectsMissingOrMalformedExpiration(t *testing.T) {
	cases := map[string]string{
		"missing":   "",
		"malformed": `,"expiration":"not-a-number"`,
		"zero":      `,"expiration":"0"`,
	}
	for name, expiration := range cases {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/token":
					io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
				case strings.HasSuffix(r.URL.Path, "/watch"):
					fmt.Fprintf(w, `{"historyId":"101"%s}`, expiration)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			client, err := New(Config{ServiceAccountEmail: "svc@example.com", PrivateKeyPEM: testPrivateKey(t), TokenURL: server.URL + "/token", GmailBaseURL: server.URL, TopicName: "projects/p/topics/mail", HTTPClient: server.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Watch(context.Background(), "alice@example.com"); err == nil {
				t.Fatalf("watch with %s expiration was accepted", name)
			}
		})
	}
}

func TestCursorRoundTrip(t *testing.T) {
	in := cursorState{Mode: "history", HistoryID: "100", PageToken: "next", NextHistory: "120"}
	out := decodeCursor(encodeCursor(in))
	b1, _ := json.Marshal(in)
	b2, _ := json.Marshal(out)
	if string(b1) != string(b2) {
		t.Fatalf("%s != %s", b1, b2)
	}
}

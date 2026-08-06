package microsoft365

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/connectors"
)

func testClient(t *testing.T, handler http.Handler) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c, err := New(Config{TenantID: "tenant", ClientID: "client", ClientSecret: "secret", TokenURL: srv.URL + "/token", GraphBaseURL: srv.URL + "/v1.0", HTTPClient: srv.Client(), ClientState: "state", NotificationURL: "https://example.test/webhook"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewRejectsUnsafeGraphBaseURL(t *testing.T) {
	for _, raw := range []string{
		"https://user:pass@graph.example/v1.0",
		"https://graph.example/v1.0?redirect=https://evil.example",
		"https://graph.example/v1.0#fragment",
		"http://graph.example/v1.0",
	} {
		_, err := New(Config{TenantID: "tenant", ClientID: "client", ClientSecret: "secret", GraphBaseURL: raw})
		if err == nil {
			t.Fatalf("expected Graph base URL %q to be rejected", raw)
		}
	}
}

func TestTokenCachedAndMIMEFetched(t *testing.T) {
	var tokens atomic.Int32
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			tokens.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, "/$value"):
			if r.Header.Get("Authorization") != "Bearer abc" {
				t.Errorf("missing bearer token")
			}
			w.Header().Set("Content-Type", "message/rfc822")
			_, _ = io.WriteString(w, "From: a@example.test\r\n\r\nhello")
		default:
			http.NotFound(w, r)
		}
	}))
	mb := connectors.Mailbox{ExternalID: "person@example.test"}
	for i := 0; i < 2; i++ {
		raw, err := c.FetchMessage(context.Background(), mb, "opaque/id")
		if err != nil || !strings.Contains(string(raw), "hello") {
			t.Fatalf("fetch: %q %v", raw, err)
		}
	}
	if tokens.Load() != 1 {
		t.Fatalf("token calls = %d", tokens.Load())
	}
}

func TestDeltaCursorHostPinned(t *testing.T) {
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "expires_in": 3600})
	}))
	_, err := c.Sync(context.Background(), connectors.Mailbox{ExternalID: "x"}, "https://evil.example/v1.0/users/x/messages/delta")
	if err == nil {
		t.Fatal("expected hostile cursor rejection")
	}
}

func TestDeltaAndMove(t *testing.T) {
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "expires_in": 3600})
			return
		}
		if strings.Contains(r.URL.Path, "/messages/delta") {
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"id": "m1", "parentFolderId": "inbox", "receivedDateTime": time.Now().UTC()}}, "@odata.deltaLink": "http://" + r.Host + "/v1.0/users/x/mailFolders/inbox/messages/delta?$deltatoken=1"})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/move") {
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "m2", "parentFolderId": "q"})
			return
		}
		http.NotFound(w, r)
	}))
	page, err := c.Sync(context.Background(), connectors.Mailbox{ExternalID: "x"}, "")
	if err != nil || len(page.Messages) != 1 || !page.Complete {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	moved, err := c.ReleaseToInbox(context.Background(), connectors.MessageRef{MailboxAddress: "x", ExternalID: "m1"})
	if err != nil || moved.ExternalID != "m2" {
		t.Fatalf("moved=%+v err=%v", moved, err)
	}
}

func TestMoveToQuarantineUsesProvisionedFolder(t *testing.T) {
	var destination string
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "expires_in": 3600})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/move") {
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			destination = body["destinationId"]
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "m2", "parentFolderId": destination})
			return
		}
		http.NotFound(w, r)
	}))
	ref := connectors.MessageRef{MailboxAddress: "person@example.test", ExternalID: "m1", QuarantineFolderID: "folder-q"}
	moved, err := c.MoveToQuarantine(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if destination != "folder-q" || moved.FolderID != "folder-q" || moved.ExternalID != "m2" {
		t.Fatalf("destination=%q moved=%+v", destination, moved)
	}
}

func TestCreateSubscriptionIncludesLifecycleAndClientState(t *testing.T) {
	var request Subscription
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "expires_in": 3600})
			return
		}
		if r.URL.Path == "/v1.0/subscriptions" {
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Fatal(err)
			}
			request.ID = "sub-1"
			_ = json.NewEncoder(w).Encode(request)
			return
		}
		http.NotFound(w, r)
	}))
	c.cfg.LifecycleURL = "https://example.test/lifecycle"
	expires := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	sub, err := c.CreateSubscription(context.Background(), "person@example.test", expires)
	if err != nil {
		t.Fatal(err)
	}
	if sub.ID != "sub-1" || request.ClientState != "state" || request.LifecycleNotificationURL == "" {
		t.Fatalf("request=%+v response=%+v", request, sub)
	}
	if request.Resource != "users/person@example.test/mailFolders('inbox')/messages" {
		t.Fatalf("resource=%q", request.Resource)
	}
}

func TestCreateSubscriptionEscapesMailboxResource(t *testing.T) {
	var request Subscription
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "expires_in": 3600})
			return
		}
		if r.URL.Path == "/v1.0/subscriptions" {
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Fatal(err)
			}
			request.ID = "sub-1"
			_ = json.NewEncoder(w).Encode(request)
			return
		}
		http.NotFound(w, r)
	}))
	if _, err := c.CreateSubscription(context.Background(), "person/example@test.invalid", time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(request.Resource, "person/example") || !strings.Contains(request.Resource, "person%2Fexample") {
		t.Fatalf("resource was not safely escaped: %q", request.Resource)
	}
}

func TestSetSuccessClearsThrottledState(t *testing.T) {
	c := &Client{health: connectors.Health{Status: "throttled", ThrottledUntil: time.Now().Add(time.Minute)}}
	c.setSuccess()
	h := c.Health()
	if h.Status != "healthy" {
		t.Fatalf("status = %q, want healthy", h.Status)
	}
	if !h.ThrottledUntil.IsZero() {
		t.Fatalf("throttled until was not cleared: %v", h.ThrottledUntil)
	}
}

func TestGraphRequestsUseImmutableIDs(t *testing.T) {
	var graphRequests atomic.Int32
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "expires_in": 3600})
			return
		}
		graphRequests.Add(1)
		if got := r.Header.Get("Prefer"); got != immutableIDPreferenceHeader {
			t.Errorf("Prefer = %q, want %q", got, immutableIDPreferenceHeader)
		}
		if strings.HasSuffix(r.URL.Path, "/$value") {
			_, _ = io.WriteString(w, "From: a@example.test\r\n\r\nhello")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/move") {
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "immutable-message", "parentFolderId": "inbox"})
			return
		}
		http.NotFound(w, r)
	}))
	mb := connectors.Mailbox{ExternalID: "person@example.test"}
	if _, err := c.FetchMessage(context.Background(), mb, "message"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReleaseToInbox(context.Background(), connectors.MessageRef{MailboxAddress: mb.ExternalID, ExternalID: "message"}); err != nil {
		t.Fatal(err)
	}
	if graphRequests.Load() != 2 {
		t.Fatalf("graph requests = %d, want 2", graphRequests.Load())
	}
}

func TestReadResponseBodyRejectsTruncation(t *testing.T) {
	if _, err := readResponseBody(strings.NewReader("12345"), 4); err == nil {
		t.Fatal("expected oversized response error")
	}
	body, err := readResponseBody(strings.NewReader("1234"), 4)
	if err != nil || string(body) != "1234" {
		t.Fatalf("body=%q err=%v", body, err)
	}
}

func TestRetryDelayHonoursAndCapsRetryAfter(t *testing.T) {
	if got := retryDelay("45", 0); got != 45*time.Second {
		t.Fatalf("retry delay = %v, want 45s", got)
	}
	if got := retryDelay("9999", 0); got != 5*time.Minute {
		t.Fatalf("retry delay cap = %v, want 5m", got)
	}
}

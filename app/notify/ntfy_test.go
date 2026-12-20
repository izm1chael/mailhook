package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
)

func newTestNotifier(t *testing.T, srv *httptest.Server) *Notifier {
	t.Helper()
	return &Notifier{
		client:         srv.Client(),
		log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		lastEngineDown: make(map[string]time.Time),
	}
}

func TestSSRFClientAllowsConfiguredPrivateHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	host := parsed.Hostname()

	// Default: loopback is rejected.
	blocked := newSSRFSafeClient(2*time.Second, newPrivateHostAllowlist())
	if resp, err := blocked.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("expected SSRF guard to reject loopback by default")
	}

	// Operator allowlist: the same host is reachable.
	allowed := newPrivateHostAllowlist()
	allowed.replace([]string{" " + strings.ToUpper(host) + ". "})
	client := newSSRFSafeClient(2*time.Second, allowed)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("allowlisted host rejected: %v", err)
	}
	resp.Body.Close()
}

func TestPostChannelNtfySendsBearerToken(t *testing.T) {
	var gotAuth, gotTitle string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotTitle = r.Header.Get("Title")
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := newTestNotifier(t, srv)
	n.postChannel(db.NotificationChannel{
		Name:     "ops",
		Kind:     "ntfy",
		Endpoint: db.EncryptedString(srv.URL),
		Secret:   db.EncryptedString("tk_secret"),
	}, map[string]any{"verdict": "MALWARE", "subject": "subject", "reason": "reason"})

	if gotAuth != "Bearer tk_secret" {
		t.Errorf("Authorization = %q, want bearer token", gotAuth)
	}
	if gotTitle != "MailHook: MALWARE" {
		t.Errorf("Title = %q", gotTitle)
	}
}

func TestChatTextNeutralizesMentionsAndLinks(t *testing.T) {
	got := chatText(map[string]any{"subject": "<!channel> <@U123> [click](https://evil.example)"}, "subject")
	for _, raw := range []string{"<!channel>", "<@U123>", "[click]"} {
		if strings.Contains(got, raw) {
			t.Errorf("chat text still contains %q: %s", raw, got)
		}
	}
	if !strings.Contains(got, "&lt;!channel&gt;") {
		t.Errorf("angle brackets not escaped: %s", got)
	}
}

func TestPostChannelEscapesAttackerControlledChatText(t *testing.T) {
	for _, kind := range []string{"slack", "teams"} {
		t.Run(kind, func(t *testing.T) {
			var body []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ = io.ReadAll(r.Body)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()

			n := newTestNotifier(t, srv)
			n.postChannel(db.NotificationChannel{
				Name:     kind,
				Kind:     kind,
				Endpoint: db.EncryptedString(srv.URL),
			}, map[string]any{
				"verdict": "PHISH",
				"subject": "<!channel> [click](https://evil.example)",
				"reason":  "<@U123> reason",
			})

			// encoding/json escapes raw angle brackets as \u003c/\u003e. Their
			// presence means the mention/link markup was not neutralized.
			text := string(body)
			if strings.Contains(text, `\u003c`) || strings.Contains(text, `\u003e`) {
				t.Fatalf("raw chat markup in payload: %s", text)
			}
			if !strings.Contains(text, `\u0026lt;!channel\u0026gt;`) {
				t.Fatalf("expected escaped mention: %s", text)
			}
		})
	}
}

func testHMAC(secret string, data []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(data)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestSignNotificationTimestampedHMAC(t *testing.T) {
	body := []byte(`{"verdict":"MALWARE"}`)
	now := time.Unix(1_700_000_000, 0)

	ts, legacy, timestamped := signNotification("secret", body, now)
	if ts != "1700000000" {
		t.Fatalf("timestamp = %q, want Unix seconds", ts)
	}
	if want := testHMAC("secret", body); legacy != want {
		t.Errorf("legacy signature = %q, want %q", legacy, want)
	}
	if want := testHMAC("secret", []byte(ts+"."+string(body))); timestamped != want {
		t.Errorf("timestamped signature = %q, want %q", timestamped, want)
	}

	// A different timestamp changes the replay-resistant signature but not the
	// legacy body-only one.
	_, legacyAgain, timestampedAgain := signNotification("secret", body, now.Add(time.Second))
	if legacyAgain != legacy {
		t.Error("legacy signature should not depend on the timestamp")
	}
	if timestampedAgain == timestamped {
		t.Error("timestamped signature did not change with the timestamp")
	}
}

func TestPostChannelSendsTimestampedSignature(t *testing.T) {
	var got http.Header
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := newTestNotifier(t, srv)
	n.postChannel(db.NotificationChannel{
		Name:     "hook",
		Kind:     "webhook",
		Endpoint: db.EncryptedString(srv.URL),
		Secret:   db.EncryptedString("s3cret"),
	}, map[string]any{"verdict": "PHISH", "subject": "subject", "reason": "reason"})

	ts := got.Get("X-MailHook-Timestamp")
	if ts == "" {
		t.Fatal("missing X-MailHook-Timestamp header")
	}
	parsed, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		t.Fatalf("timestamp %q is not Unix seconds: %v", ts, err)
	}
	if skew := time.Since(time.Unix(parsed, 0)); skew < -time.Minute || skew > time.Minute {
		t.Errorf("timestamp is outside the expected window: %v", skew)
	}
	if want := testHMAC("s3cret", body); got.Get("X-MailHook-Signature") != want {
		t.Errorf("legacy signature = %q, want %q", got.Get("X-MailHook-Signature"), want)
	}
	if want := testHMAC("s3cret", []byte(ts+"."+string(body))); got.Get("X-MailHook-Signature-V2") != want {
		t.Errorf("timestamped signature = %q, want %q", got.Get("X-MailHook-Signature-V2"), want)
	}
}

func TestDispatchNotificationDropsWhenSaturated(t *testing.T) {
	var logs bytes.Buffer
	n := &Notifier{log: slog.New(slog.NewTextHandler(&logs, nil))}
	n.SetMaxConcurrentNotifications(1)

	gate := make(chan struct{})
	started := make(chan struct{})
	if !n.dispatchNotification("first", func() {
		close(started)
		<-gate
	}) {
		t.Fatal("first notification was not dispatched")
	}
	<-started

	if n.dispatchNotification("second", func() {
		t.Error("second notification ran while the only slot was busy")
	}) {
		t.Error("dispatch reported success while saturated")
	}
	if !strings.Contains(logs.String(), "notification dropped") {
		t.Errorf("saturated dispatch was not logged: %q", logs.String())
	}
	close(gate)
}

func TestSetMaxConcurrentNotificationsClampsToAtLeastOne(t *testing.T) {
	n := &Notifier{}
	n.SetMaxConcurrentNotifications(0)
	if got := cap(n.notificationSlots()); got != 1 {
		t.Errorf("capacity = %d, want 1", got)
	}
}

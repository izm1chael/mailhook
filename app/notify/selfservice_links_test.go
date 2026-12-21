package notify

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/pipeline"
)

// fakeLinkMinter stands in for selfservice.LinkService.
type fakeLinkMinter struct {
	release, report string
	calls           int32
}

func (f *fakeLinkMinter) MintLinks(*db.Scan) (string, string) {
	atomic.AddInt32(&f.calls, 1)
	return f.release, f.report
}

func newLinkTestNotifier(t *testing.T, ntfyURL string, srv *httptest.Server) *Notifier {
	t.Helper()
	cfg := &config.Config{}
	cfg.Publish(&config.Hot{NtfyURL: ntfyURL})
	return &Notifier{
		cfg:            cfg,
		client:         srv.Client(),
		log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		lastEngineDown: make(map[string]time.Time),
	}
}

func TestSendIncludesSelfServiceLinks(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	requests := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		requests <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := newLinkTestNotifier(t, srv.URL, srv)
	n.SetWebhook(srv.URL, "SPAM")
	n.SetLinkMinter(&fakeLinkMinter{
		release: "https://mail.example.com/u/release/rel-token",
		report:  "https://mail.example.com/u/report/rep-token",
	})
	scan := &db.Scan{ID: 5, Status: db.StatusQuarantined}
	email := &pipeline.Email{
		Ref:         connectorsRef(1),
		AccountName: "acct",
		From:        "sender@example.com",
		Subject:     "Invoice",
	}
	n.Send(context.Background(), scan, email, pipeline.VerdictDecision{Verdict: db.VerdictSpam, Decision: "quarantine"})

	for i := 0; i < 2; i++ { // ntfy + webhook
		select {
		case <-requests:
		case <-time.After(5 * time.Second):
			t.Fatalf("notification %d did not arrive; got %d bodies", i, len(bodies))
		}
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(bodies, "\n")
	for _, want := range []string{"https://mail.example.com/u/release/rel-token", "https://mail.example.com/u/report/rep-token"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("notification payloads are missing %q: %s", want, joined)
		}
	}
	if !strings.Contains(joined, `"release_url"`) {
		t.Fatalf("webhook payload has no release_url field: %s", joined)
	}
}

func TestSendSkipsLinksForNonQuarantinedScan(t *testing.T) {
	cfg := &config.Config{}
	cfg.Publish(&config.Hot{})
	n := &Notifier{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	minter := &fakeLinkMinter{release: "r", report: "p"}
	n.SetLinkMinter(minter)

	for _, scan := range []*db.Scan{nil, {ID: 0, Status: db.StatusQuarantined}, {ID: 3, Status: db.StatusInbox}} {
		if links := n.mintLinks(scan); links.Release != "" || links.Report != "" {
			t.Fatalf("mintLinks(%+v) = %+v, want no links", scan, links)
		}
	}
	if minter.calls != 0 {
		t.Fatalf("minter calls = %d, want 0", minter.calls)
	}
	if links := n.mintLinks(&db.Scan{ID: 4, Status: db.StatusQuarantined}); links.Release != "r" || links.Report != "p" {
		t.Fatalf("mintLinks(quarantined) = %+v, want the minted links", links)
	}
}

func TestPostChannelIncludesLinks(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := newTestNotifier(t, srv)
	n.postChannel(db.NotificationChannel{
		Name:     "ops",
		Kind:     "ntfy",
		Endpoint: db.EncryptedString(srv.URL),
	}, map[string]any{
		"verdict":     "SPAM",
		"subject":     "subject",
		"reason":      "reason",
		"release_url": "https://mail.example.com/u/release/rel",
		"report_url":  "https://mail.example.com/u/report/rep",
	})
	text := string(body)
	for _, want := range []string{"https://mail.example.com/u/release/rel", "https://mail.example.com/u/report/rep"} {
		if !strings.Contains(text, want) {
			t.Fatalf("channel body is missing %q: %s", want, text)
		}
	}
}

// connectorsRef builds the minimal message ref the notifier reads.
func connectorsRef(orgID uint) connectors.MessageRef {
	return connectors.MessageRef{OrganizationID: orgID}
}

package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testMISPLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestMISPPublisher(t *testing.T, cfg MISPPublishConfig) *MISPPublisher {
	t.Helper()
	if cfg.URL == "" {
		cfg.URL = "http://misp.invalid"
	}
	if cfg.APIKey == "" {
		cfg.APIKey = "test-key"
	}
	if cfg.MaxAttempts == 0 {
		cfg.MaxAttempts = 1
	}
	if cfg.RetryBackoff == 0 {
		cfg.RetryBackoff = time.Millisecond
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	p, err := NewMISPPublisher(cfg, testMISPLogger())
	if err != nil {
		t.Fatalf("NewMISPPublisher: %v", err)
	}
	return p
}

type capturedMISPRequest struct {
	method      string
	path        string
	auth        string
	contentType string
	body        []byte
}

// captureMISPServer records every request; the channel is buffered so the
// handler never blocks a test that asserts after Deliver returns.
func captureMISPServer(t *testing.T, response string) (*httptest.Server, <-chan capturedMISPRequest) {
	t.Helper()
	reqs := make(chan capturedMISPRequest, 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reqs <- capturedMISPRequest{
			method:      r.Method,
			path:        r.URL.Path,
			auth:        r.Header.Get("Authorization"),
			contentType: r.Header.Get("Content-Type"),
			body:        body,
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, response) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)
	return srv, reqs
}

func nextMISPRequest(t *testing.T, reqs <-chan capturedMISPRequest) capturedMISPRequest {
	t.Helper()
	select {
	case req := <-reqs:
		return req
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for MISP request")
		return capturedMISPRequest{}
	}
}

func assertMISPValues(t *testing.T, got []string, want ...string) {
	t.Helper()
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("values = %v, want %v", got, want)
	}
}

func mispTagNames(ev mispEvent) []string {
	names := make([]string, 0, len(ev.Tags))
	for _, tag := range ev.Tags {
		names = append(names, tag.Name)
	}
	sort.Strings(names)
	return names
}

func TestMISPPublishEventPayload(t *testing.T) {
	srv, reqs := captureMISPServer(t, `{"Event":{"id":"17"}}`)
	hash := strings.Repeat("ab", 32)
	p := newTestMISPPublisher(t, MISPPublishConfig{
		URL:           srv.URL,
		Distribution:  3,
		ThreatLevel:   1,
		TLP:           "green",
		IncludeSender: true,
		Publish:       true,
	})
	report := MISPReport{
		Verdict:    "MALWARE",
		Reason:     "EICAR test",
		Confidence: 90,
		CampaignID: "camp-1",
		Date:       time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC),
		URLs: []string{
			"https://Evil.Example/a#frag",
			"https://evil.example/a#frag", // duplicate after normalization
			"ftp://evil.example/dropped",
		},
		Domains:   []string{"Evil.Example.", "evil.example", "not a domain"},
		SHA256:    []string{hash, "sha256:" + strings.ToUpper(hash), "deadbeef"},
		Sender:    "Alice <Alice@Sender.Example>",
		MessageID: "<m1@example>",
		Subject:   "Invoice",
	}

	result, err := p.Deliver(context.Background(), report)
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if result.EventID != "17" || result.Attempts != 1 {
		t.Errorf("result = %+v, want event 17 in 1 attempt", result)
	}

	req := nextMISPRequest(t, reqs)
	if req.method != http.MethodPost || req.path != "/events/add" {
		t.Errorf("request = %s %s, want POST /events/add", req.method, req.path)
	}
	var payload struct {
		Event mispEvent `json:"Event"`
	}
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode event: %v", err)
	}
	ev := payload.Event
	if ev.Info != "MailHook: MALWARE EICAR test - 2026-12-20" {
		t.Errorf("info = %q", ev.Info)
	}
	if ev.Distribution != 3 || ev.ThreatLevelID != 1 || ev.Analysis != 2 || !ev.Published {
		t.Errorf("event metadata = %+v", ev)
	}
	if ev.Date != "2026-12-20" {
		t.Errorf("date = %q", ev.Date)
	}

	byType := make(map[string][]string)
	for _, a := range ev.Attributes {
		byType[a.Type] = append(byType[a.Type], a.Value)
		if !a.ToIDs && a.Type != "text" && a.Type != "email-subject" {
			t.Errorf("attribute %s %q has to_ids=false", a.Type, a.Value)
		}
	}
	assertMISPValues(t, byType["url"], "https://evil.example/a")
	assertMISPValues(t, byType["domain"], "evil.example", "sender.example")
	assertMISPValues(t, byType["sha256"], hash)
	assertMISPValues(t, byType["email-src"], "alice@sender.example")
	assertMISPValues(t, byType["text"], "<m1@example>")
	if _, ok := byType["email-subject"]; ok {
		t.Errorf("subject published without opt-in: %v", byType["email-subject"])
	}

	wantTags := []string{"mailhook:source=MailHook", "mailhook:verdict=MALWARE", "mailhook:confidence=90", "tlp:green", "mailhook:campaign=camp-1"}
	sort.Strings(wantTags)
	if got := mispTagNames(ev); !slices.Equal(got, wantTags) {
		t.Errorf("tags = %v, want %v", got, wantTags)
	}
}

func TestMISPPublishSubjectAndSenderOptIn(t *testing.T) {
	srv, reqs := captureMISPServer(t, `{"Event":{"id":"1"}}`)
	p := newTestMISPPublisher(t, MISPPublishConfig{URL: srv.URL, KeepSubject: true})
	report := MISPReport{Verdict: "PHISH", Sender: "bob@example.net", Subject: "Your account"}
	if _, err := p.Deliver(context.Background(), report); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	req := nextMISPRequest(t, reqs)
	var payload struct {
		Event mispEvent `json:"Event"`
	}
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	byType := make(map[string][]string)
	for _, a := range payload.Event.Attributes {
		byType[a.Type] = append(byType[a.Type], a.Value)
	}
	assertMISPValues(t, byType["email-subject"], "Your account")
	assertMISPValues(t, byType["domain"], "example.net")
	if _, ok := byType["email-src"]; ok {
		t.Errorf("sender address shared without opt-in")
	}
}

func TestMISPPublishAuthAndEndpoint(t *testing.T) {
	srv, reqs := captureMISPServer(t, `{"Event":{"id":"5"}}`)
	p := newTestMISPPublisher(t, MISPPublishConfig{URL: srv.URL, APIKey: "secret-misp-key"})
	if _, err := p.Deliver(context.Background(), MISPReport{Verdict: "MALWARE", Domains: []string{"evil.example"}}); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	req := nextMISPRequest(t, reqs)
	if req.auth != "secret-misp-key" {
		t.Errorf("Authorization = %q, want the API key verbatim", req.auth)
	}
	if req.contentType != "application/json" {
		t.Errorf("Content-Type = %q", req.contentType)
	}
	if req.method != http.MethodPost || req.path != "/events/add" {
		t.Errorf("request = %s %s", req.method, req.path)
	}
}

func TestMISPPublishAddsToExistingEvent(t *testing.T) {
	srv, reqs := captureMISPServer(t, `{"Attribute":{"id":"1"}}`)
	p := newTestMISPPublisher(t, MISPPublishConfig{URL: srv.URL, EventID: "42"})
	report := MISPReport{
		Verdict: "MALWARE",
		URLs:    []string{"https://evil.example/a"},
		Domains: []string{"evil.example"},
		SHA256:  []string{strings.Repeat("cd", 32)},
	}
	result, err := p.Deliver(context.Background(), report)
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if result.EventID != "42" {
		t.Errorf("event id = %q, want 42", result.EventID)
	}
	wantValues := map[string]string{
		"url":    "https://evil.example/a",
		"domain": "evil.example",
		"sha256": strings.Repeat("cd", 32),
	}
	seen := make(map[string]bool)
	for i := 0; i < len(wantValues); i++ {
		req := nextMISPRequest(t, reqs)
		if req.path != "/attributes/add/42" {
			t.Errorf("path = %q, want /attributes/add/42", req.path)
		}
		var payload struct {
			Attribute mispAttribute `json:"Attribute"`
		}
		if err := json.Unmarshal(req.body, &payload); err != nil {
			t.Fatalf("decode attribute: %v", err)
		}
		attr := payload.Attribute
		if want, ok := wantValues[attr.Type]; !ok || want != attr.Value {
			t.Errorf("unexpected attribute %s=%q", attr.Type, attr.Value)
		}
		seen[attr.Type] = true
		if !strings.Contains(attr.Comment, "MailHook MALWARE") {
			t.Errorf("comment = %q, want verdict context", attr.Comment)
		}
	}
	if len(seen) != len(wantValues) {
		t.Errorf("seen types = %v", seen)
	}
}

func TestMISPPublishRetriesOn500ThenSucceeds(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "temporary", http.StatusInternalServerError)
			return
		}
		io.WriteString(w, `{"Event":{"id":"9"}}`) //nolint:errcheck
	}))
	defer srv.Close()

	var retried atomic.Int32
	p := newTestMISPPublisher(t, MISPPublishConfig{
		URL:          srv.URL,
		MaxAttempts:  3,
		RetryBackoff: time.Millisecond,
		Hooks: MISPPublishHooks{Retried: func(MISPReport, int, error) {
			retried.Add(1)
		}},
	})
	result, err := p.Deliver(context.Background(), MISPReport{Verdict: "MALWARE", Domains: []string{"evil.example"}})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if result.Attempts != 2 || result.EventID != "9" {
		t.Errorf("result = %+v, want 2 attempts and event 9", result)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("HTTP calls = %d, want 2", got)
	}
	if got := retried.Load(); got != 1 {
		t.Errorf("retry hook = %d, want 1", got)
	}
}

func TestMISPPublishDeadLetterAfterAttempts(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()

	dead := make(chan MISPDeadLetter, 1)
	rec := &recordingMISPRecorder{}
	p := newTestMISPPublisher(t, MISPPublishConfig{
		URL:          srv.URL,
		MaxAttempts:  2,
		RetryBackoff: time.Millisecond,
		Recorder:     rec,
		Hooks: MISPPublishHooks{DeadLettered: func(r MISPReport, attempts int, err error) {
			dead <- MISPDeadLetter{Report: r, Attempts: attempts, Err: err}
		}},
	})
	_, err := p.Deliver(context.Background(), MISPReport{Verdict: "PHISH", Domains: []string{"evil.example"}})
	if err == nil {
		t.Fatal("Deliver succeeded, want error")
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("HTTP calls = %d, want 2", got)
	}
	select {
	case dl := <-dead:
		if dl.Attempts != 2 {
			t.Errorf("dead-letter attempts = %d, want 2", dl.Attempts)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dead-letter hook not called")
	}
	letters := p.DeadLetters()
	if len(letters) != 1 || letters[0].Attempts != 2 || letters[0].Err == nil {
		t.Errorf("dead letters = %+v", letters)
	}
	results := rec.snapshot()
	if len(results) != 1 || results[0].Err == nil || results[0].Dropped {
		t.Errorf("recorder results = %+v", results)
	}
}

func TestMISPPublishTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		io.WriteString(w, `{}`) //nolint:errcheck
	}))
	defer srv.Close()

	p := newTestMISPPublisher(t, MISPPublishConfig{
		URL:         srv.URL,
		Timeout:     20 * time.Millisecond,
		MaxAttempts: 1,
	})
	start := time.Now()
	_, err := p.Deliver(context.Background(), MISPReport{Verdict: "MALWARE", Domains: []string{"evil.example"}})
	if err == nil {
		t.Fatal("Deliver succeeded, want timeout")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("timeout took %s", elapsed)
	}
	if letters := p.DeadLetters(); len(letters) != 1 {
		t.Errorf("dead letters = %d, want 1", len(letters))
	}
}

func TestMISPPublishDropsOversizedIndicator(t *testing.T) {
	p := newTestMISPPublisher(t, MISPPublishConfig{})
	huge := "https://evil.example/" + strings.Repeat("a", maxMISPIndicator)
	attrs := p.attributes(MISPReport{
		Verdict: "MALWARE",
		URLs:    []string{huge, "https://evil.example/ok"},
		Domains: []string{strings.Repeat("b", maxMISPIndicator) + ".example"},
	})
	var urls []string
	for _, a := range attrs {
		if a.Type == "url" {
			urls = append(urls, a.Value)
		}
	}
	assertMISPValues(t, urls, "https://evil.example/ok")
}

func TestMISPPublishInsecureTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"Event":{"id":"1"}}`) //nolint:errcheck
	}))
	defer srv.Close()
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)

	report := MISPReport{Verdict: "MALWARE", Domains: []string{"evil.example"}}
	secure := newTestMISPPublisher(t, MISPPublishConfig{URL: srv.URL, Timeout: time.Second})
	if _, err := secure.Deliver(context.Background(), report); err == nil {
		t.Fatal("Deliver verified a self-signed certificate by default")
	}

	insecure := newTestMISPPublisher(t, MISPPublishConfig{URL: srv.URL, InsecureTLS: true, Timeout: time.Second})
	if _, err := insecure.Deliver(context.Background(), report); err != nil {
		t.Fatalf("Deliver with InsecureTLS: %v", err)
	}
}

func TestMISPPublishVerdictAllowlist(t *testing.T) {
	p := newTestMISPPublisher(t, MISPPublishConfig{})
	for _, verdict := range []string{"MALWARE", "PHISH", "SUSPICIOUS", "malware"} {
		if !p.Enqueue(MISPReport{Verdict: verdict}) {
			t.Errorf("Enqueue(%q) = false, want true", verdict)
		}
	}
	if p.Enqueue(MISPReport{Verdict: "CLEAN"}) {
		t.Error("Enqueue(CLEAN) = true, want false by default")
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, `{}`) //nolint:errcheck
	}))
	defer srv.Close()
	onlyPhish := newTestMISPPublisher(t, MISPPublishConfig{URL: srv.URL, Verdicts: []string{"phish"}})
	if _, err := onlyPhish.Deliver(context.Background(), MISPReport{Verdict: "MALWARE", Domains: []string{"evil.example"}}); !errors.Is(err, ErrMISPVerdictNotAllowed) {
		t.Fatalf("Deliver(MALWARE) err = %v, want ErrMISPVerdictNotAllowed", err)
	}
	if got := calls.Load(); got != 0 {
		t.Errorf("HTTP calls = %d, want 0 for a blocked verdict", got)
	}
	if !onlyPhish.Enqueue(MISPReport{Verdict: "PHISH"}) {
		t.Error("Enqueue(PHISH) = false with PHISH allowlist")
	}
}

func TestMISPPublishQueueBounded(t *testing.T) {
	var dropped atomic.Int32
	rec := &recordingMISPRecorder{}
	p := newTestMISPPublisher(t, MISPPublishConfig{
		QueueSize: 1,
		Recorder:  rec,
		Hooks: MISPPublishHooks{Dropped: func(MISPReport) {
			dropped.Add(1)
		}},
	})
	if !p.Enqueue(MISPReport{Verdict: "MALWARE"}) {
		t.Fatal("first Enqueue = false")
	}
	if p.Enqueue(MISPReport{Verdict: "PHISH"}) {
		t.Fatal("second Enqueue = true, want drop on a full queue")
	}
	if got := dropped.Load(); got != 1 {
		t.Errorf("dropped hook = %d, want 1", got)
	}
	if p.QueueLen() != 1 || p.QueueCap() != 1 {
		t.Errorf("queue = %d/%d", p.QueueLen(), p.QueueCap())
	}
	results := rec.snapshot()
	if len(results) != 1 || !results[0].Dropped {
		t.Errorf("recorder results = %+v, want one dropped", results)
	}
}

func TestMISPPublishWorkerDelivers(t *testing.T) {
	srv, _ := captureMISPServer(t, `{"Event":{"id":"3"}}`)
	delivered := make(chan MISPReport, 4)
	p := newTestMISPPublisher(t, MISPPublishConfig{
		URL: srv.URL,
		Hooks: MISPPublishHooks{Delivered: func(r MISPReport, _ string, _ int) {
			delivered <- r
		}},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Run(ctx)
	}()
	for i := 0; i < 3; i++ {
		if !p.Enqueue(MISPReport{Verdict: "MALWARE", Domains: []string{"evil.example"}}) {
			t.Fatalf("Enqueue %d = false", i)
		}
	}
	for i := 0; i < 3; i++ {
		select {
		case <-delivered:
		case <-time.After(2 * time.Second):
			t.Fatal("worker did not deliver")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestMISPPublishBoundedResponseBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("x", 128)) //nolint:errcheck
	}))
	defer srv.Close()
	p := newTestMISPPublisher(t, MISPPublishConfig{URL: srv.URL, MaxBytes: 16, MaxAttempts: 1})
	_, err := p.Deliver(context.Background(), MISPReport{Verdict: "MALWARE", Domains: []string{"evil.example"}})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want response size error", err)
	}
}

func TestMISPPublishConfigValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  MISPPublishConfig
	}{
		{"empty URL", MISPPublishConfig{}},
		{"non-HTTP URL", MISPPublishConfig{URL: "ftp://misp.example"}},
		{"distribution", MISPPublishConfig{URL: "http://misp.example", Distribution: 6}},
		{"threat level", MISPPublishConfig{URL: "http://misp.example", ThreatLevel: 5}},
		{"TLP", MISPPublishConfig{URL: "http://misp.example", TLP: "purple"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewMISPPublisher(tc.cfg, testMISPLogger()); err == nil {
				t.Errorf("NewMISPPublisher(%+v) succeeded, want error", tc.cfg)
			}
		})
	}
	if _, err := NewMISPPublisher(MISPPublishConfig{URL: "http://misp.example", ThreatLevel: 0}, testMISPLogger()); err != nil {
		t.Errorf("ThreatLevel 0 should default: %v", err)
	}
}

func TestGroupMISPReports(t *testing.T) {
	hash := strings.Repeat("ef", 32)
	r1 := MISPReport{CampaignID: "c1", SenderDomain: "a.example", URLs: []string{"https://a.example/1"}}
	r2 := MISPReport{CampaignID: "c1", URLs: []string{"https://a.example/1", "https://a.example/2"}, SHA256: []string{hash}}
	r3 := MISPReport{ScanID: 7, Domains: []string{"b.example"}}
	r4 := MISPReport{ScanID: 8}
	r5 := MISPReport{}

	grouped := GroupMISPReports([]MISPReport{r1, r2, r3, r4, r5})
	if len(grouped) != 4 {
		t.Fatalf("grouped %d reports, want 4: %+v", len(grouped), grouped)
	}
	if key := grouped[0].EventKey(); key != "campaign:c1" {
		t.Errorf("key = %q, want campaign:c1", key)
	}
	assertMISPValues(t, grouped[0].URLs, "https://a.example/1", "https://a.example/2")
	assertMISPValues(t, grouped[0].SHA256, hash)
	if grouped[0].SenderDomain != "a.example" {
		t.Errorf("sender domain lost in merge: %q", grouped[0].SenderDomain)
	}
	if key := grouped[1].EventKey(); key != "scan:7" {
		t.Errorf("key = %q, want scan:7", key)
	}
	if key := grouped[2].EventKey(); key != "scan:8" {
		t.Errorf("key = %q, want scan:8", key)
	}
	if key := grouped[3].EventKey(); key != "" {
		t.Errorf("standalone key = %q, want empty", key)
	}
	if len(r1.URLs) != 1 {
		t.Errorf("MergeMISPReport mutated its input: %v", r1.URLs)
	}
}

type recordingMISPRecorder struct {
	mu      sync.Mutex
	results []MISPPublishResult
}

func (r *recordingMISPRecorder) RecordMISPPublish(_ context.Context, result MISPPublishResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.results = append(r.results, result)
}

func (r *recordingMISPRecorder) snapshot() []MISPPublishResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]MISPPublishResult, len(r.results))
	copy(out, r.results)
	return out
}

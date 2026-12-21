package siem

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// fakeSink records events and can fail a configurable number of times.
type fakeSink struct {
	name string

	mu       sync.Mutex
	events   []Event
	calls    int
	failures int // remaining failures; -1 means always fail
}

func (s *fakeSink) Name() string { return s.name }

func (s *fakeSink) Send(_ context.Context, ev Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.failures != 0 {
		if s.failures > 0 {
			s.failures--
		}
		return errors.New("sink unavailable")
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *fakeSink) snapshot() ([]Event, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.events...), s.calls
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func runExporter(t *testing.T, e *Exporter) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return cancel
}

func TestNilExporterIsSafe(t *testing.T) {
	var e *Exporter
	if e.Emit(Event{Kind: KindVerdict}) {
		t.Error("nil exporter accepted an event")
	}
	e.Run(context.Background())
	if stats := e.Stats(); stats != (Stats{}) {
		t.Errorf("nil stats = %+v", stats)
	}
	if dead := e.DeadLetters(); dead != nil {
		t.Errorf("nil dead letters = %v", dead)
	}
}

func TestEmitAllowlistSeverityAndRedaction(t *testing.T) {
	sink := &fakeSink{name: "fake"}
	e := newWithSinks(Config{
		Enabled:   true,
		Events:    []string{"verdict"},
		RedactPII: true,
	}, testLogger(), sink)
	runExporter(t, e)

	if e.Emit(Event{Kind: KindAction, Action: "QUARANTINE"}) {
		t.Error("action event accepted although only verdict is allowlisted")
	}
	if !e.Emit(Event{Kind: KindVerdict, Verdict: "PHISH", From: "alice@example.com", Subject: "secret"}) {
		t.Fatal("verdict event was not queued")
	}
	waitFor(t, "verdict delivery", func() bool { events, _ := sink.snapshot(); return len(events) == 1 })

	events, _ := sink.snapshot()
	got := events[0]
	if got.Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", got.Severity)
	}
	if got.From != "***@example.com" {
		t.Errorf("from = %q, want masked domain", got.From)
	}
	if got.Subject != "[redacted]" {
		t.Errorf("subject = %q, want [redacted]", got.Subject)
	}
	if got.Time.IsZero() {
		t.Error("event time was not stamped")
	}
}

func TestEmitKeepsPIIWhenRedactionDisabled(t *testing.T) {
	sink := &fakeSink{name: "fake"}
	e := newWithSinks(Config{Enabled: true, Events: []string{"verdict"}}, testLogger(), sink)
	runExporter(t, e)
	e.Emit(Event{Kind: KindVerdict, Verdict: "MALWARE", From: "alice@example.com", Subject: "invoice"})
	waitFor(t, "delivery", func() bool { events, _ := sink.snapshot(); return len(events) == 1 })
	events, _ := sink.snapshot()
	if events[0].From != "alice@example.com" || events[0].Subject != "invoice" {
		t.Errorf("event was redacted without opt-in: %+v", events[0])
	}
	if events[0].Severity != SeverityHigh {
		t.Errorf("malware severity = %q, want high", events[0].Severity)
	}
}

func TestSeverityMapOverride(t *testing.T) {
	sink := &fakeSink{name: "fake"}
	e := newWithSinks(Config{
		Enabled:     true,
		Events:      []string{"verdict"},
		SeverityMap: map[string]string{"verdict:MALWARE": SeverityCritical, "SPAM": SeverityInfo},
	}, testLogger(), sink)
	runExporter(t, e)
	e.Emit(Event{Kind: KindVerdict, Verdict: "MALWARE"})
	e.Emit(Event{Kind: KindVerdict, Verdict: "SPAM"})
	waitFor(t, "deliveries", func() bool { events, _ := sink.snapshot(); return len(events) == 2 })
	events, _ := sink.snapshot()
	byVerdict := map[string]string{}
	for _, ev := range events {
		byVerdict[ev.Verdict] = ev.Severity
	}
	if byVerdict["MALWARE"] != SeverityCritical || byVerdict["SPAM"] != SeverityInfo {
		t.Errorf("severities = %v, want MALWARE critical and SPAM info", byVerdict)
	}
}

func TestEmitDropsWhenQueueFull(t *testing.T) {
	e := newWithSinks(Config{Enabled: true, Events: []string{"verdict"}, QueueSize: 1}, testLogger(), &fakeSink{name: "fake"})
	if !e.Emit(Event{Kind: KindVerdict, Verdict: "PHISH"}) {
		t.Fatal("first event was not queued")
	}
	if e.Emit(Event{Kind: KindVerdict, Verdict: "PHISH"}) {
		t.Fatal("second event was queued into a full queue")
	}
	if stats := e.Stats(); stats.Dropped != 1 || stats.Queued != 1 {
		t.Errorf("stats = %+v, want 1 dropped and 1 queued", stats)
	}
}

func TestRetryThenSuccess(t *testing.T) {
	sink := &fakeSink{name: "fake", failures: 2}
	e := newWithSinks(Config{
		Enabled: true, Events: []string{"verdict"},
		MaxRetries: 3, RetryBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond,
	}, testLogger(), sink)
	runExporter(t, e)
	e.Emit(Event{Kind: KindVerdict, Verdict: "PHISH"})
	waitFor(t, "delivery after retries", func() bool {
		events, calls := sink.snapshot()
		return len(events) == 1 && calls == 3
	})
	stats := e.Stats()
	if stats.Delivered != 1 || stats.Failed != 0 || stats.DeadLettered != 0 {
		t.Errorf("stats = %+v, want delivered=1 with no failure", stats)
	}
}

func TestExhaustedRetriesGoToDeadLetter(t *testing.T) {
	sink := &fakeSink{name: "fake", failures: -1}
	e := newWithSinks(Config{
		Enabled: true, Events: []string{"verdict"}, DeadLetterSize: 2,
		MaxRetries: 1, RetryBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
	}, testLogger(), sink)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		e.deliver(ctx, Event{Kind: KindVerdict, Verdict: "PHISH", ScanID: uint(i + 1)})
	}
	stats := e.Stats()
	if stats.Failed != 3 || stats.DeadLettered != 2 {
		t.Errorf("stats = %+v, want 3 failed and 2 dead-lettered", stats)
	}
	dead := e.DeadLetters()
	if len(dead) != 2 || dead[0].ScanID != 2 || dead[1].ScanID != 3 {
		t.Errorf("dead letters = %+v, want the newest two (2, 3)", dead)
	}
}

func TestRunFlushesQueueOnShutdown(t *testing.T) {
	sink := &fakeSink{name: "fake"}
	e := newWithSinks(Config{Enabled: true, Events: []string{"verdict"}}, testLogger(), sink)
	for i := 0; i < 3; i++ {
		if !e.Emit(Event{Kind: KindVerdict, Verdict: "PHISH"}) {
			t.Fatalf("event %d was not queued", i)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // shut down immediately: Run must flush the backlog
	e.Run(ctx)
	events, _ := sink.snapshot()
	if len(events) != 3 {
		t.Errorf("flushed %d events, want 3", len(events))
	}
}

func TestActionForStatus(t *testing.T) {
	cases := map[string]string{
		"QUARANTINED":  "QUARANTINE",
		"RELEASED":     "RELEASE",
		"DELETED":      "DELETE",
		"LEARNED_HAM":  "LEARN_HAM",
		"LEARNED_SPAM": "LEARN_SPAM",
		"INBOX":        "",
		"":             "",
	}
	for status, want := range cases {
		if got := ActionForStatus(status); got != want {
			t.Errorf("ActionForStatus(%q) = %q, want %q", status, got, want)
		}
	}
}

func TestConfigValidate(t *testing.T) {
	base := Config{Enabled: true, Sinks: []string{"webhook"}, WebhookURL: "https://siem.example/ingest"}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if err := (Config{Enabled: false}).Validate(); err != nil {
		t.Errorf("disabled config rejected: %v", err)
	}
	bad := map[string]Config{
		"no sink":           {Enabled: true},
		"unknown sink":      {Enabled: true, Sinks: []string{"email"}},
		"webhook no url":    {Enabled: true, Sinks: []string{"webhook"}},
		"webhook bad url":   {Enabled: true, Sinks: []string{"webhook"}, WebhookURL: "not-a-url"},
		"syslog no addr":    {Enabled: true, Sinks: []string{"syslog"}},
		"syslog bad net":    {Enabled: true, Sinks: []string{"syslog"}, SyslogAddr: "h:514", SyslogNetwork: "smoke"},
		"unknown event":     {Enabled: true, Sinks: []string{"webhook"}, WebhookURL: "https://x.example", Events: []string{"everything"}},
		"cef needs addr":    {Enabled: true, Sinks: []string{"cef"}},
		"syslog needs addr": {Enabled: true, Sinks: []string{"syslog"}, SyslogAddr: ""},
	}
	for name, cfg := range bad {
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: Validate accepted %+v", name, cfg)
		}
	}
}

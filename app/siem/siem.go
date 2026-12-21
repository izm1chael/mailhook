// Package siem exports structured security events from MailHook to external
// SIEM consumers. Delivery is asynchronous and bounded: Emit never blocks the
// caller, a full queue drops events with a counter, and permanently failed
// events are kept in a small dead-letter ring for inspection.
package siem

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

// Kind identifies the security event family. The values double as the
// allowlist vocabulary in Config.Events.
type Kind string

const (
	KindVerdict Kind = "verdict" // scan verdict with message metadata (never raw bodies)
	KindAction  Kind = "action"  // quarantine / release / delete / learn
	KindAudit   Kind = "audit"   // administrative or content-access audit entry
	KindATO     Kind = "ato"     // account-takeover indicator
)

// AllKinds is the default event allowlist.
var AllKinds = []Kind{KindVerdict, KindAction, KindAudit, KindATO}

// Severity levels, ordered low to high.
const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Event is one structured security event. It deliberately carries message
// metadata only: subject/from/to/message id and verdict details, never the raw
// message body or attachments.
type Event struct {
	Kind           Kind           `json:"kind"`
	Time           time.Time      `json:"time"`
	Severity       string         `json:"severity"`
	Action         string         `json:"action,omitempty"`
	Verdict        string         `json:"verdict,omitempty"`
	OrganizationID uint           `json:"organization_id,omitempty"`
	ScanID         uint           `json:"scan_id,omitempty"`
	Actor          string         `json:"actor,omitempty"`
	Account        string         `json:"account,omitempty"`
	From           string         `json:"from,omitempty"`
	To             string         `json:"to,omitempty"`
	Subject        string         `json:"subject,omitempty"`
	MessageID      string         `json:"message_id,omitempty"`
	SourceIP       string         `json:"source_ip,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	Details        map[string]any `json:"details,omitempty"`
}

// Config controls the exporter and its sinks.
type Config struct {
	Enabled bool
	// Sinks is a subset of "webhook", "syslog" and "cef". cef is syslog with a
	// CEF message body for ArcSight-style consumers.
	Sinks []string

	WebhookURL    string
	WebhookSecret string
	// WebhookAllowedPrivateHosts is unused by the default HTTP client; it is
	// kept out of Config on purpose so tests can point at httptest servers.

	SyslogAddr        string
	SyslogNetwork     string // tcp | udp | tls
	SyslogInsecureTLS bool
	SyslogFacility    int

	// Events is the allowlist of event kinds to export. Empty means all.
	Events []string
	// RedactPII masks the sender and replaces the subject before export.
	RedactPII bool
	// SeverityMap overrides the built-in severity for a lookup key. Keys are
	// checked as "kind:value" first (for example "verdict:MALWARE") and then
	// as the bare value ("MALWARE").
	SeverityMap map[string]string

	QueueSize      int
	MaxRetries     int
	RetryBackoff   time.Duration
	MaxBackoff     time.Duration
	RequestTimeout time.Duration
	DeadLetterSize int
}

// withDefaults fills every optional knob. Required values (sink endpoints)
// are left empty for Validate to reject.
func (c Config) withDefaults() Config {
	if c.QueueSize <= 0 {
		c.QueueSize = 1024
	}
	if c.MaxRetries <= 0 {
		c.MaxRetries = 3
	}
	if c.RetryBackoff <= 0 {
		c.RetryBackoff = 250 * time.Millisecond
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = 5 * time.Second
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 5 * time.Second
	}
	if c.DeadLetterSize <= 0 {
		c.DeadLetterSize = 64
	}
	if c.SyslogNetwork == "" {
		c.SyslogNetwork = "tcp"
	}
	if c.SyslogFacility == 0 {
		c.SyslogFacility = 13 // log audit
	}
	if len(c.Events) == 0 {
		c.Events = make([]string, 0, len(AllKinds))
		for _, kind := range AllKinds {
			c.Events = append(c.Events, string(kind))
		}
	}
	return c
}

// Validate rejects impossible configurations. It validates values even when
// the exporter is disabled so a typo fails at startup, matching MailHook's
// other optional integrations.
func (c Config) Validate() error {
	c = c.withDefaults()
	if !c.Enabled {
		return nil
	}
	if len(c.Sinks) == 0 {
		return errors.New("siem: at least one sink is required when enabled")
	}
	for _, sink := range c.Sinks {
		switch sink {
		case "webhook":
			if c.WebhookURL == "" {
				return errors.New("siem: webhook sink requires a URL")
			}
			u, err := url.Parse(c.WebhookURL)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return fmt.Errorf("siem: webhook URL %q must be an absolute http(s) URL", c.WebhookURL)
			}
		case "syslog", "cef":
			if c.SyslogAddr == "" {
				return fmt.Errorf("siem: %s sink requires a syslog address", sink)
			}
			switch c.SyslogNetwork {
			case "tcp", "udp", "tls":
			default:
				return fmt.Errorf("siem: syslog network %q must be tcp, udp or tls", c.SyslogNetwork)
			}
		default:
			return fmt.Errorf("siem: unknown sink %q (want webhook, syslog or cef)", sink)
		}
	}
	allowed := map[string]bool{}
	for _, kind := range AllKinds {
		allowed[string(kind)] = true
	}
	for _, name := range c.Events {
		if !allowed[name] {
			return fmt.Errorf("siem: unknown event %q (want verdict, action, audit or ato)", name)
		}
	}
	return nil
}

// Stats is a snapshot of exporter counters.
type Stats struct {
	Queued       int
	Dropped      uint64 // Emit found the queue full
	Delivered    uint64 // one per successful sink delivery
	Failed       uint64 // one per event that exhausted retries on a sink
	DeadLettered int    // events currently in the dead-letter ring
}

// Exporter is the bounded asynchronous event queue. It is safe for concurrent
// use, and every method is nil-safe so callers can carry an optional exporter
// without branching.
type Exporter struct {
	cfg   Config
	log   *slog.Logger
	sinks []Sink
	queue chan Event
	dead  *deadLetterRing

	events map[Kind]bool

	dropped   atomic.Uint64
	delivered atomic.Uint64
	failed    atomic.Uint64

	now func() time.Time // test seam
}

// New builds an exporter. A disabled configuration returns (nil, nil): the
// nil-safe methods make every call site a no-op without extra branching.
func New(cfg Config, log *slog.Logger) (*Exporter, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg = cfg.withDefaults()
	sinks, err := newSinks(cfg)
	if err != nil {
		return nil, err
	}
	return newWithSinks(cfg, log, sinks...), nil
}

// newWithSinks builds an exporter around explicit sinks. Tests use it to
// exercise queueing, retries and the dead-letter ring without network I/O.
func newWithSinks(cfg Config, log *slog.Logger, sinks ...Sink) *Exporter {
	cfg = cfg.withDefaults()
	e := &Exporter{
		cfg:    cfg,
		log:    log,
		sinks:  sinks,
		queue:  make(chan Event, cfg.QueueSize),
		dead:   newDeadLetterRing(cfg.DeadLetterSize),
		events: make(map[Kind]bool, len(cfg.Events)),
		now:    time.Now,
	}
	for _, name := range cfg.Events {
		e.events[Kind(name)] = true
	}
	return e
}

// Emit queues one event without blocking. It returns false when the exporter
// is disabled, the event kind is not allowlisted, or the queue is full; drops
// are counted in Stats.
func (e *Exporter) Emit(ev Event) bool {
	if e == nil {
		return false
	}
	if !e.events[ev.Kind] {
		return false
	}
	ev = e.prepare(ev)
	select {
	case e.queue <- ev:
		return true
	default:
		if n := e.dropped.Add(1); n == 1 || n%100 == 0 {
			e.warn("siem event dropped: queue full", "drops", n, "kind", ev.Kind)
		}
		return false
	}
}

// Run drains the queue until ctx is cancelled, then makes a bounded attempt to
// flush what is still queued. Callers run it in a goroutine and wait for it
// during shutdown.
func (e *Exporter) Run(ctx context.Context) {
	if e == nil {
		return
	}
	for {
		select {
		case ev := <-e.queue:
			e.deliver(ctx, ev)
		case <-ctx.Done():
			e.flush()
			return
		}
	}
}

// flush drains the queue with a fresh bounded context: the shutdown context is
// already cancelled, but in-flight events still deserve one delivery attempt.
func (e *Exporter) flush() {
	budget := e.cfg.RequestTimeout * time.Duration(len(e.sinks)+1)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	for {
		select {
		case ev := <-e.queue:
			e.deliver(ctx, ev)
		default:
			return
		}
	}
}

func (e *Exporter) deliver(ctx context.Context, ev Event) {
	failed := false
	for _, sink := range e.sinks {
		if err := e.send(ctx, sink, ev); err != nil {
			failed = true
			e.failed.Add(1)
			e.warn("siem delivery failed", "sink", sink.Name(), "kind", ev.Kind, "err", err)
			continue
		}
		e.delivered.Add(1)
	}
	if failed {
		e.dead.add(ev)
	}
}

// send retries one sink with exponential backoff, honouring ctx cancellation.
func (e *Exporter) send(ctx context.Context, sink Sink, ev Event) error {
	backoff := e.cfg.RetryBackoff
	var err error
	for attempt := 0; attempt <= e.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
			if backoff *= 2; backoff > e.cfg.MaxBackoff {
				backoff = e.cfg.MaxBackoff
			}
		}
		if err = sink.Send(ctx, ev); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
	}
	return err
}

// prepare timestamps, classifies severity and redacts PII. Never touches a
// message body because events never carry one.
func (e *Exporter) prepare(ev Event) Event {
	if ev.Time.IsZero() {
		ev.Time = e.now()
	}
	ev.Time = ev.Time.UTC()
	if override := e.severityOverride(ev); override != "" {
		ev.Severity = override
	} else if ev.Severity == "" {
		ev.Severity = defaultSeverity(ev)
	}
	if e.cfg.RedactPII {
		ev = Redact(ev)
	}
	return ev
}

func (e *Exporter) severityOverride(ev Event) string {
	if len(e.cfg.SeverityMap) == 0 {
		return ""
	}
	value := eventValue(ev)
	for _, key := range []string{string(ev.Kind) + ":" + value, value} {
		if sev, ok := e.cfg.SeverityMap[key]; ok {
			return sev
		}
	}
	return ""
}

func (e *Exporter) warn(msg string, args ...any) {
	if e.log != nil {
		e.log.Warn(msg, args...)
	}
}

// Stats returns a snapshot of the counters.
func (e *Exporter) Stats() Stats {
	if e == nil {
		return Stats{}
	}
	return Stats{
		Queued:       len(e.queue),
		Dropped:      e.dropped.Load(),
		Delivered:    e.delivered.Load(),
		Failed:       e.failed.Load(),
		DeadLettered: e.dead.len(),
	}
}

// DeadLetters returns the dead-letter ring, oldest first.
func (e *Exporter) DeadLetters() []Event {
	if e == nil {
		return nil
	}
	return e.dead.snapshot()
}

// eventValue is the field severity mapping and signatures key on.
func eventValue(ev Event) string {
	switch ev.Kind {
	case KindVerdict:
		return ev.Verdict
	case KindAction:
		return ev.Action
	case KindATO:
		if ev.Details != nil {
			if kind, ok := ev.Details["kind"].(string); ok {
				return kind
			}
		}
	}
	if ev.Action != "" {
		return ev.Action
	}
	return ev.Verdict
}

// defaultSeverity maps the event vocabulary to a severity when neither the
// event nor the operator supplied one.
func defaultSeverity(ev Event) string {
	switch eventValue(ev) {
	case "MALWARE", "PHISH", "DELETE":
		return SeverityHigh
	case "SUSPICIOUS", "QUARANTINE", "RELEASE":
		return SeverityMedium
	case "SPAM", "LEARN_HAM", "LEARN_SPAM", "RESCAN":
		return SeverityLow
	case "CLEAN", "BACKFILL":
		return SeverityInfo
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return eventValue(ev)
	}
	switch ev.Kind {
	case KindATO:
		return SeverityHigh
	case KindVerdict, KindAction:
		return SeverityMedium
	default:
		return SeverityLow
	}
}

// deadLetterRing keeps the newest N events that could not be delivered.
type deadLetterRing struct {
	mu   sync.Mutex
	size int
	buf  []Event
}

func newDeadLetterRing(size int) *deadLetterRing {
	return &deadLetterRing{size: size}
}

func (r *deadLetterRing) add(ev Event) {
	if r == nil || r.size <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, ev)
	if len(r.buf) > r.size {
		r.buf = append([]Event(nil), r.buf[len(r.buf)-r.size:]...)
	}
}

func (r *deadLetterRing) len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buf)
}

func (r *deadLetterRing) snapshot() []Event {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.buf...)
}

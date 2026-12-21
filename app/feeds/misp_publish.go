// MISP threat-intelligence publishing. The consumer side lives in misp.go;
// this file shares MailHook indicators *out* to a MISP instance.
//
// A MISPPublisher is an asynchronous, fire-and-forget delivery queue: the
// pipeline only calls Enqueue, a single worker performs the HTTP requests with
// bounded retries and exponential backoff, and terminal outcomes are surfaced
// through hooks (metrics) and an optional recorder (audit-log adapter). Nothing
// is persisted here, so a process restart loses queued reports and the
// dead-letter list; the audit recorder is the durable trail.
package feeds

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// DefaultMISPPublishTimeout bounds one HTTP request to MISP.
	DefaultMISPPublishTimeout = 30 * time.Second
	// DefaultMISPPublishMaxBytes bounds the MISP response body we read.
	DefaultMISPPublishMaxBytes int64 = 1 << 20
	// DefaultMISPPublishQueueSize bounds reports waiting for the worker.
	DefaultMISPPublishQueueSize = 256
	// DefaultMISPPublishAttempts is the per-report HTTP attempt budget.
	DefaultMISPPublishAttempts = 3
	// DefaultMISPPublishBackoff is the first retry delay; it doubles per attempt.
	DefaultMISPPublishBackoff = 2 * time.Second
	// DefaultMISPPublishTLP is the sharing marking used when none is configured.
	DefaultMISPPublishTLP = "tlp:amber"

	maxMISPBackoff     = time.Minute
	maxMISPIndicator   = 2048 // longest attribute value we share
	maxMISPAttributes  = 1000 // attributes per report/event
	maxMISPDeadLetters = 100  // in-memory dead-letter ring
)

// defaultMISPPublishVerdicts is the allowlist applied when none is configured.
// CLEAN is deliberately absent: clean mail is never shared by default.
func defaultMISPPublishVerdicts() []string {
	return []string{"MALWARE", "PHISH", "SUSPICIOUS"}
}

var (
	// ErrMISPVerdictNotAllowed is returned when a report's verdict is outside
	// the configured allowlist (CLEAN by default).
	ErrMISPVerdictNotAllowed = errors.New("misp publish: verdict not in allowlist")
	// ErrMISPNoIndicators is returned when a report has nothing shareable.
	ErrMISPNoIndicators = errors.New("misp publish: no publishable indicators")
)

// MISPReport is the subset of one scan (or campaign) that MailHook shares with
// MISP. Every indicator field is optional: empty or malformed values are
// dropped when the event is built. CampaignID groups reports into a single
// event; without it a report is its own event (see EventKey).
type MISPReport struct {
	Verdict      string
	Reason       string
	Confidence   int // 0-100
	CampaignID   string
	ScanID       uint
	Date         time.Time
	URLs         []string
	Domains      []string
	SHA256       []string // attachment hashes
	Sender       string   // From header, e.g. "Alice <alice@example.com>"
	SenderDomain string   // overrides the domain derived from Sender
	MessageID    string
	Subject      string
}

// EventKey identifies the MISP event a report belongs to: the campaign when
// the caller supplied one, otherwise the scan, otherwise the Message-ID (so a
// rescan of the same message does not open a second event). An empty key means
// the report stands alone and is never merged.
func (r MISPReport) EventKey() string {
	if id := strings.TrimSpace(r.CampaignID); id != "" {
		return "campaign:" + id
	}
	if r.ScanID != 0 {
		return "scan:" + strconv.FormatUint(uint64(r.ScanID), 10)
	}
	if id := strings.TrimSpace(r.MessageID); id != "" {
		return "message:" + id
	}
	return ""
}

// MergeMISPReport combines two reports for the same event. The first report
// wins on scalar fields; indicators are unioned (attributes are deduplicated
// again when the event is built). The result never aliases the inputs' slices.
func MergeMISPReport(a, b MISPReport) MISPReport {
	if a.Verdict == "" {
		a.Verdict = b.Verdict
	}
	if a.Reason == "" {
		a.Reason = b.Reason
	}
	if b.Confidence > a.Confidence {
		a.Confidence = b.Confidence
	}
	if a.CampaignID == "" {
		a.CampaignID = b.CampaignID
	}
	if a.ScanID == 0 {
		a.ScanID = b.ScanID
	}
	if a.Date.IsZero() {
		a.Date = b.Date
	}
	if a.Sender == "" {
		a.Sender = b.Sender
	}
	if a.SenderDomain == "" {
		a.SenderDomain = b.SenderDomain
	}
	if a.MessageID == "" {
		a.MessageID = b.MessageID
	}
	if a.Subject == "" {
		a.Subject = b.Subject
	}
	a.URLs = appendUniqueStrings(a.URLs, b.URLs)
	a.Domains = appendUniqueStrings(a.Domains, b.Domains)
	a.SHA256 = appendUniqueStrings(a.SHA256, b.SHA256)
	return a
}

// GroupMISPReports merges reports that share an EventKey, preserving the order
// in which keys first appear. Reports without a key stay separate.
func GroupMISPReports(reports []MISPReport) []MISPReport {
	out := make([]MISPReport, 0, len(reports))
	index := make(map[string]int, len(reports))
	for _, r := range reports {
		key := r.EventKey()
		if key == "" {
			out = append(out, r)
			continue
		}
		if i, ok := index[key]; ok {
			out[i] = MergeMISPReport(out[i], r)
			continue
		}
		index[key] = len(out)
		out = append(out, r)
	}
	return out
}

func appendUniqueStrings(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, group := range [][]string{base, extra} {
		for _, s := range group {
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// MISPPublishHooks receives delivery lifecycle events. Every field is
// optional and is called from the worker goroutine, so implementations must
// not block. They are the metrics integration point.
type MISPPublishHooks struct {
	Queued       func()
	Dropped      func(report MISPReport) // queue full
	Delivered    func(report MISPReport, eventID string, attempts int)
	Retried      func(report MISPReport, attempt int, err error)
	DeadLettered func(report MISPReport, attempts int, err error)
}

// MISPPublishResult is the terminal outcome of one report.
type MISPPublishResult struct {
	Report   MISPReport
	EventID  string
	Attempts int
	Err      error
	Dropped  bool // queue was full; nothing was sent
}

// MISPPublishRecorder receives terminal outcomes so main can write audit-log
// rows. The feeds package never touches the database itself. Implementations
// are called synchronously from the worker and must not block.
type MISPPublishRecorder interface {
	RecordMISPPublish(ctx context.Context, result MISPPublishResult)
}

// MISPDeadLetter is a report that exhausted its retry budget.
type MISPDeadLetter struct {
	Report   MISPReport
	Attempts int
	Err      error
	At       time.Time
}

// MISPPublishConfig configures the MISP publisher.
//
// Privacy defaults: the sender *domain* is shared, the sender address is not
// (IncludeSender), and the subject is redacted (KeepSubject); the Message-ID is
// shared as a text attribute. TLP defaults to amber. When EventID is set
// MailHook only appends attributes to that event; event-level metadata (tags,
// TLP, distribution) is left to the operator.
type MISPPublishConfig struct {
	URL      string   // MISP base URL, e.g. https://misp.example
	APIKey   string   // sent verbatim in the Authorization header
	EventID  string   // optional existing event to append attributes to
	TLP      string   // default tlp:amber
	Verdicts []string // default MALWARE, PHISH, SUSPICIOUS

	Distribution  int  // MISP distribution id 0-5 (default 0: organisation only)
	ThreatLevel   int  // MISP threat level 1-4 (default 2: medium)
	Publish       bool // set the published flag on a newly created event
	IncludeSender bool // share the sender address as email-src (default false)
	KeepSubject   bool // share the subject as email-subject (default false: redacted)
	InsecureTLS   bool // accept self-signed MISP certificates (opt-in)

	Timeout      time.Duration // per request (default 30s)
	MaxBytes     int64         // response body cap (default 1 MiB)
	QueueSize    int           // default 256
	MaxAttempts  int           // default 3
	RetryBackoff time.Duration // first retry delay (default 2s)

	Hooks    MISPPublishHooks
	Recorder MISPPublishRecorder
}

// MISPPublisher delivers MISPReports to a MISP instance asynchronously.
type MISPPublisher struct {
	cfg      MISPPublishConfig
	client   *http.Client
	log      *slog.Logger
	queue    chan MISPReport
	baseURL  string
	tlp      string
	verdicts map[string]struct{}

	mu          sync.Mutex
	deadLetters []MISPDeadLetter
}

// NewMISPPublisher validates the configuration and builds the HTTP client.
// The worker is not started; call Run (and keep a reference for Enqueue).
func NewMISPPublisher(cfg MISPPublishConfig, log *slog.Logger) (*MISPPublisher, error) {
	if log == nil {
		log = slog.Default()
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("misp publish: invalid URL %q (want http(s) base URL)", cfg.URL)
	}
	cfg.URL = base

	if cfg.Distribution < 0 || cfg.Distribution > 5 {
		return nil, fmt.Errorf("misp publish: distribution %d out of range 0-5", cfg.Distribution)
	}
	if cfg.ThreatLevel == 0 {
		cfg.ThreatLevel = 2
	}
	if cfg.ThreatLevel < 1 || cfg.ThreatLevel > 4 {
		return nil, fmt.Errorf("misp publish: threat level %d out of range 1-4", cfg.ThreatLevel)
	}
	tlp, err := normalizeMISPTLP(cfg.TLP)
	if err != nil {
		return nil, err
	}
	cfg.TLP = tlp

	if len(cfg.Verdicts) == 0 {
		cfg.Verdicts = defaultMISPPublishVerdicts()
	}
	verdicts := make(map[string]struct{}, len(cfg.Verdicts))
	for _, v := range cfg.Verdicts {
		if v = normalizeMISPVerdict(v); v != "" {
			verdicts[v] = struct{}{}
		}
	}
	if len(verdicts) == 0 {
		return nil, errors.New("misp publish: empty verdict allowlist")
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultMISPPublishTimeout
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultMISPPublishMaxBytes
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = DefaultMISPPublishQueueSize
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = DefaultMISPPublishAttempts
	}
	if cfg.RetryBackoff <= 0 {
		cfg.RetryBackoff = DefaultMISPPublishBackoff
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.InsecureTLS {
		// Explicit opt-in for self-signed MISP installs; TLS verification is
		// on by default.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- operator opt-in for self-signed MISP endpoints; TLS verification is on by default
		log.Warn("misp publish: TLS certificate verification disabled")
	}

	return &MISPPublisher{
		cfg:      cfg,
		client:   &http.Client{Transport: transport},
		log:      log,
		queue:    make(chan MISPReport, cfg.QueueSize),
		baseURL:  base,
		tlp:      tlp,
		verdicts: verdicts,
	}, nil
}

// QueueLen returns the number of reports waiting for the worker.
func (p *MISPPublisher) QueueLen() int { return len(p.queue) }

// QueueCap returns the queue capacity.
func (p *MISPPublisher) QueueCap() int { return cap(p.queue) }

// DeadLetters returns a snapshot of reports that exhausted their retries.
func (p *MISPPublisher) DeadLetters() []MISPDeadLetter {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]MISPDeadLetter, len(p.deadLetters))
	copy(out, p.deadLetters)
	return out
}

// Enqueue schedules a report without blocking. It returns false when the
// verdict is not allowed or the bounded queue is full; dropped reports are
// reported through the Dropped hook and recorder.
func (p *MISPPublisher) Enqueue(report MISPReport) bool {
	if !p.allowed(report.Verdict) {
		return false
	}
	select {
	case p.queue <- report:
		if p.cfg.Hooks.Queued != nil {
			p.cfg.Hooks.Queued()
		}
		return true
	default:
		p.hookDropped(report)
		p.record(context.Background(), MISPPublishResult{Report: report, Dropped: true})
		return false
	}
}

// EnqueueBatch groups reports by event key and enqueues one report per event.
// It returns how many were accepted.
func (p *MISPPublisher) EnqueueBatch(reports []MISPReport) int {
	accepted := 0
	for _, r := range GroupMISPReports(reports) {
		if p.Enqueue(r) {
			accepted++
		}
	}
	return accepted
}

// Run drains the queue until ctx is cancelled. It blocks, so call it in its
// own goroutine. Reports still queued at shutdown are abandoned (nothing is
// persisted); an in-flight report is cancelled with ctx.
func (p *MISPPublisher) Run(ctx context.Context) {
	p.log.Info("misp publisher started", "url", p.baseURL, "queue", cap(p.queue))
	defer p.log.Info("misp publisher stopped")
	for {
		select {
		case <-ctx.Done():
			return
		case report := <-p.queue:
			if _, err := p.Deliver(ctx, report); err != nil && ctx.Err() == nil {
				p.log.Warn("misp publish failed", "verdict", report.Verdict, "err", err)
			}
		}
	}
}

// MISPDeliverResult describes a successful delivery.
type MISPDeliverResult struct {
	EventID  string
	Attempts int
}

// Deliver publishes one report synchronously, retrying retryable failures with
// exponential backoff. It is exported for tests and for callers that explicitly
// want to wait; the pipeline should use Enqueue.
func (p *MISPPublisher) Deliver(ctx context.Context, report MISPReport) (MISPDeliverResult, error) {
	var result MISPDeliverResult
	if !p.allowed(report.Verdict) {
		return result, ErrMISPVerdictNotAllowed
	}
	attrs := p.attributes(report)
	if len(attrs) == 0 {
		err := ErrMISPNoIndicators
		p.record(ctx, MISPPublishResult{Report: report, Err: err})
		return result, err
	}

	sent := 0
	for attempt := 1; ; attempt++ {
		result.Attempts = attempt
		var err error
		if p.cfg.EventID != "" {
			result.EventID, sent, err = p.addToEvent(ctx, report.Verdict, attrs, sent)
		} else {
			result.EventID, err = p.createEvent(ctx, report, attrs)
		}
		if err == nil {
			if p.cfg.Hooks.Delivered != nil {
				p.cfg.Hooks.Delivered(report, result.EventID, attempt)
			}
			p.record(ctx, MISPPublishResult{Report: report, EventID: result.EventID, Attempts: attempt})
			return result, nil
		}
		if ctx.Err() != nil {
			// Shutdown, not a delivery failure: do not dead-letter.
			return result, ctx.Err()
		}
		if !isMISPRetryable(err) || attempt >= p.cfg.MaxAttempts {
			p.deadLetter(ctx, report, attempt, err)
			return result, err
		}
		if p.cfg.Hooks.Retried != nil {
			p.cfg.Hooks.Retried(report, attempt, err)
		}
		if err := sleepCtx(ctx, p.backoff(attempt)); err != nil {
			return result, err
		}
	}
}

func (p *MISPPublisher) allowed(verdict string) bool {
	v := normalizeMISPVerdict(verdict)
	if v == "" {
		return false
	}
	_, ok := p.verdicts[v]
	return ok
}

func (p *MISPPublisher) backoff(attempt int) time.Duration {
	d := p.cfg.RetryBackoff
	for i := 1; i < attempt && d < maxMISPBackoff; i++ {
		d *= 2
	}
	if d > maxMISPBackoff {
		d = maxMISPBackoff
	}
	return d
}

func (p *MISPPublisher) deadLetter(ctx context.Context, report MISPReport, attempts int, err error) {
	entry := MISPDeadLetter{Report: report, Attempts: attempts, Err: err, At: time.Now()}
	p.mu.Lock()
	if len(p.deadLetters) >= maxMISPDeadLetters {
		p.deadLetters = p.deadLetters[1:]
	}
	p.deadLetters = append(p.deadLetters, entry)
	p.mu.Unlock()

	if p.cfg.Hooks.DeadLettered != nil {
		p.cfg.Hooks.DeadLettered(report, attempts, err)
	}
	p.record(ctx, MISPPublishResult{Report: report, Attempts: attempts, Err: err})
}

func (p *MISPPublisher) hookDropped(report MISPReport) {
	if p.cfg.Hooks.Dropped != nil {
		p.cfg.Hooks.Dropped(report)
	}
}

func (p *MISPPublisher) record(ctx context.Context, result MISPPublishResult) {
	if p.cfg.Recorder != nil {
		p.cfg.Recorder.RecordMISPPublish(ctx, result)
	}
}

// createEvent POSTs a complete event and returns its MISP id, when echoed.
func (p *MISPPublisher) createEvent(ctx context.Context, report MISPReport, attrs []mispAttribute) (string, error) {
	payload := struct {
		Event mispEvent `json:"Event"`
	}{Event: p.event(report, attrs)}
	var resp struct {
		Event struct {
			ID json.RawMessage `json:"id"`
		} `json:"Event"`
	}
	if err := p.postJSON(ctx, p.baseURL+"/events/add", payload, &resp); err != nil {
		return "", err
	}
	return mispID(resp.Event.ID), nil
}

// addToEvent appends attributes one request at a time to an existing event.
// sent tracks how many already succeeded so a retry never duplicates them.
func (p *MISPPublisher) addToEvent(ctx context.Context, verdict string, attrs []mispAttribute, sent int) (string, int, error) {
	endpoint := p.baseURL + "/attributes/add/" + url.PathEscape(p.cfg.EventID)
	verdict = normalizeMISPVerdict(verdict)
	for sent < len(attrs) {
		attr := attrs[sent]
		attr.Comment = strings.TrimSpace("MailHook " + verdict + " " + attr.Comment)
		payload := struct {
			Attribute mispAttribute `json:"Attribute"`
		}{Attribute: attr}
		if err := p.postJSON(ctx, endpoint, payload, nil); err != nil {
			return p.cfg.EventID, sent, err
		}
		sent++
	}
	return p.cfg.EventID, sent, nil
}

type mispTag struct {
	Name string `json:"name"`
}

type mispAttribute struct {
	Type     string `json:"type"`
	Category string `json:"category"`
	Value    string `json:"value"`
	ToIDs    bool   `json:"to_ids"`
	Comment  string `json:"comment,omitempty"`
}

type mispEvent struct {
	Info          string          `json:"info"`
	Distribution  int             `json:"distribution"`
	ThreatLevelID int             `json:"threat_level_id"`
	Analysis      int             `json:"analysis"`
	Published     bool            `json:"published"`
	Date          string          `json:"date"`
	Attributes    []mispAttribute `json:"Attribute"`
	Tags          []mispTag       `json:"Tag"`
}

func (p *MISPPublisher) event(report MISPReport, attrs []mispAttribute) mispEvent {
	return mispEvent{
		Info:          p.eventInfo(report),
		Distribution:  p.cfg.Distribution,
		ThreatLevelID: p.cfg.ThreatLevel,
		Analysis:      2, // completed
		Published:     p.cfg.Publish,
		Date:          mispEventDate(report.Date),
		Attributes:    attrs,
		Tags:          p.tags(report),
	}
}

func (p *MISPPublisher) eventInfo(report MISPReport) string {
	verdict := normalizeMISPVerdict(report.Verdict)
	if verdict == "" {
		verdict = "UNKNOWN"
	}
	reason := truncateMISPText(oneLine(report.Reason), 200)
	date := mispEventDate(report.Date)
	if reason != "" {
		return fmt.Sprintf("MailHook: %s %s - %s", verdict, reason, date)
	}
	return fmt.Sprintf("MailHook: %s - %s", verdict, date)
}

func (p *MISPPublisher) tags(report MISPReport) []mispTag {
	verdict := normalizeMISPVerdict(report.Verdict)
	if verdict == "" {
		verdict = "UNKNOWN"
	}
	tags := []mispTag{
		{Name: "mailhook:source=MailHook"},
		{Name: "mailhook:verdict=" + verdict},
		{Name: fmt.Sprintf("mailhook:confidence=%d", clampMISPConfidence(report.Confidence))},
		{Name: p.tlp},
	}
	if id := truncateMISPText(oneLine(report.CampaignID), 100); id != "" {
		tags = append(tags, mispTag{Name: "mailhook:campaign=" + id})
	}
	return tags
}

// attributes maps a report to deduplicated, correctly typed MISP attributes.
// Values longer than maxMISPIndicator, malformed indicators and anything
// beyond maxMISPAttributes are dropped.
func (p *MISPPublisher) attributes(report MISPReport) []mispAttribute {
	var out []mispAttribute
	seen := make(map[string]struct{})
	add := func(typ, category, value string, toIDs bool, comment string) {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > maxMISPIndicator || len(out) >= maxMISPAttributes {
			return
		}
		key := typ + "\x00" + strings.ToLower(value)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, mispAttribute{
			Type:     typ,
			Category: category,
			Value:    value,
			ToIDs:    toIDs,
			Comment:  comment,
		})
	}

	for _, raw := range report.URLs {
		if v, ok := normalizeMISPURL(raw); ok {
			add("url", "Network activity", v, true, "URL")
		}
	}
	for _, raw := range report.Domains {
		if v := normalizeMISPDomain(raw); v != "" {
			add("domain", "Network activity", v, true, "Domain")
		}
	}
	for _, raw := range report.SHA256 {
		if v := normalizeMISPSHA256(raw); v != "" {
			add("sha256", "Payload delivery", v, true, "Attachment SHA-256")
		}
	}

	addr, domain := splitMISPSender(report.Sender)
	if d := normalizeMISPDomain(report.SenderDomain); d != "" {
		domain = d
	}
	if domain != "" {
		add("domain", "Network activity", domain, true, "Sender domain")
	}
	if p.cfg.IncludeSender && addr != "" {
		add("email-src", "Payload delivery", addr, true, "Sender address")
	}

	if id := truncateMISPText(oneLine(report.MessageID), 255); id != "" {
		add("text", "Other", id, false, "Message-ID")
	}
	if p.cfg.KeepSubject {
		if subj := truncateMISPText(oneLine(report.Subject), 255); subj != "" {
			add("email-subject", "Payload delivery", subj, false, "Subject")
		}
	}
	return out
}

// postJSON performs one authenticated POST bounded by the configured timeout
// and response size. A non-2xx response is a *mispHTTPError.
func (p *MISPPublisher) postJSON(ctx context.Context, endpoint string, payload, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("misp publish: encode: %w", err)
	}
	reqCtx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("misp publish: %w", err)
	}
	req.Header.Set("User-Agent", "MailHook/1.0")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if p.cfg.APIKey != "" {
		req.Header.Set("Authorization", p.cfg.APIKey)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return &mispHTTPError{Err: err}
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, p.cfg.MaxBytes+1))
	if readErr != nil {
		return &mispHTTPError{Err: fmt.Errorf("read response: %w", readErr)}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &mispHTTPError{StatusCode: resp.StatusCode, Body: truncateMISPText(string(raw), 512)}
	}
	if int64(len(raw)) > p.cfg.MaxBytes {
		return fmt.Errorf("misp publish: response exceeds %d bytes", p.cfg.MaxBytes)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("misp publish: decode response: %w", err)
		}
	}
	return nil
}

// mispHTTPError is a MISP/transport failure. StatusCode 0 means the request
// never produced a response.
type mispHTTPError struct {
	StatusCode int
	Body       string
	Err        error
}

func (e *mispHTTPError) Error() string {
	if e.Err != nil {
		return "misp publish: " + e.Err.Error()
	}
	return fmt.Sprintf("misp publish: HTTP %d: %s", e.StatusCode, e.Body)
}

func (e *mispHTTPError) Unwrap() error { return e.Err }

// isMISPRetryable reports whether err is worth another attempt: transport
// errors, timeouts, 429 and 5xx are; other 4xx are not.
func isMISPRetryable(err error) bool {
	var he *mispHTTPError
	if errors.As(err, &he) {
		if he.StatusCode == 0 {
			return true
		}
		switch he.StatusCode {
		case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusTooEarly:
			return true
		}
		return he.StatusCode >= 500
	}
	return false
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func normalizeMISPVerdict(v string) string {
	return strings.ToUpper(strings.TrimSpace(v))
}

func clampMISPConfidence(n int) int {
	if n < 0 {
		return 0
	}
	if n > 100 {
		return 100
	}
	return n
}

func normalizeMISPTLP(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return DefaultMISPPublishTLP, nil
	}
	v = strings.TrimPrefix(v, "tlp:")
	v = strings.TrimPrefix(v, "tlp_")
	v = strings.TrimSpace(v)
	switch v {
	case "white", "clear", "green", "amber", "amber+strict", "red":
	default:
		return "", fmt.Errorf("misp publish: invalid TLP %q (want white/clear, green, amber, amber+strict or red)", raw)
	}
	return "tlp:" + v, nil
}

func mispEventDate(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC().Format("2006-01-02")
}

// oneLine collapses whitespace and removes control characters so free text
// can never break out of a JSON value or an attribute line.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)), " ")
}

func truncateMISPText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

func normalizeMISPURL(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	u.Scheme = scheme
	u.Host = strings.ToLower(u.Host)
	u.User = nil // never share embedded credentials
	u.Fragment = ""
	return u.String(), true
}

func normalizeMISPDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimSuffix(d, ".")
	if d == "" || strings.ContainsAny(d, "/@: \t\r\n<>\"'") {
		return ""
	}
	if net.ParseIP(d) != nil {
		return "" // an IP is not a domain attribute
	}
	if !validFeedHost(d) {
		return ""
	}
	return d
}

func normalizeMISPSHA256(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	v = strings.TrimPrefix(v, "sha256:")
	if !isSHA256Hex(v) {
		return ""
	}
	return v
}

// splitMISPSender extracts the bare address and its domain from a From value.
func splitMISPSender(raw string) (addr, domain string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if parsed, err := mail.ParseAddress(raw); err == nil {
		addr = strings.ToLower(strings.TrimSpace(parsed.Address))
	} else if strings.Contains(raw, "@") {
		addr = strings.ToLower(strings.Trim(raw, "<> \t"))
	} else if d := normalizeMISPDomain(raw); d != "" {
		return "", d
	}
	at := strings.LastIndex(addr, "@")
	if at <= 0 || at == len(addr)-1 || strings.ContainsAny(addr, " \t\r\n<>\"'") {
		return "", ""
	}
	domain = normalizeMISPDomain(addr[at+1:])
	if domain == "" {
		return "", ""
	}
	return addr, domain
}

// mispID extracts a MISP id from a JSON value that may be a string, number or
// null.
func mispID(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	s = strings.Trim(s, `"`)
	if s == "" || s == "null" {
		return ""
	}
	return s
}

package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/util"
)

// Notifier sends push notifications via ntfy when a threat is detected.
// All sends are fire-and-forget — failures are logged but never block the pipeline.
type Notifier struct {
	cfg    *config.Config
	client *http.Client
	log    *slog.Logger
	gdb    *db.DB

	// linkMinter mints end-user self-service links for quarantined scans.
	// Optional: nil (the default) sends notifications without links.
	linkMinter LinkMinter

	// Debounce: track last engine-down notification to avoid spam
	lastEngineDown map[string]time.Time
	engineDownMu   sync.Mutex

	webhookURL      string
	webhookVerdicts []string
	webhookMu       sync.RWMutex

	// notificationSem bounds how many outbound notification requests may run
	// at once. Excess work is dropped and logged rather than spawning an
	// unbounded number of goroutines during a mail flood.
	notificationMu  sync.Mutex
	notificationSem chan struct{}

	allowedPrivateHosts *privateHostAllowlist
}

// defaultNotificationConcurrency is used until SetMaxConcurrentNotifications
// is called.
const defaultNotificationConcurrency = 8

// privateHostAllowlist lets an operator opt specific hosts (for example a
// self-hosted ntfy instance on a LAN or Docker network) out of the SSRF guard.
// It is empty by default, so outbound requests stay restricted to public IPs.
type privateHostAllowlist struct {
	mu    sync.RWMutex
	hosts map[string]struct{}
}

func newPrivateHostAllowlist() *privateHostAllowlist {
	return &privateHostAllowlist{hosts: make(map[string]struct{})}
}

func normalizeAllowedHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func (a *privateHostAllowlist) replace(hosts []string) {
	next := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if host = normalizeAllowedHost(host); host != "" {
			next[host] = struct{}{}
		}
	}
	a.mu.Lock()
	a.hosts = next
	a.mu.Unlock()
}

func (a *privateHostAllowlist) allows(host string) bool {
	host = normalizeAllowedHost(host)
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.hosts[host]
	return ok
}

// New creates a Notifier. If cfg.NtfyURL is empty, Send is a no-op.
func New(cfg *config.Config, log *slog.Logger) *Notifier {
	allowedPrivateHosts := newPrivateHostAllowlist()
	return &Notifier{
		cfg:                 cfg,
		client:              newSSRFSafeClient(10*time.Second, allowedPrivateHosts),
		log:                 log,
		lastEngineDown:      make(map[string]time.Time),
		allowedPrivateHosts: allowedPrivateHosts,
	}
}

// SetAllowedPrivateHosts permits outbound notification requests to the given
// hostnames or IP literals even when they resolve to private/loopback
// addresses. It exists for self-hosted ntfy deployments on a LAN or Docker
// network; every other host keeps the SSRF guard. Call it at startup with the
// operator-configured allowlist.
func (n *Notifier) SetAllowedPrivateHosts(hosts ...string) {
	if n.allowedPrivateHosts == nil {
		n.allowedPrivateHosts = newPrivateHostAllowlist()
	}
	n.allowedPrivateHosts.replace(hosts)
}

// SetMaxConcurrentNotifications bounds the number of outbound notification
// requests that may run concurrently. When the limit is reached further
// notifications are dropped and logged instead of queueing unbounded
// goroutines. Values below 1 are clamped to 1. Call it at startup.
func (n *Notifier) SetMaxConcurrentNotifications(limit int) {
	if limit < 1 {
		limit = 1
	}
	n.notificationMu.Lock()
	n.notificationSem = make(chan struct{}, limit)
	n.notificationMu.Unlock()
}

func (n *Notifier) notificationSlots() chan struct{} {
	n.notificationMu.Lock()
	defer n.notificationMu.Unlock()
	if n.notificationSem == nil {
		n.notificationSem = make(chan struct{}, defaultNotificationConcurrency)
	}
	return n.notificationSem
}

// dispatchNotification runs fn in a goroutine only when a notification slot is
// free. The returned slot is released when fn returns. Saturated dispatches are
// dropped with a warning so a flood cannot grow the goroutine count without
// bound.
func (n *Notifier) dispatchNotification(label string, fn func()) bool {
	sem := n.notificationSlots()
	select {
	case sem <- struct{}{}:
	default:
		if n.log != nil {
			n.log.Warn("notification dropped: concurrency limit reached", "notification", label)
		}
		return false
	}
	go func() {
		defer func() { <-sem }()
		fn()
	}()
	return true
}

// AttachDB enables organization-scoped notification channels. Kept separate
// from New so existing integrations and tests remain source-compatible.
func (n *Notifier) AttachDB(gdb *db.DB) { n.gdb = gdb }

// LinkMinter mints the end-user self-service links included in a
// notification. It is implemented by selfservice.LinkService; the interface
// lives here so notify stays independent of the token implementation.
type LinkMinter interface {
	MintLinks(scan *db.Scan) (releaseURL, reportURL string)
}

// SetLinkMinter enables self-service links in notifications. A nil minter
// (the default) disables them.
func (n *Notifier) SetLinkMinter(m LinkMinter) { n.linkMinter = m }

// actionLinks carries the self-service URLs for one notification. Empty
// fields are omitted from every payload.
type actionLinks struct {
	Release string
	Report  string
}

// mintLinks returns the links for a quarantined scan, or zero links when the
// scan is not quarantined or no minter is configured.
func (n *Notifier) mintLinks(scan *db.Scan) actionLinks {
	if n.linkMinter == nil || scan == nil || scan.ID == 0 || scan.Status != db.StatusQuarantined {
		return actionLinks{}
	}
	release, report := n.linkMinter.MintLinks(scan)
	return actionLinks{Release: release, Report: report}
}

// appendLinkLines adds the self-service links to a plain-text notification body.
func appendLinkLines(body string, links actionLinks) string {
	if links.Release != "" {
		body += "\nRelease: " + links.Release
	}
	if links.Report != "" {
		body += "\nReport phishing: " + links.Report
	}
	return body
}

// lazyLinks mints a notification's links at most once, and only when a payload
// actually needs them: a deployment with no notification targets must not
// accumulate token rows for every quarantined message. sync.Once makes it safe
// for the ntfy, webhook and channel sends, which run on different goroutines.
type lazyLinks struct {
	once  sync.Once
	mint  func() actionLinks
	links actionLinks
}

func (l *lazyLinks) get() actionLinks {
	l.once.Do(func() { l.links = l.mint() })
	return l.links
}

// newSSRFSafeClient returns an HTTP client whose DialContext resolves once,
// validates that the resolved IP is public (unless the host or IP is on the
// operator allowlist), and pins the connection to that IP. This closes the
// TOCTOU window between a pre-flight DNS check and the actual HTTP request — a
// DNS rebinding attacker cannot change the IP after the check.
func newSSRFSafeClient(timeout time.Duration, allowedPrivateHosts *privateHostAllowlist) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("ssrf: invalid addr %q: %w", addr, err)
			}
			ips, err := net.DefaultResolver.LookupHost(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("ssrf: cannot resolve %q: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("ssrf: %q resolved to no addresses", host)
			}
			allowPrivate := allowedPrivateHosts != nil && allowedPrivateHosts.allows(host)
			chosen := ""
			for _, candidate := range ips {
				ip := net.ParseIP(candidate)
				if ip == nil {
					continue
				}
				if allowPrivate || (allowedPrivateHosts != nil && allowedPrivateHosts.allows(candidate)) || util.IsPublicIP(ip) {
					chosen = candidate
					break
				}
			}
			if chosen == "" {
				return nil, fmt.Errorf("ssrf: %q resolves to non-public address %s", host, strings.Join(ips, ", "))
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(chosen, port))
		},
	}
	return &http.Client{Timeout: timeout, Transport: transport}
}

// SetWebhook configures the outbound webhook URL and the verdicts that trigger it.
func (n *Notifier) SetWebhook(url, verdicts string) {
	n.webhookMu.Lock()
	defer n.webhookMu.Unlock()
	n.webhookURL = url
	if verdicts == "" {
		n.webhookVerdicts = []string{"MALWARE", "PHISH"}
	} else {
		n.webhookVerdicts = strings.Split(verdicts, ",")
	}
}

// redact returns masked From and Subject when RedactWebhookPII is enabled.
// "alice@example.com" → "***@example.com"; Subject → "[redacted]".
func (n *Notifier) redact(from, subject string) (string, string) {
	if !n.cfg.RedactWebhookPII {
		return from, subject
	}
	if idx := strings.Index(from, "@"); idx >= 0 {
		from = "***" + from[idx:]
	} else if from != "" {
		from = "***"
	}
	return from, "[redacted]"
}

func (n *Notifier) sendWebhook(ctx context.Context, email *pipeline.Email, vd pipeline.VerdictDecision, links *lazyLinks) {
	n.webhookMu.RLock()
	url := n.webhookURL
	verdicts := n.webhookVerdicts
	n.webhookMu.RUnlock()
	if url == "" {
		return
	}
	match := false
	for _, v := range verdicts {
		if strings.EqualFold(strings.TrimSpace(v), vd.Verdict) {
			match = true
			break
		}
	}
	if !match {
		return
	}
	// SSRF guard is enforced by the pinning DialContext in newSSRFSafeClient:
	// DNS resolves once, the resolved IP is validated as public, and the connection
	// is pinned to that IP — eliminating the TOCTOU window (F-022).
	go func() { // #nosec G118 -- fire-and-forget notification must outlive the request context
		type payload struct {
			Verdict    string    `json:"verdict"`
			From       string    `json:"from"`
			Subject    string    `json:"subject"`
			Account    string    `json:"account"`
			Confidence float64   `json:"confidence"`
			Reason     string    `json:"reason"`
			ReleaseURL string    `json:"release_url,omitempty"`
			ReportURL  string    `json:"report_url,omitempty"`
			ReceivedAt time.Time `json:"received_at"`
		}
		from, subject := n.redact(email.From, email.Subject)
		li := links.get()
		p := payload{
			Verdict:    vd.Verdict,
			From:       from,
			Subject:    subject,
			Account:    email.AccountName,
			Confidence: vd.Confidence,
			Reason:     vd.Reason,
			ReleaseURL: li.Release,
			ReportURL:  li.Report,
			ReceivedAt: time.Now(),
		}
		data, err := marshalJSON(p)
		if err != nil {
			return
		}
		ctx2, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx2, http.MethodPost, url, bytes.NewReader(data))
		if err != nil {
			n.log.Warn("webhook: bad URL", "err", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := n.client.Do(req)
		if err != nil {
			n.log.Warn("webhook: send failed", "err", err)
			return
		}
		resp.Body.Close() //nolint:errcheck
		if resp.StatusCode >= 400 {
			n.log.Warn("webhook: server error", "status", resp.StatusCode)
		}
	}()
}

// Send dispatches a push notification for the given email verdict. scan is the
// persisted scan row (nil when the caller has none); it is used to mint
// self-service links for quarantined messages.
// Returns immediately — the HTTP request runs in a goroutine.
func (n *Notifier) Send(ctx context.Context, scan *db.Scan, email *pipeline.Email, vd pipeline.VerdictDecision) {
	links := &lazyLinks{mint: func() actionLinks { return n.mintLinks(scan) }}
	// One immutable snapshot per send: a concurrent reload must not make the
	// URL and token come from different generations.
	hot := n.cfg.Hot()
	if hot.NtfyURL != "" {
		from, subject := n.redact(email.From, email.Subject)
		title, priority, tags := notificationParams(vd)
		body := fmt.Sprintf("Account: %s\nFrom: %s\nSubject: %s\n%s",
			email.AccountName, from, subject, vd.Reason)
		body = appendLinkLines(body, links.get())
		go n.post(context.Background(), hot, title, priority, tags, body) // #nosec G118 -- fire-and-forget notification must outlive the request context
	}
	n.sendWebhook(ctx, email, vd, links)
	n.sendEnterpriseChannels(email, vd, links)
}

func (n *Notifier) sendEnterpriseChannels(email *pipeline.Email, vd pipeline.VerdictDecision, links *lazyLinks) {
	if n.gdb == nil || email.Ref.OrganizationID == 0 {
		return
	}
	var channels []db.NotificationChannel
	if err := n.gdb.Where("organization_id = ? AND enabled = ?", email.Ref.OrganizationID, true).Find(&channels).Error; err != nil {
		n.log.Warn("notification channel query failed", "err", err)
		return
	}
	if len(channels) == 0 {
		return
	}
	from, subject := n.redact(email.From, email.Subject)
	payload := map[string]any{"verdict": vd.Verdict, "decision": vd.Decision, "risk_score": vd.RiskScore, "from": from, "subject": subject, "mailbox": email.Ref.MailboxAddress, "provider": email.Ref.Provider, "reason": vd.Reason, "received_at": time.Now().UTC()}
	if li := links.get(); li.Release != "" {
		payload["release_url"] = li.Release
	}
	if li := links.get(); li.Report != "" {
		payload["report_url"] = li.Report
	}
	for _, channel := range channels {
		if !channelMatches(channel.Verdicts, vd.Verdict) {
			continue
		}
		ch := channel
		n.dispatchNotification("channel:"+ch.Name, func() { n.postChannel(ch, payload) })
	}
}

func channelMatches(configured, verdict string) bool {
	if strings.TrimSpace(configured) == "" {
		return verdict == db.VerdictMalware || verdict == db.VerdictPhish
	}
	for _, v := range strings.Split(configured, ",") {
		if strings.EqualFold(strings.TrimSpace(v), verdict) {
			return true
		}
	}
	return false
}

// signNotification returns the replay-resistant signature headers for an
// outbound notification payload.
//
// Verification recipe for receivers:
//  1. Read X-MailHook-Timestamp (Unix seconds) and reject the request when it
//     is outside a small clock-skew window (for example five minutes).
//  2. Recompute HMAC-SHA256(secret, timestamp + "." + rawRequestBody) and
//     compare it in constant time with X-MailHook-Signature-V2 (the value is
//     formatted "sha256=<hex>").
//  3. Optionally still accept X-MailHook-Signature, which is the legacy
//     HMAC-SHA256(secret, rawRequestBody) without replay protection, so that
//     receivers that have not migrated keep working.
//
// Signing the timestamp together with the body lets receivers reject replayed
// requests: a captured request stays valid only inside the skew window.
func signNotification(secret string, body []byte, now time.Time) (timestamp, legacySignature, timestampedSignature string) {
	timestamp = strconv.FormatInt(now.Unix(), 10)
	legacy := hmac.New(sha256.New, []byte(secret))
	_, _ = legacy.Write(body)
	timestamped := hmac.New(sha256.New, []byte(secret))
	_, _ = timestamped.Write([]byte(timestamp))
	_, _ = timestamped.Write([]byte("."))
	_, _ = timestamped.Write(body)
	return timestamp,
		"sha256=" + hex.EncodeToString(legacy.Sum(nil)),
		"sha256=" + hex.EncodeToString(timestamped.Sum(nil))
}

func (n *Notifier) postChannel(channel db.NotificationChannel, payload map[string]any) {
	endpoint := strings.TrimSpace(string(channel.Endpoint))
	if endpoint == "" {
		return
	}
	var body []byte
	var err error
	switch channel.Kind {
	case "slack":
		body, err = json.Marshal(map[string]any{"text": fmt.Sprintf("MailHook %s: %s — %s%s", payload["verdict"], chatText(payload, "subject"), chatText(payload, "reason"), linkLines(payload))})
	case "teams":
		body, err = json.Marshal(map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": map[string]any{"type": "AdaptiveCard", "version": "1.4", "body": []any{map[string]any{"type": "TextBlock", "weight": "Bolder", "text": fmt.Sprintf("MailHook %s", payload["verdict"])}, map[string]any{"type": "TextBlock", "wrap": true, "text": fmt.Sprintf("%s — %s%s", chatText(payload, "subject"), chatText(payload, "reason"), linkLines(payload))}}}}}})
	case "ntfy":
		body = []byte(fmt.Sprintf("%s\n%s%s", payload["subject"], payload["reason"], linkLines(payload)))
	default:
		body, err = json.Marshal(payload)
	}
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	if channel.Kind == "ntfy" {
		req.Header.Set("Title", fmt.Sprintf("MailHook: %s", payload["verdict"]))
		req.Header.Set("Priority", "high")
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret := string(channel.Secret); secret != "" {
		if channel.Kind == "ntfy" {
			// ntfy access tokens authenticate with a bearer header.
			req.Header.Set("Authorization", "Bearer "+secret)
		} else {
			timestamp, legacySig, timestampedSig := signNotification(secret, body, time.Now())
			req.Header.Set("X-MailHook-Timestamp", timestamp)
			req.Header.Set("X-MailHook-Signature", legacySig)
			req.Header.Set("X-MailHook-Signature-V2", timestampedSig)
		}
	}
	resp, err := n.client.Do(req)
	if err != nil {
		n.log.Warn("notification channel send failed", "channel", channel.Name, "err", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		n.log.Warn("notification channel returned error", "channel", channel.Name, "status", resp.StatusCode)
	}
}

// chatText returns an attacker-controlled payload field neutralized for chat
// markup. Slack and Teams interpret <...> as mentions/links, so escaping the
// angle brackets prevents <!channel>, <@user> and <url|label> injection;
// markdown link brackets are escaped as well.
func chatText(payload map[string]any, key string) string {
	value, _ := payload[key].(string)
	return strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"[", "\\[",
		"]", "\\]",
	).Replace(value)
}

// linkLines renders the self-service links for chat and ntfy bodies. The URLs
// are generated by MailHook (never attacker input), so they are appended
// verbatim.
func linkLines(payload map[string]any) string {
	var b strings.Builder
	if v, _ := payload["release_url"].(string); v != "" {
		b.WriteString("\nRelease: " + v)
	}
	if v, _ := payload["report_url"].(string); v != "" {
		b.WriteString("\nReport phishing: " + v)
	}
	return b.String()
}

func marshalJSON(v interface{}) ([]byte, error) {
	return json.Marshal(v)
}

// SendTest sends a test notification to verify ntfy connectivity.
func (n *Notifier) SendTest(ctx context.Context) error {
	hot := n.cfg.Hot()
	if hot.NtfyURL == "" {
		return fmt.Errorf("ntfy URL not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		hot.NtfyURL, strings.NewReader("MailHook test notification — if you see this, notifications are working."))
	if err != nil {
		return err
	}
	req.Header.Set("Title", "MailHook Test")
	req.Header.Set("Priority", "default")
	req.Header.Set("Tags", "mailhook,test")
	if hot.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+hot.NtfyToken)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("ntfy returned %d", resp.StatusCode)
	}
	return nil
}

// NotifyEngineDown sends a one-per-hour alert when a scanner becomes unreachable.
func (n *Notifier) NotifyEngineDown(component string) {
	hot := n.cfg.Hot()
	if hot.NtfyURL == "" {
		return
	}
	// Debounce: don't send more than once per hour per component
	n.engineDownMu.Lock()
	if last, ok := n.lastEngineDown[component]; ok && time.Since(last) < time.Hour {
		n.engineDownMu.Unlock()
		return
	}
	n.lastEngineDown[component] = time.Now()
	n.engineDownMu.Unlock()
	go n.post(context.Background(), hot,
		"MailHook Scanner Unhealthy",
		"default",
		"warning,mailhook",
		fmt.Sprintf("%s is unreachable — scanning in degraded mode", component),
	)
}

func (n *Notifier) post(ctx context.Context, hot *config.Hot, title, priority, tags, body string) {
	if hot == nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		hot.NtfyURL, strings.NewReader(body))
	if err != nil {
		n.log.Warn("ntfy request build failed", "err", err)
		return
	}
	req.Header.Set("Title", title)
	req.Header.Set("Priority", priority)
	req.Header.Set("Tags", tags)
	if hot.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+hot.NtfyToken)
	}

	resp, err := n.client.Do(req)
	if err != nil {
		n.log.Warn("ntfy send failed", "err", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		n.log.Warn("ntfy returned error", "status", resp.StatusCode)
	}
}

// NotifyRetroClawback sends a push notification when a previously-clean email is
// retrospectively quarantined after a threat feed update.
func (n *Notifier) NotifyRetroClawback(ctx context.Context, scan *db.Scan, hits []db.URLHit) {
	hot := n.cfg.Hot()
	if hot.NtfyURL == "" || len(hits) == 0 {
		return
	}
	feedNames := make([]string, 0, len(hits))
	for _, h := range hits {
		feedNames = append(feedNames, h.Feed)
	}
	from, subject := n.redact(scan.From, scan.Subject)
	body := fmt.Sprintf("From: %s\nSubject: %s\nURL: %s\nFeed: %s",
		from, subject, hits[0].URL, strings.Join(feedNames, ", "))
	n.post(ctx, hot,
		"⏪ Retro Clawback — Threat Detected",
		"high",
		"warning,email,retro",
		body,
	)
}

func notificationParams(vd pipeline.VerdictDecision) (title, priority, tags string) {
	switch vd.Verdict {
	case "MALWARE":
		return "MailHook: Malware Blocked", "urgent", "warning,email,malware"
	case "PHISH":
		return "MailHook: Phishing Blocked", "high", "warning,email,phishing"
	case "SPAM":
		return "MailHook: Spam Quarantined", "default", "email,spam"
	case "SUSPICIOUS":
		return "MailHook: Suspicious Email Flagged", "low", "email,suspicious"
	default:
		return "MailHook: Email Processed", "min", "email"
	}
}

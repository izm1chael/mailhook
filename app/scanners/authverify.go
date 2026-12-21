package scanners

// Native email authentication (SPF, DKIM, DMARC, ARC chain checks).
//
// This file holds the shared plumbing: the DNS resolver seam (so tests never
// touch the network), a small TTL cache, and the AuthVerifier that ties the
// individual checks together. SPF lives in authverify_spf.go, ARC in
// authverify_arc.go.
//
// DKIM and DMARC are delegated to github.com/emersion/go-msgauth (MIT). SPF
// uses blitiri.com.ar/go/spf (MIT) through the injectable resolver seam below,
// so production can use the operator's resolver and tests stay hermetic.

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"github.com/izm1chael/mailhook/pipeline"
	"golang.org/x/net/publicsuffix"
)

// AuthResolver is the DNS surface used by email authentication and reputation
// lookups. *net.Resolver implements it; tests inject a deterministic stub.
type AuthResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// ── DNS cache ────────────────────────────────────────────────────────────────

type dnsCacheEntry struct {
	value   any
	expires time.Time
}

// dnsCache is a bounded in-memory TTL cache for DNS answers. Successful
// answers are cached to keep repeated checks (many URLs/domains per message,
// many messages per sender) off the resolver; errors are never cached so a
// transient outage can recover on the next message.
type dnsCache struct {
	mu      sync.Mutex
	entries map[string]dnsCacheEntry
	ttl     time.Duration
	max     int
}

func newDNSCache(ttl time.Duration, max int) *dnsCache {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if max <= 0 {
		max = 4096
	}
	return &dnsCache{entries: make(map[string]dnsCacheEntry), ttl: ttl, max: max}
}

func (c *dnsCache) get(key string) (any, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if time.Now().After(entry.expires) {
		delete(c.entries, key)
		return nil, false
	}
	return entry.value, true
}

func (c *dnsCache) set(key string, value any) {
	c.setTTL(key, value, c.ttl)
}

func (c *dnsCache) setTTL(key string, value any, ttl time.Duration) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.entries) >= c.max {
		for k, entry := range c.entries {
			if now.After(entry.expires) {
				delete(c.entries, k)
			}
		}
		// Still full: evict arbitrary entries (map order) until there is room.
		for k := range c.entries {
			if len(c.entries) < c.max {
				break
			}
			delete(c.entries, k)
		}
	}
	c.entries[key] = dnsCacheEntry{value: value, expires: now.Add(ttl)}
}

// negativeCacheTTL bounds how long an NXDOMAIN answer is reused.
const negativeCacheTTL = time.Minute

// cachedLookup serves one DNS lookup from the cache. NXDOMAIN answers are
// cached as empty results for a short time (they are stable answers, not
// transient failures); other errors are never cached so an outage can
// recover on the next message.
func cachedLookup[T any](cache *dnsCache, key string, lookup func() (T, error)) (T, error) {
	if v, ok := cache.get(key); ok {
		return v.(T), nil
	}
	value, err := lookup()
	if err == nil {
		cache.set(key, value)
		return value, nil
	}
	if isNotFound(err) {
		var empty T
		cache.setTTL(key, empty, negativeCacheTTL)
		return empty, nil
	}
	return value, err
}

// cachingResolver wraps an AuthResolver with a DNS cache.
type cachingResolver struct {
	next  AuthResolver
	cache *dnsCache
}

func newCachingResolver(next AuthResolver, ttl time.Duration) *cachingResolver {
	return &cachingResolver{next: next, cache: newDNSCache(ttl, 0)}
}

func (r *cachingResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return cachedLookup(r.cache, "txt:"+strings.ToLower(name), func() ([]string, error) {
		return r.next.LookupTXT(ctx, name)
	})
}

func (r *cachingResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	return cachedLookup(r.cache, "ip:"+network+":"+strings.ToLower(host), func() ([]net.IP, error) {
		return r.next.LookupIP(ctx, network, host)
	})
}

func (r *cachingResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return cachedLookup(r.cache, "mx:"+strings.ToLower(name), func() ([]*net.MX, error) {
		return r.next.LookupMX(ctx, name)
	})
}

func (r *cachingResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return cachedLookup(r.cache, "ptr:"+addr, func() ([]string, error) {
		return r.next.LookupAddr(ctx, addr)
	})
}

func (r *cachingResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return cachedLookup(r.cache, "host:"+strings.ToLower(host), func() ([]string, error) {
		return r.next.LookupHost(ctx, host)
	})
}

// ── verifier ─────────────────────────────────────────────────────────────────

// AuthVerification is the outcome of native authentication checks.
type AuthVerification struct {
	FromDomain  string `json:"from_domain,omitempty"`
	SPF         string `json:"spf"` // pass|fail|softfail|neutral|none|temperror|permerror
	SPFDomain   string `json:"spf_domain,omitempty"`
	DKIM        string `json:"dkim"`
	DKIMDomain  string `json:"dkim_domain,omitempty"`
	DMARC       string `json:"dmarc"`
	DMARCPolicy string `json:"dmarc_policy,omitempty"`
	ARC         string `json:"arc"` // pass|fail|none
}

// AuthVerifierOptions configures an AuthVerifier.
type AuthVerifierOptions struct {
	Resolver AuthResolver
	// CacheTTL bounds how long DNS answers are reused. Zero uses 10 minutes.
	CacheTTL time.Duration
	// Timeout is an upper bound for a whole verification. The caller's
	// context deadline (pipeline stage timeout) still applies when shorter.
	Timeout time.Duration
	Logger  *slog.Logger
}

// AuthVerifier performs SPF, DKIM, DMARC and ARC checks for one message.
type AuthVerifier struct {
	resolver AuthResolver
	timeout  time.Duration
	log      *slog.Logger
}

// NewAuthVerifier creates a verifier. A nil resolver falls back to the system
// resolver.
func NewAuthVerifier(opts AuthVerifierOptions) *AuthVerifier {
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &AuthVerifier{
		resolver: newCachingResolver(resolver, opts.CacheTTL),
		timeout:  opts.Timeout,
		log:      opts.Logger,
	}
}

// SetResolver replaces the resolver (tests inject a stub here).
func (v *AuthVerifier) SetResolver(resolver AuthResolver) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	v.resolver = newCachingResolver(resolver, 0)
}

func (v *AuthVerifier) debug(msg string, args ...any) {
	if v.log != nil {
		v.log.Debug(msg, args...)
	}
}

// Verify runs SPF, DKIM, DMARC and ARC checks against the parsed email. It
// never returns errors: failures are represented as temperror/permerror/
// none so the caller can keep scanning.
func (v *AuthVerifier) Verify(ctx context.Context, email *pipeline.Email) AuthVerification {
	out := AuthVerification{SPF: "none", DKIM: "none", DMARC: "none", ARC: "none"}
	if email == nil {
		return out
	}
	if v.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, v.timeout)
		defer cancel()
	}

	out.FromDomain = addressDomain(email.FromAddress)
	if out.FromDomain == "" {
		out.FromDomain = addressDomain(email.From)
	}

	// SPF authenticates the envelope sender (MAIL FROM), falling back to HELO.
	// On stored mail only Return-Path and Received survive, so use them.
	spfDomain := out.FromDomain
	mailFrom := ""
	if rp := firstRawHeader(email.Raw, "Return-Path"); rp != "" {
		if d := addressDomain(rp); d != "" {
			spfDomain = d
			mailFrom = strings.Trim(strings.TrimSpace(rp), "<>")
		}
	}
	helo := heloFromReceived(firstRawHeader(email.Raw, "Received"))
	if helo == "" {
		helo = spfDomain
	}
	out.SPFDomain = spfDomain
	if len(email.SenderIPs) > 0 && email.SenderIPs[0] != nil && spfDomain != "" {
		checker := &spfChecker{ctx: ctx, resolver: v.resolver, ip: email.SenderIPs[0], helo: helo, sender: mailFrom}
		out.SPF = checker.checkDomain(spfDomain)
	}

	// DKIM: every signature is verified; one valid signature is a pass.
	var dkimDomains []string
	out.DKIM, dkimDomains = v.verifyDKIM(ctx, email.Raw)
	if len(dkimDomains) > 0 {
		out.DKIMDomain = dkimDomains[0]
		// Prefer a signature aligned with From so downstream consumers that
		// only keep one domain do not lose the alignment evidence.
		for _, d := range dkimDomains {
			if domainAligned(d, out.FromDomain) {
				out.DKIMDomain = d
				break
			}
		}
	}

	out.DMARC, out.DMARCPolicy = v.verifyDMARC(ctx, out.FromDomain, out.SPF, out.SPFDomain, out.DKIM, dkimDomains)
	out.ARC = v.verifyARC(ctx, email.Raw)
	return out
}

func (v *AuthVerifier) verifyDKIM(ctx context.Context, raw []byte) (string, []string) {
	if len(raw) == 0 {
		return "none", nil
	}
	verifs, err := dkim.VerifyWithOptions(bytesReader(raw), &dkim.VerifyOptions{
		LookupTXT: func(domain string) ([]string, error) {
			return v.resolver.LookupTXT(ctx, domain)
		},
		MaxVerifications: 5,
	})
	var validDomains []string
	tempFail := false
	for _, verif := range verifs {
		if verif.Err == nil {
			validDomains = append(validDomains, verif.Domain)
		} else if dkim.IsTempFail(verif.Err) {
			tempFail = true
		}
	}
	if len(validDomains) > 0 {
		return "pass", validDomains
	}
	if tempFail || (err != nil && dkim.IsTempFail(err)) {
		return "temperror", nil
	}
	if len(verifs) > 0 {
		return "fail", nil
	}
	if err != nil {
		// No verification entries but a parse error: malformed signature.
		return "permerror", nil
	}
	return "none", nil
}

func (v *AuthVerifier) verifyDMARC(ctx context.Context, fromDomain, spfResult, spfDomain, dkimResult string, dkimDomains []string) (string, string) {
	if fromDomain == "" {
		return "none", ""
	}
	lookup := func(domain string) (*dmarc.Record, error) {
		return dmarc.LookupWithOptions(domain, &dmarc.LookupOptions{LookupTXT: func(name string) ([]string, error) {
			return v.resolver.LookupTXT(ctx, name)
		}})
	}
	record, err := lookup(fromDomain)
	orgDomain := organizationalDomain(fromDomain)
	if errors.Is(err, dmarc.ErrNoPolicy) && orgDomain != fromDomain {
		// RFC 7489 §6.6.3: fall back to the organizational domain record.
		record, err = lookup(orgDomain)
	}
	if err != nil {
		if errors.Is(err, dmarc.ErrNoPolicy) {
			return "none", ""
		}
		v.debug("dmarc lookup failed", "domain", fromDomain, "err", err)
		if dmarc.IsTempFail(err) || isDNSError(err) || ctx.Err() != nil {
			return "temperror", ""
		}
		return "none", ""
	}

	policy := string(record.Policy)
	if orgDomain != fromDomain && record.SubdomainPolicy != "" {
		policy = string(record.SubdomainPolicy)
	}

	aligned := false
	if spfResult == "pass" && dmarcAligned(spfDomain, fromDomain, record.SPFAlignment) {
		aligned = true
	}
	if !aligned && dkimResult == "pass" {
		for _, d := range dkimDomains {
			if dmarcAligned(d, fromDomain, record.DKIMAlignment) {
				aligned = true
				break
			}
		}
	}
	if aligned {
		return "pass", policy
	}
	return "fail", policy
}

func isDNSError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) || errors.Is(err, context.DeadlineExceeded)
}

// isNotFound reports an NXDOMAIN-style answer from a resolver. It is shared by
// the authentication checks and the DNSBL lookups.
func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// dmarcAligned applies the record's strict ("s") or relaxed ("r") alignment.
func dmarcAligned(candidate, fromDomain string, mode dmarc.AlignmentMode) bool {
	candidate = strings.ToLower(strings.TrimSpace(candidate))
	fromDomain = strings.ToLower(strings.TrimSpace(fromDomain))
	if candidate == "" || fromDomain == "" {
		return false
	}
	if candidate == fromDomain {
		return true
	}
	if mode == dmarc.AlignmentStrict {
		return false
	}
	return organizationalDomain(candidate) == organizationalDomain(fromDomain)
}

// domainAligned reports relaxed alignment between two domains.
func domainAligned(candidate, from string) bool {
	candidate = strings.ToLower(strings.TrimSpace(candidate))
	from = strings.ToLower(strings.TrimSpace(from))
	if candidate == "" || from == "" {
		return false
	}
	return candidate == from || strings.HasSuffix(candidate, "."+from) || organizationalDomain(candidate) == organizationalDomain(from)
}

// organizationalDomain returns the effective TLD+1 for domain, falling back to
// the domain itself when the public suffix list has no answer.
func organizationalDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	if domain == "" {
		return ""
	}
	if org, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		return org
	}
	return domain
}

// addressDomain returns the lower-cased domain of an email address.
func addressDomain(addr string) string {
	addr = strings.TrimSpace(addr)
	if i := strings.LastIndexByte(addr, '<'); i >= 0 {
		addr = strings.TrimSuffix(strings.TrimSpace(addr[i+1:]), ">")
	}
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return strings.ToLower(strings.TrimSpace(addr[i+1:]))
	}
	return ""
}

// heloFromReceived extracts the HELO name from a Received header
// ("from mail.example.com (mail.example.com [192.0.2.1]) by ...").
func heloFromReceived(received string) string {
	fields := strings.Fields(received)
	for i, field := range fields {
		if strings.EqualFold(field, "from") && i+1 < len(fields) {
			return strings.Trim(strings.ToLower(fields[i+1]), "()[];,")
		}
	}
	return ""
}

// ── raw header helpers ───────────────────────────────────────────────────────

// rawHeaderFields returns the unfolded header fields of raw in order.
func rawHeaderFields(raw []byte) [][2]string {
	var fields [][2]string
	header := string(raw)
	if i := strings.Index(header, "\r\n\r\n"); i >= 0 {
		header = header[:i]
	} else if i := strings.Index(header, "\n\n"); i >= 0 {
		header = header[:i]
	}
	for _, line := range strings.Split(strings.ReplaceAll(header, "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if n := len(fields); n > 0 {
				fields[n-1][1] += " " + strings.TrimSpace(line)
			}
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		fields = append(fields, [2]string{line[:colon], strings.TrimSpace(line[colon+1:])})
	}
	return fields
}

// firstRawHeader returns the first value of the named header.
func firstRawHeader(raw []byte, name string) string {
	for _, field := range rawHeaderFields(raw) {
		if strings.EqualFold(field[0], name) {
			return field[1]
		}
	}
	return ""
}

// allRawHeaders returns every value of the named header in order.
func allRawHeaders(raw []byte, name string) []string {
	var values []string
	for _, field := range rawHeaderFields(raw) {
		if strings.EqualFold(field[0], name) {
			values = append(values, field[1])
		}
	}
	return values
}

// tagValue returns the value of a DKIM-style "tag=value" parameter list.
func tagValue(value, tag string) string {
	for _, part := range strings.Split(value, ";") {
		key, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), tag) {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

func bytesReader(raw []byte) *strings.Reader {
	return strings.NewReader(string(raw))
}

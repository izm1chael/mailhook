package scanners

// DNS blocklist (DNSBL) lookups for the sending IP and for message domains.
//
// The free Spamhaus and SURBL zones are for NON-COMMERCIAL use only. Operators
// of commercial deployments must subscribe to the providers' paid data feeds
// and list the licensed zones in MAILHOOK_DNSBL_ZONES. The scanner is disabled
// (empty zone list) by default so a default install never queries them.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

// DNSBLHit is one blocklist listing.
type DNSBLHit struct {
	Zone   string `json:"zone"`
	Target string `json:"target"`
	Type   string `json:"type"` // ip | domain
	Code   string `json:"code,omitempty"`
}

type zoneKind int

const (
	zoneIP zoneKind = iota
	zoneDomain
)

type dnsblZone struct {
	name string
	kind zoneKind
}

// knownDomainZones are well-known blocklists that are queried with domain
// names instead of IP addresses. Anything else is treated as an IP zone
// unless the operator forces a kind with an "ip:"/"domain:" prefix.
var knownDomainZones = []string{
	"dbl.spamhaus.org",
	"surbl.org",
	"uribl.com",
	"uribl.spameatingmonkey.net",
}

// DomainReputation checks the sender IP and the From/URL domains against
// configured DNSBL zones.
type DomainReputation struct {
	mu         sync.RWMutex
	enabled    bool
	zones      []dnsblZone
	resolver   AuthResolver
	timeout    time.Duration
	log        *slog.Logger
	maxDomains int
}

// NewDomainReputation creates the scanner. It is only enabled when at least
// one zone is configured.
func NewDomainReputation(cfg *config.Config, log *slog.Logger) *DomainReputation {
	d := &DomainReputation{
		enabled:    len(cfg.DNSBLZones) > 0,
		timeout:    cfg.DNSBLTimeout,
		log:        log,
		maxDomains: 20,
	}
	for _, spec := range cfg.DNSBLZones {
		if zone, ok := parseDNSBLZone(spec); ok {
			d.zones = append(d.zones, zone)
		}
	}
	d.resolver = newCachingResolver(net.DefaultResolver, cfg.DNSBLTTL)
	return d
}

// parseDNSBLZone parses "zone", "ip:zone" or "domain:zone".
func parseDNSBLZone(spec string) (dnsblZone, bool) {
	spec = strings.ToLower(strings.TrimSpace(spec))
	switch {
	case spec == "":
		return dnsblZone{}, false
	case strings.HasPrefix(spec, "ip:"):
		return dnsblZone{name: strings.TrimPrefix(spec, "ip:"), kind: zoneIP}, true
	case strings.HasPrefix(spec, "domain:"):
		return dnsblZone{name: strings.TrimPrefix(spec, "domain:"), kind: zoneDomain}, true
	}
	for _, suffix := range knownDomainZones {
		if spec == suffix || strings.HasSuffix(spec, "."+suffix) {
			return dnsblZone{name: spec, kind: zoneDomain}, true
		}
	}
	return dnsblZone{name: spec, kind: zoneIP}, true
}

// SetResolver injects the DNS resolver (tests use a stub).
func (d *DomainReputation) SetResolver(resolver AuthResolver) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	d.mu.Lock()
	d.resolver = newCachingResolver(resolver, 0)
	d.mu.Unlock()
}

func (d *DomainReputation) SetEnabled(v bool) {
	d.mu.Lock()
	d.enabled = v
	d.mu.Unlock()
}

func (d *DomainReputation) IsEnabled() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.enabled
}

func (d *DomainReputation) Name() string { return "domainrep" }

func (d *DomainReputation) debug(msg string, args ...any) {
	if d.log != nil {
		d.log.Debug(msg, args...)
	}
}

func (d *DomainReputation) Scan(ctx context.Context, email *pipeline.Email) pipeline.ScanResult {
	d.mu.RLock()
	enabled, zones, resolver, timeout, maxDomains := d.enabled, d.zones, d.resolver, d.timeout, d.maxDomains
	d.mu.RUnlock()
	if !enabled || len(zones) == 0 {
		return pipeline.ScanResult{Scanner: d.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var hits []DNSBLHit
	var ip net.IP
	if len(email.SenderIPs) > 0 {
		ip = email.SenderIPs[0]
	}
	domains := messageDomains(email, maxDomains)

	for _, zone := range zones {
		switch zone.kind {
		case zoneIP:
			if ip == nil {
				continue
			}
			hits = append(hits, d.query(ctx, resolver, zone, dnsblQueryName(ip, zone.name), ip.String(), "ip")...)
		case zoneDomain:
			for _, domain := range domains {
				hits = append(hits, d.query(ctx, resolver, zone, domain+"."+zone.name, domain, "domain")...)
			}
		}
	}

	if len(hits) == 0 {
		return pipeline.ScanResult{Scanner: d.Name(), Verdict: "clean"}
	}
	matchData, _ := json.Marshal(hits)
	descriptions := make([]string, 0, len(hits))
	for _, hit := range hits {
		descriptions = append(descriptions, fmt.Sprintf("%s listed in %s", hit.Target, hit.Zone))
	}
	detail := strings.Join(descriptions, ", ")
	if len(detail) > 500 {
		detail = detail[:500] + "…"
	}
	score := float64(50 + 10*len(hits))
	if score > 100 {
		score = 100
	}
	return pipeline.ScanResult{Scanner: d.Name(), Verdict: "suspicious", Score: score, Detail: detail, Matches: matchData}
}

// query performs one DNSBL lookup and returns a hit for every listing answer.
func (d *DomainReputation) query(ctx context.Context, resolver AuthResolver, zone dnsblZone, name, target, targetType string) []DNSBLHit {
	answers, err := resolver.LookupHost(ctx, name)
	if err != nil {
		// NXDOMAIN is the normal "not listed" answer; other errors are logged
		// and treated as not listed so one broken zone cannot fail the scan.
		if !isNotFound(err) {
			d.debug("dnsbl lookup failed", "zone", zone.name, "target", target, "err", err)
		}
		return nil
	}
	var hits []DNSBLHit
	for _, answer := range answers {
		ip := net.ParseIP(answer)
		if ip == nil || !isDNSBLListing(ip) {
			continue
		}
		hits = append(hits, DNSBLHit{Zone: zone.name, Target: target, Type: targetType, Code: ip.String()})
	}
	return hits
}

// isDNSBLListing reports whether an answer A record is a listing. Blocklists
// answer in 127.0.0.0/8; 127.255.255.0/24 is reserved for error codes (query
// refused, open resolver, ...) and must not be counted as a hit.
func isDNSBLListing(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil || v4[0] != 127 {
		return false
	}
	return !(v4[1] == 255 && v4[2] == 255)
}

// dnsblQueryName builds the lookup name for ip in zone.
func dnsblQueryName(ip net.IP, zone string) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.%s", v4[3], v4[2], v4[1], v4[0], zone)
	}
	v6 := ip.To16()
	if v6 == nil {
		return ""
	}
	var b strings.Builder
	for i := len(v6) - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "%x.%x.", v6[i]&0x0f, v6[i]>>4)
	}
	b.WriteString(zone)
	return b.String()
}

// messageDomains returns the From domain and URL host names, deduplicated.
func messageDomains(email *pipeline.Email, max int) []string {
	seen := make(map[string]bool)
	var domains []string
	add := func(domain string) {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if domain == "" || seen[domain] || len(domains) >= max || !isValidDomain(domain) {
			return
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	add(addressDomain(email.FromAddress))
	for _, raw := range email.URLs {
		parsed, err := url.Parse(raw)
		if err != nil {
			continue
		}
		add(parsed.Hostname())
	}
	return domains
}

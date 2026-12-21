package scanners

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

func TestParseDNSBLZone(t *testing.T) {
	cases := []struct {
		spec string
		kind zoneKind
		name string
	}{
		{"zen.spamhaus.org", zoneIP, "zen.spamhaus.org"},
		{"dbl.spamhaus.org", zoneDomain, "dbl.spamhaus.org"},
		{"multi.surbl.org", zoneDomain, "multi.surbl.org"},
		{"domain:lists.example.net", zoneDomain, "lists.example.net"},
		{"ip:lists.example.net", zoneIP, "lists.example.net"},
	}
	for _, tc := range cases {
		zone, ok := parseDNSBLZone(tc.spec)
		if !ok || zone.kind != tc.kind || zone.name != tc.name {
			t.Errorf("parseDNSBLZone(%q) = %+v/%v, want %s/%v", tc.spec, zone, ok, tc.name, tc.kind)
		}
	}
	if _, ok := parseDNSBLZone("  "); ok {
		t.Error("empty zone should be rejected")
	}
}

func TestDomainReputation_IPHit(t *testing.T) {
	resolver := newFakeResolver()
	resolver.hosts["5.113.0.203.zen.spamhaus.org"] = []string{"127.0.0.4"}
	scanner := NewDomainReputation(&config.Config{
		DNSBLZones:   []string{"zen.spamhaus.org"},
		DNSBLTimeout: time.Second,
	}, newTestLogger())
	scanner.SetResolver(resolver)

	result := scanner.Scan(context.Background(), &pipeline.Email{SenderIPs: []net.IP{net.ParseIP("203.0.113.5")}})
	if result.Verdict != "suspicious" {
		t.Fatalf("verdict = %q (%s), want suspicious", result.Verdict, result.Detail)
	}
	var hits []DNSBLHit
	if err := json.Unmarshal(result.Matches, &hits); err != nil {
		t.Fatalf("matches: %v", err)
	}
	if len(hits) != 1 || hits[0].Zone != "zen.spamhaus.org" || hits[0].Target != "203.0.113.5" || hits[0].Type != "ip" {
		t.Fatalf("hits = %+v", hits)
	}
}

func TestDomainReputation_DomainHit(t *testing.T) {
	resolver := newFakeResolver()
	resolver.hosts["spam.example.dbl.spamhaus.org"] = []string{"127.0.1.2"}
	scanner := NewDomainReputation(&config.Config{
		DNSBLZones:   []string{"dbl.spamhaus.org"},
		DNSBLTimeout: time.Second,
	}, newTestLogger())
	scanner.SetResolver(resolver)

	result := scanner.Scan(context.Background(), &pipeline.Email{
		FromAddress: "victim@spam.example",
		URLs:        []string{"https://spam.example/click"},
	})
	if result.Verdict != "suspicious" {
		t.Fatalf("verdict = %q (%s), want suspicious", result.Verdict, result.Detail)
	}
	var hits []DNSBLHit
	_ = json.Unmarshal(result.Matches, &hits)
	if len(hits) != 1 || hits[0].Type != "domain" || hits[0].Zone != "dbl.spamhaus.org" {
		t.Fatalf("hits = %+v", hits)
	}
}

func TestDomainReputation_ErrorCodeIsNotAHit(t *testing.T) {
	resolver := newFakeResolver()
	// Spamhaus uses 127.255.255.x for "query refused / open resolver" errors.
	resolver.hosts["5.113.0.203.zen.spamhaus.org"] = []string{"127.255.255.254"}
	scanner := NewDomainReputation(&config.Config{
		DNSBLZones:   []string{"zen.spamhaus.org"},
		DNSBLTimeout: time.Second,
	}, newTestLogger())
	scanner.SetResolver(resolver)

	result := scanner.Scan(context.Background(), &pipeline.Email{SenderIPs: []net.IP{net.ParseIP("203.0.113.5")}})
	if result.Verdict != "clean" {
		t.Fatalf("error code counted as listing: %+v", result)
	}
}

func TestDomainReputation_CleanAndCache(t *testing.T) {
	resolver := newFakeResolver()
	scanner := NewDomainReputation(&config.Config{
		DNSBLZones:   []string{"zen.spamhaus.org"},
		DNSBLTimeout: time.Second,
	}, newTestLogger())
	scanner.SetResolver(resolver)

	email := &pipeline.Email{SenderIPs: []net.IP{net.ParseIP("203.0.113.5")}}
	for i := 0; i < 3; i++ {
		if result := scanner.Scan(context.Background(), email); result.Verdict != "clean" {
			t.Fatalf("verdict = %q, want clean", result.Verdict)
		}
	}
	if calls := resolver.count(); calls != 1 {
		t.Fatalf("resolver calls = %d, want 1 (TTL cache must absorb repeats)", calls)
	}
}

func TestDomainReputation_TimeoutIsBounded(t *testing.T) {
	resolver := newFakeResolver()
	resolver.block = true
	scanner := NewDomainReputation(&config.Config{
		DNSBLZones:   []string{"zen.spamhaus.org"},
		DNSBLTimeout: 50 * time.Millisecond,
	}, newTestLogger())
	scanner.SetResolver(resolver)

	start := time.Now()
	result := scanner.Scan(context.Background(), &pipeline.Email{SenderIPs: []net.IP{net.ParseIP("203.0.113.5")}})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("scan took %v, want bounded by the configured timeout", elapsed)
	}
	if result.Verdict != "clean" {
		t.Fatalf("verdict = %q, want clean on timeout", result.Verdict)
	}
}

func TestDomainReputation_DisabledWithoutZones(t *testing.T) {
	scanner := NewDomainReputation(&config.Config{}, newTestLogger())
	if scanner.IsEnabled() {
		t.Error("scanner must be disabled when no zones are configured")
	}
	result := scanner.Scan(context.Background(), &pipeline.Email{})
	if result.Verdict != "skip" {
		t.Errorf("verdict = %q, want skip", result.Verdict)
	}
}

package scanners

import (
	"context"
	"net"
	"strconv"
	"testing"
)

func runSPF(t *testing.T, resolver *fakeResolver, ip, domain, helo, sender string) string {
	t.Helper()
	c := &spfChecker{ctx: context.Background(), resolver: resolver, ip: net.ParseIP(ip), helo: helo, sender: sender}
	return c.checkDomain(domain)
}

func TestSPF_IP4PassAndFail(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["example.com"] = []string{"v=spf1 ip4:192.0.2.0/24 -all"}
	if got := runSPF(t, resolver, "192.0.2.10", "example.com", "mx.example.com", "alice@example.com"); got != "pass" {
		t.Errorf("matching ip4 = %q, want pass", got)
	}
	if got := runSPF(t, resolver, "198.51.100.7", "example.com", "mx.example.com", "alice@example.com"); got != "fail" {
		t.Errorf("non-matching ip4 = %q, want fail", got)
	}
}

func TestSPF_IP6(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["example.com"] = []string{"v=spf1 ip6:2001:db8::/32 -all"}
	if got := runSPF(t, resolver, "2001:db8::1", "example.com", "mx.example.com", "a@example.com"); got != "pass" {
		t.Errorf("matching ip6 = %q, want pass", got)
	}
	if got := runSPF(t, resolver, "192.0.2.1", "example.com", "mx.example.com", "a@example.com"); got != "fail" {
		t.Errorf("ip4 against ip6-only record = %q, want fail", got)
	}
}

func TestSPF_SoftfailAndNeutral(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["soft.example"] = []string{"v=spf1 ip4:198.51.100.1 ~all"}
	if got := runSPF(t, resolver, "192.0.2.1", "soft.example", "mx", "a@soft.example"); got != "softfail" {
		t.Errorf("got %q, want softfail", got)
	}
	resolver.txt["neutral.example"] = []string{"v=spf1 ?all"}
	if got := runSPF(t, resolver, "192.0.2.1", "neutral.example", "mx", "a@neutral.example"); got != "neutral" {
		t.Errorf("got %q, want neutral", got)
	}
}

func TestSPF_Include(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["example.com"] = []string{"v=spf1 include:_spf.example.net -all"}
	resolver.txt["_spf.example.net"] = []string{"v=spf1 ip4:192.0.2.0/24 -all"}
	if got := runSPF(t, resolver, "192.0.2.5", "example.com", "mx", "a@example.com"); got != "pass" {
		t.Errorf("include pass = %q, want pass", got)
	}
	// Included record fails → the include does not match → -all applies.
	if got := runSPF(t, resolver, "198.51.100.9", "example.com", "mx", "a@example.com"); got != "fail" {
		t.Errorf("include fail = %q, want fail", got)
	}
}

func TestSPF_IncludeMissingRecordIsPermError(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["example.com"] = []string{"v=spf1 include:missing.example -all"}
	if got := runSPF(t, resolver, "192.0.2.5", "example.com", "mx", "a@example.com"); got != "permerror" {
		t.Errorf("include with no record = %q, want permerror", got)
	}
}

func TestSPF_AMXExistsAndRedirect(t *testing.T) {
	resolver := newFakeResolver()
	resolver.ips["mail.example.com"] = []net.IP{net.ParseIP("192.0.2.10")}
	resolver.txt["a.example"] = []string{"v=spf1 a:mail.example.com -all"}
	if got := runSPF(t, resolver, "192.0.2.10", "a.example", "mx", "x@a.example"); got != "pass" {
		t.Errorf("a mechanism = %q, want pass", got)
	}

	resolver.mx["mx.example"] = []*net.MX{{Host: "mail.example.com."}}
	resolver.txt["mx.example"] = []string{"v=spf1 mx -all"}
	if got := runSPF(t, resolver, "192.0.2.10", "mx.example", "mx", "x@mx.example"); got != "pass" {
		t.Errorf("mx mechanism = %q, want pass", got)
	}

	resolver.ips["192.0.2.10._spf.example.com"] = []net.IP{net.ParseIP("192.0.2.10")}
	resolver.txt["exists.example"] = []string{"v=spf1 exists:%{i}._spf.example.com -all"}
	if got := runSPF(t, resolver, "192.0.2.10", "exists.example", "mx", "x@exists.example"); got != "pass" {
		t.Errorf("exists macro = %q, want pass", got)
	}

	resolver.txt["redirect.example"] = []string{"v=spf1 redirect=_spf.example.net"}
	resolver.txt["_spf.example.net"] = []string{"v=spf1 ip4:192.0.2.0/24 -all"}
	if got := runSPF(t, resolver, "192.0.2.5", "redirect.example", "mx", "x@redirect.example"); got != "pass" {
		t.Errorf("redirect = %q, want pass", got)
	}
}

func TestSPF_None(t *testing.T) {
	resolver := newFakeResolver()
	if got := runSPF(t, resolver, "192.0.2.1", "none.example", "mx", "a@none.example"); got != "none" {
		t.Errorf("no record = %q, want none", got)
	}
}

func TestSPF_Errors(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["multi.example"] = []string{"v=spf1 -all", "v=spf1 +all"}
	if got := runSPF(t, resolver, "192.0.2.1", "multi.example", "mx", "a@multi.example"); got != "permerror" {
		t.Errorf("two records = %q, want permerror", got)
	}

	resolver.errs["txt:broken.example"] = &net.DNSError{Err: "server misbehaving", Name: "broken.example", IsTemporary: true}
	if got := runSPF(t, resolver, "192.0.2.1", "broken.example", "mx", "a@broken.example"); got != "temperror" {
		t.Errorf("DNS error = %q, want temperror", got)
	}
}

func TestSPF_LookupLimit(t *testing.T) {
	resolver := newFakeResolver()
	const chain = 12
	for i := 0; i < chain; i++ {
		domain := "d" + strconv.Itoa(i) + ".example"
		next := "d" + strconv.Itoa(i+1) + ".example"
		resolver.txt[domain] = []string{"v=spf1 include:" + next}
	}
	resolver.txt["d"+strconv.Itoa(chain)+".example"] = []string{"v=spf1 -all"}
	if got := runSPF(t, resolver, "192.0.2.1", "d0.example", "mx", "a@d0.example"); got != "permerror" {
		t.Errorf("include chain over the lookup limit = %q, want permerror", got)
	}
}

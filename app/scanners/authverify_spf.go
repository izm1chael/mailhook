package scanners

// SPF (RFC 7208) evaluation.
//
// Evaluation is delegated to blitiri.com.ar/go/spf (MIT), the SPF engine used
// by chasquid and maddy. The library exposes WithResolver/WithContext options,
// so MailHook's injectable AuthResolver seam (and therefore hermetic tests)
// is preserved: spfResolver below adapts AuthResolver to the library's
// DNSResolver interface.

import (
	"context"
	"errors"
	"net"
	"strings"

	"blitiri.com.ar/go/spf"
)

// spfChecker holds the state of one check_host() run.
type spfChecker struct {
	ctx      context.Context
	resolver AuthResolver
	ip       net.IP
	helo     string
	sender   string // MAIL FROM identity ("" falls back to postmaster@domain)
}

// checkDomain returns the SPF result for domain: pass, fail, softfail,
// neutral, none, temperror or permerror.
func (c *spfChecker) checkDomain(domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || c.ip == nil {
		return "none"
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	// The SPF check is always about domain, while the sender only feeds the
	// %s/%l/%o macros. If MAIL FROM belongs to a different domain (or is
	// empty), synthesize an identity for the domain under check so the
	// evaluated record is still the one for domain.
	sender := c.sender
	if addressDomain(sender) != domain {
		sender = "postmaster@" + domain
	}
	helo := c.helo
	if helo == "" {
		helo = domain
	}
	result, _ := spf.CheckHostWithSender(c.ip, helo, sender,
		spf.WithContext(ctx),
		spf.WithResolver(&spfResolver{next: c.resolver}),
	)
	return string(result)
}

// spfResolver adapts AuthResolver to spf.DNSResolver.
type spfResolver struct {
	next AuthResolver
}

func (r *spfResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	txts, err := r.next.LookupTXT(ctx, name)
	return txts, spfDNSContextError(name, err)
}

func (r *spfResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	mxs, err := r.next.LookupMX(ctx, name)
	return mxs, spfDNSContextError(name, err)
}

func (r *spfResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	ips, err := r.next.LookupIP(ctx, "ip", strings.TrimSuffix(host, "."))
	if err != nil {
		return nil, spfDNSContextError(host, err)
	}
	addrs := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, net.IPAddr{IP: ip})
	}
	return addrs, nil
}

func (r *spfResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	names, err := r.next.LookupAddr(ctx, addr)
	return names, spfDNSContextError(addr, err)
}

// spfDNSContextError reports a cancelled lookup as a DNS timeout, which is
// what net.Resolver returns in production; the SPF library maps that to
// temperror. Without this an injected resolver's bare context error would be
// classified as a permanent error.
func spfDNSContextError(name string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &net.DNSError{Err: err.Error(), Name: name, IsTimeout: true, IsTemporary: true}
	}
	return err
}

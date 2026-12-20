package scanners

// SPF (RFC 7208) evaluation against an injectable resolver.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	spfMaxLookups = 10 // DNS-querying terms per check (RFC 7208 §4.6.4)
	spfMaxMX      = 10 // MX address lookups per mx mechanism
	spfMaxPTR     = 10 // validated PTR names per ptr mechanism
	spfMaxVoid    = 2  // NXDOMAIN answers before a permerror
)

// spfChecker holds the state of one check_host() run.
type spfChecker struct {
	ctx      context.Context
	resolver AuthResolver
	ip       net.IP
	helo     string
	sender   string // MAIL FROM identity ("" falls back to postmaster@helo)
	lookups  int
	voids    int
}

// checkDomain returns the SPF result for domain: pass, fail, softfail,
// neutral, none, temperror or permerror.
func (c *spfChecker) checkDomain(domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || c.ip == nil {
		return "none"
	}
	record, result := c.record(domain)
	if result != "" {
		return result
	}
	return c.evaluate(domain, record)
}

// record looks up the single v=spf1 TXT record for domain.
func (c *spfChecker) record(domain string) (record string, result string) {
	txts, err := c.resolver.LookupTXT(c.ctx, domain)
	if err != nil {
		if isNotFound(err) {
			return "", "none"
		}
		return "", "temperror"
	}
	var records []string
	for _, txt := range txts {
		lower := strings.ToLower(strings.TrimSpace(txt))
		if lower == "v=spf1" || strings.HasPrefix(lower, "v=spf1 ") {
			records = append(records, txt)
		}
	}
	switch len(records) {
	case 0:
		return "", "none"
	case 1:
		return records[0], ""
	default:
		// RFC 7208 §4.5: more than one record is a permanent error.
		return "", "permerror"
	}
}

func (c *spfChecker) evaluate(domain, record string) string {
	redirect := ""
	for _, term := range strings.Fields(record) {
		if strings.HasPrefix(strings.ToLower(term), "v=spf1") {
			continue
		}
		if name, value, ok := strings.Cut(term, "="); ok && !isSPFMechanism(name) {
			if strings.EqualFold(name, "redirect") {
				redirect = value
			}
			continue
		}

		qualifier := byte('+')
		switch term[0] {
		case '+', '-', '~', '?':
			qualifier = term[0]
			term = term[1:]
		}
		name, rest := term, ""
		if i := strings.IndexAny(term, ":/"); i >= 0 {
			name, rest = term[:i], term[i:]
		}
		matched, errResult := c.match(domain, strings.ToLower(name), rest)
		if errResult != "" {
			return errResult
		}
		if matched {
			return qualifierResult(qualifier)
		}
	}

	if redirect != "" {
		if !c.countLookup() {
			return "permerror"
		}
		target := c.expand(domain, redirect)
		switch result := c.checkDomain(target); result {
		case "none":
			return "permerror"
		default:
			return result
		}
	}
	return "neutral"
}

func isSPFMechanism(name string) bool {
	switch strings.ToLower(name) {
	case "all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists":
		return true
	}
	return false
}

// match evaluates one mechanism. It returns whether it matched, or an SPF
// error result (temperror/permerror) that terminates the check.
func (c *spfChecker) match(domain, name, rest string) (matched bool, errResult string) {
	switch name {
	case "all":
		return true, ""
	case "include":
		target := c.expand(domain, spfArg(rest))
		if target == "" {
			return false, "permerror"
		}
		if !c.countLookup() {
			return false, "permerror"
		}
		switch result := c.checkDomain(target); result {
		case "pass":
			return true, ""
		case "temperror", "permerror":
			return false, result
		case "none":
			return false, "permerror"
		default:
			return false, ""
		}
	case "ip4", "ip6":
		if name == "ip4" && c.ip.To4() == nil {
			return false, ""
		}
		if name == "ip6" && c.ip.To4() != nil {
			return false, ""
		}
		bits := 128
		if name == "ip4" {
			bits = 32
		}
		network, err := parseIPNetwork(spfArg(rest), bits)
		if err != nil {
			return false, "permerror"
		}
		return network.Contains(c.ip), ""
	case "a", "mx":
		target, cidr := spfDomainAndCIDR(rest)
		if target != "" {
			target = c.expand(domain, target)
		} else {
			target = domain
		}
		var hosts []string
		if name == "a" {
			if !c.countLookup() {
				return false, "permerror"
			}
			hosts = []string{target}
		} else {
			if !c.countLookup() {
				return false, "permerror"
			}
			mxs, err := c.resolver.LookupMX(c.ctx, target)
			if err != nil {
				if isNotFound(err) {
					return c.voidLookup()
				}
				return false, "temperror"
			}
			if len(mxs) > spfMaxMX {
				return false, "permerror"
			}
			for _, mx := range mxs {
				hosts = append(hosts, strings.TrimSuffix(mx.Host, "."))
			}
		}
		for _, host := range hosts {
			ips, err := c.resolver.LookupIP(c.ctx, "ip", host)
			if err != nil {
				if isNotFound(err) {
					continue
				}
				return false, "temperror"
			}
			for _, ip := range ips {
				if cidr == "" {
					if ip.Equal(c.ip) {
						return true, ""
					}
					continue
				}
				bits := 128
				if ip.To4() != nil {
					bits = 32
				}
				prefix, err := strconv.Atoi(cidr)
				if err != nil || prefix < 0 || prefix > bits {
					return false, "permerror"
				}
				mask := net.CIDRMask(prefix, bits)
				if ip.Mask(mask).Equal(c.ip.Mask(mask)) {
					return true, ""
				}
			}
		}
		return false, ""
	case "ptr":
		target := spfArg(rest)
		if target != "" {
			target = c.expand(domain, target)
		} else {
			target = domain
		}
		if !c.countLookup() {
			return false, "permerror"
		}
		names, err := c.resolver.LookupAddr(c.ctx, c.ip.String())
		if err != nil {
			if isNotFound(err) {
				return c.voidLookup()
			}
			return false, "temperror"
		}
		validated := 0
		for _, ptr := range names {
			ptr = strings.TrimSuffix(strings.ToLower(ptr), ".")
			if ptr != target && !strings.HasSuffix(ptr, "."+target) {
				continue
			}
			ips, err := c.resolver.LookupIP(c.ctx, "ip", ptr)
			if err != nil {
				continue
			}
			for _, ip := range ips {
				if ip.Equal(c.ip) {
					return true, ""
				}
			}
			validated++
			if validated >= spfMaxPTR {
				break
			}
		}
		return false, ""
	case "exists":
		target := c.expand(domain, spfArg(rest))
		if target == "" {
			return false, "permerror"
		}
		if !c.countLookup() {
			return false, "permerror"
		}
		ips, err := c.resolver.LookupIP(c.ctx, "ip", target)
		if err != nil {
			if isNotFound(err) {
				return c.voidLookup()
			}
			return false, "temperror"
		}
		return len(ips) > 0, ""
	}
	// Unknown mechanism: RFC 7208 says to ignore it during evaluation.
	return false, ""
}

func (c *spfChecker) countLookup() bool {
	c.lookups++
	return c.lookups <= spfMaxLookups
}

func (c *spfChecker) voidLookup() (bool, string) {
	c.voids++
	if c.voids > spfMaxVoid {
		return false, "permerror"
	}
	return false, ""
}

// spfArg returns the ":value" argument of a mechanism without the colon.
func spfArg(rest string) string {
	if strings.HasPrefix(rest, ":") {
		return rest[1:]
	}
	return ""
}

// spfDomainAndCIDR splits "example.com/24" or "/24" or ":example.com/24".
func spfDomainAndCIDR(rest string) (domain, cidr string) {
	if strings.HasPrefix(rest, ":") {
		rest = rest[1:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			return rest[:i], rest[i+1:]
		}
		return rest, ""
	}
	if strings.HasPrefix(rest, "/") {
		return "", rest[1:]
	}
	return "", ""
}

func parseIPNetwork(value string, bits int) (*net.IPNet, error) {
	if value == "" {
		return nil, fmt.Errorf("spf: empty address")
	}
	if !strings.Contains(value, "/") {
		value = fmt.Sprintf("%s/%d", value, bits)
	}
	_, network, err := net.ParseCIDR(value)
	return network, err
}

func qualifierResult(qualifier byte) string {
	switch qualifier {
	case '-':
		return "fail"
	case '~':
		return "softfail"
	case '?':
		return "neutral"
	default:
		return "pass"
	}
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// ── macros (RFC 7208 §7) ─────────────────────────────────────────────────────

// expand performs macro expansion for a domain-spec string.
func (c *spfChecker) expand(domain, s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 < len(s) && (s[i+1] == '%' || s[i+1] == '_' || s[i+1] == '-') {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		end := -1
		if i+1 < len(s) && s[i+1] == '{' {
			if j := strings.IndexByte(s[i+2:], '}'); j >= 0 {
				end = i + 2 + j
			}
		}
		if end < 0 {
			b.WriteByte(s[i])
			continue
		}
		b.WriteString(c.macroValue(domain, s[i+2:end]))
		i = end
	}
	return b.String()
}

func (c *spfChecker) macroValue(domain, spec string) string {
	if spec == "" {
		return ""
	}
	letter := spec[0]
	rest := spec[1:]
	delimiters := "."
	digits := ""
	reverse := false
	if i := strings.IndexByte(rest, 'r'); i >= 0 {
		reverse = true
		rest = rest[:i] + rest[i+1:]
	}
	for len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9' {
		digits += rest[:1]
		rest = rest[1:]
	}
	if len(rest) > 0 && strings.ContainsRune(".-+,/_=", rune(rest[0])) {
		delimiters = rest[:1]
	}

	var value string
	switch letter {
	case 's':
		value = c.senderIdentity()
	case 'l':
		value = localPart(c.senderIdentity())
	case 'o':
		value = addressDomain(c.senderIdentity())
	case 'd':
		value = domain
	case 'i':
		value = ipMacro(c.ip)
	case 'v':
		if c.ip.To4() != nil {
			value = "in-addr"
		} else {
			value = "ip6"
		}
	case 'h':
		value = c.helo
	case 'p':
		// Validated PTR name: expensive and rarely used; RFC allows "unknown".
		value = "unknown"
	}

	if reverse {
		parts := strings.Split(value, delimiters)
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		value = strings.Join(parts, delimiters)
	}
	if digits != "" {
		if n, err := strconv.Atoi(digits); err == nil {
			parts := strings.Split(value, delimiters)
			if len(parts) > n {
				parts = parts[len(parts)-n:]
			}
			value = strings.Join(parts, delimiters)
		}
	}
	return value
}

func (c *spfChecker) senderIdentity() string {
	if c.sender != "" {
		return c.sender
	}
	if c.helo != "" {
		return "postmaster@" + c.helo
	}
	return ""
}

func localPart(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return addr[:i]
	}
	return addr
}

func ipMacro(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	v6 := ip.To16()
	if v6 == nil {
		return ""
	}
	nibbles := make([]string, 0, 32)
	for _, b := range v6 {
		nibbles = append(nibbles, fmt.Sprintf("%x.%x", b>>4, b&0x0f))
	}
	return strings.Join(nibbles, ".")
}

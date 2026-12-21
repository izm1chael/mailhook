package util

import (
	"net"
	"net/netip"
	"regexp"
	"strings"
)

var receivedIP = regexp.MustCompile(`\[((?:IPv6:)?[0-9A-Fa-f:.]+)\]`)

// Prefixes that are syntactically unicast but are not suitable as public
// Internet destinations. This supplements netip.Addr.IsPrivate and
// IsGlobalUnicast, which intentionally do not reject every IANA special-use
// block (for example documentation and benchmarking networks).
var nonPublicPrefixes = mustPrefixes(
	"0.0.0.0/8",
	"100.64.0.0/10",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.88.99.0/24",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"240.0.0.0/4",
	"::/96",         // IPv4-compatible (deprecated; includes :: and ::1)
	"2001::/32",     // Teredo
	"2001:db8::/32", // documentation
	"2001:10::/28",
	"2001:20::/28",
	"2002::/16",    // 6to4
	"64:ff9b::/96", // NAT64 well-known prefix
)

func mustPrefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}

// ExtractSendingIP returns the public IP that actually sent the email to the
// receiving provider. Received headers are prepended by each relay, so the
// newest headers are the trustworthy boundary. Walking newest-to-oldest and
// selecting the first public hop avoids trusting attacker-injected older headers.
func ExtractSendingIP(receivedHeaders []string) net.IP {
	for i := 0; i < len(receivedHeaders); i++ {
		matches := receivedIP.FindStringSubmatch(receivedHeaders[i])
		if len(matches) < 2 {
			continue
		}
		ip := net.ParseIP(strings.TrimPrefix(matches[1], "IPv6:"))
		if IsPublicIP(ip) {
			return ip
		}
	}
	return nil
}

// IsPublicIP reports whether ip is a globally routable unicast address suitable
// for reputation lookups and outbound connections. IPv4 and IPv6 are supported.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

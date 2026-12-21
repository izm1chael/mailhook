package siem

import "strings"

// Redact masks the message metadata that identifies people: the sender keeps
// only its domain and the subject is replaced. Message ids, recipients and
// verdict details are operational metadata and stay intact. Callers apply it
// when Config.RedactPII is set; the exporter does so in prepare.
func Redact(ev Event) Event {
	ev.From = maskAddress(ev.From)
	ev.Subject = "[redacted]"
	return ev
}

// maskAddress turns "alice@example.com" into "***@example.com". Bare
// addresses without an @ are fully masked; empty stays empty.
func maskAddress(addr string) string {
	if addr == "" {
		return ""
	}
	if idx := strings.LastIndex(addr, "@"); idx >= 0 {
		return "***" + addr[idx:]
	}
	return "***"
}

package siem

import (
	"strconv"
	"strings"
	"time"
)

// CEF (Common Event Format) is the ArcSight-style syslog payload. The header
// is pipe-delimited and every pipe in a field must be escaped; extensions are
// space-separated key=value pairs where backslash and equals in values must be
// escaped.
const (
	cefVendor  = "MailHook"
	cefProduct = "MailHook"
	cefVersion = "1.0"
)

// FormatCEF renders one event as a CEF message (without the syslog envelope).
func FormatCEF(ev Event) string {
	header := []string{
		"CEF:0",
		cefVendor,
		cefProduct,
		cefVersion,
		escapeCEFHeader(cefSignature(ev)),
		escapeCEFHeader(cefName(ev)),
		strconv.Itoa(cefSeverity(ev.Severity)),
	}
	ext := cefExtensions(ev)
	if ext != "" {
		header = append(header, ext)
	}
	return strings.Join(header, "|")
}

func cefSignature(ev Event) string {
	sig := string(ev.Kind)
	if value := eventValue(ev); value != "" {
		sig += "." + value
	}
	return sig
}

func cefName(ev Event) string {
	name := "MailHook " + string(ev.Kind)
	if value := eventValue(ev); value != "" {
		name += " " + value
	}
	return name
}

// cefSeverity maps MailHook severities onto CEF's 0-10 scale.
func cefSeverity(severity string) int {
	switch severity {
	case SeverityCritical:
		return 10
	case SeverityHigh:
		return 8
	case SeverityMedium:
		return 5
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 3
	}
}

func cefExtensions(ev Event) string {
	var pairs []string
	add := func(key, value string) {
		if value == "" {
			return
		}
		pairs = append(pairs, key+"="+escapeCEFExtension(value))
	}
	if !ev.Time.IsZero() {
		add("rt", ev.Time.UTC().Format(time.RFC3339))
	}
	add("cat", string(ev.Kind))
	add("suser", ev.Actor)
	add("src", ev.SourceIP)
	add("msg", ev.Reason)
	if ev.ScanID != 0 {
		add("externalId", strconv.FormatUint(uint64(ev.ScanID), 10))
	}
	if ev.OrganizationID != 0 {
		add("cn1Label", "Organization")
		add("cn1", strconv.FormatUint(uint64(ev.OrganizationID), 10))
	}
	add("cs1Label", "From")
	add("cs1", ev.From)
	add("cs2Label", "Subject")
	add("cs2", ev.Subject)
	add("cs3Label", "To")
	add("cs3", ev.To)
	add("cs4Label", "MessageID")
	add("cs4", ev.MessageID)
	add("cs5Label", "Account")
	add("cs5", ev.Account)
	add("cs6Label", "Verdict")
	add("cs6", ev.Verdict)
	add("cs7Label", "Action")
	add("cs7", ev.Action)
	return strings.Join(pairs, " ")
}

// escapeCEFHeader escapes a CEF header field: backslash and pipe, plus line
// breaks so one event can never split into two syslog messages.
func escapeCEFHeader(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	return s
}

// escapeCEFExtension escapes a CEF extension value: backslash, equals and line
// breaks.
func escapeCEFExtension(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	return s
}

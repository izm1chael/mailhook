package pipeline

import (
	"bytes"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"log/slog"
	"net"
	netmail "net/mail"
	"regexp"
	"strings"
	"time"

	"net/url"

	"github.com/PuerkitoBio/goquery"
	"github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset" // registers decoders for non-UTF-8 bodies and headers
	"github.com/emersion/go-message/mail"
	"github.com/gabriel-vasile/mimetype"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/util"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	_ "golang.org/x/image/bmp"  // register BMP decoding for QR image attachments
	_ "golang.org/x/image/tiff" // register TIFF decoding for QR image attachments
	_ "golang.org/x/image/webp" // register WebP decoding for QR image attachments
)

// Attachment holds a decoded MIME attachment and its computed metadata.
type Attachment struct {
	Filename    string
	ContentType string
	// DetectedType is the MIME type sniffed from the attachment's magic
	// bytes, and DetectedExtension the extension mimetype associates with it.
	// Both are independent of the claimed Content-Type and filename
	// extension, which are attacker-controlled. Empty when nothing was read.
	DetectedType      string
	DetectedExtension string
	// TypeMismatch is true when the claimed Content-Type contradicts the
	// sniffed type (see attachmentTypeMismatch).
	TypeMismatch bool
	// SHA256 is the hash of the complete attachment. It is empty when
	// Truncated is true: hashing only the prefix would present a truncated
	// digest as the real file hash and silently break hash-based detection.
	SHA256      string
	Extension   string
	SizeBytes   int64
	IsDangerous bool
	// Truncated is true when the attachment was cut off at the configured
	// size cap, so scanners only saw a prefix of the file.
	Truncated bool
	Raw       []byte
}

// ReceivedHop is one parsed Received header of the message's transit chain.
// Hops are stored newest-first, matching the order the headers appear in the
// message. Every field is derived from attacker-controlled input, so parsing
// is bounded and never fails a message.
type ReceivedHop struct {
	Raw  string    // bounded, unfolded header value
	From string    // host claimed by the "from" clause (HELO identity), if any
	By   string    // host claimed by the "by" clause, if any
	IPs  []net.IP  // IP literals found in the header, in order
	Date time.Time // timestamp after the final ';', zero when absent or invalid
}

// Email is the in-flight representation of a message as it moves through the pipeline.
// It is constructed once by Parse and is read-only during the scanner fan-out phase,
// with one exception: the authanalysis scanner is the sole writer of the Verified*
// authentication fields, which are consumed after the fan-out completes.
type Email struct {
	// Provider-neutral source identity. Legacy IMAP fields below remain
	// populated so existing scanners, templates and reports stay compatible.
	Ref connectors.MessageRef

	// Legacy IMAP context
	AccountName string
	IMAPUID     uint32
	IMAPMailbox string

	// Identity
	Raw             []byte
	MessageID       string
	Subject         string
	From            string
	FromAddress     string
	FromDisplayName string
	ReplyTo         string
	InReplyTo       string
	References      string
	// MessageIDDomain is the domain part of Message-ID and FromDomain the
	// domain part of the From address, both lowercased at parse time. They are
	// read by thread-aware analysis.
	MessageIDDomain string
	FromDomain      string
	// Transit-chain header fields, all bounded at parse time and read-only
	// during the scanner fan-out. ReturnPath is the raw Return-Path value,
	// Received the parsed chain newest-first, and AuthServIDs the distinct
	// Authentication-Results authserv-ids seen (lowercased).
	ReturnPath  string
	Received    []ReceivedHop
	AuthServIDs []string
	To          string
	Date        time.Time
	SizeBytes   int64

	// Thread relationship signals derived from local scan history before the
	// scanner fan-out (see applyThreadContext). Scanners only read them.
	ThreadFirstContact         bool
	ThreadReplyToMismatch      bool
	ThreadSubjectMismatch      bool
	ThreadFabricatedReferences bool

	// Authentication headers (raw values from the message headers)
	SPFResult   string
	DKIMResult  string
	DMARCResult string

	// Header-derived authentication values. Only the FIRST
	// Authentication-Results header is parsed (RFC 8601 §5 requires it to be
	// the only one, and ingress must remove duplicates). These values are
	// attacker-controlled unless AuthResultsTrusted is true.
	HeaderSPF          string
	HeaderDKIM         string
	HeaderDMARC        string
	AuthResultsTrusted bool

	// Native verification results, filled by the authanalysis scanner when
	// the raw message and a sending IP are available. Verified* hold
	// pass/fail/softfail/neutral/none/temperror/permerror, DMARCPolicy the
	// published policy (none/quarantine/reject) and ARCPass whether a
	// structurally valid ARC chain is present (seals are not cryptographically
	// verified - see scanners/authverify_arc.go).
	VerifiedSPF   string
	VerifiedDKIM  string
	VerifiedDMARC string
	DMARCPolicy   string
	ARCPass       bool
	SPFDomain     string // domain SPF was evaluated for
	DKIMDomain    string // domain of the first valid DKIM signature

	// Extracted content
	TextBody    string
	HTMLBody    string
	URLs        []string // deduplicated, normalized
	QRURLs      []string // URLs decoded specifically from image attachments
	Attachments []Attachment
	SenderIPs   []net.IP // public IP from the newest trustworthy Received boundary

	HasExecutable  bool   // true if any attachment is an executable type
	WhitelistEntry string // set by pipeline if sender is whitelisted (bypass_scan=false)
	HadMIMEErrors  bool   // true if one or more MIME parts failed to parse (analysis may be incomplete)
}

var trackingParams = []string{
	"utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term",
	"fbclid", "gclid", "mc_eid", "yclid", "twclid",
}

// Parse builds an Email from raw RFC822 bytes and legacy IMAP metadata.
// It is retained as a compatibility wrapper around ParseMessage.
func Parse(raw []byte, accountName string, uid uint32, mailbox string, maxAttachmentBytes int64, trustedAuthservID string) (*Email, error) {
	ref := connectors.MessageRef{
		Provider:    connectors.ProviderIMAP,
		AccountName: accountName,
		FolderID:    mailbox,
		ExternalID:  fmt.Sprintf("%d", uid),
		LegacyUID:   uid,
	}
	return ParseMessage(raw, ref, maxAttachmentBytes, trustedAuthservID)
}

// ParseMessage builds an Email from raw RFC822 bytes and provider-neutral metadata.
// maxAttachmentBytes caps total in-memory attachment bytes; 0 means unlimited.
func ParseMessage(raw []byte, ref connectors.MessageRef, maxAttachmentBytes int64, trustedAuthservID string) (*Email, error) {
	if err := ref.Validate(); err != nil {
		return nil, err
	}
	mr, err := mail.CreateReader(bytes.NewReader(raw))
	if err != nil && !message.IsUnknownCharset(err) && !message.IsUnknownEncoding(err) {
		return nil, err
	}

	h := mr.Header
	email := &Email{
		Ref:           ref,
		Raw:           raw,
		AccountName:   ref.AccountName,
		IMAPUID:       ref.LegacyUID,
		IMAPMailbox:   ref.FolderID,
		SizeBytes:     int64(len(raw)),
		HadMIMEErrors: err != nil,
	}

	email.MessageID, _ = h.MessageID()
	email.Subject, _ = h.Subject()
	if from, err := h.AddressList("From"); err == nil && len(from) > 0 {
		email.From = from[0].String()
		email.FromAddress = strings.ToLower(strings.TrimSpace(from[0].Address))
		email.FromDisplayName = strings.TrimSpace(from[0].Name)
	}
	if replyTo, err := h.AddressList("Reply-To"); err == nil && len(replyTo) > 0 {
		email.ReplyTo = strings.ToLower(strings.TrimSpace(replyTo[0].Address))
	}
	email.InReplyTo = firstHeaderValue(h, "In-Reply-To")
	email.References = firstHeaderValue(h, "References")
	email.MessageIDDomain = domainFromAddress(email.MessageID)
	email.FromDomain = domainFromAddress(email.FromAddress)
	if to, err := h.AddressList("To"); err == nil {
		addrs := make([]string, len(to))
		for i, a := range to {
			addrs[i] = a.String()
		}
		email.To = strings.Join(addrs, ", ")
	}
	if date, err := h.Date(); err == nil {
		email.Date = date
	}

	email.HeaderSPF, email.HeaderDKIM, email.HeaderDMARC, email.AuthResultsTrusted =
		extractAuthResults(h, trustedAuthservID)
	// SPFResult/DKIMResult/DMARCResult are the values the rest of the system
	// treats as authentication. They are only populated from a header whose
	// authserv-id we trust; otherwise they stay "none" until native
	// verification (authanalysis) fills Verified*.
	if email.AuthResultsTrusted {
		email.SPFResult, email.DKIMResult, email.DMARCResult = email.HeaderSPF, email.HeaderDKIM, email.HeaderDMARC
	} else {
		email.SPFResult, email.DKIMResult, email.DMARCResult = "none", "none", "none"
	}

	// Transit-chain headers. Every value is attacker-controlled and may be
	// arbitrarily long or numerous, so collection is bounded here and the
	// headeranomaly scanner only sees the bounded result.
	email.ReturnPath = boundedHeaderValue(firstHeaderValue(h, "Return-Path"))
	var receivedHeaders []string
	fields := h.FieldsByKey("Received")
	for fields.Next() {
		if len(receivedHeaders) >= maxReceivedHeaders {
			break
		}
		value := boundedHeaderValue(fields.Value())
		receivedHeaders = append(receivedHeaders, value)
		email.Received = append(email.Received, parseReceivedHop(value))
	}
	// Extract the first public hop from newest Received headers to avoid trusting forged older headers
	if ip := util.ExtractSendingIP(receivedHeaders); ip != nil {
		email.SenderIPs = []net.IP{ip}
	}
	email.AuthServIDs = authservIDs(h)

	// Walk MIME parts
	const maxTotalBodyBytes = 20 * 1024 * 1024 // 20 MB aggregate inline body cap
	var totalAttachmentBytes int64
	var totalBodyBytes int64
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			email.HadMIMEErrors = true
			if part == nil {
				// go-message keeps the failed multipart reader in place, so
				// retrying the same reader would loop forever on truncated or
				// malformed MIME input. Treat the error as terminal.
				slog.Debug("MIME part error — stopping parse", "message", ref.SafeLogID(), "err", err)
				break
			}
			// Unknown charset/encoding: go-message returns a usable part
			// alongside the error, so read its body instead of dropping it.
			slog.Debug("MIME part error — reading usable part", "message", ref.SafeLogID(), "err", err)
		}

		switch ph := part.Header.(type) {
		case *mail.InlineHeader:
			ct, _, _ := ph.ContentType()
			remaining := maxTotalBodyBytes - totalBodyBytes
			if remaining <= 0 {
				slog.Debug("inline body aggregate cap reached, skipping part", "message", ref.SafeLogID())
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(part.Body, min(10*1024*1024, remaining)))
			totalBodyBytes += int64(len(body))
			switch {
			case strings.HasPrefix(ct, "text/plain"):
				email.TextBody += string(body)
			case strings.HasPrefix(ct, "text/html"):
				email.HTMLBody += string(body)
			}

		case *mail.AttachmentHeader:
			// Compute the per-attachment read budget so we never read past the total cap.
			budget := int64(50 * 1024 * 1024) // 50 MB hard per-attachment limit
			if maxAttachmentBytes > 0 {
				remaining := maxAttachmentBytes - totalAttachmentBytes
				if remaining <= 0 {
					slog.Debug("attachment total size cap reached, skipping remaining", "message", ref.SafeLogID())
					continue
				}
				if remaining < budget {
					budget = remaining
				}
			}
			att := buildAttachment(ph, part.Body, budget)
			if att != nil {
				totalAttachmentBytes += att.SizeBytes
				email.Attachments = append(email.Attachments, *att)
				if att.IsDangerous {
					email.HasExecutable = true
				}
			}
		}
	}

	email.URLs = extractURLs(email.TextBody, email.HTMLBody)
	if qrURLs := extractQRURLs(email.Attachments); len(qrURLs) > 0 {
		email.QRURLs = append(email.QRURLs, qrURLs...)
		seen := make(map[string]bool, len(email.URLs))
		for _, u := range email.URLs {
			seen[u] = true
		}
		for _, u := range qrURLs {
			if !seen[u] {
				seen[u] = true
				email.URLs = append(email.URLs, u)
			}
		}
	}
	return email, nil
}

func firstHeaderValue(h mail.Header, key string) string {
	fields := h.FieldsByKey(key)
	if fields.Next() {
		return strings.TrimSpace(fields.Value())
	}
	return ""
}

// Header parsing bounds. Received chains and Authentication-Results headers
// are attacker-controlled, so only a fixed prefix of each field and a fixed
// number of fields are ever inspected.
const (
	maxReceivedHeaders  = 20
	maxHeaderFieldBytes = 2048
	maxAuthServIDs      = 10
	maxReceivedIPs      = 8
	maxReceivedIPTokens = 64
)

// boundedHeaderValue trims and truncates one header value to
// maxHeaderFieldBytes without leaving a broken UTF-8 sequence.
func boundedHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) <= maxHeaderFieldBytes {
		return v
	}
	return strings.ToValidUTF8(v[:maxHeaderFieldBytes], "")
}

// receivedIPToken finds IP-shaped runs (with an optional "IPv6:" marker that
// some MTAs put inside the brackets). Rejecting non-addresses is left to
// net.ParseIP, so malformed input simply yields no IP.
var receivedIPToken = regexp.MustCompile(`(?i)(?:IPv6:)?[0-9a-f:.]+`)

// parseReceivedHop parses one Received header into its claimed hosts, IP
// literals and timestamp. Any component that cannot be parsed is left zero.
func parseReceivedHop(raw string) ReceivedHop {
	raw = boundedHeaderValue(raw)
	hop := ReceivedHop{Raw: raw}
	hop.From = receivedClause(raw, "from")
	hop.By = receivedClause(raw, "by")
	hop.IPs = receivedIPs(raw)
	if i := strings.LastIndexByte(raw, ';'); i >= 0 {
		if date, err := netmail.ParseDate(strings.TrimSpace(raw[i+1:])); err == nil {
			hop.Date = date
		}
	}
	return hop
}

// receivedClause returns the token following key ("from" or "by") in a
// Received header, or "" when absent. Matching is case-insensitive over the
// original bytes: lowercasing a copy would shift offsets for non-ASCII input.
func receivedClause(raw, key string) string {
	for i := 0; i+len(key) <= len(raw); i++ {
		if !strings.EqualFold(raw[i:i+len(key)], key) {
			continue
		}
		beforeOK := i == 0 || isHeaderSpace(raw[i-1])
		after := i + len(key)
		afterOK := after < len(raw) && isHeaderSpace(raw[after])
		if !beforeOK || !afterOK {
			continue
		}
		pos := after
		for pos < len(raw) && (raw[pos] == ' ' || raw[pos] == '\t') {
			pos++
		}
		end := pos
		for end < len(raw) && raw[end] != ' ' && raw[end] != '\t' &&
			raw[end] != '(' && raw[end] != ';' && raw[end] != '\r' && raw[end] != '\n' {
			end++
		}
		return raw[pos:end]
	}
	return ""
}

func isHeaderSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// receivedIPs extracts at most maxReceivedIPs parsable IP literals from raw.
func receivedIPs(raw string) []net.IP {
	var ips []net.IP
	for _, token := range receivedIPToken.FindAllString(raw, maxReceivedIPTokens) {
		if len(token) >= 5 && strings.EqualFold(token[:5], "IPv6:") {
			token = token[5:]
		}
		token = strings.TrimRight(token, ".,")
		ip := net.ParseIP(token)
		if ip == nil {
			continue
		}
		ips = append(ips, ip)
		if len(ips) >= maxReceivedIPs {
			break
		}
	}
	return ips
}

// authservIDs returns the distinct, lowercased authserv-ids of every
// Authentication-Results header, bounded to maxAuthServIDs. More than one
// distinct id means the header set was not normalized in transit.
func authservIDs(h mail.Header) []string {
	seen := make(map[string]bool)
	var ids []string
	fields := h.FieldsByKey("Authentication-Results")
	for fields.Next() && len(ids) < maxAuthServIDs {
		id := strings.ToLower(authservID(boundedHeaderValue(fields.Value())))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids
}

// domainFromAddress returns the lowercased domain part of an address or
// Message-ID, or "" when none is present.
func domainFromAddress(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	at := strings.LastIndexByte(value, '@')
	if at < 0 {
		return ""
	}
	return strings.Trim(value[at+1:], "<>.,;: ")
}

func buildAttachment(h *mail.AttachmentHeader, body io.Reader, maxBytes int64) *Attachment {
	filename, _ := h.Filename()
	if filename == "" {
		ct, params, _ := h.ContentType()
		filename = params["name"]
		if filename == "" {
			filename = "attachment." + strings.Split(ct, "/")[len(strings.Split(ct, "/"))-1]
		}
	}

	raw, truncated, err := readAttachmentBody(body, maxBytes)
	if err != nil {
		return nil
	}

	ct, _, _ := h.ContentType()
	ext := strings.ToLower(fileExt(filename))
	detected, detectedExt := sniffAttachment(raw)

	att := &Attachment{
		Filename:          filename,
		ContentType:       util.SafeContentType(ct),
		DetectedType:      detected,
		DetectedExtension: detectedExt,
		Extension:         ext,
		SizeBytes:         int64(len(raw)),
		IsDangerous:       util.DangerousExtension(filename) || util.IsExecutable(ct) || sniffedExecutable(detected),
		TypeMismatch:      attachmentTypeMismatch(util.SafeContentType(ct), detected, truncated),
		Truncated:         truncated,
		Raw:               raw,
	}
	if !truncated {
		att.SHA256 = util.SHA256Hex(raw)
	}
	return att
}

// readAttachmentBody reads at most maxBytes from r. A non-zero maxBytes caps
// the read; it returns truncated=true when the body is longer than the budget
// (detected by reading one byte past it). maxBytes <= 0 means unlimited.
func readAttachmentBody(r io.Reader, maxBytes int64) (data []byte, truncated bool, err error) {
	if maxBytes <= 0 {
		data, err = io.ReadAll(r)
		return data, false, err
	}
	data, err = io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}

const maxURLsPerEmail = 100

// urlRegex matches absolute http(s) URLs. The scheme is matched
// case-insensitively because "HTTPS://" is a common extractor evasion.
var urlRegex = regexp.MustCompile(`(?i)https?://[^\s"'<>()\[\]]+`)

// protocolRelativeRegex matches "//host.tld/..." references in plain text. The
// authority must look like a host so ordinary "//" separators are not treated
// as URLs.
var protocolRelativeRegex = regexp.MustCompile(`//[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?\.[a-zA-Z]{2,}(?::\d+)?(?:[/?#][^\s"'<>()\[\]]*)?`)

// cssURLRegex matches url(...) references in inline styles and <style> blocks.
var cssURLRegex = regexp.MustCompile(`(?i)url\(\s*(?:'([^']*)'|"([^"]*)"|([^'"()\s]+))\s*\)`)

// htmlURIAttributes are the attributes that carry a single URL.
var htmlURIAttributes = []string{
	"href", "src", "action", "formaction", "poster", "background", "data",
}

func extractURLs(text, htmlBody string) []string {
	seen := make(map[string]bool)
	var urls []string

	addURL := func(raw string) bool {
		if len(urls) >= maxURLsPerEmail {
			return false
		}
		normalized := normalizeURL(raw)
		if normalized != "" && !seen[normalized] {
			seen[normalized] = true
			urls = append(urls, normalized)
		}
		// If this URL is a security gateway wrapper, also extract and add the real destination.
		// This ensures urlcheck, urlunshorten, and nrdcheck all see the true target URL.
		if decoded, ok := decodeSafeLink(raw); ok && decoded != "" {
			if dnorm := normalizeURL(decoded); dnorm != "" && !seen[dnorm] {
				if len(urls) >= maxURLsPerEmail {
					slog.Debug("URL cap reached, truncating extracted URLs")
					return false
				}
				seen[dnorm] = true
				urls = append(urls, dnorm)
			}
		}
		return true
	}

	// Plain text URLs. Iterate one match at a time so a hostile body with
	// millions of matches is never materialised into a single slice.
	eachRegexMatch(urlRegex, text, addURL)

	// Protocol-relative references in plain text default to https. Skip the
	// "//" that belongs to an already-matched absolute scheme.
	consumed := 0
	remaining := text
	for len(remaining) > 0 {
		loc := protocolRelativeRegex.FindStringIndex(remaining)
		if loc == nil {
			break
		}
		start := consumed + loc[0]
		if start == 0 || text[start-1] != ':' {
			if !addURL("https:" + remaining[loc[0]:loc[1]]) {
				break
			}
		}
		consumed += loc[1]
		remaining = remaining[loc[1]:]
	}

	// HTML attributes, srcset candidates and CSS url() references.
	// Protocol-relative references inherit the document's scheme.
	if len(urls) < maxURLsPerEmail {
		if doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlBody)); err == nil {
			scheme := htmlBaseScheme(doc)
			addResolved := func(raw string) bool {
				return addURL(resolveURLReference(raw, scheme))
			}
			capped := false
			doc.Find("[href],[src],[action],[formaction],[poster],[background],[data],[srcset],[style]").Each(func(_ int, s *goquery.Selection) {
				if capped {
					return
				}
				for _, attr := range htmlURIAttributes {
					if val, exists := s.Attr(attr); exists {
						if !addResolved(val) {
							capped = true
							return
						}
					}
				}
				if val, exists := s.Attr("srcset"); exists {
					if !addSrcsetURLs(val, addResolved) {
						capped = true
						return
					}
				}
				if val, exists := s.Attr("style"); exists {
					if !addCSSURLs(val, addResolved) {
						capped = true
						return
					}
				}
			})
			doc.Find("style").Each(func(_ int, s *goquery.Selection) {
				if capped {
					return
				}
				if !addCSSURLs(s.Text(), addResolved) {
					capped = true
				}
			})
			if capped {
				slog.Debug("URL cap reached in HTML body", "cap", maxURLsPerEmail)
			}
		}
	}

	return urls
}

// eachRegexMatch calls fn for each match in s without materialising the full
// match slice. It stops as soon as fn returns false.
func eachRegexMatch(re *regexp.Regexp, s string, fn func(string) bool) {
	for len(s) > 0 {
		loc := re.FindStringIndex(s)
		if loc == nil {
			return
		}
		if !fn(s[loc[0]:loc[1]]) {
			return
		}
		s = s[loc[1]:]
	}
}

// resolveURLReference returns an absolute http(s) URL for raw, or "" when raw
// is a relative reference that cannot be attributed to a host. Protocol-
// relative references ("//host/path") are resolved against scheme.
func resolveURLReference(raw, scheme string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "//") {
		if scheme == "" {
			scheme = "https"
		}
		return scheme + ":" + raw
	}
	if strings.Contains(raw, "://") {
		return raw
	}
	return ""
}

// htmlBaseScheme returns the scheme protocol-relative references should use:
// the first <base href> scheme when present, otherwise https.
func htmlBaseScheme(doc *goquery.Document) string {
	if href, ok := doc.Find("base[href]").First().Attr("href"); ok {
		if u, err := url.Parse(strings.TrimSpace(href)); err == nil && u.Scheme != "" {
			return strings.ToLower(u.Scheme)
		}
	}
	return "https"
}

// addSrcsetURLs extracts each candidate URL from a srcset attribute
// ("a.png 1x, b.png 2x"); descriptors are discarded.
func addSrcsetURLs(srcset string, add func(string) bool) bool {
	for _, candidate := range strings.Split(srcset, ",") {
		fields := strings.Fields(candidate)
		if len(fields) == 0 {
			continue
		}
		if !add(fields[0]) {
			return false
		}
	}
	return true
}

// addCSSURLs extracts url(...) references from a CSS snippet.
func addCSSURLs(css string, add func(string) bool) bool {
	ok := true
	eachRegexMatch(cssURLRegex, css, func(match string) bool {
		sub := cssURLRegex.FindStringSubmatch(match)
		for i := 1; i < len(sub); i++ {
			if sub[i] == "" {
				continue
			}
			if !add(sub[i]) {
				ok = false
				return false
			}
			break
		}
		return true
	})
	return ok
}

const qrMaxImageBytes = 2 * 1024 * 1024 // 2 MB

var qrImageMIMEs = map[string]bool{
	"image/png":  true,
	"image/jpeg": true,
	"image/jpg":  true,
	"image/gif":  true,
	"image/webp": true,
	"image/tiff": true,
	"image/bmp":  true,
}

func extractQRURLs(atts []Attachment) []string {
	reader := qrcode.NewQRCodeReader()
	var results []string

	for _, att := range atts {
		// The claimed type and the sniffed type are both considered: a QR is
		// worth decoding whatever the attachment says it is, and the sniffed
		// type catches images with a lying extension or Content-Type.
		if !qrImageMIMEs[normalizeMIME(att.ContentType)] && !qrImageMIMEs[normalizeMIME(att.DetectedType)] {
			continue
		}
		if att.SizeBytes > qrMaxImageBytes {
			continue
		}
		if len(att.Raw) == 0 {
			continue
		}

		// Reject oversized images before allocating the full bitmap (decompression-bomb protection).
		cfg, _, err := image.DecodeConfig(bytes.NewReader(att.Raw))
		if err != nil {
			continue
		}
		const maxImageDimension = 4096
		if cfg.Width > maxImageDimension || cfg.Height > maxImageDimension {
			slog.Debug("QR image too large, skipping", "width", cfg.Width, "height", cfg.Height)
			continue
		}

		img, _, err := image.Decode(bytes.NewReader(att.Raw))
		if err != nil {
			continue
		}

		bmp, err := gozxing.NewBinaryBitmapFromImage(img)
		if err != nil {
			continue
		}

		result, err := reader.Decode(bmp, nil)
		if err != nil {
			continue
		}

		text := strings.TrimSpace(result.GetText())
		if text == "" {
			continue
		}

		if !strings.HasPrefix(text, "http://") && !strings.HasPrefix(text, "https://") {
			continue
		}

		if norm := normalizeURL(text); norm != "" {
			results = append(results, norm)
		}
	}

	return results
}

func normalizeURL(rawURL string) string {
	// Strip trailing punctuation that may have been captured by the regex
	rawURL = strings.TrimRight(rawURL, ".,;:!?\"'")

	// Only lowercase scheme and host — path/query are case-sensitive per RFC 3986.
	// Lowercasing the full URL causes feed-lookup misses for entries with mixed-case paths.
	parsed, err := url.Parse(rawURL)
	if err == nil {
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		parsed.Host = strings.ToLower(parsed.Host)
		rawURL = parsed.String()
	}

	// Remove tracking parameters while preserving path/query case.
	idx := strings.IndexByte(rawURL, '?')
	if idx < 0 {
		return rawURL
	}
	base := rawURL[:idx]
	query := rawURL[idx+1:]

	var parts []string
	for _, kv := range strings.Split(query, "&") {
		key := kv
		if eq := strings.IndexByte(kv, '='); eq >= 0 {
			key = kv[:eq]
		}
		isTracking := false
		for _, tp := range trackingParams {
			if strings.EqualFold(key, tp) {
				isTracking = true
				break
			}
		}
		if !isTracking {
			parts = append(parts, kv)
		}
	}
	if len(parts) == 0 {
		return base
	}
	return base + "?" + strings.Join(parts, "&")
}

// extractAuthResults parses the FIRST Authentication-Results header (RFC 8601
// §5: a receiver must remove existing copies before adding its own, so only
// the first can be authoritative). The results are trusted only when the
// header's authserv-id matches trustedAuthservID; with no configured id every
// header is untrusted, because anyone can forge one.
func extractAuthResults(h mail.Header, trustedAuthservID string) (spf, dkim, dmarc string, trusted bool) {
	fields := h.FieldsByKey("Authentication-Results")
	if !fields.Next() {
		return "none", "none", "none", false
	}
	ar := fields.Value()
	trusted = trustedAuthservID != "" && strings.EqualFold(authservID(ar), trustedAuthservID)
	return authResultValue(ar, "spf"), authResultValue(ar, "dkim"), authResultValue(ar, "dmarc"), trusted
}

// authservID returns the authentication service identifier: the first token of
// the header, before any version number, whitespace or semicolon.
func authservID(header string) string {
	header = strings.TrimSpace(header)
	if i := strings.IndexAny(header, " \t;"); i >= 0 {
		return header[:i]
	}
	return header
}

// authResultValue returns the result keyword for mechanism (spf/dkim/dmarc)
// from one Authentication-Results header, or "none" when it is absent. Only
// clauses beginning with "mechanism=" are considered so properties such as
// "smtp.mailfrom=" or "header.d=" cannot be mistaken for a mechanism.
func authResultValue(header, mechanism string) string {
	for _, clause := range strings.Split(header, ";") {
		clause = strings.TrimSpace(clause)
		if len(clause) < len(mechanism)+1 || !strings.EqualFold(clause[:len(mechanism)], mechanism) || clause[len(mechanism)] != '=' {
			continue
		}
		value := strings.TrimSpace(clause[len(mechanism)+1:])
		if i := strings.IndexAny(value, " \t\r\n("); i >= 0 {
			value = value[:i]
		}
		if value == "" {
			return "none"
		}
		return strings.ToLower(value)
	}
	return "none"
}

func fileExt(filename string) string {
	idx := strings.LastIndexByte(filename, '.')
	if idx < 0 {
		return ""
	}
	return filename[idx:]
}

// maxSniffBytes bounds how much of an attachment is handed to content
// sniffing. Every format mimetype identifies has its signature in the first
// few hundred bytes; the cap only avoids copying a huge attachment.
const maxSniffBytes = 8192

// sniffAttachment returns the MIME type and filename extension detected from
// the attachment's magic bytes. It returns ("", "") for empty data.
func sniffAttachment(raw []byte) (mimeType, ext string) {
	if len(raw) == 0 {
		return "", ""
	}
	if len(raw) > maxSniffBytes {
		raw = raw[:maxSniffBytes]
	}
	mt := mimetype.Detect(raw)
	return normalizeMIME(mt.String()), strings.ToLower(mt.Extension())
}

// normalizeMIME lowercases a media type and strips its parameters.
func normalizeMIME(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if idx := strings.IndexByte(v, ';'); idx >= 0 {
		v = strings.TrimSpace(v[:idx])
	}
	return v
}

func mimeTopLevel(v string) string {
	if idx := strings.IndexByte(v, '/'); idx >= 0 {
		return v[:idx]
	}
	return v
}

// genericContentTypes are claimed types that carry no information, so a
// differing sniffed type is not evidence of mislabelling.
var genericContentTypes = map[string]bool{
	"application/octet-stream": true,
	"binary/octet-stream":      true,
	"application/binary":       true,
	"application/x-download":   true,
	"application/unknown":      true,
	"application/x-unknown":    true,
}

// attachmentTypeMismatch reports whether the claimed Content-Type contradicts
// the type sniffed from the bytes. A generic claimed type never conflicts, and
// text/* may sniff as any other text/* subtype because mail clients routinely
// label HTML as plain text. Otherwise the types conflict when the top-level
// media type differs (text/plain that is really a PE executable, image/png
// that is really a ZIP) or when the bytes are a strong structural type the
// claimed type does not describe. Truncated attachments are exempt from the
// second rule: sniffing only saw a prefix, so a container may be misread.
func attachmentTypeMismatch(claimed, detected string, truncated bool) bool {
	claimed, detected = normalizeMIME(claimed), normalizeMIME(detected)
	if claimed == "" || detected == "" || claimed == detected {
		return false
	}
	if genericContentTypes[claimed] {
		return false
	}
	if strings.HasPrefix(claimed, "text/") && strings.HasPrefix(detected, "text/") {
		return false
	}
	if mimeTopLevel(claimed) != mimeTopLevel(detected) {
		return true
	}
	return !truncated && strongContentTypes[detected]
}

// strongContentTypes are sniffed types with a structural signature that
// decides how the file must be handled. When one is detected, a different
// claimed type is a mislabel even if both types are application/*.
var strongContentTypes = map[string]bool{
	"application/zip":                               true,
	"application/x-ole-storage":                     true,
	"application/pdf":                               true,
	"application/gzip":                              true,
	"application/x-rar-compressed":                  true,
	"application/x-7z-compressed":                   true,
	"application/x-tar":                             true,
	"application/vnd.microsoft.portable-executable": true,
	"application/x-elf":                             true,
	"application/x-executable":                      true,
	"application/x-sharedlib":                       true,
	"application/x-mach-binary":                     true,
}

// sniffedExecutable reports whether the sniffed type is native executable
// code. It extends util.IsExecutable with the ELF and Mach-O types mimetype
// reports, which a claimed extension or Content-Type never reveals.
func sniffedExecutable(mimeType string) bool {
	if util.IsExecutable(mimeType) {
		return true
	}
	switch mimeType {
	case "application/x-elf", "application/x-sharedlib", "application/x-object",
		"application/x-coredump", "application/x-mach-binary":
		return true
	}
	return false
}

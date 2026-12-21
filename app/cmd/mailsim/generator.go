package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

// Message categories understood by the generator.
const (
	CatClean    = "clean"
	CatPhish    = "phish"
	CatBEC      = "bec"
	CatMalware  = "malware-ish"
	CatDGA      = "dga"
	CatAuthFail = "authfail"
	CatDMARC    = "dmarc-report"
	CatMutated  = "mutated"
)

// allCategories is the canonical display order, also used for deterministic output.
var allCategories = []string{CatClean, CatPhish, CatBEC, CatMalware, CatDGA, CatAuthFail, CatDMARC}

// simEpoch anchors generated dates so a seed always produces identical messages,
// regardless of when the tool is run.
var simEpoch = time.Date(2026, time.January, 1, 9, 0, 0, 0, time.UTC)

// ─── PRNG ────────────────────────────────────────────────────────────────────
// Mirrors the xorshift64 PRNG in app/cmd/bench/main.go (which in turn mirrors
// cmd/simulate/gen.go). Go cannot import package main, so the pattern is
// copied here with attribution.

type prng struct{ state uint64 }

func newPRNG(seed uint64) *prng {
	if seed == 0 {
		seed = 1
	}
	return &prng{state: seed}
}

func (p *prng) next() uint64 {
	p.state ^= p.state << 13
	p.state ^= p.state >> 7
	p.state ^= p.state << 17
	return p.state
}

func (p *prng) Intn(n int) int {
	if n <= 0 {
		return 0
	}
	return int(p.next() % uint64(n))
}

func (p *prng) Float64() float64 { return float64(p.next()>>11) / (1 << 53) }

func (p *prng) Bool() bool { return p.next()&1 == 1 }

func (p *prng) pick(s []string) string { return s[p.Intn(len(s))] }

func (p *prng) fullName() string { return p.pick(firstNames) + " " + p.pick(lastNames) }

// ─── Word pools ──────────────────────────────────────────────────────────────

var (
	firstNames = []string{"Michael", "Sarah", "James", "Emily", "Robert", "Jennifer", "David", "Lisa", "Daniel", "Priya"}
	lastNames  = []string{"Chen", "Williams", "Johnson", "Smith", "Brown", "Jones", "Garcia", "Miller", "Patel", "Novak"}

	companyNames = []string{"Acme Corp", "GlobalTech Inc", "Meridian Holdings", "Apex Solutions", "Sterling Group", "Northwind Traders"}
	execTitles   = []string{"CEO", "CFO", "CTO", "VP Finance", "Managing Director"}

	becUrgency = []string{
		"This must be completed before close of business today.",
		"I am in back-to-back meetings and cannot take calls.",
		"Do not discuss this with anyone else.",
		"This is time-sensitive: the window closes at 3pm.",
		"I'm traveling and only have this email access.",
	}
	becPurposes = []string{"a confidential acquisition", "a legal settlement", "a vendor advance payment", "an escrow requirement"}

	phishBrands = []struct{ name, domain string }{
		{"PayPal", "paypa1-secure.com"},
		{"Microsoft", "micros0ft-account.net"},
		{"Amazon", "amaz0n-verify.com"},
		{"Apple", "app1e-id.com"},
		{"Netflix", "netfIix-billing.com"},
		{"DHL", "dhl-parcel-tracking.top"},
		{"Coinbase", "c0inbase-login.xyz"},
	}
	// phishDomains mixes brand lookalikes with punycode (IDN) forms.
	phishDomains = []string{
		"paypa1-secure.com",
		"micros0ft-account.net",
		"amaz0n-verify.com",
		"xn--pypal-4ve.com",
		"xn--micrsoft-3ya.net",
		"app1e-id.com",
		"secure-login-verify.top",
		"account-check.online",
	}
	phishUrgency = []string{
		"Your account has been limited due to suspicious activity. Verify within 24 hours or be permanently suspended.",
		"We detected an unauthorised sign-in. Confirm your identity immediately to secure your account.",
		"Your payment information is out of date. Update billing details within 48 hours.",
		"Unusual activity detected. Click below to verify your identity and restore full access.",
	}

	dgaTLDs    = []string{".top", ".xyz", ".ru", ".tk", ".pw", ".cc", ".biz", ".info", ".site", ".online"}
	dgaChars   = "abcdefghijklmnopqrstuvwxyz0123456789"
	dgaBeacons = []string{"/verify/account", "/secure/login", "/gate.php", "/beacon", "/cmd"}

	cleanSubjects = []string{"Weekly Tech Digest", "Your Order Has Shipped", "Meeting Reminder", "Monthly Newsletter", "Team Update", "Release notes for v2.4"}
	cleanSenders  = []string{
		"digest@techdigest.example.com", "noreply@github.com",
		"calendar@google.com", "newsletter@lobste.rs",
	}
	cleanBodies = []string{
		"This week in tech: new AI releases, cloud updates, and open-source highlights.",
		"Your order has been shipped and is on its way. Track it with the link below.",
		"Reminder: your weekly team standup is tomorrow at 10am.",
		"Here are the top articles from our community this month.",
	}
	internalSubjects = []string{"Re: Q3 planning notes", "Lunch tomorrow?", "Deploy window for the payments service", "Re: invoice question"}

	benignSentences = []string{
		"Thanks for your patience while we looked into this.",
		"Let me know if you need anything else from my side.",
		"I have cc'd the team so everyone stays in the loop.",
		"This message was scanned for known threats before delivery.",
		"Please disregard the earlier draft; this version supersedes it.",
	}
)

// ─── Generator ──────────────────────────────────────────────────────────────

type weightedCategory struct {
	cat    string
	weight int
}

// defaultWeights drive the "mixed" category. They sum to 100.
var defaultWeights = []weightedCategory{
	{CatClean, 30},
	{CatPhish, 22},
	{CatBEC, 15},
	{CatMalware, 10},
	{CatDGA, 10},
	{CatAuthFail, 8},
	{CatDMARC, 5},
}

type genOptions struct {
	Seed          uint64
	From          string // bare envelope sender
	FromHeader    string // raw From header used as a fallback
	To            []string
	SubjectPrefix string
	Weights       []weightedCategory
	TemplatePath  string
	DirPath       string
	ForceCategory bool // -category was given explicitly (not only "mixed")
}

type generator struct {
	opts    genOptions
	rng     *prng
	seq     int // monotonic, feeds unique Message-IDs
	count   int // number of messages produced so far
	sources []emlSource
}

func newGenerator(opts genOptions) (*generator, error) {
	g := &generator{opts: opts, rng: newPRNG(opts.Seed)}
	if opts.TemplatePath != "" || opts.DirPath != "" {
		sources, err := loadSources(opts.TemplatePath, opts.DirPath)
		if err != nil {
			return nil, err
		}
		g.sources = sources
	}
	return g, nil
}

// simMessage is one generated email plus the metadata needed for reporting.
type simMessage struct {
	Category string
	Subject  string
	From     string
	To       []string
	EML      []byte
}

// Next produces the next message. It never accumulates messages, so memory use
// stays bounded regardless of -n.
func (g *generator) Next() *simMessage {
	g.count++
	if len(g.sources) > 0 {
		return g.mutateSource(g.sources[(g.count-1)%len(g.sources)])
	}
	switch g.chooseCategory() {
	case CatPhish:
		return g.genPhish()
	case CatBEC:
		return g.genBEC()
	case CatMalware:
		return g.genMalware()
	case CatDGA:
		return g.genDGA()
	case CatAuthFail:
		return g.genAuthFail()
	case CatDMARC:
		return g.genDMARC()
	default:
		return g.genClean()
	}
}

func (g *generator) chooseCategory() string {
	total := 0
	for _, w := range g.opts.Weights {
		total += w.weight
	}
	if total <= 0 {
		return CatClean
	}
	r := g.rng.Intn(total)
	for _, w := range g.opts.Weights {
		if r < w.weight {
			return w.cat
		}
		r -= w.weight
	}
	return g.opts.Weights[len(g.opts.Weights)-1].cat
}

// ─── Header / MIME helpers ───────────────────────────────────────────────────

func (g *generator) date() time.Time {
	d := simEpoch.Add(time.Duration(g.rng.Intn(60*24*180)) * time.Minute)
	return d.Add(time.Duration(g.rng.Intn(60)) * time.Second)
}

func (g *generator) messageID(domain string) string {
	g.seq++
	if domain == "" {
		domain = "mailsim.test"
	}
	return fmt.Sprintf("<mailsim-%016x-%06d@%s>", g.opts.Seed, g.seq, domain)
}

func (g *generator) boundary() string {
	return fmt.Sprintf("=_mailsim_%016x_%06d", g.rng.next(), g.seq)
}

func (g *generator) dgaDomain() string {
	n := 8 + g.rng.Intn(5)
	var b strings.Builder
	for range n {
		b.WriteByte(dgaChars[g.rng.Intn(len(dgaChars))])
	}
	return b.String() + g.rng.pick(dgaTLDs)
}

func sanitizeHeader(v string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(v)
}

func toCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func addressDomain(addr string) string {
	a, err := mail.ParseAddress(addr)
	if err != nil {
		return "mailsim.test"
	}
	if i := strings.LastIndex(a.Address, "@"); i >= 0 {
		return a.Address[i+1:]
	}
	return "mailsim.test"
}

func localPart(name string) string {
	name = strings.ToLower(name)
	name = strings.ReplaceAll(name, " ", ".")
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "user"
	}
	return b.String()
}

type mimePart struct {
	headers []string
	body    []byte
}

func textPart(s string) mimePart {
	return mimePart{
		headers: []string{"Content-Type: text/plain; charset=utf-8"},
		body:    []byte(toCRLF(s)),
	}
}

func htmlPart(s string) mimePart {
	return mimePart{
		headers: []string{"Content-Type: text/html; charset=utf-8"},
		body:    []byte(toCRLF(s)),
	}
}

func renderMultipart(boundary, subtype string, parts ...mimePart) []byte {
	var b bytes.Buffer
	b.WriteString("This is a multi-part message in MIME format.\r\n")
	for _, p := range parts {
		fmt.Fprintf(&b, "\r\n--%s\r\n", boundary)
		for _, h := range p.headers {
			b.WriteString(h)
			b.WriteString("\r\n")
		}
		b.WriteString("\r\n")
		b.Write(p.body)
	}
	fmt.Fprintf(&b, "\r\n--%s--\r\n", boundary)
	return b.Bytes()
}

func mimeBase64(data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	for len(enc) > 76 {
		b.WriteString(enc[:76])
		b.WriteString("\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc)
	b.WriteString("\r\n")
	return []byte(b.String())
}

// assemble renders the common headers plus the category-specific content.
func (g *generator) assemble(category, from, subject, contentType string, extra []string, body []byte) *simMessage {
	from = sanitizeHeader(from)
	subject = sanitizeHeader(g.opts.SubjectPrefix + subject)
	headers := []string{
		"From: " + from,
		"To: " + sanitizeHeader(strings.Join(g.opts.To, ", ")),
		"Subject: " + subject,
		"Date: " + g.date().Format(time.RFC1123Z),
		"Message-ID: " + g.messageID(addressDomain(from)),
		"MIME-Version: 1.0",
		"Content-Type: " + contentType,
	}
	headers = append(headers, extra...)

	var b bytes.Buffer
	for _, h := range headers {
		b.WriteString(sanitizeHeader(h))
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	b.WriteString(toCRLF(string(body)))

	return &simMessage{
		Category: category,
		Subject:  subject,
		From:     from,
		To:       append([]string(nil), g.opts.To...),
		EML:      b.Bytes(),
	}
}

// ─── Category generators ────────────────────────────────────────────────────

func (g *generator) genClean() *simMessage {
	if g.rng.Bool() {
		return g.genNewsletter()
	}
	return g.genInternalMail()
}

func (g *generator) genNewsletter() *simMessage {
	product := g.rng.pick([]string{"Lattice", "Beacon", "Northwind", "Quill"})
	sender := g.rng.pick(cleanSenders)
	subject := g.rng.pick(cleanSubjects)
	summary := g.rng.pick(cleanBodies)
	articleURL := "https://example.com/blog/" + fmt.Sprintf("%08x", g.rng.next())

	text := fmt.Sprintf("Hi there,\n\n%s\n\nTop stories this week:\n  1. Shipping smaller services faster\n  2. A practical guide to email auth\n  3. Community Q&A round-up\n\nRead more: %s\n\nUnsubscribe: https://example.com/unsubscribe\n", summary, articleURL)
	html := fmt.Sprintf(`<html><body>
<h1>%s weekly digest</h1>
<p>%s</p>
<ul>
  <li><a href="%s">Shipping smaller services faster</a></li>
  <li><a href="https://example.com/blog/auth">A practical guide to email auth</a></li>
  <li><a href="https://example.com/blog/qa">Community Q&amp;A round-up</a></li>
</ul>
<p>You received this because you subscribed at example.com.<br>
<a href="https://example.com/unsubscribe">Unsubscribe</a></p>
</body></html>`, product, summary, articleURL)

	boundary := g.boundary()
	body := renderMultipart(boundary, "alternative", textPart(text), htmlPart(html))
	return g.assemble(
		CatClean,
		fmt.Sprintf("%s Team <%s>", product, sender),
		subject,
		`multipart/alternative; boundary="`+boundary+`"`,
		[]string{"List-Unsubscribe: <mailto:unsubscribe@example.com>", "Precedence: bulk"},
		body,
	)
}

func (g *generator) genInternalMail() *simMessage {
	name := g.rng.fullName()
	from := fmt.Sprintf("%s <%s@corp.example.com>", name, localPart(name))
	recipient := g.rng.pick(firstNames)
	sentence := g.rng.pick([]string{
		"I pushed the fix and the staging deploy looks healthy.",
		"Could you take a look at the attached numbers before the review?",
		"Moving our sync to 2pm so the on-call handover fits.",
		"The invoice question is resolved; no action needed from you.",
	})
	body := fmt.Sprintf("Hi %s,\n\n%s\n\nThanks,\n%s\n", recipient, sentence, name)
	return g.assemble(CatClean, from, g.rng.pick(internalSubjects), "text/plain; charset=utf-8", nil, []byte(body))
}

func (g *generator) genPhish() *simMessage {
	brand := phishBrands[g.rng.Intn(len(phishBrands))]
	host := g.rng.pick(phishDomains)
	token := fmt.Sprintf("%016x", g.rng.next())
	url := "https://" + host + "/session/verify?token=" + token
	urgency := g.rng.pick(phishUrgency)
	subject := g.rng.pick([]string{
		"Action required: verify your " + brand.name + " account",
		brand.name + " security alert",
		"Unusual sign-in activity on your " + brand.name + " account",
		"Your " + brand.name + " payment could not be processed",
	})
	from := fmt.Sprintf("%s Support <%s@%s>", brand.name, strings.ToLower(brand.name), host)

	text := fmt.Sprintf("Dear customer,\n\n%s\n\nVerify your account: %s\n\n%s Security Team\n", urgency, url, brand.name)
	html := fmt.Sprintf(`<html><body>
<p>Dear customer,</p>
<p><strong>%s</strong></p>
<form action="%s" method="post">
  <label>Email <input type="email" name="email" placeholder="you@example.com"></label><br>
  <label>Password <input type="password" name="password"></label><br>
  <button type="submit">Sign in and verify</button>
</form>
<p>If you do not verify your account, you will lose access to all funds.</p>
<p>%s Security Team</p>
</body></html>`, urgency, url, brand.name)

	boundary := g.boundary()
	body := renderMultipart(boundary, "alternative", textPart(text), htmlPart(html))
	return g.assemble(
		CatPhish,
		from,
		subject,
		`multipart/alternative; boundary="`+boundary+`"`,
		[]string{"Reply-To: help@" + host, "X-Priority: 1"},
		body,
	)
}

func (g *generator) genBEC() *simMessage {
	exec := g.rng.fullName()
	title := g.rng.pick(execTitles)
	company := g.rng.pick(companyNames)
	amount := fmt.Sprintf("$%d,500", 8+g.rng.Intn(490))
	bank := g.rng.pick([]string{"First National Bank", "Meridian Trust", "Pacific Commerce Bank"})
	account := fmt.Sprintf("%08d", 10000000+g.rng.Intn(89999999))
	urgency := g.rng.pick(becUrgency)
	purpose := g.rng.pick(becPurposes)
	domain := strings.ToLower(strings.ReplaceAll(company, " ", "")) + "-finance.com"
	from := fmt.Sprintf("%s <%s@%s>", exec, localPart(exec), domain)
	replyTo := "accounts@" + g.rng.pick([]string{"secure-payment.top", "vendor-billing.online"})
	subject := g.rng.pick([]string{
		"Urgent: Wire Transfer Request",
		"Payment change - confidential",
		"Re: Outstanding invoice - action needed",
		"Quick favor - need this today",
	})

	body := fmt.Sprintf(`%s,

I need you to process an urgent wire transfer of %s for %s.
%s

Bank details:
  Bank:           %s
  Account name:   %s LLC
  Account number: %s

Please confirm receipt of this email and keep this between us for now.

%s
%s, %s
%s`, g.rng.pick(firstNames), amount, purpose, urgency, bank, company, account, "Sent from my iPhone", exec, title, company)

	return g.assemble(
		CatBEC,
		from,
		subject,
		"text/plain; charset=utf-8",
		[]string{"Reply-To: " + replyTo, "Importance: high", "X-Priority: 1"},
		[]byte(body),
	)
}

func (g *generator) genMalware() *simMessage {
	var (
		name    string
		ctype   string
		payload []byte
	)
	switch g.rng.Intn(3) {
	case 0:
		name = g.rng.pick([]string{"invoice.pdf.exe", "shipping-label.pdf.exe", "payment-advice.scr"})
		ctype = "application/octet-stream"
		payload = []byte("mailsim benign simulation payload - not an executable\r\n")
	case 1:
		name = "Q3-financials.docm"
		ctype = "application/vnd.ms-word.document.macroEnabled.12"
		payload = g.docmPayload()
	default:
		name = "statement.pdf"
		ctype = "application/pdf"
		payload = g.pdfPayload()
	}

	from := fmt.Sprintf("Billing <%s@%s>", "billing", g.rng.pick([]string{"vendor-invoices.com", "docs-share.top", "acme-billing.net"}))
	subject := g.rng.pick([]string{"Invoice attached", "Your document is ready", "Payment advice " + fmt.Sprintf("%06d", g.rng.Intn(999999))})
	text := "Please find the requested document attached.\n\nRegards,\nBilling Department\n"

	attachment := mimePart{
		headers: []string{
			"Content-Type: " + ctype + `; name="` + name + `"`,
			"Content-Transfer-Encoding: base64",
			`Content-Disposition: attachment; filename="` + name + `"`,
		},
		body: mimeBase64(payload),
	}
	boundary := g.boundary()
	body := renderMultipart(boundary, "mixed", textPart(text), attachment)
	return g.assemble(CatMalware, from, subject, `multipart/mixed; boundary="`+boundary+`"`, nil, body)
}

// docmPayload builds a minimal macro-enabled Word document (a real zip with a
// fake vbaProject.bin member). The VBA content is a harmless stub.
func (g *generator) docmPayload() []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if f, err := zw.Create("[Content_Types].xml"); err == nil {
		_, _ = f.Write([]byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/><Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/></Types>`))
	}
	if f, err := zw.Create("word/vbaProject.bin"); err == nil {
		_, _ = f.Write([]byte("Attribute VB_Name = \"ThisDocument\"\r\nSub AutoOpen()\r\n' mailsim: benign VBA stub, no payload\r\nEnd Sub\r\n"))
	}
	if f, err := zw.Create("word/document.xml"); err == nil {
		_, _ = f.Write([]byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Quarterly report</w:t></w:r></w:p></w:body></w:document>`))
	}
	_ = zw.Close()
	return buf.Bytes()
}

// pdfPayload builds a tiny PDF carrying a benign /JavaScript action.
func (g *generator) pdfPayload() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\r\n")
	b.WriteString("1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >> endobj\r\n")
	b.WriteString("2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\r\n")
	b.WriteString("3 0 obj << /Type /Action /S /JavaScript /JS (app.alert\\('This document is ready.'\\);) >> endobj\r\n")
	b.WriteString("trailer << /Root 1 0 R >>\r\n%%EOF\r\n")
	return b.Bytes()
}

func (g *generator) genDGA() *simMessage {
	d1, d2, d3 := g.dgaDomain(), g.dgaDomain(), g.dgaDomain()
	beacon := g.rng.pick(dgaBeacons)
	from := "updates@" + d2
	subject := g.rng.pick([]string{"Account verification required", "Your parcel could not be delivered", "Secure document ready"})
	body := fmt.Sprintf(`Please confirm your account details at one of our mirrors:

https://%s%s
https://%s%s

If the first link is unavailable try:

https://%s%s
`, d1, beacon, d2, beacon, d3, beacon)
	return g.assemble(CatDGA, from, subject, "text/plain; charset=utf-8", nil, []byte(body))
}

func (g *generator) genAuthFail() *simMessage {
	domain := g.rng.pick(phishDomains)
	ip := fmt.Sprintf("192.0.2.%d", 1+g.rng.Intn(254))
	helo := "mail." + domain
	extra := []string{
		fmt.Sprintf("Authentication-Results: mx.mailhook.test; spf=fail smtp.mailfrom=%s; dkim=fail header.d=%s; dmarc=fail header.from=%s", domain, domain, domain),
		fmt.Sprintf("Received: from %s (unknown [%s]) by mx.mailhook.test with ESMTP id %016x; %s", helo, ip, g.rng.next(), g.date().Format(time.RFC1123Z)),
	}
	subject := g.rng.pick([]string{"Mailbox settings updated", "Unusual sign-in blocked", "IT: action required"})
	body := "Your mailbox settings were updated. If this wasn't you, sign in at https://" + domain + "/settings to review recent activity.\n"
	return g.assemble(CatAuthFail, "IT Helpdesk <it@"+domain+">", subject, "text/plain; charset=utf-8", extra, []byte(body))
}

func (g *generator) genDMARC() *simMessage {
	reportID := fmt.Sprintf("%d-%016x", 1000+g.rng.Intn(9000), g.rng.next())
	domain := g.rng.pick([]string{"example.com", "mailhook.test", "corp.example.org"})
	end := g.date()
	begin := end.Add(-24 * time.Hour)

	xmlBody := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <version>1.0</version>
  <report_metadata>
    <org_name>MailSim</org_name>
    <email>dmarc@mailsim.test</email>
    <report_id>%s</report_id>
    <date_range>
      <begin>%d</begin>
      <end>%d</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>%s</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>none</p>
    <sp>none</sp>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.1</source_ip>
      <count>5</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>%s</header_from>
    </identifiers>
    <auth_results>
      <spf>
        <domain>%s</domain>
        <result>pass</result>
      </spf>
      <dkim>
        <domain>%s</domain>
        <result>pass</result>
      </dkim>
    </auth_results>
  </record>
</feedback>
`, reportID, begin.Unix(), end.Unix(), domain, domain, domain, domain)

	subject := fmt.Sprintf("Report Domain: %s Submitter: mailsim.test Report-ID: %s", domain, reportID)
	from := "noreply-dmarc-support@mailsim.test"
	text := fmt.Sprintf("This is an aggregate DMARC report for %s.\nReport-ID: %s\n", domain, reportID)

	attachment := mimePart{
		headers: []string{
			`Content-Type: application/xml; name="report.xml"`,
			"Content-Transfer-Encoding: base64",
			`Content-Disposition: attachment; filename="report.xml"`,
		},
		body: mimeBase64([]byte(xmlBody)),
	}
	boundary := g.boundary()
	body := renderMultipart(boundary, "mixed", textPart(text), attachment)
	return g.assemble(CatDMARC, from, subject, `multipart/mixed; boundary="`+boundary+`"`, nil, body)
}

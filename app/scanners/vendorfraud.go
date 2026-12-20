package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/pipeline"
)

// VendorFraud detects supplier-invoice fraud: a payment request that arrives
// from an unexpected or lookalike vendor domain, a bank-detail change, a
// spoofed vendor display name, or a freemail mailbox pretending to invoice.
//
// Sender history comes from the org-scoped db.PriorCorrespondence helper (the
// same read-only lookup thread-aware BEC uses). When no database is available,
// or the lookup fails, the scanner degrades to body-only analysis instead of
// assuming first contact. Every indicator is a structured token so the verdict
// and policy layers can reason about the combination; nothing here mutates the
// message or fails on malformed input.
type VendorFraud struct {
	enabled atomic.Bool
	gdb     *db.DB
}

// VendorFraudSignal is one structured indicator stored in ScanResult.Matches.
type VendorFraudSignal struct {
	Type   string `json:"type"`
	Detail string `json:"detail,omitempty"`
}

const (
	vendorFraudMaxDetailRunes = 180
	vendorFraudMaxReferences  = 20
	vendorFraudProximity      = 80

	// vendorFraudBodyBudget bounds phrase matching on very large bodies. The
	// head carries the visible message and the tail carries appended payment
	// instructions; only the middle of a multi-megabyte body is skipped.
	vendorFraudBodyBudget = 1 << 20
	vendorFraudTailBudget = 64 << 10
)

// NewVendorFraud creates the scanner. gdb may be nil: history-based checks are
// then skipped and only body/sender analysis runs.
func NewVendorFraud(gdb *db.DB) *VendorFraud {
	s := &VendorFraud{gdb: gdb}
	s.enabled.Store(true)
	return s
}

func (s *VendorFraud) Name() string      { return "vendorfraud" }
func (s *VendorFraud) IsEnabled() bool   { return s.enabled.Load() }
func (s *VendorFraud) SetEnabled(v bool) { s.enabled.Store(v) }

func (s *VendorFraud) Scan(ctx context.Context, email *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if email == nil {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no message"}
	}
	if ctx.Err() != nil {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "context cancelled"}
	}

	body := strings.ToLower(vendorFraudBoundedBody(vendorFraudBodyText(email)))
	fromDomain := vendorFraudAddressDomain(email.FromDomain)
	if fromDomain == "" {
		fromDomain = vendorFraudAddressDomain(email.FromAddress)
	}
	display := strings.ToLower(strings.TrimSpace(email.FromDisplayName))

	invoiceLike := vendorInvoiceIntent(body)
	bankChange, bankDetail := vendorBankChangeWording(body, invoiceLike)
	urgentPayment := vendorUrgentPayment(body, invoiceLike)

	var signals []VendorFraudSignal
	seen := make(map[string]bool, 5)
	add := func(kind, detail string) {
		if seen[kind] {
			return
		}
		seen[kind] = true
		signals = append(signals, VendorFraudSignal{Type: kind, Detail: vendorFraudTruncate(detail, vendorFraudMaxDetailRunes)})
	}

	if bankChange {
		add("vendor_bank_change", bankDetail)
	}
	if invoiceLike && vendorFraudFreemail[fromDomain] {
		add("vendor_freemail_invoice", fmt.Sprintf("invoice/payment request from public mailbox domain %s", fromDomain))
	}
	if detail, ok := vendorDisplayNameSpoof(email, display); ok {
		add("vendor_display_name_spoof", detail)
	}

	// History is only consulted for invoice/payment traffic: it is the only
	// case where prior correspondence changes the meaning of the message.
	if invoiceLike {
		prior, historyOK := s.priorCorrespondence(email)
		switch {
		case historyOK:
			if !prior.SenderSeen && !prior.DomainSeen {
				add("vendor_first_contact_payment", fmt.Sprintf("first invoice/payment request from %s: no prior correspondence in this organization", vendorFraudOrDomain(fromDomain)))
			}
			if priorDomain, byDisplay, ok := vendorPriorDomainChange(display, fromDomain, prior.ThreadSenders); ok {
				add("vendor_domain_mismatch", fmt.Sprintf("sender domain %s differs from prior vendor domain %s", vendorFraudOrDomain(fromDomain), priorDomain))
				if byDisplay {
					add("vendor_display_name_spoof", fmt.Sprintf("display name %q matches prior vendor domain %s but sender domain is %s", vendorFraudTruncate(display, 60), priorDomain, vendorFraudOrDomain(fromDomain)))
				}
			}
		case email.ThreadFirstContact:
			// The pipeline already derived first contact from the same history
			// helper; reuse it when this scanner has no database handle.
			add("vendor_first_contact_payment", fmt.Sprintf("first invoice/payment request from %s (thread history)", vendorFraudOrDomain(fromDomain)))
		}
	}

	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no vendor fraud indicators"}
	}
	matches, _ := json.Marshal(signals)
	detail := signals[0].Detail
	if len(signals) > 1 {
		detail = fmt.Sprintf("%s (+%d more vendor indicators)", detail, len(signals)-1)
	}
	return pipeline.ScanResult{
		Scanner: s.Name(),
		Verdict: "suspicious",
		Score:   vendorFraudScore(signals, urgentPayment),
		Detail:  vendorFraudTruncate(detail, vendorFraudMaxDetailRunes),
		Matches: matches,
	}
}

// priorCorrespondence performs the bounded, org-scoped history lookup. It
// reports false when no database is configured, the message has no
// organization, or the lookup fails: callers must then skip history signals
// rather than assume first contact.
func (s *VendorFraud) priorCorrespondence(email *pipeline.Email) (db.PriorCorrespondence, bool) {
	if s.gdb == nil || email.Ref.OrganizationID == 0 {
		return db.PriorCorrespondence{}, false
	}
	sender := strings.TrimSpace(email.FromAddress)
	if sender == "" {
		sender = strings.TrimSpace(email.From)
	}
	refs := vendorReferenceIDs(email.InReplyTo, email.References)
	prior, err := s.gdb.PriorCorrespondence(email.Ref.OrganizationID, sender, refs, vendorFraudMaxReferences)
	if err != nil {
		return db.PriorCorrespondence{}, false
	}
	return prior, true
}

// vendorReferenceIDs extracts unique, bounded Message-IDs from In-Reply-To and
// References. It mirrors the pipeline's thread-reference parsing so the same
// thread history is visible here.
func vendorReferenceIDs(values ...string) []string {
	seen := make(map[string]bool, vendorFraudMaxReferences)
	ids := make([]string, 0, vendorFraudMaxReferences)
	for _, value := range values {
		for _, field := range strings.Fields(value) {
			id := strings.ToLower(strings.Trim(field, "<> \t\r\n,;"))
			if id == "" || len(id) > 320 || !strings.Contains(id, "@") || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
			if len(ids) == vendorFraudMaxReferences {
				return ids
			}
		}
	}
	return ids
}

// ── Body analysis ──────────────────────────────────────────────────────────

var vendorFraudHTMLBlock = regexp.MustCompile(`(?is)<(script|style)\b[^>]*>.*?</(script|style)\s*>`)

// vendorFraudBodyText returns the visible text of the message. HTML is stripped
// with a linear state machine; the body is never parsed into a DOM.
func vendorFraudBodyText(email *pipeline.Email) string {
	if email.HTMLBody == "" {
		return email.TextBody
	}
	stripped := vendorFraudHTMLToText(email.HTMLBody)
	if email.TextBody == "" {
		return stripped
	}
	return email.TextBody + "\n" + stripped
}

// vendorFraudBoundedBody keeps phrase matching inside a fixed work budget.
// Head and tail are kept so appended payment instructions are still seen.
func vendorFraudBoundedBody(s string) string {
	if len(s) <= vendorFraudBodyBudget {
		return s
	}
	return s[:vendorFraudBodyBudget] + "\n" + s[len(s)-vendorFraudTailBudget:]
}

func vendorFraudHTMLToText(s string) string {
	if s == "" {
		return ""
	}
	s = vendorFraudHTMLBlock.ReplaceAllString(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	inTag := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inTag {
			if c == '>' {
				inTag = false
			}
			continue
		}
		if c == '<' {
			inTag = true
			continue
		}
		b.WriteByte(c)
	}
	return html.UnescapeString(b.String())
}

var (
	vendorInvoiceTerms = []string{
		"invoice", "purchase order", "po number", "p.o. number", "remittance",
		"proforma", "amount due", "statement of account", "credit note",
	}
	vendorPaymentTerms = []string{
		"please pay", "payment due", "payment is due", "amount due",
		"amount outstanding", "pay the invoice", "pay this invoice", "pay invoice",
		"remit payment", "process payment", "wire transfer", "bank transfer",
		"transfer the funds", "payment terms", "net 30", "net 60", "due within",
		"outstanding balance", "payable",
	}
	vendorBankDetailTerms = []string{
		"iban", "account number", "account details", "bank details", "bank account",
		"sort code", "routing number", "swift code", "bic code", "beneficiary",
		"ach transfer", "ach payment", "direct deposit",
	}
	vendorBankChangePhrases = []string{
		"bank details have changed", "bank details changed", "bank details have been changed",
		"new bank details", "updated bank details", "change of bank", "change of account",
		"bank account has changed", "account number has changed", "new account number",
		"iban has changed", "new iban", "updated iban", "payment details have changed",
		"remittance details have changed", "new beneficiary", "use the new account",
		"wire to the new account", "update our bank",
	}
	vendorChangeStems  = []string{"chang", "updat", "new", "revis", "correct", "replac", "switch"}
	vendorUrgencyTerms = []string{
		"urgent", "asap", "immediately", "right away", "time sensitive", "end of day",
		"eod", "today", "overdue", "final notice", "past due", "before close of business",
		"as soon as possible",
	}
	vendorFraudFreemail = map[string]bool{
		"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true,
		"live.com": true, "yahoo.com": true, "aol.com": true, "icloud.com": true,
		"proton.me": true, "protonmail.com": true, "gmx.com": true, "mail.com": true,
	}
)

// vendorFirstTerm returns the first phrase present in text, or "".
func vendorFirstTerm(text string, terms []string) string {
	for _, term := range terms {
		if strings.Contains(text, term) {
			return term
		}
	}
	return ""
}

// vendorInvoiceIntent reports whether the body reads like an invoice or a
// payment request. A bare mention of "invoice" is not enough: it must come
// with a payment ask or bank details, so newsletters stay clean.
func vendorInvoiceIntent(lower string) bool {
	invoice := vendorFirstTerm(lower, vendorInvoiceTerms)
	payment := vendorFirstTerm(lower, vendorPaymentTerms)
	bank := vendorFirstTerm(lower, vendorBankDetailTerms)
	switch {
	case invoice != "" && (payment != "" || bank != ""):
		return true
	case payment != "" && bank != "":
		return true
	}
	return false
}

// vendorBankChangeWording detects a bank-detail change either from explicit
// wording or from a bank-detail term near a change term inside an
// invoice/payment request.
func vendorBankChangeWording(lower string, invoiceLike bool) (bool, string) {
	for _, phrase := range vendorBankChangePhrases {
		if strings.Contains(lower, phrase) {
			return true, "bank-detail change wording: " + phrase
		}
	}
	if !invoiceLike {
		return false, ""
	}
	for _, bank := range vendorBankDetailTerms {
		idx := strings.Index(lower, bank)
		if idx < 0 {
			continue
		}
		start := idx - vendorFraudProximity
		if start < 0 {
			start = 0
		}
		end := idx + len(bank) + vendorFraudProximity
		if end > len(lower) {
			end = len(lower)
		}
		window := lower[start:end]
		for _, change := range vendorChangeStems {
			if strings.Contains(window, change) {
				return true, fmt.Sprintf("%q near %q in an invoice/payment request", bank, change)
			}
		}
	}
	return false, ""
}

func vendorUrgentPayment(lower string, invoiceLike bool) bool {
	return invoiceLike && vendorFirstTerm(lower, vendorUrgencyTerms) != ""
}

// ── Sender identity ────────────────────────────────────────────────────────

var vendorFraudEmailPattern = regexp.MustCompile(`[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)

// vendorDisplayNameSpoof flags a display name that carries an address other
// than the sender's: "Acme Billing <billing@acme.com>" sent from another host.
func vendorDisplayNameSpoof(email *pipeline.Email, display string) (string, bool) {
	if display == "" {
		return "", false
	}
	if claimed := vendorFraudEmailPattern.FindString(display); claimed != "" && !strings.EqualFold(claimed, strings.TrimSpace(email.FromAddress)) {
		return fmt.Sprintf("display name claims %s but sender is %s", vendorFraudTruncate(claimed, 60), vendorFraudTruncate(email.FromAddress, 60)), true
	}
	return "", false
}

// vendorPriorDomainChange compares the sender with the participants of a
// referenced thread. It only reports a change when the prior domain is related
// to the current one (lookalike label) or the display name carries the prior
// vendor's brand, so an unrelated thread participant is not a mismatch.
func vendorPriorDomainChange(display, fromDomain string, senders []string) (priorDomain string, byDisplay bool, ok bool) {
	for _, sender := range senders {
		prior := vendorFraudAddressDomain(sender)
		if prior == "" || prior == fromDomain || vendorDomainsAligned(prior, fromDomain) {
			continue
		}
		byName := vendorBrandMatch(display, prior)
		if byName || vendorLookalikeDomain(prior, fromDomain) {
			return prior, byName, true
		}
	}
	return "", false, false
}

// vendorDomainsAligned reports whether a and b are the same domain or one is a
// subdomain of the other.
func vendorDomainsAligned(a, b string) bool {
	a, b = vendorFraudAddressDomain(a), vendorFraudAddressDomain(b)
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

// vendorLookalikeDomain reports whether two different domains share a brand
// label: "acme" vs "acme-billing" or "acme.com" vs "acme.net".
func vendorLookalikeDomain(a, b string) bool {
	la, lb := vendorRegistrableLabel(a), vendorRegistrableLabel(b)
	if len(la) < 4 || len(lb) < 4 {
		return false
	}
	return la == lb || strings.Contains(la, lb) || strings.Contains(lb, la)
}

// vendorRegistrableLabel returns the first label of a domain, stripped of
// hyphens: "acme-billing.example.com" → "acmebilling".
func vendorRegistrableLabel(domain string) string {
	domain = vendorFraudAddressDomain(domain)
	if i := strings.IndexByte(domain, '.'); i >= 0 {
		domain = domain[:i]
	}
	return strings.ReplaceAll(domain, "-", "")
}

// vendorBrandMatch reports whether the display name carries a brand label of
// domain. Generic mail-role words are ignored so "Billing" alone never links a
// display name to a domain.
func vendorBrandMatch(display, domain string) bool {
	normalized := vendorFraudNormalizeName(display)
	if normalized == "" {
		return false
	}
	labels := strings.Split(vendorFraudAddressDomain(domain), ".")
	if len(labels) > 1 {
		labels = labels[:len(labels)-1] // drop the TLD
	}
	// Multi-word brands are checked part by part: "acme-billing" matches a
	// display name carrying "Acme", while generic role words never link.
	for _, label := range labels {
		for _, part := range strings.Split(label, "-") {
			if len(part) >= 4 && !vendorFraudGenericLabels[part] && strings.Contains(normalized, part) {
				return true
			}
		}
	}
	return false
}

var vendorFraudGenericLabels = map[string]bool{
	"mail": true, "email": true, "billing": true, "invoice": true, "invoices": true,
	"accounts": true, "accounting": true, "payments": true, "payment": true,
	"finance": true, "support": true, "service": true, "services": true,
	"notifications": true, "noreply": true, "no-reply": true, "hello": true,
	"reply": true, "notify": true, "notification": true, "team": true,
}

func vendorFraudNormalizeName(value string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(value) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ── Helpers ────────────────────────────────────────────────────────────────

// vendorFraudAddressDomain returns the lowercased domain of an address or
// domain value, tolerating display names and angle brackets.
func vendorFraudAddressDomain(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if open := strings.LastIndexByte(value, '<'); open >= 0 {
		if close := strings.IndexByte(value[open:], '>'); close > 0 {
			value = value[open+1 : open+close]
		}
	}
	at := strings.LastIndexByte(value, '@')
	if at < 0 {
		return strings.Trim(value, "<>.,;: ")
	}
	return strings.Trim(value[at+1:], "<>.,;: ")
}

func vendorFraudOrDomain(domain string) string {
	if domain == "" {
		return "unknown domain"
	}
	return domain
}

func vendorFraudTruncate(value string, max int) string {
	return truncateGraphemes(value, max)
}

// ── Scoring ────────────────────────────────────────────────────────────────

// vendorFraudWeights ranks tokens on the 0-100 risk scale: a bank-detail
// change is the decisive payment-diversion indicator, a domain mismatch is a
// strong identity signal, and first contact alone stays a review-level flag.
var vendorFraudWeights = map[string]float64{
	"vendor_bank_change":           35,
	"vendor_domain_mismatch":       30,
	"vendor_display_name_spoof":    25,
	"vendor_freemail_invoice":      25,
	"vendor_first_contact_payment": 20,
}

func vendorFraudScore(signals []VendorFraudSignal, urgentPayment bool) float64 {
	seen := make(map[string]bool, len(signals))
	score := 0.0
	for _, signal := range signals {
		seen[signal.Type] = true
		weight := vendorFraudWeights[signal.Type]
		if weight == 0 {
			weight = 10
		}
		score += weight
	}
	// Urgency only amplifies an existing vendor signal; it never creates one.
	if urgentPayment {
		score += 10
	}
	if seen["vendor_bank_change"] && seen["vendor_domain_mismatch"] {
		score += 15
	}
	if seen["vendor_bank_change"] && seen["vendor_first_contact_payment"] {
		score += 10
	}
	if score > 100 {
		score = 100
	}
	return score
}

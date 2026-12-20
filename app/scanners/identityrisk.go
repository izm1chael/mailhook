package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"net/mail"
	"strings"
	"sync/atomic"
	"unicode"

	"github.com/izm1chael/mailhook/pipeline"
)

type IdentityRisk struct {
	protectedDomains []string
	vipNames         map[string]string // normalized display name -> authorised address/domain
	enabled          atomic.Bool
}

type IdentitySignal struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
}

func NewIdentityRisk(protectedDomains, vipIdentities []string) *IdentityRisk {
	s := &IdentityRisk{vipNames: map[string]string{}}
	s.enabled.Store(true)
	for _, d := range protectedDomains {
		d = normalizeDomain(d)
		if d != "" {
			s.protectedDomains = append(s.protectedDomains, d)
		}
	}
	for _, raw := range vipIdentities {
		name, authorised := parseVIP(raw)
		if name != "" {
			s.vipNames[normalizeName(name)] = strings.ToLower(authorised)
		}
	}
	return s
}
func (s *IdentityRisk) Name() string      { return "identityrisk" }
func (s *IdentityRisk) IsEnabled() bool   { return s.enabled.Load() }
func (s *IdentityRisk) SetEnabled(v bool) { s.enabled.Store(v) }
func (s *IdentityRisk) Scan(_ context.Context, email *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	var signals []IdentitySignal
	fromDomain := domainOf(email.FromAddress)
	if email.ReplyTo != "" && email.FromAddress != "" && !strings.EqualFold(email.ReplyTo, email.FromAddress) && domainOf(email.ReplyTo) != fromDomain {
		signals = append(signals, IdentitySignal{Type: "reply_to_mismatch", Detail: fmt.Sprintf("Reply-To domain %s differs from From domain %s", domainOf(email.ReplyTo), fromDomain)})
	}
	if vipAuth, ok := s.vipNames[normalizeName(email.FromDisplayName)]; ok && !authorisedSender(email.FromAddress, vipAuth) {
		signals = append(signals, IdentitySignal{Type: "executive_impersonation", Detail: fmt.Sprintf("executive/VIP display name %q used by unauthorised sender %s", email.FromDisplayName, email.FromAddress)})
	}
	for _, protected := range s.protectedDomains {
		if fromDomain == "" || fromDomain == protected || strings.HasSuffix(fromDomain, "."+protected) {
			continue
		}
		if domainSkeleton(fromDomain) == domainSkeleton(protected) || levenshtein(domainSkeleton(fromDomain), domainSkeleton(protected)) <= 1 {
			signals = append(signals, IdentitySignal{Type: "lookalike_domain", Detail: fmt.Sprintf("lookalike sender domain %s resembles protected domain %s", fromDomain, protected)})
		}
	}
	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no identity impersonation indicators"}
	}
	b, _ := json.Marshal(signals)
	verdict, score := "suspicious", float64(22*len(signals))
	for _, sig := range signals {
		if sig.Type == "executive_impersonation" || sig.Type == "lookalike_domain" {
			score = 65
			break
		}
	}
	return pipeline.ScanResult{Scanner: s.Name(), Verdict: verdict, Score: score, Detail: signals[0].Detail, Matches: b}
}

func parseVIP(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if a, err := mail.ParseAddress(raw); err == nil && a.Name != "" {
		return a.Name, a.Address
	}
	if parts := strings.SplitN(raw, "=", 2); len(parts) == 2 {
		return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	}
	return raw, ""
}
func authorisedSender(address, authorised string) bool {
	if authorised == "" {
		return false
	}
	if strings.HasPrefix(authorised, "@") {
		return domainOf(address) == strings.TrimPrefix(authorised, "@")
	}
	return strings.EqualFold(address, authorised)
}
func domainOf(address string) string {
	p := strings.LastIndex(address, "@")
	if p < 0 {
		return ""
	}
	return normalizeDomain(address[p+1:])
}
func normalizeDomain(d string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
}
func normalizeName(v string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(v) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
func domainSkeleton(v string) string {
	v = normalizeDomain(v)
	r := strings.NewReplacer("0", "o", "1", "l", "3", "e", "5", "s", "7", "t", "-", "")
	return r.Replace(v)
}
func levenshtein(a, b string) int {
	ar, br := []rune(a), []rune(b)
	prev := make([]int, len(br)+1)
	for j := range prev {
		prev[j] = j
	}
	for i, ra := range ar {
		cur := make([]int, len(br)+1)
		cur[0] = i + 1
		for j, rb := range br {
			cost := 0
			if ra != rb {
				cost = 1
			}
			cur[j+1] = min3(cur[j]+1, prev[j+1]+1, prev[j]+cost)
		}
		prev = cur
	}
	return prev[len(br)]
}
func min3(a, b, c int) int {
	if a < b && a < c {
		return a
	}
	if b < c {
		return b
	}
	return c
}

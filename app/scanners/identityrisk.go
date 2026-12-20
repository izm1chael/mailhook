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
	protectedDomains []protectedDomain
	vipNames         map[string]string // normalized display name -> authorised address/domain
	vipSkeletons     map[string]string // display-name skeleton -> normalized VIP display name
	enabled          atomic.Bool
}

// protectedDomain is a configured domain with its Unicode form and skeleton
// precomputed once, so scanning does not repeat that work per message.
type protectedDomain struct {
	raw      string
	decoded  string
	skeleton string
}

func (p protectedDomain) authorises(a domainAnalysis) bool {
	return domainMatches(a.raw, p.raw) || domainMatches(a.decoded, p.decoded)
}

func domainMatches(domain, protected string) bool {
	return domain != "" && protected != "" && (domain == protected || strings.HasSuffix(domain, "."+protected))
}

type IdentitySignal struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
}

func NewIdentityRisk(protectedDomains, vipIdentities []string) *IdentityRisk {
	s := &IdentityRisk{vipNames: map[string]string{}, vipSkeletons: map[string]string{}}
	s.enabled.Store(true)
	for _, d := range protectedDomains {
		d = normalizeDomain(d)
		if d == "" {
			continue
		}
		a := analyzeDomain(d)
		s.protectedDomains = append(s.protectedDomains, protectedDomain{raw: d, decoded: a.decoded, skeleton: a.skeleton})
	}
	for _, raw := range vipIdentities {
		name, authorised := parseVIP(raw)
		if name == "" {
			continue
		}
		normalized := normalizeName(name)
		s.vipNames[normalized] = strings.ToLower(authorised)
		s.vipSkeletons[unicodeSkeleton(normalized)] = normalized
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
	fromAnalysis := analyzeDomain(fromDomain)
	signals = append(signals, s.domainSignals(fromAnalysis, "sender")...)
	if email.ReplyTo != "" && email.FromAddress != "" && !strings.EqualFold(email.ReplyTo, email.FromAddress) && domainOf(email.ReplyTo) != fromDomain {
		replyDomain := domainOf(email.ReplyTo)
		signals = append(signals, IdentitySignal{Type: "reply_to_mismatch", Detail: fmt.Sprintf("Reply-To domain %s differs from From domain %s", replyDomain, fromDomain)})
		signals = append(signals, s.domainSignals(analyzeDomain(replyDomain), "reply-to")...)
	}
	if normalized := normalizeName(email.FromDisplayName); normalized != "" {
		signals = append(signals, s.displayNameSignals(email, normalized, fromAnalysis)...)
	}
	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no identity impersonation indicators"}
	}
	b, _ := json.Marshal(signals)
	return pipeline.ScanResult{Scanner: s.Name(), Verdict: "suspicious", Score: identityRiskScore(signals), Detail: signals[0].Detail, Matches: b}
}

// displayNameSignals checks a sender display name against configured VIP
// identities and protected-domain brands, both exactly and through the
// Unicode skeleton, and flags names that mix scripts suspiciously.
func (s *IdentityRisk) displayNameSignals(email *pipeline.Email, normalized string, from domainAnalysis) []IdentitySignal {
	skeleton := unicodeSkeleton(normalized)
	var signals []IdentitySignal
	authorisedVIP := false
	if vipAuth, ok := s.vipNames[normalized]; ok {
		if authorisedSender(email.FromAddress, vipAuth) {
			authorisedVIP = true
		} else {
			signals = append(signals, IdentitySignal{Type: "executive_impersonation", Detail: fmt.Sprintf("executive/VIP display name %q used by unauthorised sender %s", email.FromDisplayName, email.FromAddress)})
		}
	} else if vipName, ok := s.vipSkeletons[skeleton]; ok {
		if authorisedSender(email.FromAddress, s.vipNames[vipName]) {
			authorisedVIP = true
		} else {
			signals = append(signals, IdentitySignal{Type: "homoglyph_display_name", Detail: fmt.Sprintf("display name %q imitates VIP identity %q with Unicode homoglyphs", email.FromDisplayName, vipName)})
		}
	}
	if len(signals) == 0 && !authorisedVIP {
		for _, p := range s.protectedDomains {
			if p.authorises(from) {
				continue
			}
			label := p.decoded
			if i := strings.IndexByte(label, '.'); i > 0 {
				label = label[:i]
			}
			if skeleton == p.skeleton || skeleton == unicodeSkeleton(label) {
				signals = append(signals, IdentitySignal{Type: "homoglyph_display_name", Detail: fmt.Sprintf("display name %q imitates protected domain %q", email.FromDisplayName, p.raw)})
				break
			}
		}
	}
	if !authorisedVIP && len(signals) == 0 {
		if scripts := mixedScripts(email.FromDisplayName); len(scripts) > 0 {
			signals = append(signals, IdentitySignal{Type: "homoglyph_display_name", Detail: fmt.Sprintf("display name %q mixes scripts %s", email.FromDisplayName, strings.Join(scripts, ", "))})
		}
	}
	return signals
}

// domainSignals classifies one domain, preferring the strongest applicable
// signal: punycode/homoglyph match against a protected domain, then a
// suspicious script mix, then the legacy ASCII leetspeak/Levenshtein check.
func (s *IdentityRisk) domainSignals(a domainAnalysis, role string) []IdentitySignal {
	if a.raw == "" {
		return nil
	}
	for _, p := range s.protectedDomains {
		if p.authorises(a) {
			continue
		}
		if a.skeleton != "" && a.skeleton == p.skeleton {
			kind := "homoglyph_domain"
			if a.punycode {
				kind = "punycode_lookalike"
			}
			return []IdentitySignal{{Type: kind, Detail: fmt.Sprintf("%s domain %q resembles protected domain %q after Unicode skeleton normalization", role, a.raw, p.raw)}}
		}
	}
	if len(a.scripts) > 0 {
		return []IdentitySignal{{Type: "mixed_script_domain", Detail: fmt.Sprintf("%s domain %q mixes scripts %s", role, a.raw, strings.Join(a.scripts, ", "))}}
	}
	if !a.ascii {
		return nil
	}
	for _, p := range s.protectedDomains {
		if p.authorises(a) {
			continue
		}
		if domainSkeleton(a.decoded) == domainSkeleton(p.decoded) || levenshtein(domainSkeleton(a.decoded), domainSkeleton(p.decoded)) <= 1 {
			return []IdentitySignal{{Type: "lookalike_domain", Detail: fmt.Sprintf("lookalike sender domain %s resembles protected domain %s", a.raw, p.raw)}}
		}
	}
	return nil
}

// identityRiskScore ranks Unicode impersonation above the legacy ASCII
// lookalike checks while keeping the existing risk-point scale.
func identityRiskScore(signals []IdentitySignal) float64 {
	score := float64(22 * len(signals))
	for _, sig := range signals {
		severity := 0.0
		switch sig.Type {
		case "punycode_lookalike":
			severity = 90
		case "homoglyph_domain":
			severity = 80
		case "homoglyph_display_name":
			severity = 75
		case "mixed_script_domain":
			severity = 70
		case "executive_impersonation", "lookalike_domain":
			severity = 65
		}
		if severity > score {
			score = severity
		}
	}
	return score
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

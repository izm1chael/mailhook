package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/izm1chael/mailhook/pipeline"
)

// AuthAnalysis reports sender-authentication problems. Since MailHook
// verifies SPF/DKIM/DMARC itself (authverify.go), it consumes structured
// results only: native verification when it ran, otherwise the
// Authentication-Results values that ParseMessage accepted from a trusted
// authserv-id. Forged, untrusted header prose never influences the verdict.
type AuthAnalysis struct {
	enabled  atomic.Bool
	verifier *AuthVerifier
}

type AuthSignal struct {
	Mechanism string `json:"mechanism"`
	Result    string `json:"result"`
	Severity  string `json:"severity"`
	// Source is "verified" for MailHook's own check or "header" for a trusted
	// Authentication-Results value.
	Source string `json:"source,omitempty"`
}

func NewAuthAnalysis() *AuthAnalysis {
	s := &AuthAnalysis{}
	s.enabled.Store(true)
	s.verifier = NewAuthVerifier(AuthVerifierOptions{Timeout: 10 * time.Second})
	return s
}

// SetResolver injects the DNS resolver used by native verification. Tests
// pass a deterministic stub; production keeps the system resolver.
func (s *AuthAnalysis) SetResolver(resolver AuthResolver) { s.verifier.SetResolver(resolver) }

// SetVerifier replaces the verifier (tests).
func (s *AuthAnalysis) SetVerifier(verifier *AuthVerifier) { s.verifier = verifier }

func (s *AuthAnalysis) Name() string      { return "authanalysis" }
func (s *AuthAnalysis) IsEnabled() bool   { return s.enabled.Load() }
func (s *AuthAnalysis) SetEnabled(v bool) { s.enabled.Store(v) }

func (s *AuthAnalysis) Scan(ctx context.Context, e *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}

	verification := s.verify(ctx, e)

	effective := []struct {
		mechanism string
		result    string
		source    string
	}{
		{"spf", effectiveResult(e.VerifiedSPF, e.SPFResult), resultSource(e.VerifiedSPF)},
		{"dkim", effectiveResult(e.VerifiedDKIM, e.DKIMResult), resultSource(e.VerifiedDKIM)},
		{"dmarc", effectiveResult(e.VerifiedDMARC, e.DMARCResult), resultSource(e.VerifiedDMARC)},
	}

	var hits []AuthSignal
	for _, value := range effective {
		switch value.result {
		case "fail", "softfail", "permerror", "temperror":
			severity := "medium"
			if value.mechanism == "dmarc" && dmarcPolicyEnforcing(e.DMARCPolicy) {
				severity = "high"
			}
			hits = append(hits, AuthSignal{value.mechanism, value.result, severity, value.source})
		}
	}
	if len(hits) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no explicit authentication failure"}
	}

	b, _ := json.Marshal(hits)
	score := float64(12 * len(hits))
	if len(hits) == 3 {
		score = 42
	}
	if dmarcPolicyEnforcing(e.DMARCPolicy) {
		score += 10
		if score > 100 {
			score = 100
		}
	}
	detail := fmt.Sprintf("%d email authentication mechanism(s) failed", len(hits))
	if verification.DMARCPolicy != "" {
		detail += " (DMARC p=" + verification.DMARCPolicy + ")"
	}
	return pipeline.ScanResult{Scanner: s.Name(), Verdict: "suspicious", Score: score, Detail: detail, Matches: b}
}

// verify runs native SPF/DKIM/DMARC/ARC checks when the message is available
// and records them on the Email for downstream consumers (verdict, storage).
// It reports the verification so the caller can describe it.
func (s *AuthAnalysis) verify(ctx context.Context, e *pipeline.Email) AuthVerification {
	if s.verifier == nil || len(e.Raw) == 0 {
		return AuthVerification{}
	}
	verification := s.verifier.Verify(ctx, e)
	// Only this scanner writes these fields and no other scanner reads them
	// during the fan-out; the pipeline reads the Email after all scanners
	// have finished, so this write is properly synchronised by the wait group.
	e.VerifiedSPF = verification.SPF
	e.VerifiedDKIM = verification.DKIM
	e.VerifiedDMARC = verification.DMARC
	e.DMARCPolicy = verification.DMARCPolicy
	e.ARCPass = verification.ARC == "pass"
	e.SPFDomain = verification.SPFDomain
	e.DKIMDomain = verification.DKIMDomain
	return verification
}

// effectiveResult prefers a native verification result over a trusted
// Authentication-Results value. A "none" verification means nothing could be
// established, so the header value is still used as fallback.
func effectiveResult(verified, header string) string {
	if verified != "" && verified != "none" {
		return verified
	}
	if header != "" {
		return header
	}
	return "none"
}

func resultSource(verified string) string {
	if verified != "" && verified != "none" {
		return "verified"
	}
	return "header"
}

func dmarcPolicyEnforcing(policy string) bool {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "reject", "quarantine":
		return true
	}
	return false
}

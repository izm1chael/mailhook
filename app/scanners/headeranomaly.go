package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/util"
)

// HeaderAnomaly looks for forged or malformed transit metadata in the
// envelope headers: Return-Path/From disagreement, Message-ID domain
// disagreement, Received-chain inconsistencies (private relay hops,
// non-monotonic or future timestamps, missing chain, mismatched HELO), multiple
// Authentication-Results authorities and a Date far from the Received stamps.
// It never mutates the message and never fails on garbage input.
type HeaderAnomaly struct {
	enabled atomic.Bool
}

// HeaderAnomalySignal is one structured indicator stored in
// ScanResult.Matches. Type is the machine-readable token.
type HeaderAnomalySignal struct {
	Type   string `json:"type"`
	Detail string `json:"detail,omitempty"`
}

const (
	headerAnomalyDetailRunes = 180
	headerClockTolerance     = 5 * time.Minute
	headerFutureTolerance    = 2 * time.Hour
	headerDateFutureTol      = 24 * time.Hour
	headerDatePastTol        = 7 * 24 * time.Hour
)

// headerAnomalyWeights ranks the tokens on the 0-100 risk scale.
var headerAnomalyWeights = map[string]float64{
	"header_return_path_mismatch":   40,
	"header_message_id_mismatch":    30,
	"header_received_private_ip":    50,
	"header_received_nonmonotonic":  25,
	"header_received_future":        30,
	"header_received_missing":       30,
	"header_received_helo_mismatch": 15,
	"header_authserv_multiple":      45,
	"header_date_skew":              25,
}

// NewHeaderAnomaly creates the scanner.
func NewHeaderAnomaly(cfg *config.Config) *HeaderAnomaly {
	s := &HeaderAnomaly{}
	s.enabled.Store(cfg == nil || cfg.HeaderAnomalyEnabled)
	return s
}

func (s *HeaderAnomaly) Name() string      { return "headeranomaly" }
func (s *HeaderAnomaly) IsEnabled() bool   { return s.enabled.Load() }
func (s *HeaderAnomaly) SetEnabled(v bool) { s.enabled.Store(v) }

// Scan inspects the bounded header fields parsed onto the Email.
func (s *HeaderAnomaly) Scan(ctx context.Context, email *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if email == nil {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean"}
	}
	if ctx.Err() != nil {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "context cancelled"}
	}

	var signals []HeaderAnomalySignal
	seen := make(map[string]bool, len(headerAnomalyWeights))
	add := func(kind, detail string) {
		if seen[kind] {
			return
		}
		seen[kind] = true
		signals = append(signals, HeaderAnomalySignal{Type: kind, Detail: truncateHeaderAnomaly(detail)})
	}

	fromDomain := strings.ToLower(strings.TrimSpace(email.FromDomain))
	if fromDomain == "" {
		fromDomain = strings.ToLower(addressDomain(email.FromAddress))
	}
	returnDomain := strings.ToLower(addressDomain(email.ReturnPath))
	if returnDomain != "" && fromDomain != "" && !domainAligned(returnDomain, fromDomain) {
		add("header_return_path_mismatch", fmt.Sprintf("Return-Path domain %s is not aligned with From domain %s", returnDomain, fromDomain))
	}
	messageIDDomain := strings.ToLower(strings.TrimSpace(email.MessageIDDomain))
	if messageIDDomain != "" && fromDomain != "" && !domainAligned(messageIDDomain, fromDomain) {
		add("header_message_id_mismatch", fmt.Sprintf("Message-ID domain %s is not aligned with From domain %s", messageIDDomain, fromDomain))
	}

	s.receivedSignals(email, add)

	if len(email.AuthServIDs) > 1 {
		add("header_authserv_multiple", fmt.Sprintf("Authentication-Results from %d different authserv-ids: %s", len(email.AuthServIDs), strings.Join(email.AuthServIDs, ", ")))
	}

	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no header anomalies"}
	}
	matches, _ := json.Marshal(signals)
	detail := signals[0].Detail
	if len(signals) > 1 {
		detail = fmt.Sprintf("%s (+%d more header anomalies)", detail, len(signals)-1)
	}
	return pipeline.ScanResult{
		Scanner: s.Name(),
		Verdict: "suspicious",
		Score:   headerAnomalyScore(signals),
		Detail:  detail,
		Matches: matches,
	}
}

// receivedSignals checks the Received chain. Hops are newest-first.
func (s *HeaderAnomaly) receivedSignals(email *pipeline.Email, add func(kind, detail string)) {
	hops := email.Received
	if len(hops) == 0 {
		add("header_received_missing", "message carries no Received headers")
		return
	}
	now := time.Now()
	var newest time.Time
	for i := range hops {
		hop := hops[i]
		for _, ip := range hop.IPs {
			if !util.IsPublicIP(ip) {
				add("header_received_private_ip", fmt.Sprintf("Received hop %d carries non-public IP %s", i+1, ip))
				break
			}
		}
		if hop.Date.IsZero() {
			continue
		}
		if hop.Date.After(now.Add(headerFutureTolerance)) {
			add("header_received_future", fmt.Sprintf("Received hop %d is dated %s, in the future", i+1, hop.Date.UTC().Format(time.RFC3339)))
		}
		// Newest-first chain: an older hop must not be newer than the hop above it.
		if i > 0 && !hops[i-1].Date.IsZero() && hop.Date.After(hops[i-1].Date.Add(headerClockTolerance)) {
			add("header_received_nonmonotonic", fmt.Sprintf("Received hop %d is newer than the hop above it", i+1))
		}
		if newest.IsZero() || hop.Date.After(newest) {
			newest = hop.Date
		}
	}

	// The oldest hop is the last one. Its HELO name should at least share an
	// organizational domain with the envelope sender it claims to relay.
	oldest := hops[len(hops)-1]
	envelope := strings.ToLower(addressDomain(email.ReturnPath))
	if envelope == "" {
		envelope = strings.ToLower(addressDomain(email.FromAddress))
	}
	helo := strings.ToLower(strings.Trim(oldest.From, "[]()"))
	if helo != "" && envelope != "" && net.ParseIP(helo) == nil && !domainAligned(helo, envelope) {
		add("header_received_helo_mismatch", fmt.Sprintf("oldest hop HELO %s is not aligned with envelope domain %s", helo, envelope))
	}

	if !email.Date.IsZero() && !newest.IsZero() {
		switch {
		case email.Date.After(newest.Add(headerDateFutureTol)):
			add("header_date_skew", fmt.Sprintf("Date header %s is far ahead of the newest Received stamp %s", email.Date.UTC().Format(time.RFC3339), newest.UTC().Format(time.RFC3339)))
		case email.Date.Before(newest.Add(-headerDatePastTol)):
			add("header_date_skew", fmt.Sprintf("Date header %s is far behind the newest Received stamp %s", email.Date.UTC().Format(time.RFC3339), newest.UTC().Format(time.RFC3339)))
		}
	}
}

func headerAnomalyScore(signals []HeaderAnomalySignal) float64 {
	score := 0.0
	for _, signal := range signals {
		weight := headerAnomalyWeights[signal.Type]
		if weight == 0 {
			weight = 10
		}
		score += weight
	}
	if score > 100 {
		score = 100
	}
	return score
}

func truncateHeaderAnomaly(value string) string {
	runes := []rune(value)
	if len(runes) <= headerAnomalyDetailRunes {
		return value
	}
	return string(runes[:headerAnomalyDetailRunes]) + "…"
}

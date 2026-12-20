package scanners

// ARC (RFC 8617) chain validation.
//
// checkARCChain validates the chain structure (contiguous instances, one of
// each ARC header per instance, seal chaining cv=, signing-domain consistency
// and header ordering). verifyARC then performs cryptographic verification of
// the newest ARC-Message-Signature and every ARC-Seal with go-arc; a chain is
// only reported as "pass" when both the structure and the signatures verify.

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/rest-mail/go-arc/pkg/arc"
)

type arcSet struct {
	aar string
	ams string
	as  string
}

// checkARCChain returns "pass" for a structurally valid chain, "fail" for a
// malformed one and "none" when the message carries no ARC headers.
func checkARCChain(raw []byte) string {
	if len(raw) == 0 {
		return "none"
	}
	sets := make(map[int]*arcSet)
	seen := make(map[string]bool)
	var order []string
	for _, field := range rawHeaderFields(raw) {
		var kind string
		switch strings.ToUpper(field[0]) {
		case "ARC-AUTHENTICATION-RESULTS":
			kind = "aar"
		case "ARC-MESSAGE-SIGNATURE":
			kind = "ams"
		case "ARC-SEAL":
			kind = "as"
		default:
			continue
		}
		instance, err := strconv.Atoi(tagValue(field[1], "i"))
		if err != nil || instance < 1 {
			return "fail"
		}
		key := fmt.Sprintf("%s:%d", kind, instance)
		if seen[key] {
			return "fail" // duplicate header for one instance
		}
		seen[key] = true
		set := sets[instance]
		if set == nil {
			set = &arcSet{}
			sets[instance] = set
		}
		switch kind {
		case "aar":
			set.aar = field[1]
		case "ams":
			set.ams = field[1]
		case "as":
			set.as = field[1]
		}
		order = append(order, key)
	}
	if len(sets) == 0 {
		return "none"
	}
	maxInstance := 0
	for instance := range sets {
		if instance > maxInstance {
			maxInstance = instance
		}
	}

	for instance := 1; instance <= maxInstance; instance++ {
		set, ok := sets[instance]
		if !ok || set.aar == "" || set.ams == "" || set.as == "" {
			return "fail" // gap in the chain
		}
		cv := strings.ToLower(tagValue(set.as, "cv"))
		if instance == 1 {
			if cv != "" && cv != "none" {
				return "fail"
			}
		} else if cv != "pass" {
			// The seal carries the result of the chain it seals.
			return "fail"
		}
		sealDomain := strings.ToLower(tagValue(set.as, "d"))
		amsDomain := strings.ToLower(tagValue(set.ams, "d"))
		if sealDomain == "" || amsDomain == "" || sealDomain != amsDomain {
			return "fail"
		}
	}

	// ARC sets are prepended by each hop, so header order for each type must
	// be descending (newest instance first).
	for _, kind := range []string{"aar", "ams", "as"} {
		previous := maxInstance + 1
		for _, key := range order {
			if !strings.HasPrefix(key, kind+":") {
				continue
			}
			instance, _ := strconv.Atoi(strings.TrimPrefix(key, kind+":"))
			if instance >= previous {
				return "fail"
			}
			previous = instance
		}
	}
	return "pass"
}

// verifyARC returns "pass" only when the chain is structurally valid AND every
// ARC signature verifies cryptographically. "none" means no ARC headers.
func (v *AuthVerifier) verifyARC(ctx context.Context, raw []byte) string {
	structural := checkARCChain(raw)
	if structural != "pass" {
		return structural
	}
	cv, _ := arc.Verify(ctx, raw, func(ctx context.Context, name string) ([]string, error) {
		return v.resolver.LookupTXT(ctx, name)
	})
	return cv
}

package pipeline

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/learning"
	"github.com/izm1chael/mailhook/policy"
	"gorm.io/datatypes"
)

// DetectionSignal types recorded by the learning stage. Both carry score 0:
// the learning adjustment is applied to the action directly, so a later policy
// simulation must not count the same evidence twice.
const (
	LearningSignalAdjustment = "learning_adjustment"
	LearningSignalShadow     = "learning_shadow"
)

// learningRuntime is the process-wide model configured at startup. It is an
// atomic pointer because ApplyLearning runs on every scan goroutine while a
// reload may reconfigure it.
var learningRuntime atomic.Pointer[learning.Runtime]

// ConfigureLearning installs (or, with nil, clears) the runtime model. It is
// called once at startup after the artifact loads; a reload may call it again.
func ConfigureLearning(rt *learning.Runtime) { learningRuntime.Store(rt) }

// ConfiguredLearning returns the installed runtime, or nil when learning is
// not configured.
func ConfiguredLearning() *learning.Runtime { return learningRuntime.Load() }

// ApplyLearning applies a model to one pending verdict decision. It returns
// true when the action actually changed.
//
// The guard set is fail-closed: a confirmed malware verdict, a delete action, a
// PHISH quarantine, a critical scanner error, a whitelist release, or an
// enforce-mode policy match all leave the decision untouched. An escalation may
// move pass -> flag -> quarantine; a demotion may move one rank down and only
// for SUSPICIOUS or SPAM. The function never produces PHISH, MALWARE or delete.
func ApplyLearning(vd *VerdictDecision, scan *db.Scan, model *learning.Model, mode learning.Mode) bool {
	if model == nil {
		return false
	}
	return applyLearning(vd, scan, &learning.Runtime{
		Model: model, Mode: mode, MaxAdjust: model.MaxAdjust, MinProb: 0.5,
	})
}

// ApplyConfiguredLearning applies the runtime installed with ConfigureLearning
// (its mode, adjustment cap and minimum probability). This is the one-line hook
// the pipeline calls after policy evaluation and whitelist handling.
func ApplyConfiguredLearning(vd *VerdictDecision, scan *db.Scan) bool {
	return applyLearning(vd, scan, learningRuntime.Load())
}

func applyLearning(vd *VerdictDecision, scan *db.Scan, rt *learning.Runtime) bool {
	if vd == nil || scan == nil || !rt.Enabled() {
		return false
	}
	if learningBlocked(vd, scan) {
		return false
	}

	adjustment := rt.Adjust(learning.Tokens(scan))
	applied := false
	action := vd.Decision
	if rt.Mode == learning.ModeEnforce {
		// MinProb is the confidence needed on the side of the decision:
		// the probability itself for an escalation, its complement for a
		// demotion.
		switch {
		case adjustment.Delta > 0 && rt.Confident(adjustment.Probability):
			applied = escalateLearning(vd)
		case adjustment.Delta < 0 && rt.Confident(1-adjustment.Probability):
			applied = demoteLearning(vd)
		}
		if applied {
			action = vd.Decision
		}
	}

	signalType := LearningSignalShadow
	if rt.Mode == learning.ModeEnforce {
		signalType = LearningSignalAdjustment
	}
	recordLearningSignal(scan, policy.DetectionSignal{
		Type:     signalType,
		Source:   "learning",
		Severity: "info",
		Score:    0, // never double counted by policy simulation
		Detail: fmt.Sprintf("p=%.4f delta=%.2f min_prob=%.2f applied=%t action=%s",
			adjustment.Probability, adjustment.Delta, rt.MinProb, applied, action),
	})
	if applied {
		note := "learning model adjusted the action to " + vd.Decision
		vd.Reason = appendNote(vd.Reason, note)
		scan.Verdict = vd.Verdict
		scan.PolicyDecision = vd.Decision
		scan.VerdictReason = appendNote(scan.VerdictReason, note)
		// Keep the mailbox status consistent with the adjusted action. A
		// backfill scan takes no provider action, so its status stays INBOX.
		if scan.Source != db.SourceBackfill {
			switch vd.Decision {
			case "quarantine":
				scan.Status = db.StatusQuarantined
			case "delete":
				scan.Status = db.StatusDeleted
			default:
				scan.Status = db.StatusInbox
			}
		}
	}
	return applied
}

// appendNote appends a human-readable note without leaving a dangling
// separator.
func appendNote(base, note string) string {
	if strings.TrimSpace(base) == "" {
		return note
	}
	return base + "; " + note
}

// learningBlocked is the never-override matrix.
func learningBlocked(vd *VerdictDecision, scan *db.Scan) bool {
	if vd.Verdict == db.VerdictMalware || strings.EqualFold(vd.Decision, "delete") {
		return true
	}
	if vd.Verdict == db.VerdictPhish && strings.EqualFold(vd.Decision, "quarantine") {
		return true
	}
	// The whitelist scan-and-release path rewrote the reason; a model must not
	// undo an explicit operator allowlist.
	if strings.HasPrefix(strings.ToLower(vd.Reason), "whitelisted") {
		return true
	}
	// A critical scanner that failed means the evidence is incomplete: never
	// let the model move the decision on partial input.
	for _, result := range vd.Results {
		if result.Verdict == "error" && criticalLearningScanner(result.Scanner) {
			return true
		}
	}
	// An enforce-mode policy match is an explicit operator decision.
	if scan.PolicyMode == db.PolicyModeEnforce && policyMatchesPresent(scan.PolicyMatches) {
		return true
	}
	return false
}

// criticalLearningScanner names the scanners whose failure makes a verdict
// untrustworthy for adjustment.
func criticalLearningScanner(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "clamav", "yara", "malwarebazaar":
		return true
	default:
		return false
	}
}

// policyMatchesPresent reports whether a scan carries policy matches. Stored
// JSON that cannot be parsed fails closed (treated as present).
func policyMatchesPresent(raw datatypes.JSON) bool {
	if len(raw) == 0 {
		return false
	}
	var matches []policy.PolicyMatch
	if err := json.Unmarshal(raw, &matches); err != nil {
		return true
	}
	return len(matches) > 0
}

// escalateLearning moves one rank up, never beyond quarantine.
func escalateLearning(vd *VerdictDecision) bool {
	rank := learningActionRank(vd.Decision)
	if rank >= learningRankQuarantine {
		return false
	}
	vd.Decision = learningActionName(rank + 1)
	if vd.Verdict == "" || vd.Verdict == db.VerdictClean {
		vd.Verdict = db.VerdictSuspicious // never PHISH or MALWARE
	}
	return true
}

// demoteLearning moves one rank down, only for SUSPICIOUS or SPAM.
func demoteLearning(vd *VerdictDecision) bool {
	if vd.Verdict != db.VerdictSuspicious && vd.Verdict != db.VerdictSpam {
		return false
	}
	rank := learningActionRank(vd.Decision)
	if rank <= 0 {
		return false
	}
	vd.Decision = learningActionName(rank - 1)
	return true
}

const (
	learningRankPass       = 0
	learningRankFlag       = 1
	learningRankQuarantine = 2
)

// learningActionRank orders mailbox actions from least to most severe. It
// mirrors the policy engine's ordering and is local to this file to avoid
// colliding with other pipeline helpers.
func learningActionRank(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "pass":
		return learningRankPass
	case "flag":
		return learningRankFlag
	case "quarantine":
		return learningRankQuarantine
	case "delete":
		return 3
	default:
		return learningRankPass
	}
}

func learningActionName(rank int) string {
	switch rank {
	case learningRankFlag:
		return "flag"
	case learningRankQuarantine:
		return "quarantine"
	default:
		return "pass"
	}
}

// recordLearningSignal appends the score-0 signal to the scan's stored
// detection signals. A malformed existing column is replaced rather than
// failing the scan.
func recordLearningSignal(scan *db.Scan, signal policy.DetectionSignal) {
	var signals []policy.DetectionSignal
	if len(scan.DetectionSignals) > 0 {
		_ = json.Unmarshal(scan.DetectionSignals, &signals)
	}
	signals = append(signals, signal)
	raw, err := json.Marshal(signals)
	if err != nil {
		return
	}
	scan.DetectionSignals = datatypes.JSON(raw)
}

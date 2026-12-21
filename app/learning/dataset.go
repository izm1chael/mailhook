package learning

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/db"
)

// Label sources, ordered by trust. Only confirmed evidence becomes a label;
// the precedence resolves several sources speaking about the same message.
type LabelSource string

const (
	LabelSourceAnalyst LabelSource = "analyst"
	LabelSourceReport  LabelSource = "report"
	LabelSourceRelease LabelSource = "release"
	LabelSourceScan    LabelSource = "scan"
)

// Weight is the dataset weight of a label from this source.
func (s LabelSource) Weight() float64 {
	switch s {
	case LabelSourceAnalyst:
		return 1.0
	case LabelSourceReport:
		return 0.8
	case LabelSourceRelease, LabelSourceScan:
		return 0.5
	default:
		return 0
	}
}

// precedence orders sources: analyst > confirmed report > release decision >
// scan status. Higher wins.
func (s LabelSource) precedence() int {
	switch s {
	case LabelSourceAnalyst:
		return 4
	case LabelSourceReport:
		return 3
	case LabelSourceRelease:
		return 2
	case LabelSourceScan:
		return 1
	default:
		return 0
	}
}

// DefaultWindow is the dataset recency window.
const DefaultWindow = 180 * 24 * time.Hour

// Guard defaults for poisoning resistance.
const (
	// DefaultPerUserDayCap bounds one submitter's labels per UTC day.
	DefaultPerUserDayCap = 50
	// DefaultPerDomainCap bounds examples from one sender domain.
	DefaultPerDomainCap = 500
	// DefaultMaxUserShare is the largest share of the dataset one submitter
	// may contribute.
	DefaultMaxUserShare = 0.05
)

// Example is one labelled, deduplicated message. The exported fields are
// exactly the CSV columns; the guard metadata stays internal so no sender or
// subject can leak into an export.
type Example struct {
	MessageKey  string      `json:"message_key"`
	ScanID      uint        `json:"scan_id"`
	CreatedAt   time.Time   `json:"created_at"`
	LabeledAt   time.Time   `json:"labeled_at"`
	Label       int         `json:"label"` // 1 = malicious, 0 = benign
	LabelSource LabelSource `json:"label_source"`
	Weight      float64     `json:"weight"`
	Tokens      []string    `json:"tokens"`

	// Guard metadata (never exported).
	UserID      uint   `json:"-"`
	Author      string `json:"-"`
	ConfirmedBy string `json:"-"`
	Verdict     string `json:"-"`
	FromDomain  string `json:"-"`
	HardMalware bool   `json:"-"`
}

// Positive reports whether the example is a malicious label.
func (e Example) Positive() bool { return e.Label == 1 }

// BuildOptions configures dataset construction. Zero values take the
// documented defaults; Now is required for hermetic callers.
type BuildOptions struct {
	Now           time.Time
	Window        time.Duration
	PerUserDayCap int
	PerDomainCap  int
	MaxUserShare  float64
}

func (o BuildOptions) withDefaults() BuildOptions {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Window <= 0 {
		o.Window = DefaultWindow
	}
	if o.PerUserDayCap <= 0 {
		o.PerUserDayCap = DefaultPerUserDayCap
	}
	if o.PerDomainCap <= 0 {
		o.PerDomainCap = DefaultPerDomainCap
	}
	if o.MaxUserShare <= 0 || o.MaxUserShare > 1 {
		o.MaxUserShare = DefaultMaxUserShare
	}
	return o
}

// DatasetStats reports how many rows each stage kept or dropped. It is output
// only; training never iterates it.
type DatasetStats struct {
	Inputs            int            `json:"inputs"`
	Candidates        int            `json:"candidates"`
	Examples          int            `json:"examples"`
	Positives         int            `json:"positives"`
	Negatives         int            `json:"negatives"`
	Conflicts         int            `json:"conflicts_dropped"`
	Duplicates        int            `json:"duplicates_dropped"`
	OutsideWindow     int            `json:"outside_window_dropped"`
	Unconfirmed       int            `json:"unconfirmed_ignored"`
	TwoPersonRequired int            `json:"two_person_required_dropped"`
	MalwareConflict   int            `json:"malware_conflict_dropped"`
	UserDayCap        int            `json:"user_day_cap_dropped"`
	DomainCap         int            `json:"domain_cap_dropped"`
	UserShare         int            `json:"user_share_dropped"`
	Outliers          int            `json:"outliers_dropped"`
	BySource          map[string]int `json:"by_source"`
}

// candidate is one label proposed by one evidence source.
type candidate struct {
	label       int
	source      LabelSource
	weight      float64
	labeledAt   time.Time
	userID      uint
	author      string
	confirmedBy string
}

// BuildDataset turns bounded database inputs into one deterministic example per
// message. Precedence resolves sources, a same-precedence disagreement drops
// the message, immutable origin identity deduplicates re-observed copies, and
// the poisoning guards run last over a fully sorted slice.
func BuildDataset(inputs []db.LearningInput, opts BuildOptions) ([]Example, DatasetStats, error) {
	opts = opts.withDefaults()
	stats := DatasetStats{Inputs: len(inputs), BySource: map[string]int{}}
	cutoff := opts.Now.Add(-opts.Window)

	byKey := make(map[string]Example, len(inputs))
	for _, input := range inputs {
		scan := input.Scan
		if scan.CreatedAt.Before(cutoff) || scan.CreatedAt.After(opts.Now) {
			stats.OutsideWindow++
			continue
		}
		var candidates []candidate
		for _, feedback := range input.Feedback {
			if feedback.Status != db.FeedbackStatusConfirmed {
				stats.Unconfirmed++
				continue
			}
			label, ok := dispositionLabel(feedback.Disposition)
			if !ok {
				continue
			}
			weight := LabelSourceAnalyst.Weight()
			if feedback.Weight > 0 && feedback.Weight < weight {
				weight = feedback.Weight
			}
			labeledAt := feedback.CreatedAt
			if feedback.ConfirmedAt != nil {
				labeledAt = *feedback.ConfirmedAt
			}
			candidates = append(candidates, candidate{
				label: label, source: LabelSourceAnalyst, weight: weight, labeledAt: labeledAt,
				userID: feedback.UserID, author: feedback.Author, confirmedBy: feedback.ConfirmedBy,
			})
		}
		for _, report := range input.Reports {
			var label int
			switch report.Status {
			case db.ReportStatusConfirmed:
				label = 1
			case db.ReportStatusFalsePositive:
				label = 0
			default:
				continue
			}
			candidates = append(candidates, candidate{
				label: label, source: LabelSourceReport, weight: LabelSourceReport.Weight(), labeledAt: report.ReportedAt,
			})
		}
		for _, release := range input.Releases {
			var label int
			switch release.Status {
			case db.ReleaseRequestDenied:
				label = 1 // the analyst refused the release: keep it out
			case db.ReleaseRequestApproved:
				label = 0 // an analyst released it: the user needed it
			default:
				continue
			}
			labeledAt := release.CreatedAt
			if release.DecidedAt != nil {
				labeledAt = *release.DecidedAt
			}
			candidates = append(candidates, candidate{
				label: label, source: LabelSourceRelease, weight: LabelSourceRelease.Weight(), labeledAt: labeledAt,
			})
		}
		if label, ok := scanStatusLabel(scan.Status); ok {
			labeledAt := scan.CreatedAt
			if scan.ActionedAt != nil {
				labeledAt = *scan.ActionedAt
			}
			candidates = append(candidates, candidate{
				label: label, source: LabelSourceScan, weight: LabelSourceScan.Weight(), labeledAt: labeledAt,
			})
		}
		stats.Candidates += len(candidates)
		if len(candidates) == 0 {
			continue
		}

		winner, conflict := resolveCandidates(candidates)
		if conflict {
			stats.Conflicts++
			continue
		}
		key := MessageKey(scan)
		example := Example{
			MessageKey:  key,
			ScanID:      scan.ID,
			CreatedAt:   scan.CreatedAt,
			LabeledAt:   winner.labeledAt,
			Label:       winner.label,
			LabelSource: winner.source,
			Weight:      winner.weight,
			Tokens:      Tokens(&scan),
			UserID:      winner.userID,
			Author:      winner.author,
			ConfirmedBy: winner.confirmedBy,
			Verdict:     scan.Verdict,
			FromDomain:  senderDomain(scan.From),
			HardMalware: hardMalware(scan),
		}
		if prev, ok := byKey[key]; ok {
			stats.Duplicates++
			if betterExample(example, prev) {
				byKey[key] = example
			}
			continue
		}
		byKey[key] = example
	}

	examples := make([]Example, 0, len(byKey))
	for _, example := range byKey {
		examples = append(examples, example)
	}
	sort.Slice(examples, func(i, j int) bool {
		if !examples[i].CreatedAt.Equal(examples[j].CreatedAt) {
			return examples[i].CreatedAt.Before(examples[j].CreatedAt)
		}
		return examples[i].MessageKey < examples[j].MessageKey
	})
	examples = applyGuards(examples, opts, &stats)

	for _, example := range examples {
		stats.BySource[string(example.LabelSource)]++
		if example.Label == 1 {
			stats.Positives++
		} else {
			stats.Negatives++
		}
	}
	stats.Examples = len(examples)
	return examples, stats, nil
}

// resolveCandidates picks the highest-precedence label. Two candidates at the
// same highest precedence that disagree mean the evidence itself is
// contradictory, so the message is dropped instead of guessed.
func resolveCandidates(candidates []candidate) (candidate, bool) {
	best := candidates[0]
	for _, c := range candidates[1:] {
		if c.source.precedence() > best.source.precedence() ||
			(c.source.precedence() == best.source.precedence() && c.labeledAt.Before(best.labeledAt)) {
			best = c
		}
	}
	for _, c := range candidates {
		if c.source.precedence() == best.source.precedence() && c.label != best.label {
			return candidate{}, true
		}
	}
	return best, false
}

// betterExample keeps the more trusted copy of a re-observed message: higher
// weight, then the earlier observation, then the lower scan id.
func betterExample(a, b Example) bool {
	if a.Weight != b.Weight {
		return a.Weight > b.Weight
	}
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return a.ScanID < b.ScanID
}

// MessageKey hashes the immutable origin identity of a message to the stable
// "msg:<16 hex>" key used for dedup and export. Precedence: origin account UID,
// current account UID, Message-ID, then the scan id.
func MessageKey(scan db.Scan) string {
	identity := ""
	switch {
	case scan.OriginAccountUID != "":
		identity = "origin:" + scan.OriginAccountUID
	case scan.AccountUID != "":
		identity = "account:" + scan.AccountUID
	case scan.MessageID != "":
		identity = "message-id:" + scan.MessageID
	default:
		identity = "scan:" + strconv.FormatUint(uint64(scan.ID), 10)
	}
	sum := sha256.Sum256([]byte(identity))
	return "msg:" + hex.EncodeToString(sum[:8])
}

// dispositionLabel maps an analyst disposition to a binary label.
func dispositionLabel(disposition string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(disposition)) {
	case "true_positive", "false_negative":
		return 1, true
	case "false_positive", "benign":
		return 0, true
	default:
		return 0, false
	}
}

// scanStatusLabel maps an explicit mailbox outcome to a label. The gateway's
// own QUARANTINED/INBOX state is deliberately excluded: using its own verdict
// as ground truth would teach the model to copy itself.
func scanStatusLabel(status string) (int, bool) {
	switch status {
	case db.StatusLearnedSpam, db.StatusDeleted:
		return 1, true
	case db.StatusLearnedHam, db.StatusReleased:
		return 0, true
	default:
		return 0, false
	}
}

// senderDomain extracts the domain of a sender address without importing the
// pipeline's richer parser.
func senderDomain(from string) string {
	from = strings.ToLower(strings.TrimSpace(from))
	if at := strings.LastIndex(from, "@"); at >= 0 {
		return strings.Trim(from[at+1:], "> ")
	}
	return ""
}

// hardMalware reports whether a scan carries a hard malware confirmation. A
// benign label on such a message is poisoning and is dropped.
func hardMalware(scan db.Scan) bool {
	if strings.EqualFold(scan.Verdict, db.VerdictMalware) {
		return true
	}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(scan.ClamAVStatus)), "VIRUS:") {
		return true
	}
	if len(decodeJSON[string](scan.YARAMatches)) > 0 {
		return true
	}
	return len(decodeJSON[db.MBResult](scan.MBResults)) > 0
}

// applyGuards runs the poisoning guards over the sorted example slice.
func applyGuards(examples []Example, opts BuildOptions, stats *DatasetStats) []Example {
	// 1. A benign label on hard malware, and a one-person negative analyst
	//    label, are both untrustworthy by construction.
	kept := examples[:0]
	for _, example := range examples {
		if example.Label == 0 && example.HardMalware {
			stats.MalwareConflict++
			continue
		}
		// Asymmetric two-person rule: a positive analyst label needs one
		// reviewer, a negative one (clearing a message) needs a second person
		// who is not its author.
		if example.Label == 0 && example.LabelSource == LabelSourceAnalyst {
			if example.ConfirmedBy == "" || example.ConfirmedBy == example.Author {
				stats.TwoPersonRequired++
				continue
			}
		}
		kept = append(kept, example)
	}
	examples = kept

	// 2. Per-submitter, per-UTC-day cap.
	perUserDay := map[string]int{}
	kept = examples[:0]
	for _, example := range examples {
		key := fmt.Sprintf("%d:%s", example.UserID, example.CreatedAt.UTC().Format("2006-01-02"))
		if example.UserID != 0 && perUserDay[key] >= opts.PerUserDayCap {
			stats.UserDayCap++
			continue
		}
		perUserDay[key]++
		kept = append(kept, example)
	}
	examples = kept

	// 3. Per-sender-domain cap.
	perDomain := map[string]int{}
	kept = examples[:0]
	for _, example := range examples {
		if example.FromDomain != "" && perDomain[example.FromDomain] >= opts.PerDomainCap {
			stats.DomainCap++
			continue
		}
		perDomain[example.FromDomain]++
		kept = append(kept, example)
	}
	examples = kept

	// 4. Token-count and centroid outliers.
	examples = dropOutliers(examples, stats)

	// 5. At most MaxUserShare of the dataset from one submitter. The guard only
	//    engages on a dataset large enough for a share to mean something and
	//    with enough distinct submitters that 5% is not below one person's fair
	//    share; small deployments are already bounded by the per-day and
	//    two-person rules. Users are processed in id order and their examples
	//    in the sorted slice order, so the survivors are deterministic.
	users := map[uint]struct{}{}
	for _, example := range examples {
		if example.UserID != 0 {
			users[example.UserID] = struct{}{}
		}
	}
	if len(examples) >= shareGuardMinExamples && len(users) >= shareGuardMinUsers {
		limit := int(math.Floor(opts.MaxUserShare * float64(len(examples))))
		if limit < 1 {
			limit = 1
		}
		perUser := map[uint]int{}
		kept = examples[:0]
		for _, example := range examples {
			if example.UserID != 0 && perUser[example.UserID] >= limit {
				stats.UserShare++
				continue
			}
			perUser[example.UserID]++
			kept = append(kept, example)
		}
		examples = kept
	}
	return examples
}

// The submitter-share guard engages only when the dataset is large enough for
// a 5% share to be meaningful and there are enough submitters that the cap is
// not below everyone's fair share.
const (
	shareGuardMinExamples = 200
	shareGuardMinUsers    = 10
)

// dropOutliers rejects examples whose token count is far above the median, and
// examples whose token set is nearly orthogonal to the dataset centroid (a
// common poisoning shape: a long tail of tokens nobody else has).
func dropOutliers(examples []Example, stats *DatasetStats) []Example {
	if len(examples) < 3 {
		return examples
	}
	counts := make([]int, len(examples))
	for i, example := range examples {
		counts[i] = len(example.Tokens)
	}
	sorted := append([]int(nil), counts...)
	sort.Ints(sorted)
	median := float64(sorted[len(sorted)/2])
	countCap := int(math.Max(3*median, 100))

	kept := examples[:0]
	for i, example := range examples {
		if counts[i] == 0 || counts[i] > countCap {
			stats.Outliers++
			continue
		}
		kept = append(kept, example)
	}
	examples = kept
	if len(examples) < 3 {
		return examples
	}

	// Centroid in token-frequency space.
	freq := map[string]int{}
	total := 0
	for _, example := range examples {
		for _, token := range example.Tokens {
			freq[token]++
			total++
		}
	}
	var normSq float64
	for _, count := range freq {
		share := float64(count) / float64(total)
		normSq += share * share
	}
	norm := math.Sqrt(normSq)
	if norm == 0 {
		return examples
	}
	kept = examples[:0]
	for _, example := range examples {
		var dot float64
		for _, token := range example.Tokens {
			dot += float64(freq[token]) / float64(total)
		}
		cosine := 0.0
		if len(example.Tokens) > 0 {
			cosine = dot / (math.Sqrt(float64(len(example.Tokens))) * norm)
		}
		if cosine < 0.05 {
			stats.Outliers++
			continue
		}
		kept = append(kept, example)
	}
	return kept
}

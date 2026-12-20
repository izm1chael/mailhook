package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/metrics"
	"golang.org/x/net/publicsuffix"
	"gorm.io/gorm"
)

const (
	// campaignWeakMatchRisk is the minimum effective risk for a weaker
	// indicator (URL host, registrable domain, sender identity) to bridge two
	// messages. SPAM floors below it, so only genuinely risky mail joins on a
	// weak signal; exact URLs and attachment hashes always match.
	campaignWeakMatchRisk = 60.0

	// campaignMaxIndicators bounds the candidate key list per message so one
	// crafted email with hundreds of URLs cannot build an unbounded IN clause.
	campaignMaxIndicators = 32

	campaignMaxSubjectSkeleton = 120
	campaignMaxDisplaySkeleton = 80
)

// campaignIndicators is the per-message candidate key set. Strong keys are
// content identities that survive sender changes; weak keys are contextual
// and only used when the message is risky enough.
type campaignIndicators struct {
	strong []string
	weak   []string
}

// primary returns the key that seeds a new campaign, preferring the strongest
// available indicator.
func (i campaignIndicators) primary() string {
	if len(i.strong) > 0 {
		return i.strong[0]
	}
	if len(i.weak) > 0 {
		return i.weak[0]
	}
	return ""
}

func (i campaignIndicators) kind() string { return campaignKindForKey(i.primary()) }

// clusterCampaign groups a persisted scan into a campaign. It runs after the
// scan upsert and is strictly best-effort: every error (including a panic) is
// logged and swallowed so clustering can never change or delay the message's
// verdict or provider action.
func (p *Pipeline) clusterCampaign(ctx context.Context, scan *db.Scan, email *Email, log *slog.Logger) {
	if p == nil || p.gdb == nil || scan == nil || email == nil || log == nil {
		return
	}
	if !campaignEligible(scan.Verdict) {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Error("campaign clustering panic recovered", "panic", r)
		}
	}()
	ind := campaignIndicatorsFor(scan, email)
	if ind.primary() == "" {
		return
	}
	if ctx != nil && ctx.Err() != nil {
		return
	}

	// The upsert's ON CONFLICT DO UPDATE path does not reliably return the
	// existing row id, so resolve it from the immutable dedup identity.
	scanID := scan.ID
	if scanID == 0 {
		if err := p.gdb.Model(&db.Scan{}).
			Where("account_uid = ? AND imap_uid = ?", scan.AccountUID, scan.IMAPUID).
			Pluck("id", &scanID).Error; err != nil {
			log.Warn("campaign clustering: scan id lookup failed", "err", err)
			return
		}
	}
	if scanID == 0 {
		return
	}
	scan.ID = scanID

	now := time.Now()
	var created, joined bool
	var createdCampaign *db.Campaign
	err := p.gdb.Write(func(tx *gorm.DB) error {
		if ctx != nil && ctx.Err() != nil {
			return nil
		}
		// Idempotent: a rescan of an already-clustered message is a no-op.
		member, err := db.CampaignMemberForScan(tx, scanID)
		if err != nil || member != nil {
			return err
		}
		since := now.Add(-db.CampaignMatchWindow)
		campaign, err := db.FindCampaignByKeys(tx, scan.OrganizationID, ind.strong, since)
		if err != nil {
			return err
		}
		if campaign == nil && db.CampaignRiskForScan(scan) >= campaignWeakMatchRisk {
			campaign, err = db.FindCampaignByKeys(tx, scan.OrganizationID, ind.weak, since)
			if err != nil {
				return err
			}
		}
		if campaign != nil {
			joined, err = db.AttachCampaignMember(tx, campaign, scan, campaign.Key, now)
			return err
		}
		candidate := &db.Campaign{
			OrganizationID: scan.OrganizationID,
			Key:            ind.primary(),
			Kind:           ind.kind(),
			Verdict:        scan.Verdict,
		}
		created, err = db.CreateCampaignWithMember(tx, candidate, scan, ind.primary(), now)
		if created {
			createdCampaign = candidate
		}
		return err
	})
	if err != nil {
		log.Warn("campaign clustering failed", "scan_id", scanID, "err", err)
		return
	}
	if created {
		metrics.CampaignsCreated.Inc()
	}
	if joined {
		metrics.CampaignMembersAdded.Inc()
	}
	// Group a newly opened campaign into a case after the clustering
	// transaction committed. Best-effort: a case failure never changes the
	// campaign or the message's verdict.
	if createdCampaign != nil {
		if _, err := db.EnsureCaseForLink(p.gdb, db.CaseSeed{
			OrganizationID: createdCampaign.OrganizationID,
			Title:          "PHISH campaign: " + createdCampaign.Key,
			Severity:       db.CaseSeverityForCampaignRisk(createdCampaign.Risk),
			LinkType:       db.CaseLinkCampaign,
			LinkID:         createdCampaign.ID,
			Actor:          "system:campaign",
			Details: map[string]any{
				"campaign_id": createdCampaign.ID,
				"verdict":     createdCampaign.Verdict,
				"risk":        createdCampaign.Risk,
			},
		}); err != nil {
			log.Warn("campaign case auto-open failed", "campaign_id", createdCampaign.ID, "err", err)
		}
	}
}

// campaignEligible reports whether a verdict is worth clustering. Clean mail
// never becomes a campaign.
func campaignEligible(verdict string) bool {
	switch verdict {
	case db.VerdictSpam, db.VerdictPhish, db.VerdictMalware, db.VerdictSuspicious:
		return true
	default:
		return false
	}
}

// campaignIndicatorsFor derives the candidate keys from the persisted scan
// (URLs, attachment hashes) and the parsed message (sender, subject).
func campaignIndicatorsFor(scan *db.Scan, email *Email) campaignIndicators {
	var out campaignIndicators
	seen := make(map[string]bool)
	add := func(dst *[]string, key string) {
		if key == "" || seen[key] || len(*dst) >= campaignMaxIndicators {
			return
		}
		seen[key] = true
		*dst = append(*dst, key)
	}

	// Attachment content hashes are the strongest cross-sender indicator.
	var attachments []db.AttachmentInfo
	if len(scan.Attachments) > 0 {
		if err := json.Unmarshal(scan.Attachments, &attachments); err == nil {
			for _, a := range attachments {
				if sha := strings.ToLower(strings.TrimSpace(a.SHA256)); sha != "" {
					add(&out.strong, "att:"+sha)
				}
			}
		}
	}

	// URLs: the exact normalized URL is strong; host and registrable domain
	// are weak indicators that only bridge when the risk threshold is met.
	var urls []string
	if len(scan.ScannedURLs) > 0 {
		_ = json.Unmarshal(scan.ScannedURLs, &urls)
	}
	if len(urls) == 0 {
		urls = email.URLs
	}
	for _, raw := range urls {
		host, registrable, hash := campaignURLIndicators(raw)
		if hash != "" {
			add(&out.strong, "url:"+hash)
		}
		if host != "" {
			add(&out.weak, "urlhost:"+host)
		}
		if registrable != "" {
			add(&out.weak, "urldomain:"+registrable)
		}
	}

	// Sender identity: the same sender domain with the same subject skeleton
	// is a strong indicator; the sender domain and display-name skeleton alone
	// are weak.
	senderDomain := strings.ToLower(strings.TrimSpace(email.FromDomain))
	if senderDomain == "" {
		senderDomain = campaignSenderDomain(email.From)
	}
	if senderDomain == "" {
		senderDomain = campaignSenderDomain(email.FromAddress)
	}
	subject := campaignSubjectSkeleton(email.Subject)
	if senderDomain != "" && subject != "" {
		add(&out.strong, "sender-subject:"+senderDomain+":"+subject)
	}
	if senderDomain != "" {
		add(&out.weak, "sender:"+senderDomain)
		if display := campaignNameSkeleton(email.FromDisplayName); display != "" {
			add(&out.weak, "sender-name:"+senderDomain+":"+display)
		}
	}
	return out
}

// campaignURLIndicators normalizes one URL into its host, registrable domain
// (public suffix aware) and exact-URL hash. The hash ignores the fragment and
// case differences in scheme/host so cosmetic variants still match.
func campaignURLIndicators(raw string) (host, registrable, hash string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", "", ""
	}
	host = strings.ToLower(strings.Trim(strings.TrimSuffix(u.Hostname(), "."), "."))
	if host == "" {
		return "", "", ""
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		registrable = d
	}
	u.Fragment = ""
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	sum := sha256.Sum256([]byte(u.String()))
	return host, registrable, hex.EncodeToString(sum[:])
}

// campaignSubjectPrefixes are stripped repeatedly from the front of a subject
// ("Re: Fwd: ..."). Longest entries come first so "fwd" wins over "fw".
var campaignSubjectPrefixes = []string{"forward", "reply", "fwd", "fw", "re", "aw", "sv", "tr"}

// campaignSubjectSkeleton reduces a subject to a comparison key: reply/forward
// prefixes, digits and punctuation are removed and whitespace collapsed, so
// "Re: Invoice #1234 overdue!" and "Invoice 9876 overdue" share a skeleton.
func campaignSubjectSkeleton(subject string) string {
	s := strings.ToLower(strings.TrimSpace(subject))
	for {
		stripped := false
		for _, prefix := range campaignSubjectPrefixes {
			if !strings.HasPrefix(s, prefix) {
				continue
			}
			rest := s[len(prefix):]
			trimmed := strings.TrimLeft(rest, " \t:-[]()")
			if len(trimmed) == len(rest) {
				continue // e.g. "report..." is not a reply prefix
			}
			s = trimmed
			stripped = true
			break
		}
		if !stripped {
			break
		}
	}
	var b strings.Builder
	pendingSpace := false
	for _, r := range s {
		switch {
		case unicode.IsLetter(r):
			if pendingSpace && b.Len() > 0 {
				b.WriteByte(' ')
			}
			pendingSpace = false
			b.WriteRune(r)
		case unicode.IsDigit(r):
			// Drop digits so numbered invoices/batches cluster together.
		default:
			if b.Len() > 0 {
				pendingSpace = true
			}
		}
	}
	out := b.String()
	if len(out) > campaignMaxSubjectSkeleton {
		out = out[:campaignMaxSubjectSkeleton]
	}
	return out
}

// campaignNameSkeleton normalizes a display name to lowercase letters and
// digits. It mirrors the identityrisk name normalization, which lives in the
// scanners package and cannot be imported here (scanners imports pipeline).
func campaignNameSkeleton(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
		if b.Len() >= campaignMaxDisplaySkeleton {
			break
		}
	}
	return b.String()
}

// campaignSenderDomain extracts the domain of a From header value.
func campaignSenderDomain(from string) string {
	if addr, err := mail.ParseAddress(from); err == nil {
		from = addr.Address
	}
	at := strings.LastIndex(from, "@")
	if at < 0 || at == len(from)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(from[at+1:]))
}

// campaignKindForKey maps an indicator key to its campaign kind.
func campaignKindForKey(key string) string {
	switch {
	case strings.HasPrefix(key, "att:"):
		return db.CampaignKindAttachment
	case strings.HasPrefix(key, "url:"):
		return db.CampaignKindURL
	case strings.HasPrefix(key, "sender-subject:"):
		return db.CampaignKindSenderSubject
	case strings.HasPrefix(key, "urlhost:"), strings.HasPrefix(key, "urldomain:"):
		return db.CampaignKindURLHost
	case strings.HasPrefix(key, "sender-name:"), strings.HasPrefix(key, "sender:"):
		return db.CampaignKindSender
	default:
		return "other"
	}
}

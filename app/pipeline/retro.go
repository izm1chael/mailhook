package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	imaplib "github.com/izm1chael/mailhook/imap"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// retroFeedLookup is the subset of feeds.Manager the retro scanner needs.
type retroFeedLookup interface {
	LookupURL(rawURL string) (feed, threatType string, ok bool)
	LookupURLExact(rawURL string) (feed, threatType string, ok bool)
}

// RetroNotifier is the subset of the notifier the retro scanner needs.
type RetroNotifier interface {
	NotifyRetroClawback(ctx context.Context, scan *db.Scan, hits []db.URLHit)
}

// ActionResolver finds the live provider action client for a stored scan.
type ActionResolver interface {
	GetActions(string) (connectors.Actions, bool)
}

// errRetroScanSuperseded means the scan row left INBOX (released or deleted)
// while the clawback was in flight, so the clawback must not be recorded.
var errRetroScanSuperseded = errors.New("retro clawback: scan row is no longer INBOX")

// RetroScanner re-evaluates CLEAN INBOX emails from the past N hours against
// the live in-memory threat feed index and claws them back when new hits are found.
type RetroScanner struct {
	gdb      *db.DB
	feeds    retroFeedLookup
	notifier RetroNotifier
	hub      SSEBroadcaster
	cfg      *config.Config
	log      *slog.Logger
	actions  ActionResolver

	lookbackHours   int
	intervalMinutes int

	mu      sync.Mutex
	running bool
}

// NewRetroScanner creates a RetroScanner with a 72h lookback and 30-minute sweep interval.
func NewRetroScanner(
	gdb *db.DB,
	feeds retroFeedLookup,
	notifier RetroNotifier,
	hub SSEBroadcaster,
	cfg *config.Config,
	log *slog.Logger,
	actionResolvers ...ActionResolver,
) *RetroScanner {
	var actions ActionResolver
	if len(actionResolvers) > 0 {
		actions = actionResolvers[0]
	}
	return &RetroScanner{
		gdb:             gdb,
		feeds:           feeds,
		notifier:        notifier,
		hub:             hub,
		cfg:             cfg,
		log:             log,
		actions:         actions,
		lookbackHours:   72,
		intervalMinutes: 30,
	}
}

// Run blocks until ctx is cancelled. Designed to be called as a goroutine.
func (r *RetroScanner) Run(ctx context.Context) {
	r.log.Info("retro scanner started",
		"lookback_hours", r.lookbackHours,
		"interval_minutes", r.intervalMinutes,
	)
	r.sweep(ctx)

	ticker := time.NewTicker(time.Duration(r.intervalMinutes) * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			r.sweep(ctx)
		case <-ctx.Done():
			r.log.Info("retro scanner stopped")
			return
		}
	}
}

func (r *RetroScanner) sweep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return
	}
	r.running = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
	}()

	cutoff := time.Now().Add(-time.Duration(r.lookbackHours) * time.Hour)

	// Page through candidates to avoid materializing the full 72h result set (F-031).
	const batchSize = 200
	var lastID uint
	r.log.Debug("retro sweep: starting paginated scan")
	for {
		if ctx.Err() != nil {
			return
		}
		var candidates []db.Scan
		if err := r.gdb.DB.
			Where("id > ? AND verdict = ? AND status = ? AND created_at > ? AND scanned_urls IS NOT NULL AND scanned_urls != 'null'",
				lastID, db.VerdictClean, db.StatusInbox, cutoff).
			Order("id asc").
			Limit(batchSize).
			Find(&candidates).Error; err != nil {
			r.log.Error("retro sweep query failed", "err", err)
			return
		}
		if len(candidates) == 0 {
			break
		}
		r.log.Debug("retro sweep batch", "count", len(candidates))
		for i := range candidates {
			if ctx.Err() != nil {
				return
			}
			r.evaluate(ctx, &candidates[i])
		}
		lastID = candidates[len(candidates)-1].ID
		if len(candidates) < batchSize {
			break
		}
	}
}

func (r *RetroScanner) evaluate(ctx context.Context, scan *db.Scan) {
	var urls []string
	if err := json.Unmarshal([]byte(scan.ScannedURLs), &urls); err != nil || len(urls) == 0 {
		return
	}

	var hits []db.URLHit
	for _, u := range urls {
		// Apply the same shared-hosting guard as the live urlcheck scanner (F-030):
		// for platforms where many paths coexist, only flag on exact URL match.
		domain := retroExtractDomain(u)
		var feed, threatType string
		var ok bool
		if retroIsSharedHostingDomain(domain) {
			feed, threatType, ok = r.feeds.LookupURLExact(u)
		} else {
			feed, threatType, ok = r.feeds.LookupURL(u)
		}
		if ok {
			hits = append(hits, db.URLHit{
				URL:        u,
				Feed:       feed,
				ThreatType: threatType,
			})
		}
	}

	if len(hits) == 0 {
		return
	}

	r.log.Warn("retro: threat found in previously-clean email",
		"scan_id", scan.ID,
		"account", scan.AccountName,
		"from", scan.From,
		"url", hits[0].URL,
		"feed", hits[0].Feed,
	)
	r.clawback(ctx, scan, hits)
}

func (r *RetroScanner) clawback(ctx context.Context, scan *db.Scan, hits []db.URLHit) {
	ref, err := r.messageRef(scan)
	if err != nil {
		r.log.Error("retro clawback: provider identity unavailable", "scan_id", scan.ID, "err", err)
		return
	}

	var actions connectors.Actions
	if r.actions != nil {
		actions, _ = r.actions.GetActions(ref.RegistryKey())
	}
	if actions == nil && ref.Provider == connectors.ProviderIMAP {
		// Compatibility fallback for tests and callers that do not provide a live
		// registry. Production passes the provider registry.
		var account db.Account
		if err := r.gdb.DB.Where("name = ?", scan.AccountName).First(&account).Error; err != nil {
			r.log.Error("retro clawback: account not found", "account", scan.AccountName, "scan_id", scan.ID, "err", err)
			return
		}
		accCfg := config.AccountConfig{
			Name: account.Name, Host: account.Host, Port: account.Port,
			User: account.User, Pass: string(account.Pass),
			Quarantine: account.Quarantine, Mailbox: account.Mailbox,
			TLSSkipVerify: account.TLSSkipVerify,
			TLSMode:       account.TLSMode, TLSCAFile: account.TLSCAFile,
			Auth:               account.AuthMode,
			OAuth2AccessToken:  string(account.OAuth2AccessToken),
			OAuth2TokenCommand: string(account.OAuth2TokenCommand),
		}
		if accCfg.Port == 0 {
			accCfg.Port = 993
		}
		if accCfg.Quarantine == "" {
			accCfg.Quarantine = "Quarantine"
		}
		actions = imaplib.NewActions(accCfg, r.log)
	}
	if actions == nil {
		r.log.Error("retro clawback: live provider action client unavailable", "scan_id", scan.ID, "connector", ref.RegistryKey())
		return
	}

	updatedRef, moveErr := actions.MoveToQuarantine(ctx, ref)
	if moveErr != nil {
		r.log.Error("retro clawback: provider move failed", "scan_id", scan.ID, "message", ref.SafeLogID(), "err", moveErr)
		return
	}

	verdict := db.VerdictPhish
	for _, h := range hits {
		if h.ThreatType == "malware" {
			verdict = db.VerdictMalware
			break
		}
	}

	hitsJSON, _ := json.Marshal(hits)
	reason := fmt.Sprintf("retrospective: %s now in %s (%s)",
		hits[0].URL, hits[0].Feed, hits[0].ThreatType)
	now := time.Now()

	err = r.gdb.Write(func(tx *gorm.DB) error {
		updates := map[string]interface{}{
			"verdict":        verdict,
			"verdict_reason": reason,
			"status":         db.StatusQuarantined,
			"url_hits":       datatypes.JSON(hitsJSON),
			"actioned_by":    "retro",
			"actioned_at":    &now,
		}
		// Only overwrite provider identity with values the provider actually
		// returned; an empty response must not erase a usable UID.
		if updatedRef.FolderID != "" {
			updates["imap_mailbox"] = updatedRef.FolderID
			updates["provider_folder_id"] = updatedRef.FolderID
		}
		if updatedRef.ExternalID != "" {
			updates["provider_message_id"] = updatedRef.ExternalID
		}
		if updatedRef.ExternalID != "" && (ref.Provider != connectors.ProviderIMAP || updatedRef.FolderID != "") {
			updates["account_uid"] = updatedRef.DedupKey()
		}
		if ref.Provider == connectors.ProviderIMAP && updatedRef.LegacyUID > 0 {
			updates["imap_uid"] = updatedRef.LegacyUID
		}
		res := tx.Model(scan).
			Where("status = ?", db.StatusInbox).
			Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return errRetroScanSuperseded
		}
		return tx.Create(&db.AuditLog{
			ScanID:    scan.ID,
			Action:    db.ActionRetroQuarantine,
			Actor:     "auto",
			Note:      reason,
			CreatedAt: now,
		}).Error
	})
	if errors.Is(err, errRetroScanSuperseded) {
		// A concurrent release/delete changed the row after the provider move:
		// do not claim the clawback in the audit log or notify.
		r.log.Warn("retro clawback: scan row is no longer INBOX (released/deleted concurrently) — skipping audit and notification",
			"scan_id", scan.ID)
		return
	}
	if err != nil {
		r.log.Error("retro clawback: quarantine UID persist failed — release/delete will target stale UID",
			"scan_id", scan.ID, "err", err)
	}

	if r.notifier != nil {
		r.notifier.NotifyRetroClawback(ctx, scan, hits)
	}

	if r.hub != nil {
		var updated db.Scan
		if err := r.gdb.DB.First(&updated, scan.ID).Error; err == nil {
			if data, err := json.Marshal(&updated); err == nil {
				r.hub.Broadcast(data)
			}
		}
	}

	r.log.Info("retro clawback complete",
		"scan_id", scan.ID, "verdict", verdict,
		"feed", hits[0].Feed, "url", hits[0].URL,
	)
}

// retroExtractDomain extracts the lowercased host from rawURL, stripping www. prefix.
func (r *RetroScanner) messageRef(scan *db.Scan) (connectors.MessageRef, error) {
	provider := scan.Provider
	if provider == "" {
		provider = connectors.ProviderIMAP
	}
	externalID := scan.ProviderMessageID
	folderID := scan.ProviderFolderID
	if provider == connectors.ProviderIMAP {
		if externalID == "" {
			externalID = fmt.Sprintf("%d", scan.IMAPUID)
		}
		if folderID == "" {
			folderID = scan.IMAPMailbox
		}
		return connectors.MessageRef{OrganizationID: scan.OrganizationID, ConnectorID: scan.ConnectorID, MailboxID: scan.MailboxID, Provider: provider, AccountName: scan.AccountName, FolderID: folderID, ExternalID: externalID, LegacyUID: scan.IMAPUID}, nil
	}
	if scan.MailboxID == 0 || externalID == "" {
		return connectors.MessageRef{}, fmt.Errorf("stored provider identity is incomplete")
	}
	var mailbox db.ManagedMailbox
	if err := r.gdb.First(&mailbox, scan.MailboxID).Error; err != nil {
		return connectors.MessageRef{}, err
	}
	return connectors.MessageRef{OrganizationID: scan.OrganizationID, ConnectorID: scan.ConnectorID, MailboxID: scan.MailboxID, Provider: provider, AccountName: scan.AccountName, MailboxAddress: mailbox.ExternalID, FolderID: folderID, InboxFolderID: mailbox.InboxFolderID, QuarantineFolderID: mailbox.QuarantineFolderID, ExternalID: externalID}, nil
}

func retroExtractDomain(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	return strings.TrimPrefix(host, "www.")
}

// retroIsSharedHostingDomain mirrors the urlcheck scanner's isSharedHostingDomain guard.
// These platforms host many tenants so a host-level match would cause false-positive clawbacks.
var retroSharedHostingDomains = map[string]struct{}{
	"github.com": {}, "githubusercontent.com": {}, "github.io": {},
	"gitlab.com": {}, "bitbucket.org": {},
	"drive.google.com": {}, "docs.google.com": {}, "storage.googleapis.com": {},
	"sharepoint.com": {}, "onedrive.live.com": {}, "1drv.ms": {},
	"dropbox.com": {}, "box.com": {},
	"s3.amazonaws.com": {}, "s3-us-west-2.amazonaws.com": {},
	"blob.core.windows.net": {}, "cloudfront.net": {},
	"pages.dev": {}, "workers.dev": {},
	"netlify.app": {}, "vercel.app": {}, "herokuapp.com": {},
	"azurewebsites.net": {}, "web.app": {}, "firebaseapp.com": {},
	"wordpress.com": {}, "blogspot.com": {}, "tumblr.com": {},
	"medium.com": {}, "substack.com": {}, "wixsite.com": {},
}

func retroIsSharedHostingDomain(host string) bool {
	if _, ok := retroSharedHostingDomains[host]; ok {
		return true
	}
	if dot := strings.IndexByte(host, '.'); dot >= 0 {
		if _, ok := retroSharedHostingDomains[host[dot+1:]]; ok {
			return true
		}
	}
	return false
}

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	netmail "net/mail"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/ato"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/dmarc"
	"github.com/izm1chael/mailhook/feeds"
	"github.com/izm1chael/mailhook/metrics"
	enterprisePolicy "github.com/izm1chael/mailhook/policy"
	"github.com/izm1chael/mailhook/storage"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// stageTimeouts defines the per-scanner hard deadline.
// Each scanner's context is derived from the parent ctx (so shutdown still cancels),
// but is bounded by the stage-specific limit to prevent a slow service from
// blocking the whole pipeline.
var stageTimeouts = map[string]time.Duration{
	"rspamd":           2 * time.Second,
	"clamav":           5 * time.Second,
	"yara":             5 * time.Second,
	"urlcheck":         500 * time.Millisecond,
	"urlunshorten":     20 * time.Second,
	"urllexical":       500 * time.Millisecond,
	"headeranomaly":    200 * time.Millisecond,
	"nrdcheck":         15 * time.Second,
	"ipreputation":     2 * time.Second,
	"virustotal":       3 * time.Second,
	"htmlsmuggling":    500 * time.Millisecond,
	"hiddentextdetect": 500 * time.Millisecond,
	"malwarebazaar":    500 * time.Millisecond,
	"onnx":             5 * time.Second,
	"identityrisk":     500 * time.Millisecond,
	"authanalysis":     5 * time.Second,
	"bec":              500 * time.Millisecond,
	"vendorfraud":      200 * time.Millisecond,
	"graymail":         150 * time.Millisecond,
	"archiveinspect":   2 * time.Second,
	"oleinspect":       2 * time.Second,
	"pdfinspect":       3 * time.Second,
	"pdfqr":            5 * time.Second,
	"barcode":          2 * time.Second,
	"pageanalysis":     6 * time.Second,
	"headlessrender":   12 * time.Second,
	"domainrep":        3 * time.Second,
	"safebrowsing":     3 * time.Second,
}

// scanUpsertColumns lists the mutable scan columns refreshed when the same
// message is rescanned. It must cover every scanner-derived column so a rescan
// cannot leave stale data from the previous run; the immutable origin_*
// identity columns are deliberately excluded.
var scanUpsertColumns = []string{
	"verdict", "verdict_reason", "confidence",
	"rspamd_score", "rspamd_action", "rspamd_symbols",
	"spf_result", "dkim_result", "dmarc_result",
	"clam_av_status", "url_hits", "resolved_url_hits", "nrd_hits",
	// GORM maps Scan.YARAMatches to the physical column "ya_ramatches".
	"ya_ramatches", "attachments", "attachment_count",
	"vt_results", "mb_results",
	"html_smuggling_hits", "hidden_text_hits", "ip_reputation", "sending_ip",
	"attachment_findings", "pdf_findings", "pdfqr_hits", "barcode_hits",
	"scanned_urls", "source",
	"headless_results",
	"status", "eml_path", "risk_score", "detection_signals",
	"policy_set_id", "policy_version", "policy_mode", "policy_decision", "policy_matches",
	"dmarc_report_count",
	"updated_at",
}

// Scanner is the interface all scan engines implement.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, email *Email) ScanResult
}

// Message actions are provider-neutral; IMAP and Graph implementations satisfy connectors.Actions.

// Notifier sends push notifications.
type Notifier interface {
	Send(ctx context.Context, scan *db.Scan, email *Email, vd VerdictDecision)
	NotifyEngineDown(component string)
}

// SSEBroadcaster broadcasts events to connected SSE clients.
type SSEBroadcaster interface {
	Broadcast(data []byte)
}

// Pipeline orchestrates the multi-scanner fan-out, verdict, and post-processing
// for a single email message.
type Pipeline struct {
	scanners  []Scanner
	store     storage.EMLStore
	gdb       *db.DB
	actions   connectors.Actions
	hub       SSEBroadcaster
	notifier  Notifier
	cfg       *config.Config
	log       *slog.Logger
	semaphore chan struct{} // bounds concurrent scans
	sandbox   SandboxEnqueuer
	atoAlert  ato.AlertFunc
	misp      MISPEnqueuer
}

// MISPEnqueuer accepts one report for asynchronous sharing. The concrete
// *feeds.MISPPublisher implements it; tests can substitute a fake.
type MISPEnqueuer interface {
	Enqueue(report feeds.MISPReport) bool
}

// SetATOAlert wires the ATO correlation alert callback. A nil alert (the
// default) disables escalation, and MAILHOOK_ATO_ENABLED=false disables it too.
func (p *Pipeline) SetATOAlert(alert ato.AlertFunc) { p.atoAlert = alert }

// SetMISPEnqueuer wires the asynchronous MISP publisher. A nil enqueuer (the
// default) disables sharing.
func (p *Pipeline) SetMISPEnqueuer(e MISPEnqueuer) { p.misp = e }

// New creates a Pipeline. sem is the global concurrency semaphore shared across all
// pipeline instances; pass nil to create a per-instance semaphore (useful in tests).
func New(
	scanners []Scanner,
	store storage.EMLStore,
	gdb *db.DB,
	actions connectors.Actions,
	hub SSEBroadcaster,
	notifier Notifier,
	cfg *config.Config,
	log *slog.Logger,
	sem chan struct{},
) *Pipeline {
	if sem == nil {
		max := cfg.MaxConcurrentScans
		if max <= 0 {
			max = 20
		}
		sem = make(chan struct{}, max)
	}
	return &Pipeline{
		scanners:  scanners,
		store:     store,
		gdb:       gdb,
		actions:   actions,
		hub:       hub,
		notifier:  notifier,
		cfg:       cfg,
		log:       log,
		semaphore: sem,
	}
}

// Process handles one legacy IMAP email end-to-end.
func (p *Pipeline) Process(ctx context.Context, accountName string, raw []byte, uid uint32, mailbox string) {
	ref := connectors.MessageRef{Provider: connectors.ProviderIMAP, AccountName: accountName, FolderID: mailbox, ExternalID: fmt.Sprintf("%d", uid), LegacyUID: uid}
	p.ProcessMessage(ctx, connectors.InboundMessage{Ref: ref, Raw: raw})
}

// ProcessBackfill retains the legacy IMAP backfill API.
func (p *Pipeline) ProcessBackfill(ctx context.Context, accountName string, raw []byte, uid uint32, mailbox string) {
	ref := connectors.MessageRef{Provider: connectors.ProviderIMAP, AccountName: accountName, FolderID: mailbox, ExternalID: fmt.Sprintf("%d", uid), LegacyUID: uid}
	p.ProcessMessageBackfill(ctx, connectors.InboundMessage{Ref: ref, Raw: raw, Source: db.SourceBackfill})
}

// ProcessMessage handles a provider-neutral message from IMAP, Microsoft 365,
// Gmail, or a future connector.
func (p *Pipeline) ProcessMessage(ctx context.Context, message connectors.InboundMessage) {
	p.process(ctx, message, db.SourceLive)
}

// ProcessMessageBackfill records findings without provider mutations.
func (p *Pipeline) ProcessMessageBackfill(ctx context.Context, message connectors.InboundMessage) {
	p.process(ctx, message, db.SourceBackfill)
}

func (p *Pipeline) process(ctx context.Context, message connectors.InboundMessage, source string) {
	// One immutable snapshot per message: every policy read below sees the
	// same generation even if a reload lands mid-flight.
	hot := p.cfg.Hot()
	ref := message.Ref
	raw := message.Raw
	accountName := ref.AccountName
	if accountName == "" {
		accountName = ref.RegistryKey()
	}
	uid := ref.LegacyUID
	mailbox := ref.FolderID
	// Top-level panic recovery: Parse() runs attacker-controlled bytes through
	// image.Decode, gozxing QR, and goquery — any of which can panic on a crafted
	// message. Without this, a single malicious email crashes the daemon.
	isBackfill := source == db.SourceBackfill

	defer func() {
		if r := recover(); r != nil {
			p.log.Error("pipeline process panic recovered — quarantining message",
				"uid", uid, "account", accountName, "panic", r)
			metrics.ScansTotal.WithLabelValues(db.VerdictSuspicious).Inc()
			now := time.Now()
			status := db.StatusQuarantined
			if isBackfill {
				status = db.StatusInbox
			}
			rec := &db.Scan{
				OrganizationID:    ref.OrganizationID,
				ConnectorID:       ref.ConnectorID,
				MailboxID:         ref.MailboxID,
				Provider:          ref.Provider,
				ProviderMessageID: ref.ExternalID,
				ProviderFolderID:  ref.FolderID,
				AccountName:       accountName,
				AccountUID:        ref.DedupKey(),
				IMAPMailbox:       mailbox,
				IMAPUID:           uid,
				Verdict:           db.VerdictSuspicious,
				VerdictReason:     fmt.Sprintf("process panic: %v", r),
				Confidence:        1.0,
				Status:            status,
				Source:            source,
				ActionedBy:        "auto",
				CreatedAt:         now,
				ActionedAt:        &now,
			}
			if err := p.gdb.Write(func(tx *gorm.DB) error { return tx.Create(rec).Error }); err != nil {
				p.log.Error("panic recovery: scan record create failed", "err", err)
				return
			}
			if isBackfill {
				return
			}
			// Use a fresh context: the original ctx may be expired after a panic.
			imapCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			updatedRef, imapErr := p.takeMessageAction(imapCtx, "quarantine", ref)
			if imapErr != nil {
				p.log.Error("panic recovery: provider quarantine failed — message left in inbox",
					"uid", uid, "account", accountName, "err", imapErr)
				p.gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
					tx.Model(rec).Update("status", db.StatusInbox)
					return db.AppendAuditTx(tx, &db.AuditLog{OrganizationID: rec.OrganizationID, ScanID: rec.ID, Action: "PROVIDER_FAIL", Actor: "auto",
						Note: fmt.Sprintf("panic-recovery quarantine failed: %v", imapErr)})
				})
			} else {
				p.auditQuarantineDesync(rec, p.log, p.updateMessageRef(rec, updatedRef))
			}
		}
	}()

	// Acquire a concurrency slot; blocks if the pipeline is at capacity.
	// Goroutine stack is ~8KB while waiting vs MB when scanners are running.
	select {
	case p.semaphore <- struct{}{}:
	case <-ctx.Done():
		p.log.Warn("pipeline slot wait cancelled", "uid", uid, "account", accountName)
		return
	}
	defer func() { <-p.semaphore }()

	start := time.Now()

	// Scoped logger carries identity fields for every log line in this email's lifecycle.
	log := p.log.With("account", accountName, "uid", uid, "mailbox", mailbox)

	email, err := ParseMessage(raw, ref, int64(p.cfg.MaxEmailSizeMB)*1024*1024, p.cfg.TrustedAuthservID)
	if err != nil {
		log.Error("email parse failed — quarantining unparseable message", "err", err)
		metrics.ScansTotal.WithLabelValues(db.VerdictSuspicious).Inc()
		now := time.Now()
		parseStatus := db.StatusQuarantined
		if isBackfill {
			parseStatus = db.StatusInbox
		}
		rec := &db.Scan{
			OrganizationID:    ref.OrganizationID,
			ConnectorID:       ref.ConnectorID,
			MailboxID:         ref.MailboxID,
			Provider:          ref.Provider,
			ProviderMessageID: ref.ExternalID,
			ProviderFolderID:  ref.FolderID,
			AccountName:       accountName,
			AccountUID:        ref.DedupKey(),
			IMAPMailbox:       mailbox,
			IMAPUID:           uid,
			Verdict:           db.VerdictSuspicious,
			VerdictReason:     fmt.Sprintf("unparseable message: %v", err),
			Confidence:        1.0,
			Status:            parseStatus,
			Source:            source,
			ActionedBy:        "auto",
			CreatedAt:         now,
			ActionedAt:        &now,
		}
		if dbErr := p.gdb.Write(func(tx *gorm.DB) error { return tx.Create(rec).Error }); dbErr != nil {
			log.Error("parse-failure scan record create failed", "err", dbErr)
			return
		}
		if isBackfill {
			return
		}
		// Use a fresh context: the caller's ctx may already be expired (shutdown,
		// upstream timeout) even though the message still needs quarantining.
		quarantineCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		updatedRef, imapErr := p.takeMessageAction(quarantineCtx, "quarantine", ref)
		if imapErr != nil {
			log.Error("parse-failure provider quarantine failed", "err", imapErr)
			p.gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
				tx.Model(rec).Update("status", db.StatusInbox)
				return db.AppendAuditTx(tx, &db.AuditLog{OrganizationID: rec.OrganizationID, ScanID: rec.ID, Action: "PROVIDER_FAIL", Actor: "auto",
					Note: fmt.Sprintf("parse-failure quarantine failed: %v", imapErr)})
			})
		} else {
			p.auditQuarantineDesync(rec, log, p.updateMessageRef(rec, updatedRef))
		}
		return
	}
	log = log.With("msg_id", email.MessageID)

	// DMARC aggregate reports are ingested opportunistically before any scan
	// path can return: failures are logged and never change the message's scan
	// or verdict, and the count is stamped on every scan record built below.
	dmarcReports := p.ingestDMARCReports(ctx, email, log)

	// Blocklist check — evaluated first so a blocklisted sender cannot be released
	// by a whitelist entry. Immediate quarantine without scanning.
	if bl := p.matchBlocklist(email); bl != nil {
		vd := decided("quarantine", "SPAM", "blocklisted: "+bl.Entry, 1.0, nil)
		emlPath, _ := p.store.WriteKey(ctx, accountName, email.MessageID, ref.DedupKey(), raw)
		rec := p.buildScanRecord(email, vd, emlPath)
		rec.Source = source
		rec.DMARCReportCount = dmarcReports
		if isBackfill {
			rec.Status = db.StatusInbox
		}
		if err := p.gdb.Write(func(tx *gorm.DB) error { return tx.Create(rec).Error }); err != nil {
			log.Error("blocklist scan record create failed — skipping provider action", "err", err)
			return
		}
		actionSucceeded := true
		if !isBackfill {
			updatedRef, imapErr := p.takeMessageAction(ctx, "quarantine", ref)
			if imapErr != nil {
				actionSucceeded = false
				log.Error("provider action failed after retries — reverting scan status", "decision", "quarantine", "err", imapErr)
				p.gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
					tx.Model(rec).Update("status", db.StatusInbox)
					return db.AppendAuditTx(tx, &db.AuditLog{
						OrganizationID: rec.OrganizationID,
						ScanID:         rec.ID,
						Action:         "PROVIDER_FAIL",
						Actor:          "auto",
						Note:           fmt.Sprintf("provider quarantine failed: %v", imapErr),
					})
				})
			} else {
				p.auditQuarantineDesync(rec, log, p.updateMessageRef(rec, updatedRef))
			}
		}
		if actionSucceeded {
			metrics.ScansTotal.WithLabelValues("SPAM").Inc()
			metrics.PipelineDuration.Observe(time.Since(start).Seconds())
			p.incrementDailyStat(ref.OrganizationID, "SPAM")
		}
		log.Info("blocklisted", "entry", maskEntry(bl.Entry))
		return
	}

	// Whitelist check — evaluated after blocklist so a blocklisted sender cannot escape
	// via a whitelist bypass. bypass_scan is only honoured when SPF/DKIM/DMARC alignment
	// passes; otherwise fall through to normal scanning to prevent spoofed-From bypass.
	if wl := p.matchWhitelist(email); wl != nil {
		if wl.BypassScan && senderAuthAligned(email) {
			vd := decided("pass", "CLEAN", "whitelisted (bypass): "+wl.Entry, 1.0, nil)
			emlPath, _ := p.store.WriteKey(ctx, accountName, email.MessageID, ref.DedupKey(), raw)
			if !hot.EMLCleanRetain && emlPath != "" {
				p.store.Delete(ctx, emlPath) //nolint:errcheck
				emlPath = ""
			}
			rec := p.buildScanRecord(email, vd, emlPath)
			rec.Source = source
			rec.DMARCReportCount = dmarcReports
			if isBackfill {
				rec.Status = db.StatusInbox
			}
			if err := p.gdb.Write(func(tx *gorm.DB) error { return tx.Create(rec).Error }); err != nil {
				log.Error("whitelist bypass scan record create failed", "err", err)
				return
			}
			if p.hub != nil {
				if data, err := json.Marshal(rec); err == nil {
					p.hub.Broadcast(data)
				}
			}
			action := verdictToAction(vd)
			if isBackfill {
				action = db.ActionBackfill
			}
			if err := p.gdb.Write(func(tx *gorm.DB) error {
				return db.AppendAuditTx(tx, &db.AuditLog{
					OrganizationID: rec.OrganizationID,
					ScanID:         rec.ID,
					Action:         action,
					Actor:          "auto",
					Note:           vd.Reason,
					CreatedAt:      time.Now(),
				})
			}); err != nil {
				log.Error("audit log write failed", "scan_id", rec.ID, "err", err)
			}
			metrics.ScansTotal.WithLabelValues("CLEAN").Inc()
			metrics.PipelineDuration.Observe(time.Since(start).Seconds())
			p.incrementDailyStat(ref.OrganizationID, "CLEAN")
			log.Info("whitelisted (bypass)", "entry", maskEntry(wl.Entry))
			return
		}
		if wl.BypassScan && !senderAuthAligned(email) {
			log.Warn("whitelist bypass_scan ignored — SPF/DKIM/DMARC alignment failed; scanning anyway",
				"entry", maskEntry(wl.Entry),
				"spf", email.SPFResult, "dkim", email.DKIMResult, "dmarc", email.DMARCResult)
		}
		// bypass_scan=false or auth failed: fall through to scanning, but force INBOX at the end
		email.WhitelistEntry = wl.Entry
	}

	// Persist EML before scanning so we have it even if the scan panics
	emlPath, err := p.store.WriteKey(ctx, accountName, email.MessageID, ref.DedupKey(), raw)
	if err != nil {
		log.Warn("eml store failed", "err", err)
	}

	// Thread relationship signals are derived before the fan-out so every
	// scanner reads them without writing to the shared Email.
	applyThreadContext(p.gdb, email, hot.BECEnabled && hot.BECThreadLookup)

	// Fan-out: run all scanners concurrently, each under its own stage timeout.
	// The stage ctx is derived from the parent so shutdown cancels all scanners.
	resultCh := make(chan ScanResult, len(p.scanners))
	var wg sync.WaitGroup
	for _, s := range p.scanners {
		wg.Add(1)
		go func(s Scanner) {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					p.log.Error("scanner panic recovered", "scanner", s.Name(), "panic", rec)
					metrics.ScannerErrors.WithLabelValues(s.Name()).Inc()
					metrics.ScannerUp.WithLabelValues(s.Name()).Set(0)
					resultCh <- ScanResult{Scanner: s.Name(), Verdict: "error", Detail: "panic recovered"}
				}
			}()
			timeout := stageTimeouts[s.Name()]
			if timeout == 0 {
				timeout = p.cfg.ScanTimeout
			}
			sCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			t0 := time.Now()
			r := s.Scan(sCtx, email)
			metrics.ScannerDuration.WithLabelValues(s.Name(), r.Verdict).Observe(time.Since(t0).Seconds())
			if r.Verdict == "error" {
				metrics.ScannerErrors.WithLabelValues(s.Name()).Inc()
				metrics.ScannerUp.WithLabelValues(s.Name()).Set(0)
				if p.notifier != nil {
					p.notifier.NotifyEngineDown(s.Name())
				}
			} else {
				metrics.ScannerUp.WithLabelValues(s.Name()).Set(1)
			}
			resultCh <- r
		}(s)
	}
	wg.Wait()
	close(resultCh)

	var results []ScanResult
	for r := range resultCh {
		results = append(results, r)
	}

	thresholds := Thresholds{
		SpamScore:   hot.SpamScore,
		RejectScore: hot.RejectScore,
	}
	vd := Decide(thresholds, email, results)
	findings := make([]enterprisePolicy.Finding, 0, len(results))
	for _, result := range results {
		findings = append(findings, enterprisePolicy.Finding{
			Scanner: result.Scanner,
			Verdict: result.Verdict,
			// The policy engine interprets Score as 0-100 risk; scanners emit
			// mixed units (see ScanResult.Score), so normalise here.
			Score:       findingRiskScoreForResult(result),
			Detail:      result.Detail,
			SignalTypes: enterprisePolicy.ParseSignalTypes(result.Matches),
		})
	}
	extensions := make([]string, 0, len(email.Attachments))
	for _, attachment := range email.Attachments {
		extensions = append(extensions, attachment.Extension)
	}
	policyEval, policyErr := enterprisePolicy.Evaluate(p.gdb, enterprisePolicy.Input{
		OrganizationID: email.Ref.OrganizationID, ConnectorID: email.Ref.ConnectorID, MailboxID: email.Ref.MailboxID,
		Provider: email.Ref.Provider, MailboxAddress: email.Ref.MailboxAddress, Sender: email.From,
		SPF: email.SPFResult, DKIM: email.DKIMResult, DMARC: email.DMARCResult,
		HasExecutable: email.HasExecutable, HasQRCode: len(email.QRURLs) > 0, Extensions: extensions,
		BaseAction: vd.Decision, BaseVerdict: vd.Verdict, BaseReason: vd.Reason, Findings: findings,
	})
	if policyErr != nil {
		log.Error("enterprise policy evaluation failed; retaining base verdict", "err", policyErr)
	} else {
		vd.Decision, vd.Verdict, vd.Reason = policyEval.Action, policyEval.Verdict, policyEval.Reason
		vd.RiskScore, vd.PolicySetID, vd.PolicyVersion, vd.PolicyMode = policyEval.RiskScore, policyEval.PolicySetID, policyEval.PolicyVersion, policyEval.PolicyMode
		vd.PolicySignals, _ = json.Marshal(policyEval.Signals)
		vd.PolicyMatches, _ = json.Marshal(policyEval.Matches)
	}

	// Whitelist scan-then-release override: scanners ran, but force INBOX.
	// Only for an authenticated sender and a non-malicious verdict — an
	// allowlisted address must never release active malware or phishing.
	if email.WhitelistEntry != "" {
		if applyWhitelistOverride(email, &vd) {
			log.Info("whitelisted (scan-and-release)", "entry", maskEntry(email.WhitelistEntry))
		} else {
			log.Warn("whitelist scan-and-release skipped", "entry", maskEntry(email.WhitelistEntry),
				"verdict", vd.Verdict, "auth_aligned", senderAuthAligned(email))
		}
	}

	// EML clean-retain: delete EML for CLEAN mail if not configured to keep it
	if !hot.EMLCleanRetain && vd.Verdict == db.VerdictClean && emlPath != "" {
		if err := p.store.Delete(ctx, emlPath); err == nil {
			emlPath = ""
		}
	}

	// Persist scan record — upsert so rescan updates the existing row.
	// The idx_account_uid unique index means a plain Create would fail on rescan.
	scanRecord := p.buildScanRecord(email, vd, emlPath)
	scanRecord.Source = source
	scanRecord.DMARCReportCount = dmarcReports
	if isBackfill {
		// Backfill: record the threat verdict but leave the message in place.
		scanRecord.Status = db.StatusInbox
	}
	// Optional analyst-feedback model adjustment (disabled unless configured).
	// It can never override malware, fail-closed errors or enforced policy.
	ApplyConfiguredLearning(&vd, scanRecord)
	if err := p.gdb.Write(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "account_uid"}, {Name: "imap_uid"}},
			DoUpdates: clause.AssignmentColumns(scanUpsertColumns),
		}).Create(scanRecord).Error
	}); err != nil {
		log.Error("scan record upsert failed — skipping provider action", "err", err)
		return
	}

	// Cluster the persisted scan into a campaign. Best-effort by contract: a
	// failure is logged inside and never changes the verdict or provider action.
	p.clusterCampaign(ctx, scanRecord, email, log)

	// Post-verdict integrations. Both are best-effort enrichments: they are
	// bounded (or asynchronous), log their own failures, and can never change
	// the verdict or fail the message.
	p.resolveScanID(scanRecord, log)
	// Body-content search index. Runs after resolveScanID so an upserted scan
	// has its persisted id; failures only log.
	p.indexScanBody(scanRecord, email, log)
	p.correlateATO(ctx, scanRecord, log)
	p.enqueueMISP(scanRecord, log)

	// actionSucceeded gates verdict reporting: if the provider action failed the
	// message is still in the inbox, so metrics, daily stats and notifications
	// must not claim the original verdict.
	actionSucceeded := true
	if !isBackfill {
		// Take provider action; revert DB status if action fails after retries.
		// On successful quarantine, persist the new UID assigned in the destination
		// folder (F-056) so Release/Delete operate on the correct UID.
		updatedRef, imapErr := p.takeMessageAction(ctx, vd.Decision, ref)
		if imapErr != nil {
			actionSucceeded = false
			log.Error("provider action failed after retries — reverting scan status",
				"decision", vd.Decision, "err", imapErr)
			p.gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
				tx.Model(scanRecord).Update("status", db.StatusInbox)
				return db.AppendAuditTx(tx, &db.AuditLog{
					OrganizationID: scanRecord.OrganizationID,
					ScanID:         scanRecord.ID,
					Action:         "PROVIDER_FAIL",
					Actor:          "auto",
					Note:           fmt.Sprintf("provider %s failed: %v", vd.Decision, imapErr),
				})
			})
			// Keep the in-memory record (SSE) consistent with the reverted row.
			scanRecord.Status = db.StatusInbox
		} else if vd.Decision == "quarantine" {
			p.auditQuarantineDesync(scanRecord, log, p.updateMessageRef(scanRecord, updatedRef))
		}
	}

	if actionSucceeded {
		// Notifications (fire-and-forget)
		if p.notifier != nil {
			if isBackfill {
				if vd.Verdict != db.VerdictClean {
					backfillVD := vd
					backfillVD.Reason = "[Historical scan] " + vd.Reason
					p.notifier.Send(ctx, scanRecord, email, backfillVD)
				}
			} else if vd.Decision != "pass" {
				p.notifier.Send(ctx, scanRecord, email, vd)
			}
		}
	}

	// SSE broadcast for live dashboard updates
	if p.hub != nil {
		if data, err := json.Marshal(scanRecord); err == nil {
			p.hub.Broadcast(data)
		}
	}

	// Audit log. A failed provider action is already recorded as PROVIDER_FAIL,
	// so do not additionally claim the verdict action succeeded.
	if actionSucceeded {
		action := verdictToAction(vd)
		if isBackfill {
			action = db.ActionBackfill
		}
		if err := p.gdb.Write(func(tx *gorm.DB) error {
			return db.AppendAuditTx(tx, &db.AuditLog{
				OrganizationID: scanRecord.OrganizationID,
				ScanID:         scanRecord.ID,
				Action:         action,
				Actor:          "auto",
				Note:           vd.Reason,
				CreatedAt:      time.Now(),
			})
		}); err != nil {
			log.Error("audit log write failed", "scan_id", scanRecord.ID, "err", err)
		}
	}

	if actionSucceeded {
		// Metrics (spec §17 names)
		metrics.ScansTotal.WithLabelValues(vd.Verdict).Inc()
		metrics.PipelineDuration.Observe(time.Since(start).Seconds())

		// Daily stat aggregation
		p.incrementDailyStat(ref.OrganizationID, vd.Verdict)
	}

	// Queue risky attachments for asynchronous detonation. Backfill is
	// deliberately excluded: it must not produce live alerts for old mail.
	if !isBackfill {
		p.enqueueSandboxJobs(ctx, scanRecord, email, results, log)
	}

	log.Info("processed",
		"verdict", vd.Verdict,
		"decision", vd.Decision,
		"reason", util_truncate(vd.Reason, 100),
		"elapsed_ms", time.Since(start).Milliseconds(),
	)
}

// atoCorrelationTimeout bounds the post-verdict ATO correlation query so a
// busy or locked database cannot delay the rest of the message processing.
const atoCorrelationTimeout = 5 * time.Second

// resolveScanID fills the persisted row id after an upsert conflict, where
// GORM's ON CONFLICT DO UPDATE path does not reliably return the existing id.
func (p *Pipeline) resolveScanID(scan *db.Scan, log *slog.Logger) {
	if scan == nil || scan.ID != 0 || p.gdb == nil {
		return
	}
	var id uint
	if err := p.gdb.Model(&db.Scan{}).
		Where("account_uid = ? AND imap_uid = ?", scan.AccountUID, scan.IMAPUID).
		Pluck("id", &id).Error; err != nil {
		log.Warn("post-verdict hook: scan id lookup failed", "err", err)
		return
	}
	scan.ID = id
}

// correlateATO escalates open ATO events that overlap a PHISH/SUSPICIOUS
// scan. It is best-effort: errors are logged and never change the verdict.
func (p *Pipeline) correlateATO(ctx context.Context, scan *db.Scan, log *slog.Logger) {
	if p.atoAlert == nil || p.gdb == nil || scan == nil {
		return
	}
	if p.cfg != nil && !p.cfg.ATOEnabled {
		return
	}
	if scan.Verdict != db.VerdictPhish && scan.Verdict != db.VerdictSuspicious {
		return
	}
	// Backfill replays old mail with a current timestamp; escalating live ATO
	// events from it would attribute historical phishing to today's activity.
	if scan.Source == db.SourceBackfill {
		return
	}
	window := ato.DefaultCorrelationWindow
	if p.cfg != nil {
		window = p.cfg.ATOCorrelationWindow
	}
	cctx, cancel := context.WithTimeout(ctx, atoCorrelationTimeout)
	defer cancel()
	if _, err := ato.CorrelateScan(cctx, p.gdb, scan, window, p.atoAlert); err != nil {
		log.Warn("ato correlation failed", "scan_id", scan.ID, "err", err)
	}
}

// enqueueMISP hands one persisted scan to the MISP publisher. Enqueue is
// non-blocking and the publisher owns retries, so a slow MISP instance can
// never delay the mail.
func (p *Pipeline) enqueueMISP(scan *db.Scan, log *slog.Logger) {
	if p.misp == nil || scan == nil {
		return
	}
	if !p.misp.Enqueue(mispReportFromScan(scan)) {
		log.Debug("misp report not queued", "scan_id", scan.ID, "verdict", scan.Verdict)
	}
}

// mispReportFromScan maps the persisted scan to the shareable MISP report.
// Every field is optional: the publisher drops empty or malformed indicators.
func mispReportFromScan(scan *db.Scan) feeds.MISPReport {
	report := feeds.MISPReport{
		Verdict:   scan.Verdict,
		Reason:    scan.VerdictReason,
		ScanID:    scan.ID,
		Date:      scan.Date,
		Sender:    scan.From,
		MessageID: scan.MessageID,
		Subject:   scan.Subject,
	}
	if report.Date.IsZero() {
		report.Date = scan.CreatedAt
	}
	report.URLs = scanURLStrings(scan)
	report.Domains = scanDomainStrings(scan, report.URLs)
	report.SHA256 = scanAttachmentHashes(scan)
	return report
}

// scanURLStrings collects the URLs seen while scanning, from both the full URL
// list kept for retro scans and the URL-reputation hits.
func scanURLStrings(scan *db.Scan) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if _, ok := seen[raw]; ok {
			return
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	var scanned []string
	if len(scan.ScannedURLs) > 0 && json.Unmarshal(scan.ScannedURLs, &scanned) == nil {
		for _, raw := range scanned {
			add(raw)
		}
	}
	var hits []db.URLHit
	if len(scan.URLHits) > 0 && json.Unmarshal(scan.URLHits, &hits) == nil {
		for _, hit := range hits {
			add(hit.URL)
		}
	}
	return out
}

// scanDomainStrings derives domains from the From address and the URL hosts.
func scanDomainStrings(scan *db.Scan, urls []string) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(domain string) {
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain == "" {
			return
		}
		if _, ok := seen[domain]; ok {
			return
		}
		seen[domain] = struct{}{}
		out = append(out, domain)
	}
	from := scan.From
	if addr, err := netmail.ParseAddress(from); err == nil {
		from = addr.Address
	}
	if at := strings.LastIndex(from, "@"); at >= 0 {
		add(strings.Trim(from[at+1:], "> "))
	}
	for _, raw := range urls {
		if u, err := url.Parse(raw); err == nil {
			add(u.Hostname())
		}
	}
	return out
}

// scanAttachmentHashes returns the SHA-256 of every stored attachment.
func scanAttachmentHashes(scan *db.Scan) []string {
	if len(scan.Attachments) == 0 {
		return nil
	}
	var attachments []db.AttachmentInfo
	if err := json.Unmarshal(scan.Attachments, &attachments); err != nil {
		return nil
	}
	out := make([]string, 0, len(attachments))
	for _, attachment := range attachments {
		if attachment.SHA256 != "" {
			out = append(out, attachment.SHA256)
		}
	}
	return out
}

// providerRetryDelays is the backoff schedule for provider actions. Only
// failures classified as transient (see isTransientProviderError) are retried.
var providerRetryDelays = []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second}

// isTransientProviderError reports whether a provider action failure is safe to
// retry. Provider actions are not idempotent: a timeout or connection reset can
// arrive after the provider applied the move but before the response reached
// us, so retrying could move the message twice or revert the DB while the
// message really moved. Only failures that clearly happened before a request
// could have been applied (DNS resolution, dial) are retried.
func isTransientProviderError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Op == "dial"
	}
	return false
}

// takeMessageAction executes the provider side-effect for a verdict decision.
// A move can change both the provider message ID and folder ID, so the updated
// reference is returned and persisted.
func (p *Pipeline) takeMessageAction(ctx context.Context, decision string, ref connectors.MessageRef) (connectors.MessageRef, error) {
	if p.actions == nil && decision != "pass" {
		return ref, fmt.Errorf("no provider action handler is configured")
	}
	var err error
	switch decision {
	case "delete":
		for _, d := range providerRetryDelays {
			if d > 0 {
				select {
				case <-ctx.Done():
					return ref, ctx.Err()
				case <-time.After(d):
				}
			}
			if err = p.actions.DeleteMessage(ctx, ref); err == nil {
				return ref, nil
			}
			if !isTransientProviderError(err) {
				return ref, err
			}
			p.log.Warn("provider action attempt failed", "decision", decision, "message", ref.SafeLogID(), "err", err)
		}
		return ref, err
	case "quarantine":
		var updated connectors.MessageRef
		for _, d := range providerRetryDelays {
			if d > 0 {
				select {
				case <-ctx.Done():
					return ref, ctx.Err()
				case <-time.After(d):
				}
			}
			updated, err = p.actions.MoveToQuarantine(ctx, ref)
			if err == nil {
				return updated, nil
			}
			if !isTransientProviderError(err) {
				return ref, err
			}
			p.log.Warn("provider action attempt failed", "decision", decision, "message", ref.SafeLogID(), "err", err)
		}
		return ref, err
	case "flag":
		for _, d := range providerRetryDelays {
			if d > 0 {
				select {
				case <-ctx.Done():
					return ref, ctx.Err()
				case <-time.After(d):
				}
			}
			if err = p.actions.FlagMessage(ctx, ref); err == nil {
				return ref, nil
			}
			if !isTransientProviderError(err) {
				return ref, err
			}
			p.log.Warn("provider action attempt failed", "decision", decision, "message", ref.SafeLogID(), "err", err)
		}
		return ref, err
	default:
		return ref, nil
	}
}

// updateMessageRef persists provider identity changes after a move. Microsoft
// MailHook requests immutable Graph IDs, but still persists any identity returned
// by a provider move. IMAP assigns a new UID in the destination folder.
func (p *Pipeline) updateMessageRef(scanRecord *db.Scan, ref connectors.MessageRef) error {
	if ref.ExternalID == "" || ref.FolderID == "" {
		return nil
	}
	return p.gdb.Write(func(tx *gorm.DB) error {
		updates := map[string]any{
			"provider_message_id": ref.ExternalID,
			"provider_folder_id":  ref.FolderID,
			"account_uid":         ref.DedupKey(),
		}
		if ref.Provider == connectors.ProviderIMAP {
			updates["imap_mailbox"] = ref.FolderID
			if ref.LegacyUID > 0 {
				updates["imap_uid"] = ref.LegacyUID
			}
		}
		return tx.Model(scanRecord).Updates(updates).Error
	})
}

// auditQuarantineDesync logs and records a failed quarantine-UID persist so the
// database/provider divergence is never silent (F-056). The message is genuinely in the
// quarantine folder, so we do not revert status — we surface the inconsistency
// for operator reconciliation, mirroring the PROVIDER_FAIL audit pattern.
func (p *Pipeline) auditQuarantineDesync(scanRecord *db.Scan, log *slog.Logger, err error) {
	if err == nil {
		return
	}
	log.Error("quarantine identity persist failed — release/delete will target stale UID",
		"scan_id", scanRecord.ID, "err", err)
	p.gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
		return db.AppendAuditTx(tx, &db.AuditLog{
			OrganizationID: scanRecord.OrganizationID,
			ScanID:         scanRecord.ID,
			Action:         "QUAR_DESYNC",
			Actor:          "auto",
			Note:           fmt.Sprintf("quarantine identity persist failed: %v", err),
		})
	})
}

// scopeToOrganization filters an organization-owned query to the message's
// organization. OrganizationID 0 is the legacy single-tenant identity: the
// allow/block lists were global before organizations existed, so a message
// without an organization keeps matching every entry. A real organization only
// matches its own entries.
func scopeToOrganization(q *gorm.DB, orgID uint) *gorm.DB {
	if orgID == 0 {
		return q
	}
	return q.Where("organization_id = ?", orgID)
}

// matchWhitelist returns the first Whitelist entry that matches the email's
// sender address or sender domain. Uses a single IN query instead of sequential
// per-candidate lookups to reduce DB round-trips on the hot path (F-009).
func (p *Pipeline) matchWhitelist(email *Email) *db.Whitelist {
	candidates := listCandidates(email)
	var entries []db.Whitelist
	if err := scopeToOrganization(p.gdb.Where("entry IN ?", candidates), email.Ref.OrganizationID).
		Find(&entries).Error; err != nil || len(entries) == 0 {
		return nil
	}
	// Prefer the most-specific match (full address over @domain).
	for _, want := range candidates {
		for i := range entries {
			if entries[i].Entry == want {
				return &entries[i]
			}
		}
	}
	return &entries[0]
}

// matchBlocklist returns the first Blocklist entry that matches the email.
// Uses a single IN query instead of sequential per-candidate lookups (F-009).
func (p *Pipeline) matchBlocklist(email *Email) *db.Blocklist {
	candidates := listCandidates(email)
	var entries []db.Blocklist
	if err := scopeToOrganization(p.gdb.Where("entry IN ?", candidates), email.Ref.OrganizationID).
		Find(&entries).Error; err != nil || len(entries) == 0 {
		return nil
	}
	for _, want := range candidates {
		for i := range entries {
			if entries[i].Entry == want {
				return &entries[i]
			}
		}
	}
	return &entries[0]
}

// senderAuthAligned returns true when SPF passed AND at least one of DKIM or
// DMARC passed. Used to gate whitelist bypass_scan: a passing auth result means
// the From address is not trivially spoofable. SPF alone is not enough because
// it authenticates the envelope sender, not the visible From header.
func senderAuthAligned(email *Email) bool {
	return email.SPFResult == "pass" &&
		(email.DKIMResult == "pass" || email.DMARCResult == "pass")
}

// applyWhitelistOverride forces a whitelisted scan-and-release message back to
// INBOX, but only when the sender is authenticated and the verdict is not
// malicious. It reports whether the override was applied.
func applyWhitelistOverride(email *Email, vd *VerdictDecision) bool {
	if email.WhitelistEntry == "" || !senderAuthAligned(email) {
		return false
	}
	if vd.Verdict == "MALWARE" || vd.Verdict == "PHISH" {
		return false
	}
	vd.Decision = "pass"
	vd.Reason = "whitelisted (scan-and-release): " + maskEntry(email.WhitelistEntry)
	return true
}

// listCandidates returns the values to check against allow/block lists:
// the full sender address and the @domain prefix (spec §4 EntryType).
func listCandidates(email *Email) []string {
	bare := email.From
	if addr, err := netmail.ParseAddress(email.From); err == nil {
		bare = addr.Address
	}
	bare = strings.ToLower(strings.TrimSpace(bare))
	candidates := []string{bare}
	if idx := strings.LastIndex(bare, "@"); idx >= 0 {
		candidates = append(candidates, bare[idx:])
	}
	return candidates
}

// incrementDailyStat upserts today's DailyStat row for the message's
// organization and verdict. A single INSERT ... ON CONFLICT DO UPDATE is atomic
// on SQLite and Postgres alike, avoiding the read-then-write race of
// FirstOrCreate at midnight. Organization 0 keeps the legacy single-tenant row.
func (p *Pipeline) incrementDailyStat(orgID uint, verdict string) {
	col := verdictToStatCol(verdict)
	if col == "" {
		return
	}
	date := time.Now().Format("2006-01-02")
	p.gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
		return tx.Exec("INSERT INTO daily_stats (organization_id, date, "+col+", total) VALUES (?, ?, 1, 1)"+
			" ON CONFLICT (organization_id, date) DO UPDATE SET "+
			col+" = daily_stats."+col+" + 1, total = daily_stats.total + 1", orgID, date).Error
	})
}

func verdictToStatCol(verdict string) string {
	switch verdict {
	case "CLEAN":
		return "clean"
	case "SPAM":
		return "spam"
	case "PHISH":
		return "phish"
	case "MALWARE":
		return "malware"
	case "SUSPICIOUS":
		return "suspicious"
	}
	return ""
}

func (p *Pipeline) buildScanRecord(email *Email, vd VerdictDecision, emlPath string) *db.Scan {
	ref := email.Ref
	s := &db.Scan{
		OrganizationID:    ref.OrganizationID,
		ConnectorID:       ref.ConnectorID,
		MailboxID:         ref.MailboxID,
		Provider:          ref.Provider,
		ProviderMessageID: ref.ExternalID,
		ProviderFolderID:  ref.FolderID,
		AccountName:       email.AccountName,
		AccountUID:        ref.DedupKey(),
		IMAPMailbox:       email.IMAPMailbox,
		IMAPUID:           email.IMAPUID,
		MessageID:         email.MessageID,
		Subject:           email.Subject,
		From:              email.From,
		To:                email.To,
		Date:              email.Date,
		SizeBytes:         email.SizeBytes,
		EMLPath:           emlPath,
		SPFResult:         email.SPFResult,
		DKIMResult:        email.DKIMResult,
		DMARCResult:       email.DMARCResult,
		AttachmentCount:   len(email.Attachments),
		Verdict:           vd.Verdict,
		VerdictReason:     vd.Reason,
		Confidence:        vd.Confidence,
		RiskScore:         vd.RiskScore,
		PolicySetID:       vd.PolicySetID,
		PolicyVersion:     vd.PolicyVersion,
		PolicyMode:        vd.PolicyMode,
		PolicyDecision:    vd.Decision,
		DetectionSignals:  datatypes.JSON(vd.PolicySignals),
		PolicyMatches:     datatypes.JSON(vd.PolicyMatches),
		ActionedBy:        "auto",
		CreatedAt:         time.Now(),
	}

	if len(email.SenderIPs) > 0 {
		s.SendingIP = email.SenderIPs[0].String()
	}
	if email.HadMIMEErrors && s.VerdictReason != "" {
		s.VerdictReason += "; MIME parse incomplete (some parts skipped)"
	} else if email.HadMIMEErrors {
		s.VerdictReason = "MIME parse incomplete (some parts skipped)"
	}

	// Map scan results back to the flat columns (and structured JSON columns).
	// vtBySHA and mbBySHA map sha256 → result for enriching attachment info below.
	vtBySHA := make(map[string]db.VTResult)
	mbBySHA := make(map[string]db.MBResult)
	for _, r := range vd.Results {
		switch r.Scanner {
		case "rspamd":
			s.RspamdScore = r.Score
			s.RspamdAction = r.Detail
			if len(r.Matches) > 0 {
				s.RspamdSymbols = datatypes.JSON(r.Matches)
			}
		case "clamav":
			if r.Verdict == "malicious" {
				s.ClamAVStatus = r.Detail
			} else if r.Verdict == "error" {
				s.ClamAVStatus = "ERROR"
			} else if r.Verdict == "skip" {
				s.ClamAVStatus = "UNAVAILABLE"
			} else {
				s.ClamAVStatus = "CLEAN"
			}
		case "yara":
			if len(r.Matches) > 0 {
				s.YARAMatches = datatypes.JSON(r.Matches)
			}
		case "urlcheck":
			if len(r.Matches) > 0 {
				s.URLHits = datatypes.JSON(r.Matches)
			}
		case "urlunshorten":
			if len(r.Matches) > 0 {
				s.ResolvedURLHits = datatypes.JSON(r.Matches)
			}
		case "headlessrender":
			if len(r.Matches) > 0 {
				s.HeadlessResults = datatypes.JSON(r.Matches)
			}
		case "nrdcheck":
			if len(r.Matches) > 0 {
				s.NRDHits = datatypes.JSON(r.Matches)
			}
		case "htmlsmuggling":
			if len(r.Matches) > 0 {
				s.HTMLSmugglingHits = datatypes.JSON(r.Matches)
			}
		case "hiddentextdetect":
			if len(r.Matches) > 0 {
				s.HiddenTextHits = datatypes.JSON(r.Matches)
			}
		case "oleinspect":
			if len(r.Matches) > 0 {
				s.AttachmentFindings = datatypes.JSON(r.Matches)
			}
		case "pdfinspect":
			if len(r.Matches) > 0 {
				s.PDFFindings = datatypes.JSON(r.Matches)
			}
		case "pdfqr":
			if len(r.Matches) > 0 {
				s.PDFQRHits = datatypes.JSON(r.Matches)
			}
		case "barcode":
			if len(r.Matches) > 0 {
				s.BarcodeHits = datatypes.JSON(r.Matches)
			}
		case "ipreputation":
			if len(r.Matches) > 0 {
				s.IPReputation = datatypes.JSON(r.Matches)
			}
		case "virustotal":
			if len(r.Matches) > 0 {
				s.VTResults = datatypes.JSON(r.Matches)
				var vtList []db.VTResult
				if err := json.Unmarshal(r.Matches, &vtList); err == nil {
					for _, vt := range vtList {
						vtBySHA[vt.SHA256] = vt
					}
				}
			}
		case "malwarebazaar":
			if len(r.Matches) > 0 {
				s.MBResults = datatypes.JSON(r.Matches)
				var mbList []db.MBResult
				if err := json.Unmarshal(r.Matches, &mbList); err == nil {
					for _, mb := range mbList {
						mbBySHA[mb.SHA256] = mb
					}
				}
			}
		}
	}

	// Set IMAP status based on decision
	switch vd.Decision {
	case "delete":
		s.Status = db.StatusDeleted
	case "quarantine":
		s.Status = db.StatusQuarantined
	default:
		s.Status = db.StatusInbox
	}

	now := time.Now()
	s.ActionedAt = &now

	// Attachment info — enrich with VT results keyed by sha256
	if len(email.Attachments) > 0 {
		attInfos := make([]db.AttachmentInfo, len(email.Attachments))
		for i, a := range email.Attachments {
			ai := db.AttachmentInfo{
				Filename:    a.Filename,
				ContentType: a.ContentType,
				SizeBytes:   a.SizeBytes,
				SHA256:      a.SHA256,
				Extension:   a.Extension,
				IsDangerous: a.IsDangerous,
			}
			// Truncated attachments carry no SHA256; never match them against
			// an empty-keyed scanner result.
			if a.SHA256 != "" {
				if vt, ok := vtBySHA[a.SHA256]; ok {
					ai.VTPositives = vt.Positives
					ai.VTTotal = vt.Total
				}
				if mb, ok := mbBySHA[a.SHA256]; ok {
					ai.MBSignature = mb.Signature
				}
			}
			attInfos[i] = ai
		}
		if data, err := marshalJSON(attInfos); err == nil {
			s.Attachments = data
		}
	}

	if len(email.URLs) > 0 {
		if data, err := json.Marshal(email.URLs); err == nil {
			s.ScannedURLs = datatypes.JSON(data)
		}
	}

	return s
}

// RunScan executes the scanner fan-out and verdict engine on raw EML bytes
// without any IMAP, storage, or database side effects.
// Intended for the /api/scan bench endpoint and integration testing.
func RunScan(ctx context.Context, sc []Scanner, cfg *config.Config, raw []byte) (VerdictDecision, []ScanResult, time.Duration, error) {
	start := time.Now()
	// MaxEmailSizeMB == 0 means unlimited, matching ParseMessage's contract in
	// the live pipeline (do not substitute a 100 MB default here).
	limit := int64(cfg.MaxEmailSizeMB) * 1024 * 1024
	email, err := Parse(raw, "scan", 0, "INBOX", limit, cfg.TrustedAuthservID)
	if err != nil {
		return VerdictDecision{}, nil, 0, err
	}
	resultCh := make(chan ScanResult, len(sc))
	var wg sync.WaitGroup
	for _, s := range sc {
		wg.Add(1)
		go func(s Scanner) {
			defer wg.Done()
			// A panic in one scanner must not take down the bench endpoint or
			// suppress the other scanners' results.
			defer func() {
				if rec := recover(); rec != nil {
					resultCh <- ScanResult{Scanner: s.Name(), Verdict: "error", Detail: "panic recovered"}
				}
			}()
			timeout := stageTimeouts[s.Name()]
			if timeout == 0 {
				timeout = cfg.ScanTimeout
			}
			sCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			resultCh <- s.Scan(sCtx, email)
		}(s)
	}
	wg.Wait()
	close(resultCh)
	var results []ScanResult
	for r := range resultCh {
		results = append(results, r)
	}
	hot := cfg.Hot()
	th := Thresholds{SpamScore: hot.SpamScore, RejectScore: hot.RejectScore}
	return Decide(th, email, results), results, time.Since(start), nil
}

const (
	// maxDMARCReportsPerMessage bounds how many aggregate reports one message
	// may contribute; a normal report message carries exactly one attachment.
	maxDMARCReportsPerMessage = 8
	// maxDMARCAttachmentsInspected bounds the number of attachments examined.
	maxDMARCAttachmentsInspected = 32
	// maxDMARCTotalBytes bounds the total decompressed XML parsed per message.
	maxDMARCTotalBytes = 32 << 20
)

// ingestDMARCReports parses and stores DMARC aggregate reports found in the
// message attachments and returns how many valid reports were seen. It is
// deliberately best-effort: every error is logged and swallowed so report
// ingestion can never fail or alter the scan of the message that carried it.
func (p *Pipeline) ingestDMARCReports(ctx context.Context, email *Email, log *slog.Logger) int {
	if p.gdb == nil || p.cfg == nil || !p.cfg.DMARCIngestEnabled || email == nil {
		return 0
	}
	maxBytes := p.cfg.DMARCMaxReportBytes
	if maxBytes <= 0 {
		maxBytes = dmarc.DefaultMaxReportBytes
	}
	var (
		processed, inserted, inspected int
		totalBytes                     int64
	)
	for _, attachment := range email.Attachments {
		if processed >= maxDMARCReportsPerMessage || inspected >= maxDMARCAttachmentsInspected || totalBytes >= maxDMARCTotalBytes {
			break
		}
		inspected++
		if attachment.Truncated || len(attachment.Raw) == 0 || !dmarc.LooksLikeReport(attachment.Filename, attachment.Raw) {
			continue
		}
		select {
		case <-ctx.Done():
			return processed
		default:
		}
		documents, err := dmarc.Decode(attachment.Raw, maxBytes)
		if err != nil {
			log.Warn("dmarc report attachment skipped", "filename", attachment.Filename, "err", err)
			continue
		}
		for _, document := range documents {
			if processed >= maxDMARCReportsPerMessage || totalBytes >= maxDMARCTotalBytes {
				break
			}
			totalBytes += int64(len(document))
			report, err := dmarc.ParseXML(document)
			if err != nil {
				log.Warn("dmarc report parse failed", "filename", attachment.Filename, "err", err)
				continue
			}
			if len(report.RecordErrors) > 0 {
				log.Warn("dmarc report contained invalid records",
					"filename", attachment.Filename, "report_id", report.ReportID,
					"skipped", len(report.RecordErrors), "first", report.RecordErrors[0].Error())
			}
			stored, err := dmarc.StoreReport(p.gdb, email.Ref.OrganizationID, attachment.Filename, report)
			if err != nil {
				log.Warn("dmarc report store failed", "filename", attachment.Filename, "err", err)
				continue
			}
			processed++
			if stored {
				inserted++
			}
		}
	}
	if processed > 0 {
		log.Info("dmarc aggregate reports processed", "reports", processed, "new", inserted)
	}
	return processed
}

func verdictToAction(vd VerdictDecision) string {
	switch vd.Decision {
	case "delete":
		return db.ActionDelete
	case "quarantine":
		return db.ActionQuarantine
	default:
		return "PASS"
	}
}

func marshalJSON(v interface{}) ([]byte, error) {
	return json.Marshal(v)
}

func util_truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}

// maskEntry masks the local part of an email address or domain entry for logging.
// "alice@example.com" → "al***@example.com"; short local parts are fully masked.
func maskEntry(entry string) string {
	idx := strings.Index(entry, "@")
	if idx <= 0 {
		return entry
	}
	user := entry[:idx]
	if len(user) <= 2 {
		return strings.Repeat("*", len(user)) + entry[idx:]
	}
	return user[:2] + strings.Repeat("*", len(user)-2) + entry[idx:]
}

// maxThreadReferences bounds how many Message-IDs from In-Reply-To/References
// are looked up in local history for one message.
const maxThreadReferences = 20

// applyThreadContext derives thread relationship signals from local scan
// history and records them on the Email before the scanner fan-out. Lookup
// failures leave every field false: thread analysis degrades to body-only BEC
// detection instead of failing the message.
func applyThreadContext(gdb *db.DB, email *Email, enabled bool) {
	if !enabled || gdb == nil || email == nil || email.Ref.OrganizationID == 0 {
		return
	}
	refs := threadReferenceIDs(email.InReplyTo, email.References)
	sender := strings.ToLower(strings.TrimSpace(email.FromAddress))
	if sender == "" && len(refs) == 0 {
		return
	}
	prior, err := gdb.PriorCorrespondence(email.Ref.OrganizationID, sender, refs, maxThreadReferences)
	if err != nil {
		return
	}
	if sender != "" {
		email.ThreadFirstContact = !prior.SenderSeen && !prior.DomainSeen
	}
	if len(refs) == 0 {
		return
	}

	// A reply whose parent Message-IDs are all unknown is only treated as a
	// fabricated thread when the sender itself is known: on a fresh database
	// (or after retention deleted old mail) every legitimate reply would
	// otherwise look fabricated.
	email.ThreadFabricatedReferences = prior.SenderSeen && len(prior.KnownMessageIDs) == 0

	fromDomain := email.FromDomain
	if fromDomain == "" {
		fromDomain = domainFromAddress(sender)
	}
	replyToDomain := domainFromAddress(email.ReplyTo)
	participant := false
	replyToInThread := false
	for _, threadSender := range prior.ThreadSenders {
		if strings.EqualFold(threadSender, sender) {
			participant = true
		}
		if replyToDomain != "" && strings.EqualFold(domainFromAddress(threadSender), replyToDomain) {
			replyToInThread = true
		}
	}
	if len(prior.KnownMessageIDs) > 0 {
		if !participant && isReplySubject(email.Subject) {
			email.ThreadSubjectMismatch = true
		}
		if replyToDomain != "" && replyToDomain != fromDomain && !replyToInThread {
			email.ThreadReplyToMismatch = true
		}
	}
}

// threadReferenceIDs extracts unique, bounded Message-IDs from the raw
// In-Reply-To and References header values.
func threadReferenceIDs(values ...string) []string {
	seen := make(map[string]bool, maxThreadReferences)
	ids := make([]string, 0, maxThreadReferences)
	for _, value := range values {
		for _, field := range strings.Fields(value) {
			id := strings.ToLower(strings.Trim(field, "<> \t\r\n,;"))
			if id == "" || len(id) > 320 || !strings.Contains(id, "@") || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
			if len(ids) == maxThreadReferences {
				return ids
			}
		}
	}
	return ids
}

// isReplySubject reports whether a subject claims to be part of an existing
// thread ("RE: ...", "FWD: ...").
func isReplySubject(subject string) bool {
	subject = strings.ToLower(strings.TrimSpace(subject))
	for _, prefix := range []string{"re:", "fw:", "fwd:", "aw:", "sv:"} {
		if strings.HasPrefix(subject, prefix) {
			return true
		}
	}
	return false
}

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/ato"
	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/enterprise"
	"github.com/izm1chael/mailhook/feeds"
	imaplib "github.com/izm1chael/mailhook/imap"
	"github.com/izm1chael/mailhook/learning"
	"github.com/izm1chael/mailhook/metrics"
	"github.com/izm1chael/mailhook/notify"
	"github.com/izm1chael/mailhook/pipeline"
	enterprisePolicy "github.com/izm1chael/mailhook/policy"
	"github.com/izm1chael/mailhook/sandbox"
	"github.com/izm1chael/mailhook/scanners"
	"github.com/izm1chael/mailhook/siem"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/web"
	"github.com/izm1chael/mailhook/web/handlers"
	"github.com/izm1chael/mailhook/web/i18n"
)

var version = "dev"

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("config load failed", "err", err)
		os.Exit(1)
	}

	log := initLogger(cfg)
	log.Info("MailHook starting", "version", version, "accounts", len(cfg.Hot().Accounts))
	csrfFP := sha256.Sum256([]byte(cfg.CSRFSecret))
	dbKeyFP := sha256.Sum256([]byte(cfg.DBEncryptionKey))
	log.Info("secrets loaded",
		"csrf_secret_fp", hex.EncodeToString(csrfFP[:4]),
		"db_key_fp", hex.EncodeToString(dbKeyFP[:4]),
	)

	for _, dir := range []string{
		filepath.Dir(cfg.DBPath),
		filepath.Join(cfg.DataDir, "emls"),
		cfg.FeedsCacheDir,
		cfg.Hot().YARARulesDir,
	} {
		if err := os.MkdirAll(dir, 0750); err != nil {
			log.Error("failed to create runtime directory", "path", dir, "err", err)
			os.Exit(1)
		}
	}

	keyID, activeKey, previousKeys, err := cfg.EncryptionKeyring()
	if err != nil {
		log.Error("database encryption keyring is invalid", "err", err)
		os.Exit(1)
	}
	if err := db.SetEncryptionKeyring(keyID, activeKey, previousKeys); err != nil {
		log.Error("database encryption keyring setup failed", "err", err)
		os.Exit(1)
	}
	log.Info("at-rest credential encryption enabled", "key_id", keyID, "previous_keys", len(previousKeys))

	// A staged restore from the previous run is applied before the database is
	// opened: the live file is swapped on disk and never restored in-process.
	restoreCompletion, err := handlers.ConsumePendingRestore(cfg, log)
	if err != nil {
		log.Error("pending database restore could not be applied", "err", err)
		os.Exit(1)
	}

	gdb, err := db.OpenConfig(db.DBConfig{
		Driver:           cfg.DBDriver,
		DSN:              cfg.DatabaseDSN(),
		MaxOpenConns:     cfg.DBMaxOpenConns,
		MaxIdleConns:     cfg.DBMaxIdleConns,
		ConnMaxLifetime:  cfg.DBConnMaxLifetime,
		ConnMaxIdleTime:  cfg.DBConnMaxIdleTime,
		StatementTimeout: cfg.DBStatementTimeout,
	})
	if err != nil {
		// The DSN (and driver errors that echo it) can contain the database
		// password; never log the raw error.
		detail := err.Error()
		for _, secret := range []string{cfg.PostgresPassword, cfg.PostgresDSN} {
			if secret != "" {
				detail = strings.ReplaceAll(detail, secret, "[REDACTED]")
			}
		}
		log.Error("db open failed", "driver", cfg.DBDriver, "err", detail)
		os.Exit(1)
	}
	// Close the underlying connection on shutdown (SQLite flushes WAL and
	// removes -wal/-shm files; Postgres returns pooled connections).
	if sqlDB, err2 := gdb.DB.DB(); err2 == nil {
		defer sqlDB.Close()
	}
	if err := gdb.Migrate(); err != nil {
		log.Error("db migrate failed", "err", err)
		os.Exit(1)
	}
	// A restore applied above is finalised on the migrated database: revoke
	// every persisted session, record the restore in the audit chain and mark
	// the external anchors stale until an administrator acknowledges them.
	if restoreCompletion != nil {
		if err := handlers.FinalizeRestoredDatabase(gdb, cfg, restoreCompletion, log); err != nil {
			log.Error("post-restore finalisation failed", "err", err)
			os.Exit(1)
		}
	}
	// QuickCheck is the cheap liveness probe documented for startup; the full
	// integrity_check runs in daily maintenance. A database that cannot answer
	// a trivial query must not be trusted to ingest or quarantine mail, so fail
	// closed instead of continuing in a degraded state.
	if err := gdb.QuickCheck(); err != nil {
		log.Error("database health check failed", "err", err)
		os.Exit(1)
	}
	// Rewrite plaintext, legacy enc:<base64>, and previous-key envelopes using
	// the active versioned key. The protected row set is deliberately small, so
	// doing this on startup also completes upgrades without a separate command.
	// Only the cluster leader rotates (see rotateEncryptedData), and the
	// completed-key marker makes a restart resume an interrupted pass.
	if err := rotateEncryptedData(context.Background(), gdb, log); err != nil {
		log.Error("database encryption migration/rotation failed", "err", err)
		os.Exit(1)
	}
	if len(previousKeys) > 0 {
		log.Info("database secrets re-encrypted with active key", "key_id", keyID)
	}

	loadPersistedSettings(gdb, cfg, log)
	if hot := cfg.Hot(); hot.NtfyURL != "" {
		if _, err := url.ParseRequestURI(hot.NtfyURL); err != nil {
			log.Error("invalid ntfy_url loaded from DB", "err", err)
			os.Exit(1)
		}
	}
	if hot := cfg.Hot(); hot.SpamScore >= hot.RejectScore {
		log.Error("persisted spam_score/reject_score are invalid",
			"spam_score", hot.SpamScore, "reject_score", hot.RejectScore)
		os.Exit(1)
	}
	migrateAccountsToDB(gdb, cfg, log)
	if err := enterprise.ProvisionFromConfig(gdb, cfg, log); err != nil {
		log.Error("enterprise connector provisioning failed", "err", err)
		os.Exit(1)
	}
	// Create the named bootstrap administrator and a monitor-only policy after
	// ownership migration. Existing installations keep the same credentials.
	var bootstrapOrg db.Organization
	if err := gdb.Order("id").First(&bootstrapOrg).Error; err != nil {
		log.Error("bootstrap organization missing", "err", err)
		os.Exit(1)
	}
	if _, err := gdb.EnsureBootstrapAdmin(bootstrapOrg.ID, cfg.AdminUser, cfg.AdminPasswordBcrypt); err != nil {
		log.Error("bootstrap administrator creation failed", "err", err)
		os.Exit(1)
	}
	if err := enterprisePolicy.EnsureDefault(gdb, bootstrapOrg.ID, "system:upgrade"); err != nil {
		log.Error("default enterprise policy creation failed", "err", err)
		os.Exit(1)
	}
	// Bootstrap provider secrets are encrypted in SQLite; avoid retaining duplicate
	// plaintext copies in the long-lived runtime configuration.
	cfg.M365ClientSecret = ""
	cfg.GooglePrivateKey = ""

	if err := web.InitTemplates(); err != nil {
		log.Error("template init failed", "err", err)
		os.Exit(1)
	}

	store, err := newEMLStore(cfg, gdb, log)
	if err != nil {
		log.Error("storage init failed", "err", err)
		os.Exit(1)
	}

	// The sessions table is the authority shared by every replica: creates,
	// reads and revocations all go through it, so nothing is loaded into or
	// persisted from process memory. See auth.Store for the rollout hazard
	// while an old replica that still rewrites the table on shutdown may run.
	sessions := auth.NewStore(24 * time.Hour)
	sessions.AttachDB(gdb)

	// CSRFSecret is required (enforced by config.validate()).
	csrfSecret := []byte(cfg.CSRFSecret)

	authMiddleware := auth.NewMiddleware(sessions, cfg.TrustedProxies, csrfSecret, !cfg.InsecureCookies)
	// API tokens are an alternative to the session cookie; their last_used_at
	// writes are throttled and failures share the login limiter under a
	// separate key space.
	authMiddleware.SetAPITokenAuth(auth.NewAPITokenAuth(gdb))
	// Shared ceremony state and throttling counters: every replica reads and
	// writes the same rows, so a limit or a login begun on one holds on all.
	flowStore := db.NewAuthFlowStore(gdb)
	rateLimiter := auth.NewLoginRateLimiter()
	rateLimiter.AttachDB(gdb)
	authMiddleware.SetTokenRateLimiter(rateLimiter)
	// SCIM provisioning tokens have their own bearer-only authentication and
	// rate-limit namespace, independent of session cookies and API tokens.
	scimTokenAuth := auth.NewSCIMTokenAuth(gdb)

	hub := web.NewSSEHub()
	// The bus is what producers broadcast through: on Postgres it queues each
	// event once and every replica's listener feeds its local hub, on SQLite it
	// is the hub itself (one process).
	sseBus := db.NewSSEBus(gdb, hub, log)
	notifier := notify.New(cfg, log)
	notifier.SetMaxConcurrentNotifications(cfg.Hot().MaxConcurrentNotifications)
	notifier.SetAllowedPrivateHosts(cfg.Hot().NtfyAllowedPrivateHosts...)
	notifier.AttachDB(gdb)

	// Load persisted webhook config
	loadWebhookSettings(gdb, notifier, log)

	// SIEM export is optional. A disabled configuration returns a nil
	// exporter whose methods are no-ops, so every hook stays nil-safe.
	siemExporter, err := siem.New(siem.Config{
		Enabled:           cfg.SIEMEnabled,
		Sinks:             cfg.SIEMSinks,
		WebhookURL:        cfg.SIEMWebhookURL,
		WebhookSecret:     cfg.SIEMWebhookSecret,
		SyslogAddr:        cfg.SIEMSyslogAddr,
		SyslogNetwork:     cfg.SIEMSyslogNetwork,
		SyslogInsecureTLS: cfg.SIEMSyslogInsecureTLS,
		Events:            cfg.SIEMEvents,
		RedactPII:         cfg.SIEMRedactPII,
		SeverityMap:       cfg.SIEMSeverityMap,
		QueueSize:         cfg.SIEMQueueSize,
		MaxRetries:        cfg.SIEMRetries,
		RetryBackoff:      cfg.SIEMRetryBackoff,
		RequestTimeout:    cfg.SIEMTimeout,
		DeadLetterSize:    cfg.SIEMDeadLetterSize,
	}, log)
	if err != nil {
		log.Error("siem exporter init failed", "err", err)
		os.Exit(1)
	}
	if siemExporter != nil {
		log.Info("siem export enabled",
			"sinks", strings.Join(cfg.SIEMSinks, ","),
			"events", strings.Join(cfg.SIEMEvents, ","),
			"redact_pii", cfg.SIEMRedactPII,
		)
	}

	rspamd := scanners.NewRspamd(cfg.Hot().RspamdURL, log)
	clamav := scanners.NewClamAV(cfg.Hot().ClamAVAddr, log)
	yaraScanner, err := scanners.NewYARA(cfg.Hot().YARARulesDir, log)
	if err != nil {
		log.Error("YARA init failed", "err", err)
		os.Exit(1)
	}
	feedManager := feeds.New(cfg.FeedsCacheDir, gdb, log)
	feedManager.SetPhishTankKey(cfg.Hot().PhishTankKey)
	feedManager.SetMaxStaleness(cfg.Hot().FeedMaxStaleness)
	// Outbound MISP sharing is opt-in (an empty URL disables it). The publisher
	// is an asynchronous bounded queue: Enqueue never blocks mail processing.
	var mispPublisher *feeds.MISPPublisher
	if cfg.MISPPublishURL != "" {
		mispPublisher, err = feeds.NewMISPPublisher(feeds.MISPPublishConfig{
			URL:           cfg.MISPPublishURL,
			APIKey:        cfg.MISPPublishAPIKey,
			EventID:       cfg.MISPPublishEventID,
			TLP:           cfg.MISPPublishTLP,
			Verdicts:      cfg.MISPPublishVerdicts,
			Distribution:  cfg.MISPPublishDistribution,
			ThreatLevel:   cfg.MISPPublishThreatLevel,
			Publish:       cfg.MISPPublishPublished,
			IncludeSender: cfg.MISPPublishIncludeSender,
			KeepSubject:   !cfg.MISPPublishRedactSubject,
			InsecureTLS:   cfg.MISPPublishInsecureTLS,
		}, log)
		if err != nil {
			log.Error("misp publisher init failed", "err", err)
			os.Exit(1)
		}
		feedManager.SetMISPPublisher(mispPublisher)
	}
	// Generic MISP/CSV feeds are optional: a malformed spec is logged and
	// skipped so a typo can never stop mail processing.
	applyMISPFeedDefinitions(feedManager, cfg.Hot(), log)
	urlCheck := scanners.NewURLCheck(feedManager, log)
	urlUnshorten := scanners.NewURLUnshorten(feedManager, cfg, log)
	nrdCheck := scanners.NewNRDCheck(gdb, cfg, log)
	ipRep := scanners.NewIPReputation(cfg.Hot().AbuseIPDBKey, gdb, log)
	vt := scanners.NewVirusTotal(
		cfg.Hot().VTAPIKey, gdb, log,
		time.Duration(cfg.VTCacheTTLHours)*time.Hour,
		time.Duration(cfg.VTNotFoundCacheTTLHours)*time.Hour,
	)

	htmlSmuggling := scanners.NewHTMLSmuggling(cfg, log)
	hiddenText := scanners.NewHiddenTextDetect(cfg, log)
	urlLexical := scanners.NewURLLexical(cfg)
	headerAnomaly := scanners.NewHeaderAnomaly(cfg)
	identityRisk := scanners.NewIdentityRisk(cfg.ProtectedDomains, cfg.VIPIdentities)
	authAnalysis := scanners.NewAuthAnalysis()
	becScanner := scanners.NewBEC(cfg)
	vendorFraud := scanners.NewVendorFraud(gdb)
	archiveInspect := scanners.NewArchiveInspect()
	oleInspect := scanners.NewOLEInspect()
	pdfInspect := scanners.NewPDFInspect()
	pdfQR := scanners.NewPDFQR()
	domainRep := scanners.NewDomainReputation(cfg, log)
	safeBrowsing := scanners.NewSafeBrowsing(cfg, log)
	graymail := scanners.NewGraymail()
	barcode := scanners.NewBarcode()
	mbScanner := scanners.NewMalwareBazaar(feedManager, log)
	pageAnalysis := scanners.NewPageAnalysis(cfg, log)
	// Headless rendering owns one Chromium per process; Close kills it.
	// The browser starts lazily on the first rendered URL.
	headlessRender := scanners.NewHeadless(cfg, log)
	defer headlessRender.Close()
	onnxScanner, err := scanners.NewONNXScanner(cfg, log)
	if err != nil {
		log.Error("ONNX scanner init failed", "err", err)
		os.Exit(1)
	}
	defer onnxScanner.Close()
	if cfg.ONNXPlattA != 1 || cfg.ONNXPlattB != 0 {
		onnxScanner.SetCalibration(scanners.PlattCalibration{A: cfg.ONNXPlattA, B: cfg.ONNXPlattB})
	}

	// Analyst-feedback learning model, loaded next to the ONNX models. Any
	// failure only disables learning with a log line: a bad artifact must never
	// stop mail processing.
	if cfg.LearningEnabled {
		learningRuntime, lerr := learning.LoadRuntime(learning.RuntimeOptions{
			DataDir:   cfg.DataDir,
			ModelPath: cfg.LearningModel,
			Mode:      learning.Mode(cfg.LearningMode),
			MaxAdjust: cfg.LearningMaxAdjust,
			MinProb:   cfg.LearningMinProb,
		})
		if lerr != nil {
			log.Error("learning model init failed; learning disabled", "err", lerr)
		} else {
			pipeline.ConfigureLearning(learningRuntime)
			log.Info("learning model loaded", "mode", learningRuntime.Mode, "threshold", learningRuntime.Model.Threshold,
				"max_adjust", learningRuntime.Limit(), "min_prob", learningRuntime.MinProb)
		}
	}

	allScanners := []pipeline.Scanner{rspamd, clamav, yaraScanner, urlCheck, urlUnshorten, urlLexical, headerAnomaly, nrdCheck, ipRep, vt, htmlSmuggling, hiddenText, identityRisk, authAnalysis, becScanner, vendorFraud, archiveInspect, oleInspect, pdfInspect, pdfQR, barcode, domainRep, safeBrowsing, graymail, mbScanner, pageAnalysis, headlessRender, onnxScanner}

	// Apply persisted scanner enabled states
	for _, sc := range allScanners {
		type enabler interface{ SetEnabled(bool) }
		if e, ok := sc.(enabler); ok {
			var setting db.AppSetting
			key := "scanner_" + sc.Name() + "_enabled"
			if err := gdb.Where("key = ?", key).First(&setting).Error; err == nil {
				e.SetEnabled(setting.Value != "false")
			}
		}
	}

	settingsScanners := []handlers.ScannerEnabler{rspamd, clamav, yaraScanner, urlCheck, urlUnshorten, urlLexical, headerAnomaly, nrdCheck, ipRep, vt, htmlSmuggling, hiddenText, identityRisk, authAnalysis, becScanner, archiveInspect, oleInspect, pdfInspect, pdfQR, barcode, domainRep, safeBrowsing, graymail, mbScanner, pageAnalysis, headlessRender, onnxScanner}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// SIGHUP is handled separately: it reloads the configuration instead of
	// shutting down. The dedicated channel keeps it out of the shutdown path.
	reloadSignals := make(chan os.Signal, 1)
	signal.Notify(reloadSignals, syscall.SIGHUP)
	defer signal.Stop(reloadSignals)

	// bgCtx is separate from the signal context so background I/O tasks (feed
	// downloads, YARA watcher) get a grace window to finish their current
	// iteration after the HTTP server stops, rather than being cut mid-write.
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()

	var wg sync.WaitGroup
	// Dashboard delivery listener: one per replica, feeding this replica's hub
	// from events published by any replica. It exits on bgCtx cancellation, so
	// shutdown waits for it before the database closes.
	wg.Add(1)
	go func() {
		defer wg.Done()
		sseBus.Run(bgCtx)
	}()
	// pipelineGate tracks in-flight p.Process() calls so shutdown waits for them
	// to finish writing to the DB before sqlDB.Close() fires. Unlike a bare
	// WaitGroup it can be closed first, so untracked IMAP dispatch goroutines
	// cannot call Add concurrently with Wait (a documented misuse that panics).
	var pipelineGate shutdownGate

	// Global scan semaphore — shared across all pipeline instances (one per account)
	// so the total concurrent scans across all accounts is bounded by MaxConcurrentScans.
	scanSemMax := cfg.MaxConcurrentScans
	if scanSemMax <= 0 {
		scanSemMax = 20
	}
	globalScanSem := make(chan struct{}, scanSemMax)

	// Dynamic analysis: a CAPE-like sandbox client plus the durable detonation
	// queue drained by a background worker. With no MAILHOOK_SANDBOX_URL the
	// provider is disabled; no job is enqueued and the worker exits at once.
	sandboxProvider := scanners.NewHTTPSandbox(scanners.SandboxConfig{
		Provider:          cfg.SandboxProvider,
		BaseURL:           cfg.SandboxURL,
		APIKey:            cfg.SandboxAPIKey,
		APIKeyHeader:      cfg.SandboxAPIKeyHeader,
		APIKeyPrefix:      cfg.SandboxAPIKeyPrefix,
		SubmitPath:        cfg.SandboxSubmitPath,
		StatusPath:        cfg.SandboxStatusPath,
		ReportPath:        cfg.SandboxReportPath,
		PollInterval:      cfg.SandboxPollInterval,
		Timeout:           cfg.SandboxTimeout,
		RateLimit:         cfg.SandboxRateLimit,
		RateBurst:         cfg.SandboxRateBurst,
		MaxFileBytes:      cfg.SandboxMaxFileBytes,
		AllowPrivateHosts: cfg.SandboxAllowPrivateHosts,
	}, log)
	sandboxQueue, err := sandbox.NewQueue(gdb, cfg.DataDir, cfg.SandboxMaxFileBytes, log)
	if err != nil {
		log.Error("sandbox queue init failed", "err", err)
		os.Exit(1)
	}
	sandboxWorker := sandbox.NewWorker(sandboxQueue, sandboxProvider, siemHub{inner: sseBus, exporter: siemExporter}, notifier, cfg, log)

	// newPipeline centralises construction so every pipeline instance (live
	// IMAP, backfill, enterprise connectors) shares the same sandbox wiring.
	newPipeline := func(actions connectors.Actions) *pipeline.Pipeline {
		p := pipeline.New(allScanners, store, gdb, actions, siemHub{inner: sseBus, exporter: siemExporter}, notifier, cfg, log, globalScanSem)
		if sandboxProvider.Enabled() {
			p.SetSandboxEnqueuer(sandboxQueue)
		}
		if mispPublisher != nil {
			p.SetMISPEnqueuer(mispPublisher)
		}
		if cfg.ATOEnabled {
			p.SetATOAlert(func(ctx context.Context, event *db.ATOEvent, scan *db.Scan, reason string) {
				announceATOAlert(sseBus, notifier, siemExporter, event, scan, reason)
			})
		}
		return p
	}

	// Track the initial feed refresh like every other background writer: it
	// persists feed metadata to SQLite, so shutdown must not exit mid-write.
	// The gate is closed before shutdown waits, abandoning a refresh that has
	// not started yet.
	if pipelineGate.begin() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer pipelineGate.done()
			log.Info("initial feed refresh starting")
			feedManager.Refresh(bgCtx)
			log.Info("initial feed refresh complete")
		}()
	}

	// Load accounts from DB (seeded from config.yaml above).
	var dbAccounts []db.Account
	if err := gdb.Find(&dbAccounts).Error; err != nil {
		log.Warn("could not load accounts from db", "err", err)
	}

	// registry is the single source of truth for live accounts — it maps each account
	// name to both its IMAP actions handler (for user-triggered Release/Delete) and
	// its email processor (for Rescan). Using a mutex-protected registry instead of
	// bare maps ensures concurrent account create/delete from the Settings UI is
	// race-free, and newly created accounts are immediately available for actions.
	registry := handlers.NewAccountRegistry()

	// restoreGate is the in-memory maintenance switch: a staged restore pauses
	// mail processing and rejects mutating HTTP routes until the restart.
	restoreGate := handlers.NewRestoreGate()

	// reportIntake is shared by the HTTP intake and the IMAP abuse mailbox so
	// deduplication covers both entry points. Raw EMLs for messages that are
	// not in the local scan database are kept under DataDir/reports.
	reportIntake := db.NewReportIntake(gdb, cfg.DataDir)

	// MAILHOOK_REPORT_FOLDER names the IMAP folder that receives abuse reports;
	// config.Load parses it and the watcher is configured through
	// imap.NewReportWatcher.
	reportFolder := cfg.ReportFolder

	// The sandbox worker escalates asynchronously and has no per-account
	// actions of its own: resolve them through the same live registry the
	// pipeline and the HTTP action handlers use (IMAP accounts, Microsoft 365
	// and Google Workspace connectors).
	sandboxWorker.SetActioner(&sandboxActioner{gdb: gdb, registry: registry, log: log})

	enterpriseMgr := enterprise.NewManager(gdb, log, enterprise.ManagerConfig{
		PublicBaseURL: cfg.PublicBaseURL,
		SyncInterval:  cfg.EnterpriseSyncInterval,
		PipelineFactory: func(_ db.Connector, actions connectors.Actions) enterprise.Processor {
			return newPipeline(actions)
		},
		Register: func(key string, actions connectors.Actions, processor enterprise.Processor) {
			registry.Add(key, actions, processor)
		},
		Unregister: registry.Remove,
	})

	// Account-takeover detection polls mailbox configuration through the same
	// provider connectors. It is independent of the enterprise manager's
	// runtime map: it builds its own bounded, short-lived clients so a slow
	// settings API can never stall mail ingestion.
	atoRunner := ato.NewRunner(gdb, log, ato.RunnerConfig{
		CorrelationWindow: cfg.ATOCorrelationWindow,
		SecurityAlerts:    cfg.ATOSecurityAlerts,
		Alert: func(ctx context.Context, event *db.ATOEvent, scan *db.Scan, reason string) {
			announceATOAlert(sseBus, notifier, siemExporter, event, scan, reason)
		},
	})

	// Bound IMAP fetch memory by the same per-email size the pipeline accepts.
	// MaxEmailSizeMB == 0 yields zero Limits, i.e. no explicit budget.
	imapLimits := imaplib.Limits{MaxMessageBytes: int64(cfg.MaxEmailSizeMB) << 20}
	accountMgr := imaplib.NewManager(ctx, gdb, log, imaplib.WithLimits(imapLimits))

	makeOnEmail := func(account config.AccountConfig) imaplib.OnEmailFn {
		if err := enterprise.EnsureIMAPAccount(gdb, account); err != nil {
			log.Warn("IMAP enterprise identity reconciliation failed", "account", account.Name, "err", err)
		}
		// pipelineAct is used by the pipeline for automatic IMAP moves/deletes.
		pipelineAct := imaplib.NewActions(account, log)
		p := newPipeline(pipelineAct)
		// handlerAct is a separate connection used by user-triggered HTTP actions.
		handlerAct := imaplib.NewActions(account, log)
		registry.Add(account.Name, handlerAct, p)
		return func(ctx context.Context, accountName string, raw []byte, uid uint32, mailbox string) {
			if restoreGate.Active() {
				return // restore pending restart: leave the message on the server
			}
			if !pipelineGate.begin() {
				return // shutting down: leave the message for the next run
			}
			defer pipelineGate.done()
			ref := enterprise.IMAPMessageRef(gdb, accountName, mailbox, uid)
			p.ProcessMessage(ctx, connectors.InboundMessage{Ref: ref, Raw: raw})
		}
	}

	for _, a := range dbAccounts {
		acfg := accountConfigFromRow(a)
		act := imaplib.NewActions(acfg, log)
		if err := act.EnsureFolderExists(ctx); err != nil {
			log.Warn("could not verify quarantine folder", "account", a.Name, "err", err)
		}
		// Report intake and backfill are leased work: they run only on the
		// replica that owns the account, like the listener and recovery.
		var tasks []imaplib.AccountTask
		if reportFolder != "" {
			watcher := imaplib.NewReportWatcher(acfg, reportFolder,
				&imapReportSink{intake: reportIntake, gdb: gdb, log: log}, log,
				imaplib.WithLimits(imapLimits))
			tasks = append(tasks, watcher.Run)
		}
		if acfg.BackfillDays != 0 {
			makeBackfillEmail := func(account config.AccountConfig) imaplib.OnEmailFn {
				pipelineAct := imaplib.NewActions(account, log)
				p := newPipeline(pipelineAct)
				return func(ctx context.Context, accountName string, raw []byte, uid uint32, mailbox string) {
					if restoreGate.Active() {
						return // restore pending restart: leave the message for later
					}
					if !pipelineGate.begin() {
						return // shutting down: leave the message for the next run
					}
					defer pipelineGate.done()
					ref := enterprise.IMAPMessageRef(gdb, accountName, mailbox, uid)
					p.ProcessMessageBackfill(ctx, connectors.InboundMessage{Ref: ref, Raw: raw, Source: db.SourceBackfill})
				}
			}
			bf := imaplib.NewBackfillScanner(acfg, gdb, makeBackfillEmail(acfg), log, imaplib.WithLimits(imapLimits))
			tasks = append(tasks, bf.Run)
		}
		// makeOnEmail registers this replica's action handler and processor
		// before the lease decision: HTTP release/delete/rescan must work on
		// every replica, while only the lease owner starts the listeners.
		if err := accountMgr.StartWithTasks(acfg, makeOnEmail(acfg), tasks...); err != nil {
			log.Warn("imap listener failed to start", "account", a.Name, "err", err)
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		// Feed refresh intentionally stays per-replica: each replica downloads
		// into its own cache and the database writes are idempotent upserts, so
		// duplicate work is harmless (unlike maintenance or rotation).
		// The refresh interval is hot: re-read it every cycle instead of
		// fixing the ticker at startup.
		for {
			interval := cfg.Hot().FeedRefreshInterval
			if interval <= 0 {
				interval = 6 * time.Hour
			}
			timer := time.NewTimer(interval)
			select {
			case <-timer.C:
				feedManager.Refresh(bgCtx)
			case <-bgCtx.Done():
				timer.Stop()
				return
			}
		}
	}()

	// SIEM delivery runs on bgCtx like the other background I/O tasks: shutdown
	// cancels it and Run makes one bounded flush attempt before returning. The
	// shutdown gate is held for its lifetime so the flush finishes before the
	// database is closed and before shutdown gives up waiting.
	if siemExporter != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !pipelineGate.begin() {
				return
			}
			defer pipelineGate.done()
			siemExporter.Run(bgCtx)
		}()
	}

	if mispPublisher != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mispPublisher.Run(bgCtx)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		// One retro sweep at a time across replicas: duplicate sweeps would
		// re-evaluate the same scans and send the same notifications twice.
		runSingletonLoop(bgCtx, gdb, "mailhook:retro-scan", log, func(ctx context.Context) {
			pipeline.NewRetroScanner(gdb, feedManager, notifier, siemHub{inner: sseBus, exporter: siemExporter}, cfg, log, registry).Run(ctx)
		})
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		yaraScanner.WatchRules(bgCtx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		sessions.SweepLoop(ctx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		fast := time.NewTicker(5 * time.Minute)
		defer fast.Stop()
		hourly := time.NewTicker(time.Hour)
		defer hourly.Stop()
		for {
			select {
			case <-fast.C:
				rateLimiter.Sweep()
				scimTokenAuth.Sweep()
			case <-hourly.C:
				// Both sweeps are idempotent and safe from every replica: they
				// only remove expired ceremony rows and finished limiter windows.
				if n, err := flowStore.SweepExpired(ctx); err != nil {
					log.Warn("auth flow sweep failed", "err", err)
				} else if n > 0 {
					log.Debug("swept expired auth flows", "rows", n)
				}
				if n, err := gdb.SweepRateLimits(time.Now()); err != nil {
					log.Warn("rate limit sweep failed", "err", err)
				} else if n > 0 {
					log.Debug("swept rate limit windows", "rows", n)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	// Daily maintenance at 03:00 local time. Leadership and the once-per-day
	// marker are checked inside runDailyMaintenance, so every replica may
	// schedule the timer while only one actually runs the work.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			delay := durationUntilHour(3)
			select {
			case <-time.After(delay):
				runDailyMaintenance(bgCtx, cfg, gdb, store, log)
			case <-bgCtx.Done():
				return
			}
		}
	}()

	// Prometheus gauge refresh every 30s
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				updateMetricGauges(gdb, store, yaraScanner, feedManager)
			case <-bgCtx.Done():
				return
			}
		}
	}()

	// Sandbox detonation worker. bgCtx cancels it at shutdown; Run waits for
	// in-flight polls and returns their jobs to the queue, so work survives a
	// restart instead of being failed by a deployment.
	if sandboxProvider.Enabled() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sandboxWorker.Run(bgCtx)
		}()
	}

	// Degraded-mode EML upload worker: drains the spool/queue left behind by
	// failed S3 writes. It returns immediately for the local backend.
	wg.Add(1)
	go func() {
		defer wg.Done()
		store.RunUploadWorker(bgCtx)
	}()

	// ATO configuration polling. One replica at a time polls (provider APIs are
	// rate-limited and events must not be emitted twice); each cycle holds the
	// shutdown gate so a poll in flight finishes (or is cancelled) before the
	// DB closes.
	if cfg.ATOEnabled {
		log.Info("ato polling enabled", "interval", cfg.ATOInterval, "correlation_window", cfg.ATOCorrelationWindow)
		wg.Add(1)
		go func() {
			defer wg.Done()
			runSingletonLoop(bgCtx, gdb, "mailhook:ato-poll", log, func(ctx context.Context) {
				ticker := time.NewTicker(cfg.ATOInterval)
				defer ticker.Stop()
				for {
					func() {
						if !pipelineGate.begin() {
							return
						}
						defer pipelineGate.done()
						if err := atoRunner.PollOnce(ctx); err != nil && ctx.Err() == nil {
							log.Warn("ato poll cycle failed", "err", err)
						}
					}()
					select {
					case <-ticker.C:
					case <-ctx.Done():
						return
					}
				}
			})
		}()
	}

	healthHandler := handlers.NewHealthHandler(gdb, rspamd, clamav, feedManager, yaraScanner, version, log)
	healthHandler.SetEMLStore(store)
	healthHandler.SetSSEBus(sseBus)
	// Advisory only: a missing or crashed browser never makes /health 503.
	healthHandler.SetHeadless(headlessRender)
	metricsHandler, err := handlers.NewMetricsHandler(cfg.MetricsAllowedCIDRs, authMiddleware)
	if err != nil {
		log.Error("metrics handler init failed", "err", err)
		os.Exit(1)
	}
	authHandler := handlers.NewAuthHandler(gdb, cfg, sessions, rateLimiter, authMiddleware, log)
	// Optional enterprise identity providers. A configuration error is fatal:
	// silently starting with SSO "enabled" but no provider would lock users out.
	if cfg.OIDCEnabled {
		provider, err := auth.NewOIDCProvider(auth.OIDCConfig{
			IssuerURL:       cfg.OIDCIssuerURL,
			ClientID:        cfg.OIDCClientID,
			ClientSecret:    cfg.OIDCClientSecret,
			RedirectURL:     cfg.OIDCRedirectURL,
			Scopes:          cfg.OIDCScopes,
			DefaultRole:     cfg.OIDCDefaultRole,
			AllowedDomains:  cfg.OIDCAllowedDomains,
			AllowedGroups:   cfg.OIDCAllowedGroups,
			AutoCreateUsers: cfg.OIDCAutoCreateUsers,
			GroupRoleClaim:  cfg.OIDCGroupRoleClaim,
			RoleMap:         cfg.OIDCRoleMap,
			Flows:           flowStore,
		})
		if err != nil {
			log.Error("OIDC provider init failed", "err", err)
			os.Exit(1)
		}
		authHandler.SetOIDC(provider)
	}
	if cfg.WebAuthnEnabled {
		service, err := auth.NewWebAuthnService(auth.WebAuthnConfig{
			RPID:          cfg.WebAuthnRPID,
			RPOrigins:     cfg.WebAuthnRPOrigins,
			RPDisplayName: cfg.WebAuthnRPDisplayName,
			Flows:         flowStore,
		}, gdb)
		if err != nil {
			log.Error("WebAuthn init failed", "err", err)
			os.Exit(1)
		}
		authHandler.SetWebAuthn(service)
	}
	dashHandler := handlers.NewDashboardHandler(gdb, authMiddleware, cfg.DataDir, log)
	// Body-content index backfill is admin-triggered and resumable; the same
	// worker serves both status endpoints.
	bodyIndexer := pipeline.NewBodyIndexer(gdb, store, cfg, log)
	dashHandler.SetBodyIndexer(bodyIndexer)
	savedSearchHandler := handlers.NewSavedSearchHandler(gdb, authMiddleware, log)
	emailsHandler := handlers.NewEmailsHandler(gdb, store)
	emailsHandler.SetSIEM(siemExporter)
	emailsHandler.SetPresignDownloads(cfg.S3PresignDownloads)
	actionsHandler := handlers.NewActionsHandler(gdb, store, registry, rspamd, log)
	reportsHandler := handlers.NewReportsHandler(gdb, store, registry, rspamd, reportIntake, log)
	campaignHandler := handlers.NewCampaignHandler(gdb, registry, log)
	microsoftWebhook := enterprise.NewMicrosoftWebhookHandler(gdb, log, enterpriseMgr.Wake)
	googleWebhook := enterprise.NewGoogleWebhookHandler(gdb, log, enterpriseMgr.Wake)
	connectorStatusHandler := handlers.NewConnectorStatusHandler(gdb)
	atoHandler := handlers.NewATOHandler(gdb, log)
	caseHandler := handlers.NewCaseHandler(gdb, log)
	dmarcHandler := handlers.NewDMARCHandler(gdb)
	enterpriseAdmin := handlers.NewEnterpriseAdminHandler(gdb, authMiddleware, sessions, enterpriseMgr.Wake, enterpriseMgr.Reconfigure, log)
	allowlistsHandler := handlers.NewAllowlistsHandler(gdb, authMiddleware, log)
	settingsHandler := handlers.NewSettingsHandler(gdb, cfg, feedManager, feedManager, yaraScanner, notifier, vt, ipRep, settingsScanners, rspamd, clamav, accountMgr, makeOnEmail, registry, sessions, authMiddleware, log)
	backupsHandler := handlers.NewBackupsHandler(gdb, cfg, restoreGate, authMiddleware, log)

	// ── Hot configuration reload ────────────────────────────────────────────
	// One Reloader is the only runtime mutation path: the settings handlers
	// persist to the database and ask it to reload, and the fsnotify watcher
	// and SIGHUP drive the same pipeline.
	accountReconciler := newAccountReconciler(gdb, accountMgr, makeOnEmail, registry, log, dbAccounts, reportFolder)
	reloader := config.NewReloader(cfg, config.ReloaderOptions{
		Load: config.Load,
		// Database rows win over env/YAML, exactly like startup.
		ApplyPersisted: func(hot *config.Hot) error {
			loadPersistedHotSettings(gdb, hot, log)
			// Load() validates the environment/YAML values; database overrides
			// land afterwards, so re-check the invariants that depend on them.
			if hot.NtfyURL != "" {
				if _, err := url.ParseRequestURI(hot.NtfyURL); err != nil {
					return fmt.Errorf("invalid ntfy_url: %w", err)
				}
			}
			if hot.SpamScore >= hot.RejectScore {
				return fmt.Errorf("spam_score (%.1f) must be less than reject_score (%.1f)", hot.SpamScore, hot.RejectScore)
			}
			return nil
		},
		Appliers: []config.Applier{
			{
				Name: "notifications",
				Keys: []string{"ntfy_url", "ntfy_topic", "ntfy_token", "ntfy_allowed_private_hosts", "max_concurrent_notifications"},
				Apply: func(hot *config.Hot) error {
					notifier.SetMaxConcurrentNotifications(hot.MaxConcurrentNotifications)
					notifier.SetAllowedPrivateHosts(hot.NtfyAllowedPrivateHosts...)
					return nil
				},
				Rollback: func(old *config.Hot) error {
					notifier.SetMaxConcurrentNotifications(old.MaxConcurrentNotifications)
					notifier.SetAllowedPrivateHosts(old.NtfyAllowedPrivateHosts...)
					return nil
				},
			},
			{
				Name: "scanner_endpoints",
				Keys: []string{"rspamd_url", "clamav_addr", "yara_rules_dir"},
				Apply: func(hot *config.Hot) error {
					rspamd.SetURL(hot.RspamdURL)
					clamav.SetAddr(hot.ClamAVAddr)
					if hot.YARARulesDir != "" {
						if err := yaraScanner.SetRulesDir(hot.YARARulesDir); err != nil {
							return err
						}
					}
					return nil
				},
				Rollback: func(old *config.Hot) error {
					rspamd.SetURL(old.RspamdURL)
					clamav.SetAddr(old.ClamAVAddr)
					if old.YARARulesDir != "" {
						if err := yaraScanner.SetRulesDir(old.YARARulesDir); err != nil {
							return err
						}
					}
					return nil
				},
			},
			{
				Name: "api_keys",
				Keys: []string{"vt_api_key", "abuseipdb_key", "phishtank_key"},
				Apply: func(hot *config.Hot) error {
					vt.SetAPIKey(hot.VTAPIKey)
					ipRep.SetAPIKey(hot.AbuseIPDBKey)
					feedManager.SetPhishTankKey(hot.PhishTankKey)
					return nil
				},
				Rollback: func(old *config.Hot) error {
					vt.SetAPIKey(old.VTAPIKey)
					ipRep.SetAPIKey(old.AbuseIPDBKey)
					feedManager.SetPhishTankKey(old.PhishTankKey)
					return nil
				},
			},
			{
				Name: "feeds",
				Keys: []string{"misp_feeds", "misp_api_key", "feed_max_staleness", "feed_refresh_interval"},
				Apply: func(hot *config.Hot) error {
					feedManager.SetMaxStaleness(hot.FeedMaxStaleness)
					applyMISPFeedDefinitions(feedManager, hot, log)
					return nil
				},
				Rollback: func(old *config.Hot) error {
					feedManager.SetMaxStaleness(old.FeedMaxStaleness)
					applyMISPFeedDefinitions(feedManager, old, log)
					return nil
				},
			},
			{
				Name: "bec",
				Keys: []string{"bec_score_threshold"},
				Apply: func(hot *config.Hot) error {
					becScanner.SetThreshold(hot.BECScoreThreshold)
					return nil
				},
				Rollback: func(old *config.Hot) error {
					becScanner.SetThreshold(old.BECScoreThreshold)
					return nil
				},
			},
			{
				// Accounts reconcile on every reload: a settings-UI account edit
				// changes the database, not the YAML snapshot.
				Name:  "accounts",
				Apply: accountReconciler.Apply,
			},
		},
		ExtraRestartRequired: accountReconciler.RestartRequired,
		Audit: func(action string, keys []string, err error) {
			details := map[string]any{"keys": keys}
			if err != nil {
				details["error"] = err.Error()
			}
			if auditErr := gdb.AuditEnterprise(&db.EnterpriseAuditLog{
				OrganizationID: bootstrapOrg.ID,
				Actor:          "system:config-reload",
				Action:         action,
				ResourceType:   "config",
				Details:        db.AuditDetails(details),
				CreatedAt:      time.Now(),
			}); auditErr != nil {
				log.Warn("config reload audit write failed", "err", auditErr)
			}
		},
		Log: log,
	})
	settingsHandler.SetReloader(reloader)

	wg.Add(1)
	go func() {
		defer wg.Done()
		config.RunSignalLoop(bgCtx, reloadSignals, func() {
			if _, err := reloader.Reload("sighup"); err != nil {
				log.Warn("configuration reload from SIGHUP failed", "err", err)
			}
		})
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		watcher := config.NewWatcher(config.ConfigDir(), config.ConfigFilePath(), 2*time.Second, func() {
			if _, err := reloader.Reload("fsnotify"); err != nil {
				log.Warn("configuration reload from file change failed", "err", err)
			}
		}, log)
		if err := watcher.Run(bgCtx); err != nil {
			log.Warn("config file watcher stopped", "err", err)
		}
	}()
	// SCIM provisioning uses its own bearer-token authentication (never
	// cookies) and its own rate-limit namespace.
	scimHandler := handlers.NewSCIMHandler(gdb, cfg, sessions, authMiddleware, log)
	sseHandler := handlers.NewSSEHandler(hub)

	scanHandler, err := handlers.NewScanHandler(allScanners, cfg, cfg.MetricsAllowedCIDRs, authMiddleware)
	if err != nil {
		log.Error("scan handler init failed", "err", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()

	// Readiness is distinct from liveness: /readyz answers 200 only once
	// startup is complete, the database responds, and shutdown has not begun.
	readiness := &readinessHandler{gdb: gdb}

	// Static assets (embedded JS/CSS — no CDN)
	mux.Handle("GET /static/", http.StripPrefix("/static/", web.StaticHandler()))

	// Public routes
	mux.HandleFunc("GET /healthz", healthHandler.GetLiveness)
	mux.HandleFunc("GET /readyz", readiness.ServeHTTP)
	mux.HandleFunc("GET /health", authMiddleware.Require(healthHandler.GetHealth))
	mux.HandleFunc("GET /metrics", metricsHandler.GetMetrics)
	mux.HandleFunc("GET /login", authHandler.GetLogin)
	// The login form is unauthenticated and cannot carry a CSRF token, so the
	// POST is guarded by Origin/Sec-Fetch-Site validation instead.
	mux.HandleFunc("POST /login", authMiddleware.SameOrigin(authHandler.PostLogin))
	mux.HandleFunc("POST /logout", authMiddleware.Require(authHandler.PostLogout))
	// Enterprise SSO and passkey login. Both are public but state/challenge
	// bound; the handlers rate-limit attempts per IP.
	mux.HandleFunc("GET /auth/oidc/login", authHandler.GetOIDCLogin)
	mux.HandleFunc("GET /auth/oidc/callback", authHandler.GetOIDCCallback)
	mux.HandleFunc("POST /auth/webauthn/login/begin", authMiddleware.SameOrigin(authHandler.PostWebAuthnLoginBegin))
	mux.HandleFunc("POST /auth/webauthn/login/finish", authMiddleware.SameOrigin(authHandler.PostWebAuthnLoginFinish))
	// Microsoft Graph validates and delivers notifications to these public endpoints.
	// The handler durably queues authenticated subscription events before returning.
	mux.Handle("POST /api/connectors/microsoft365/webhook", microsoftWebhook)
	mux.Handle("POST /api/connectors/microsoft365/lifecycle", microsoftWebhook)
	mux.Handle("POST /api/connectors/google/webhook", googleWebhook)

	// End-user self-service: signed, single-use links for releasing or
	// reporting a quarantined message. Disabled by default; when disabled the
	// pages answer the same 404 as an invalid token. The confirm POSTs are
	// cross-origin guarded (no session cookie or CSRF token exists for an end
	// user) and the handlers rate-limit per IP and per token.
	selfServiceHandler, err := handlers.NewSelfServiceHandler(gdb, reportIntake, actionsHandler, cfg, log)
	if err != nil {
		log.Error("self-service init failed", "err", err)
		os.Exit(1)
	}
	selfServiceHandler.SetClientIP(authMiddleware.ClientIP)
	if cfg.SelfServiceEnabled {
		notifier.SetLinkMinter(selfServiceHandler)
	}
	releaseRequestsHandler := handlers.NewReleaseRequestsHandler(gdb, actionsHandler, cfg, log)
	mux.HandleFunc("GET /u/release/{token}", selfServiceHandler.GetRelease)
	mux.HandleFunc("POST /u/release/{token}", authMiddleware.SameOrigin(selfServiceHandler.PostRelease))
	mux.HandleFunc("GET /u/report/{token}", selfServiceHandler.GetReport)
	mux.HandleFunc("POST /u/report/{token}", authMiddleware.SameOrigin(selfServiceHandler.PostReport))

	// SCIM 2.0 provisioning. The handler mounts its own authenticated
	// sub-mux under /scim (bearer-only), and answers SCIM 404 when disabled.
	// SCIM is mounted per method: a method-less "/scim/" pattern conflicts with
	// the "GET /" dashboard catch-all in Go's ServeMux (GET / is more general in
	// path but more specific in method, so neither pattern is more specific).
	scimRoutes := http.StripPrefix("/scim", scimHandler.Routes(scimTokenAuth))
	for _, method := range []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE "} {
		mux.Handle(method+"/scim/", scimRoutes)
	}

	// Protected pages
	mux.HandleFunc("GET /", authMiddleware.Require(dashHandler.GetDashboard))
	mux.HandleFunc("GET /quarantine", authMiddleware.Require(dashHandler.GetQuarantine))
	mux.HandleFunc("GET /campaigns", authMiddleware.Require(campaignHandler.GetCampaigns))
	mux.HandleFunc("GET /campaigns/{id}", authMiddleware.Require(campaignHandler.GetCampaign))
	mux.HandleFunc("GET /cases", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(caseHandler.GetCases))
	mux.HandleFunc("GET /cases/{id}", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(caseHandler.GetCase))
	mux.HandleFunc("GET /mail", authMiddleware.Require(dashHandler.GetMail))
	mux.HandleFunc("GET /backfill", authMiddleware.Require(dashHandler.GetBackfill))
	mux.HandleFunc("GET /stats", authMiddleware.Require(dashHandler.GetStats))
	mux.HandleFunc("GET /allowlists", authMiddleware.Require(allowlistsHandler.GetAllowlists))
	mux.HandleFunc("GET /settings", authMiddleware.RequireRole(db.RoleAdmin)(settingsHandler.GetSettings))
	mux.HandleFunc("GET /audit", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(dashHandler.GetAuditLog))
	mux.HandleFunc("GET /api/audit/verify", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(dashHandler.GetAuditVerification))
	mux.HandleFunc("GET /enterprise", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(enterpriseAdmin.GetOperations))
	mux.HandleFunc("GET /enterprise/users", authMiddleware.RequireRole(db.RoleAdmin)(enterpriseAdmin.GetUsers))
	mux.HandleFunc("GET /enterprise/policies", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(enterpriseAdmin.GetPolicies))
	mux.HandleFunc("GET /enterprise/sandbox", authMiddleware.RequireRole(db.RoleAdmin)(enterpriseAdmin.GetSandbox))
	mux.HandleFunc("GET /dmarc", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(dmarcHandler.GetPage))
	mux.HandleFunc("GET /ato", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(atoHandler.GetPage))
	mux.HandleFunc("GET /reports", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(reportsHandler.GetReports))
	mux.HandleFunc("GET /release-requests", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(releaseRequestsHandler.GetPage))

	// API — read-only
	mux.HandleFunc("POST /api/scan", authMiddleware.Require(scanHandler.PostScan))
	mux.HandleFunc("GET /api/events", authMiddleware.Require(sseHandler.GetEvents))
	mux.HandleFunc("GET /api/scans", authMiddleware.Require(emailsHandler.ListScans))
	mux.HandleFunc("GET /api/campaigns", authMiddleware.Require(campaignHandler.ListCampaigns))
	mux.HandleFunc("GET /api/campaigns/{id}", authMiddleware.Require(campaignHandler.GetCampaignAPI))
	mux.HandleFunc("GET /api/cases", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(caseHandler.ListCases))
	mux.HandleFunc("GET /api/cases/{id}", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(caseHandler.GetCaseAPI))
	mux.HandleFunc("GET /api/mail", authMiddleware.Require(emailsHandler.ListMail))
	mux.HandleFunc("GET /api/scans/", authMiddleware.Require(emailsHandler.GetScan))
	mux.HandleFunc("GET /api/eml/", authMiddleware.Require(emailsHandler.DownloadEML))
	mux.HandleFunc("GET /api/preview/", authMiddleware.Require(emailsHandler.PreviewHTML))
	mux.HandleFunc("GET /api/defang", authMiddleware.Require(handlers.DefangURL))
	mux.HandleFunc("GET /api/whitelist", authMiddleware.Require(allowlistsHandler.ListWhitelist))
	mux.HandleFunc("GET /api/blocklist", authMiddleware.Require(allowlistsHandler.ListBlocklist))
	mux.HandleFunc("GET /api/export", authMiddleware.Require(emailsHandler.Export))
	mux.HandleFunc("GET /api/connectors", authMiddleware.Require(connectorStatusHandler.List))
	mux.HandleFunc("GET /api/dmarc/summary", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(dmarcHandler.GetSummary))
	mux.HandleFunc("GET /api/ato", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(atoHandler.List))
	mux.HandleFunc("GET /api/reports", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(reportsHandler.ListReports))
	mux.HandleFunc("GET /api/reports/{id}", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(reportsHandler.GetReportAPI))
	mux.HandleFunc("GET /api/reports/{id}/eml", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(reportsHandler.DownloadReportEML))
	mux.HandleFunc("GET /api/release-requests", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(releaseRequestsHandler.List))

	// API — mutating (CSRF required)
	csrf := authMiddleware.CSRF

	// Saved searches: every authenticated role may read the organization's
	// shared searches and create its own; the handler limits changes to the
	// owner or an administrator.
	mux.HandleFunc("GET /api/saved-searches", authMiddleware.Require(savedSearchHandler.List))
	mux.HandleFunc("POST /api/saved-searches", authMiddleware.Require(csrf(savedSearchHandler.Create)))
	mux.HandleFunc("PATCH /api/saved-searches/{id}", authMiddleware.Require(csrf(savedSearchHandler.Update)))
	mux.HandleFunc("DELETE /api/saved-searches/{id}", authMiddleware.Require(csrf(savedSearchHandler.Delete)))
	mux.HandleFunc("POST /api/bulk-action", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(actionsHandler.BulkAction)))
	mux.HandleFunc("POST /api/release/", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(siemAction(siemExporter, gdb, db.ActionRelease, db.StatusReleased, actionsHandler.Release))))
	mux.HandleFunc("POST /api/release-learn/", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(siemAction(siemExporter, gdb, db.ActionLearnHam, db.StatusLearnedHam, actionsHandler.ReleaseAndLearn))))
	mux.HandleFunc("POST /api/delete/", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(siemAction(siemExporter, gdb, db.ActionDelete, db.StatusDeleted, actionsHandler.Delete))))
	mux.HandleFunc("POST /api/quarantine/", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(siemAction(siemExporter, gdb, db.ActionQuarantine, db.StatusQuarantined, actionsHandler.Quarantine))))
	mux.HandleFunc("POST /api/campaigns/{id}/purge", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(campaignHandler.Purge)))
	// Case management: any reader role may view, admin/analyst may mutate.
	mux.HandleFunc("POST /api/cases", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(caseHandler.CreateCase)))
	mux.HandleFunc("PATCH /api/cases/{id}", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(caseHandler.UpdateCase)))
	mux.HandleFunc("POST /api/cases/{id}/notes", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(caseHandler.AddNote)))
	mux.HandleFunc("POST /api/cases/{id}/links", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(caseHandler.AddLink)))
	mux.HandleFunc("DELETE /api/cases/{id}/links/{linkID}", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(caseHandler.RemoveLink)))
	mux.HandleFunc("POST /api/cases/{id}/tags", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(caseHandler.AddTag)))
	mux.HandleFunc("DELETE /api/cases/{id}/tags/{tag}", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(caseHandler.RemoveTag)))
	// ATO triage: acknowledge or resolve one event. The org scope comes from
	// the session, so an id from another organization is a 404.
	mux.HandleFunc("POST /api/ato/{id}/{action}", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(atoHandler.PostAction)))
	// Report intake is open to every authenticated role: reporting a message is
	// not an administrative action. API tokens skip CSRF through the middleware;
	// cookie clients still need the token. Triage stays admin/analyst only.
	mux.HandleFunc("POST /api/report", authMiddleware.Require(csrf(reportsHandler.PostReport)))
	mux.HandleFunc("POST /api/reports/{id}/action", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(reportsHandler.PostReportAction)))
	// Release requests: approving performs the shared provider release, so it
	// needs an operator role and a CSRF token like every other mailbox action.
	mux.HandleFunc("POST /api/release-requests/{id}/approve", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(releaseRequestsHandler.Approve)))
	mux.HandleFunc("POST /api/release-requests/{id}/deny", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(releaseRequestsHandler.Deny)))
	mux.HandleFunc("POST /api/learn-spam/", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(siemAction(siemExporter, gdb, db.ActionLearnSpam, db.StatusLearnedSpam, actionsHandler.LearnSpam))))
	mux.HandleFunc("POST /api/rescan/", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(actionsHandler.Rescan)))
	mux.HandleFunc("POST /api/whitelist", authMiddleware.RequireRole(db.RoleAdmin)(csrf(allowlistsHandler.AddWhitelist)))
	mux.HandleFunc("DELETE /api/whitelist/", authMiddleware.RequireRole(db.RoleAdmin)(csrf(allowlistsHandler.DeleteWhitelist)))
	mux.HandleFunc("POST /api/blocklist", authMiddleware.RequireRole(db.RoleAdmin)(csrf(allowlistsHandler.AddBlocklist)))
	mux.HandleFunc("DELETE /api/blocklist/", authMiddleware.RequireRole(db.RoleAdmin)(csrf(allowlistsHandler.DeleteBlocklist)))
	mux.HandleFunc("POST /api/allowlists/bulk-import", authMiddleware.RequireRole(db.RoleAdmin)(csrf(allowlistsHandler.BulkImport)))
	mux.HandleFunc("POST /api/settings/thresholds", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.UpdateThresholds)))
	mux.HandleFunc("POST /api/settings/notify-test", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.NotifyTest)))
	mux.HandleFunc("POST /api/settings/feeds-refresh", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.FeedsRefresh)))
	mux.HandleFunc("POST /api/settings/body-index/backfill", authMiddleware.RequireRole(db.RoleAdmin)(csrf(dashHandler.PostBodyIndexBackfill)))
	mux.HandleFunc("GET /api/settings/body-index/status", authMiddleware.RequireRole(db.RoleAdmin)(dashHandler.GetBodyIndexStatus))
	mux.HandleFunc("POST /api/settings/yara-reload", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.YARAReload)))
	mux.HandleFunc("POST /api/settings/api-keys", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.UpdateAPIKeys)))
	mux.HandleFunc("POST /api/settings/notifications", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.UpdateNotifications)))
	mux.HandleFunc("POST /api/settings/webhook", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.UpdateWebhook)))
	// Any authenticated role may change its own password; the handler only
	// touches the current user's row.
	mux.HandleFunc("POST /api/settings/password", authMiddleware.Require(csrf(settingsHandler.ChangePassword)))
	// UI language preference: every authenticated user may change their own.
	mux.HandleFunc("POST /api/settings/locale", authMiddleware.Require(csrf(settingsHandler.UpdateLocale)))
	// Passkey management for the signed-in user. Registration re-checks the
	// password before any ceremony starts.
	mux.HandleFunc("GET /api/settings/security", authMiddleware.Require(authHandler.GetSecuritySettings))
	mux.HandleFunc("POST /api/settings/webauthn/register/begin", authMiddleware.Require(csrf(authHandler.PostWebAuthnRegisterBegin)))
	mux.HandleFunc("POST /api/settings/webauthn/register/finish", authMiddleware.Require(csrf(authHandler.PostWebAuthnRegisterFinish)))
	mux.HandleFunc("GET /api/settings/webauthn/credentials", authMiddleware.Require(authHandler.GetWebAuthnCredentials))
	mux.HandleFunc("POST /api/settings/webauthn/credentials/", authMiddleware.Require(csrf(authHandler.PostWebAuthnCredentialRename)))
	mux.HandleFunc("DELETE /api/settings/webauthn/credentials/", authMiddleware.Require(csrf(authHandler.DeleteWebAuthnCredential)))
	// API tokens: admins and analysts may manage their own; admins can see and
	// revoke every token in their organization. Token-authenticated requests
	// bypass CSRF, cookie-authenticated ones still require it.
	mux.HandleFunc("GET /api/settings/tokens", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(settingsHandler.ListAPITokens))
	mux.HandleFunc("POST /api/settings/tokens", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(settingsHandler.CreateAPIToken)))
	mux.HandleFunc("DELETE /api/settings/tokens/", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(settingsHandler.RevokeAPIToken)))
	// SCIM provisioning tokens are administrators-only: they grant directory
	// write access to the whole organization.
	mux.HandleFunc("GET /api/settings/scim-tokens", authMiddleware.RequireRole(db.RoleAdmin)(settingsHandler.ListSCIMTokens))
	mux.HandleFunc("POST /api/settings/scim-tokens", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.CreateSCIMToken)))
	mux.HandleFunc("DELETE /api/settings/scim-tokens/", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.RevokeSCIMToken)))
	mux.HandleFunc("GET /api/settings/custom-feed", authMiddleware.Require(settingsHandler.ListCustomFeed))
	mux.HandleFunc("POST /api/settings/custom-feed", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.AddCustomFeed)))
	mux.HandleFunc("DELETE /api/settings/custom-feed/", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.DeleteCustomFeed)))
	mux.HandleFunc("POST /api/settings/scanners", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.UpdateScanners)))
	mux.HandleFunc("POST /api/settings/endpoints", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.UpdateEndpoints)))
	mux.HandleFunc("POST /api/settings/reload", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.ReloadConfig)))
	mux.HandleFunc("GET /api/settings/config-status", authMiddleware.RequireRole(db.RoleAdmin)(settingsHandler.GetConfigStatus))
	mux.HandleFunc("GET /api/settings/accounts", authMiddleware.Require(settingsHandler.GetAccounts))
	mux.HandleFunc("POST /api/settings/accounts/test", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.TestAccount)))
	mux.HandleFunc("POST /api/settings/accounts", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.CreateAccount)))
	mux.HandleFunc("PUT /api/settings/accounts/", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.UpdateAccount)))
	mux.HandleFunc("DELETE /api/settings/accounts/", authMiddleware.RequireRole(db.RoleAdmin)(csrf(settingsHandler.DeleteAccount)))

	// Backups and staged restore. Everything is administrator-only; the restore
	// POST additionally re-authenticates the caller's password in the handler.
	mux.HandleFunc("GET /backups", authMiddleware.RequireRole(db.RoleAdmin)(backupsHandler.GetPage))
	mux.HandleFunc("GET /api/backups", authMiddleware.RequireRole(db.RoleAdmin)(backupsHandler.List))
	mux.HandleFunc("POST /api/backups", authMiddleware.RequireRole(db.RoleAdmin)(csrf(backupsHandler.Create)))
	mux.HandleFunc("GET /api/backups/restore", authMiddleware.RequireRole(db.RoleAdmin)(backupsHandler.RestoreStatus))
	mux.HandleFunc("POST /api/backups/restore", authMiddleware.RequireRole(db.RoleAdmin)(csrf(backupsHandler.Restore)))
	mux.HandleFunc("DELETE /api/backups/restore", authMiddleware.RequireRole(db.RoleAdmin)(csrf(backupsHandler.CancelRestore)))
	mux.HandleFunc("GET /api/backups/{name}", authMiddleware.RequireRole(db.RoleAdmin)(backupsHandler.Download))
	mux.HandleFunc("DELETE /api/backups/{name}", authMiddleware.RequireRole(db.RoleAdmin)(csrf(backupsHandler.Delete)))
	// Post-restore audit-anchor acknowledgement (audit readers see the warning,
	// administrators re-anchor the restored chain).
	mux.HandleFunc("GET /api/audit/anchor-stale", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(backupsHandler.AnchorStaleStatus))
	mux.HandleFunc("POST /api/audit/anchor-stale/ack", authMiddleware.RequireRole(db.RoleAdmin)(csrf(backupsHandler.AcknowledgeAnchorStale)))

	// Enterprise administration and policy APIs.
	mux.HandleFunc("POST /api/enterprise/users", authMiddleware.RequireRole(db.RoleAdmin)(csrf(enterpriseAdmin.CreateUser)))
	mux.HandleFunc("POST /api/enterprise/users/", authMiddleware.RequireRole(db.RoleAdmin)(csrf(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/mfa/setup"):
			enterpriseAdmin.SetupUserMFA(w, r)
		case strings.HasSuffix(r.URL.Path, "/mfa/enable"):
			enterpriseAdmin.EnableUserMFA(w, r)
		case strings.HasSuffix(r.URL.Path, "/mfa/disable"):
			enterpriseAdmin.DisableUserMFA(w, r)
		case strings.HasSuffix(r.URL.Path, "/sessions/revoke"):
			enterpriseAdmin.RevokeUserSessions(w, r)
		default:
			enterpriseAdmin.UpdateUser(w, r)
		}
	})))
	mux.HandleFunc("POST /api/enterprise/policies", authMiddleware.RequireRole(db.RoleAdmin)(csrf(enterpriseAdmin.CreatePolicy)))
	mux.HandleFunc("GET /api/enterprise/policies/assignments", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(enterpriseAdmin.ListPolicyAssignments))
	mux.HandleFunc("GET /api/enterprise/feedback", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst, db.RoleAuditor)(enterpriseAdmin.ListFeedback))
	mux.HandleFunc("POST /api/enterprise/policies/simulate", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(enterpriseAdmin.SimulatePolicy)))
	mux.HandleFunc("POST /api/enterprise/feedback", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(enterpriseAdmin.Feedback)))
	mux.HandleFunc("POST /api/enterprise/feedback/{id}/confirm", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(enterpriseAdmin.ConfirmFeedback)))
	mux.HandleFunc("POST /api/enterprise/feedback/{id}/reject", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(enterpriseAdmin.RejectFeedback)))
	mux.HandleFunc("POST /api/enterprise/events/", authMiddleware.RequireRole(db.RoleAdmin, db.RoleAnalyst)(csrf(enterpriseAdmin.ReplayEvent)))
	mux.HandleFunc("POST /api/enterprise/sandbox/replay", authMiddleware.RequireRole(db.RoleAdmin)(csrf(enterpriseAdmin.ReplaySandbox)))
	mux.HandleFunc("POST /api/enterprise/connectors", authMiddleware.RequireRole(db.RoleAdmin)(csrf(enterpriseAdmin.CreateConnector)))
	mux.HandleFunc("POST /api/enterprise/notifications", authMiddleware.RequireRole(db.RoleAdmin)(csrf(enterpriseAdmin.CreateNotification)))

	// Every request context derives from httpBaseCtx. SSE handlers never
	// finish on their own, so srv.Shutdown (via RegisterOnShutdown below)
	// cancels this context to make them return instead of blocking the drain
	// for the full 10s timeout.
	httpBaseCtx, cancelHTTP := context.WithCancel(context.Background())
	defer cancelHTTP()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           web.Recovery(log, web.SecurityHeaders(i18n.Middleware(restoreGate.Middleware(mux)))),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return httpBaseCtx },
	}
	srv.RegisterOnShutdown(cancelHTTP)

	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Error("HTTP listener bind failed", "addr", cfg.ListenAddr, "err", err)
		os.Exit(1)
	}

	// Bind the public listener before provider workers create Graph subscriptions.
	// Microsoft validates notification URLs during subscription creation, so a
	// bound listener avoids a predictable first-attempt validation race.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := enterpriseMgr.Start(bgCtx); err != nil {
			log.Error("enterprise connector manager failed", "err", err)
			return
		}
		<-bgCtx.Done()
		enterpriseMgr.Wait()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		readiness.shuttingDown.Store(true)
		log.Info("shutdown: stopping HTTP")
		// Stage 1: close the pipeline gate before anything waits. begin() and
		// close() share a mutex, so no Add can race with the Wait in stage 4.
		pipelineGate.close()
		// Drain HTTP (RegisterOnShutdown cancels SSE request contexts) so no
		// new sessions or IMAP workers can be created.
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutCtx) //nolint:errcheck
		// Stage 2: cancel background tasks immediately; they honour their own contexts.
		log.Info("shutdown: cancelling background tasks")
		bodyIndexer.Stop()
		bgCancel()
		// Stage 3: wait for IMAP listener/recovery workers to exit. Their parent
		// context is the signal context, which is already cancelled here.
		log.Info("shutdown: draining IMAP workers")
		accountMgr.Wait()
		// Stage 4: wait for all in-flight p.Process() pipeline goroutines to finish
		// writing their scan records before the deferred sqlDB.Close() fires.
		log.Info("shutdown: draining in-flight pipeline scans")
		pipelineGate.wait()
	}()

	// Startup is complete: the listener is bound and every subsystem that can
	// fail fast has been initialized, so readiness may start answering 200.
	readiness.ready.Store(true)
	log.Info("HTTP server listening", "addr", cfg.ListenAddr)
	if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
		log.Error("server error", "err", err)
	}

	waitCh := make(chan struct{})
	go func() { wg.Wait(); close(waitCh) }()
	select {
	case <-waitCh:
		// All workers have stopped; hand their leases back immediately so a
		// successor replica does not have to wait for the TTL to expire.
		releaseWorkLeases(gdb, log)
		log.Info("MailHook shutdown complete")
	case <-time.After(30 * time.Second):
		log.Warn("MailHook shutdown timed out — forcing exit")
	}
}

// releaseWorkLeases deletes every work lease owned by this process. It runs
// after the workers stopped and before the database is closed; readiness has
// been false since shutdown began.
func releaseWorkLeases(gdb *db.DB, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := gdb.ReleaseAllWorkLeases(ctx, db.WorkLeaseOwner()); err != nil {
		log.Warn("shutdown: releasing work leases failed", "err", err)
	}
}

// imapReportSink adapts the IMAP report-folder watcher to the shared report
// intake. Organization ownership comes from the account's managed mailbox, so
// a report can never land in another organization's triage queue.
type imapReportSink struct {
	intake *db.ReportIntake
	gdb    *db.DB
	log    *slog.Logger
}

// IngestReport resolves ownership and submits one mailbox message. The intake
// deduplicates repeated deliveries, so acknowledging a retry is safe.
func (s *imapReportSink) IngestReport(_ context.Context, msg imaplib.ReportMessage) error {
	ref := enterprise.IMAPMessageRef(s.gdb, msg.AccountName, msg.Mailbox, msg.UID)
	report, created, err := s.intake.Intake(db.ReportSubmission{
		OrganizationID: ref.OrganizationID,
		MessageID:      msg.MessageID,
		ReporterEmail:  msg.ReporterEmail,
		ReporterName:   msg.ReporterName,
		Source:         db.ReportSourceAbuseMailbox,
		RawEML:         msg.Raw,
	}, "abuse-mailbox")
	if err != nil {
		return err
	}
	if created {
		s.log.Info("abuse report received", "report_id", report.ID, "account", msg.AccountName, "uid", msg.UID)
	}
	return nil
}

// sandboxActioner implements sandbox.MessageActioner. The detonation worker
// runs outside any one account's pipeline, so the live connector registry is
// consulted per message: IMAP accounts are keyed by account name and
// enterprise connectors by provider:connectorID, exactly as the pipeline and
// the HTTP action handlers resolve them.
type sandboxActioner struct {
	gdb      *db.DB
	registry *handlers.AccountRegistry
	log      *slog.Logger
}

// providerActionRetryDelays mirrors the pipeline's action backoff. Only
// failures classified as transient are retried: a provider move is not
// idempotent, so an ambiguous timeout must not be attempted twice.
var providerActionRetryDelays = []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second}

// Quarantine moves an escalated message to its provider's quarantine folder.
// The worker already claimed the scan (INBOX→QUARANTINED); this method only
// performs the provider side and persists the resulting identity. It returns
// an error only when the message was not moved, so the worker can revert the
// claim and leave the escalated verdict in place.
func (a *sandboxActioner) Quarantine(ctx context.Context, scan db.Scan, actor string) error {
	if actor == "" {
		actor = "auto"
	}
	ref, err := sandbox.MessageRefForScan(a.gdb, &scan)
	if err != nil {
		return err
	}
	if a.registry == nil {
		return fmt.Errorf("no provider action registry is configured")
	}
	act, ok := a.registry.GetActions(ref.RegistryKey())
	if !ok {
		return fmt.Errorf("no provider action handler for %q", ref.RegistryKey())
	}
	moved := ref
	var moveErr error
	for _, delay := range providerActionRetryDelays {
		if delay > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		moved, moveErr = act.MoveToQuarantine(ctx, ref)
		if moveErr == nil {
			break
		}
		if !isTransientActionError(moveErr) {
			return moveErr
		}
		a.log.Warn("sandbox provider action attempt failed",
			"scan_id", scan.ID, "message", ref.SafeLogID(), "err", moveErr)
	}
	if moveErr != nil {
		return moveErr
	}
	if err := a.recordQuarantine(&scan, moved, actor); err != nil {
		// The message did move: keep the claimed status and surface the
		// identity divergence instead of reporting failure (which would put
		// the scan back to INBOX while the mail is quarantined).
		a.log.Error("sandbox quarantine identity persist failed", "scan_id", scan.ID, "err", err)
		a.auditDesync(&scan, err)
	}
	return nil
}

// recordQuarantine persists the provider identity returned by the move and
// appends the SANDBOX_QUARANTINE audit entry in one transaction.
func (a *sandboxActioner) recordQuarantine(scan *db.Scan, ref connectors.MessageRef, actor string) error {
	now := time.Now()
	return a.gdb.Write(func(tx *gorm.DB) error {
		updates := map[string]any{
			"provider_message_id": ref.ExternalID,
			"provider_folder_id":  ref.FolderID,
			"account_uid":         ref.DedupKey(),
			"actioned_by":         actor,
			"actioned_at":         now,
			"updated_at":          now,
		}
		if ref.Provider == connectors.ProviderIMAP {
			updates["imap_mailbox"] = ref.FolderID
			if ref.LegacyUID > 0 {
				updates["imap_uid"] = ref.LegacyUID
			}
		}
		if err := tx.Model(scan).Updates(updates).Error; err != nil {
			return err
		}
		return db.AppendAuditTx(tx, &db.AuditLog{
			OrganizationID: scan.OrganizationID,
			ScanID:         scan.ID,
			Action:         sandbox.AuditActionQuarantine,
			Actor:          actor,
			Note:           fmt.Sprintf("sandbox escalation quarantined message in %q", ref.FolderID),
			CreatedAt:      now,
		})
	})
}

// auditDesync records a provider/DB divergence after a successful move whose
// new identity could not be persisted.
func (a *sandboxActioner) auditDesync(scan *db.Scan, cause error) {
	if err := a.gdb.Write(func(tx *gorm.DB) error {
		return db.AppendAuditTx(tx, &db.AuditLog{
			OrganizationID: scan.OrganizationID,
			ScanID:         scan.ID,
			Action:         "QUAR_DESYNC",
			Actor:          "auto",
			Note:           fmt.Sprintf("sandbox quarantine identity persist failed: %v", cause),
			CreatedAt:      time.Now(),
		})
	}); err != nil {
		a.log.Error("sandbox quarantine desync audit failed", "scan_id", scan.ID, "err", err)
	}
}

// isTransientActionError reports whether a provider action failure clearly
// happened before the request could be applied (DNS resolution, dial). This
// mirrors the pipeline's classification so both paths retry the same cases.
func isTransientActionError(err error) bool {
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

// siemHub decorates the dashboard SSE hub: every broadcast still reaches the
// browser, and scan payloads are mirrored into the SIEM exporter as verdict
// and lifecycle-action events. It is nil-safe and never blocks the pipeline.
type siemHub struct {
	inner    pipeline.SSEBroadcaster
	exporter *siem.Exporter
}

func (h siemHub) Broadcast(data []byte) {
	if h.inner != nil {
		h.inner.Broadcast(data)
	}
	if h.exporter == nil {
		return
	}
	var scan db.Scan
	if err := json.Unmarshal(data, &scan); err != nil || scan.Verdict == "" {
		return
	}
	for _, event := range siem.EventsFromScan(&scan) {
		h.exporter.Emit(event)
	}
}

// siemAction mirrors a successful single-message HTTP action into the SIEM
// exporter without editing the action handlers (owned elsewhere): it runs the
// real handler, then reloads the scan in the caller's organization and emits
// only when the persisted status proves the action succeeded.
func siemAction(exporter *siem.Exporter, gdb *db.DB, action, status string, next http.HandlerFunc) http.HandlerFunc {
	if exporter == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		next(w, r)
		sess := auth.SessionFromContext(r)
		if sess == nil {
			return
		}
		id, err := strconv.ParseUint(path.Base(strings.TrimSuffix(r.URL.Path, "/")), 10, 64)
		if err != nil || id == 0 {
			return
		}
		var scan db.Scan
		if err := gdb.Where("organization_id = ? AND id = ?", sess.OrganizationID, id).First(&scan).Error; err != nil {
			return
		}
		if scan.Status != status {
			return
		}
		exporter.Emit(siem.ActionEvent(&scan, action, scan.ActionedBy))
	}
}

// announceATOAlert fans an escalated ATO event out to the dashboard (SSE), the
// SIEM exporter and the existing notifier. The ATO_SUSPECTED audit row is
// written by the ato package before this runs, so a notifier failure can never
// lose the trail.
func announceATOAlert(bus pipeline.SSEBroadcaster, notifier *notify.Notifier, exporter *siem.Exporter, event *db.ATOEvent, scan *db.Scan, reason string) {
	// Emit is nil-safe and never blocks: a disabled exporter or a full queue
	// cannot delay the alert path.
	exporter.Emit(siem.ATOEventFrom(event, reason))
	if bus != nil {
		if data, err := json.Marshal(map[string]any{"type": "ato", "event": event, "scan_id": scan.ID}); err == nil {
			bus.Broadcast(data)
		}
	}
	if notifier == nil {
		return
	}
	email := &pipeline.Email{
		Ref: connectors.MessageRef{
			OrganizationID: event.OrganizationID,
			ConnectorID:    event.ConnectorID,
			MailboxID:      event.MailboxID,
			Provider:       event.Provider,
			FolderID:       "ato",
		},
		AccountName: event.Provider,
		Subject:     fmt.Sprintf("ATO suspected: %s on %s", event.Kind, event.MailboxAddress),
		From:        event.MailboxAddress,
	}
	// Detached context: an alert must not be dropped because the poll cycle
	// ended (or shutdown started) at the same moment.
	notifier.Send(context.Background(), nil, email, pipeline.VerdictDecision{
		Verdict:    db.VerdictSuspicious,
		Decision:   "flag",
		Reason:     reason,
		Confidence: 0.9,
	})
}

// durationUntilHour returns the time until the next occurrence of hour:00 local time.
func durationUntilHour(hour int) time.Duration {
	now := time.Now()
	next := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, now.Location())
	if !next.After(now) {
		next = next.Add(24 * time.Hour)
	}
	return time.Until(next)
}

// leaderLeaseTTL is how long a leader lease row stays fresh without a
// heartbeat. The session advisory lock is authoritative; the TTL only bounds
// how stale an abandoned lease row can look to operators.
const leaderLeaseTTL = 30 * time.Second

// singletonRetryDelay is the base wait before retrying leader acquisition for
// long-lived loops; a random extra delay of up to the same amount spreads
// replicas out so they do not all retry on the same tick.
const singletonRetryDelay = 10 * time.Second

// contextWithLeader derives a context that is cancelled when the leader lock is
// lost (or when ctx ends). The returned cancel must be called to stop the
// watcher goroutine.
func contextWithLeader(ctx context.Context, lock *db.LeaderLock) (context.Context, context.CancelFunc) {
	runCtx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-lock.Lost():
			cancel()
		case <-runCtx.Done():
		}
	}()
	return runCtx, cancel
}

// runSingletonLoop runs fn only while this replica holds the named leader
// lease. While another replica leads it retries with jitter; when the lease is
// lost mid-run fn's context is cancelled (aborting the cycle) and the loop
// reacquires before starting a fresh one. On SQLite the lock is a no-op, so fn
// simply runs.
func runSingletonLoop(ctx context.Context, gdb *db.DB, key string, log *slog.Logger, fn func(context.Context)) {
	for ctx.Err() == nil {
		lock, ok, err := gdb.AcquireLeader(ctx, key, leaderLeaseTTL)
		switch {
		case err != nil:
			log.Warn("singleton leader lock failed", "key", key, "err", err)
		case ok:
			runCtx, cancel := contextWithLeader(ctx, lock)
			fn(runCtx)
			cancel()
			if err := lock.Release(); err != nil {
				log.Warn("singleton leader lock release failed", "key", key, "err", err)
			}
			continue // still want to lead: reacquire immediately
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(singletonRetryDelay + rand.N(singletonRetryDelay)): // #nosec G404 -- non-security use: retry jitter, not a token or nonce
		}
	}
}

// readinessHandler serves /readyz. Liveness (/healthz) answers as long as the
// process runs; readiness additionally requires startup to be complete, the
// database to answer, and shutdown not to have begun, so a load balancer stops
// routing to a starting or terminating replica instead of restarting it.
type readinessHandler struct {
	gdb          *db.DB
	ready        atomic.Bool
	shuttingDown atomic.Bool
}

func (h *readinessHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case h.shuttingDown.Load():
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"status":"shutting down"}`)) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
	case !h.ready.Load():
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"status":"starting"}`)) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
	case h.gdb == nil || h.gdb.QuickCheck() != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"status":"database unavailable"}`)) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
	default:
		w.Write([]byte(`{"status":"ready"}`)) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
	}
}

// purgeBodyIndex deletes scan_bodies rows once their EML would have been
// purged: MAILHOOK_RETENTION_DAYS for non-quarantined mail and the longer
// MAILHOOK_EML_QUARANTINE_RETENTION_DAYS for quarantined evidence. A zero
// retention disables that class of purge, exactly like the EML sweep.
func purgeBodyIndex(cfg *config.Config, gdb *db.DB, log *slog.Logger) {
	hot := cfg.Hot()
	purge := func(label string, condition string, args ...any) {
		var deleted int64
		err := gdb.Write(func(tx *gorm.DB) error {
			sub := tx.Model(&db.Scan{}).Select("id").Where(condition, args...)
			res := tx.Where("scan_id IN (?)", sub).Delete(&db.ScanBody{})
			deleted = res.RowsAffected
			return res.Error
		})
		if err != nil {
			log.Warn("body index retention failed", "class", label, "err", err)
			return
		}
		if deleted > 0 {
			log.Info("body index retention", "class", label, "deleted", deleted)
		}
	}
	if hot.RetentionDays > 0 {
		purge("clean", "status <> ? AND created_at < ?",
			db.StatusQuarantined, time.Now().AddDate(0, 0, -hot.RetentionDays))
	}
	if hot.EMLQuarantineRetentionDays > 0 {
		purge("quarantined", "status = ? AND created_at < ?",
			db.StatusQuarantined, time.Now().AddDate(0, 0, -hot.EMLQuarantineRetentionDays))
	}
}

// purgeSelfServiceArtifacts removes expired one-time action tokens and decided
// release requests older than the retention window. Pending requests are kept
// for at most twice the window so abandoned rows cannot accumulate forever.
func purgeSelfServiceArtifacts(cfg *config.Config, gdb *db.DB, log *slog.Logger) {
	retention := cfg.Hot().RetentionDays
	if retention <= 0 {
		retention = 30
	}
	now := time.Now()
	cutoff := now.AddDate(0, 0, -retention)
	stalePending := now.AddDate(0, 0, -2*retention)
	var tokens, requests int64
	err := gdb.Write(func(tx *gorm.DB) error {
		res := tx.Where("expires_at < ? OR (actioned_at IS NOT NULL AND actioned_at < ?)", now, cutoff).
			Delete(&db.UserActionToken{})
		tokens = res.RowsAffected
		if res.Error != nil {
			return res.Error
		}
		res = tx.Where("(status <> ? AND updated_at < ?) OR (status = ? AND created_at < ?)",
			db.ReleaseRequestPending, cutoff, db.ReleaseRequestPending, stalePending).
			Delete(&db.ReleaseRequest{})
		requests = res.RowsAffected
		return res.Error
	})
	if err != nil {
		log.Warn("self-service retention failed", "err", err)
		return
	}
	if tokens > 0 || requests > 0 {
		log.Info("self-service retention", "tokens", tokens, "release_requests", requests)
	}
}

// newEMLStore builds the raw-message store for the configured backend. The S3
// backend keeps the historical key layout and adds the degraded-mode spool and
// upload queue; the local backend is the original filesystem store.
func newEMLStore(cfg *config.Config, gdb *db.DB, log *slog.Logger) (*storage.Store, error) {
	if cfg.EMLStore != "s3" {
		return storage.New(cfg.DataDir, log)
	}
	spool, err := storage.NewSpool(cfg.S3SpoolDir, log)
	if err != nil {
		return nil, err
	}
	objects, err := storage.NewS3ObjectStore(storage.S3Config{
		Endpoint:        cfg.S3Endpoint,
		Region:          cfg.S3Region,
		Bucket:          cfg.S3Bucket,
		Prefix:          cfg.S3Prefix,
		AccessKeyID:     cfg.S3AccessKeyID,
		SecretAccessKey: cfg.S3SecretAccessKey,
		SessionToken:    cfg.S3SessionToken,
		ForcePathStyle:  cfg.S3ForcePathStyle,
		SSE:             cfg.S3SSE,
		KMSKeyID:        cfg.S3KMSKeyID,
		Insecure:        cfg.S3Insecure,
		Timeout:         cfg.S3Timeout,
		MaxRetries:      cfg.S3MaxRetries,
	}, log)
	if err != nil {
		return nil, err
	}
	return storage.NewEMLStore(objects, log,
		storage.WithSpool(spool),
		storage.WithUploadQueue(db.NewEMLUploadQueue(gdb)),
	), nil
}

// maintenanceStepHook, when set by tests, runs after each maintenance step so
// a test can cancel the run's context deterministically between steps.
var maintenanceStepHook func(step string)

// claimMaintenanceDay reserves today's maintenance run. It returns the
// database's date and whether this process owns the run: a finished run is
// skipped, a run started less than two hours ago is treated as still in
// progress, and an older row is taken over (a crashed instance left it behind).
func claimMaintenanceDay(gdb *db.DB, epoch int64) (string, bool, error) {
	var day string
	if err := gdb.Raw("SELECT CAST(CURRENT_DATE AS TEXT)").Scan(&day).Error; err != nil {
		return "", false, err
	}
	res := gdb.Exec(`INSERT INTO maintenance_runs (day, started_at, epoch)
		VALUES (CAST(CURRENT_DATE AS TEXT), CURRENT_TIMESTAMP, ?)
		ON CONFLICT (day) DO NOTHING`, epoch)
	if res.Error != nil {
		return "", false, res.Error
	}
	if res.RowsAffected == 1 {
		return day, true, nil
	}
	takeover := gdb.Model(&db.MaintenanceRun{}).
		Where("day = ? AND finished_at IS NULL", day)
	if db.IsPostgres(gdb.DB) {
		takeover = takeover.Where("started_at < CURRENT_TIMESTAMP - INTERVAL '2 hours'")
	} else {
		// Same database clock as the writer (CURRENT_TIMESTAMP is UTC text).
		takeover = takeover.Where("started_at < datetime('now', '-2 hours')")
	}
	res = takeover.Updates(map[string]any{
		"started_at": gorm.Expr("CURRENT_TIMESTAMP"),
		"epoch":      epoch,
	})
	if res.Error != nil {
		return "", false, res.Error
	}
	return day, res.RowsAffected == 1, nil
}

// finishMaintenanceDay marks the run complete. Only a successful run calls it:
// an interrupted or failed run keeps finished_at NULL so it is retried.
func finishMaintenanceDay(gdb *db.DB, day string) error {
	return gdb.Model(&db.MaintenanceRun{}).Where("day = ?", day).
		Update("finished_at", gorm.Expr("CURRENT_TIMESTAMP")).Error
}

// runDailyMaintenance runs all scheduled DB/EML/backup tasks once per day.
// Leader election admits one replica and the maintenance_runs marker keeps the
// work once-per-day across restarts.
func runDailyMaintenance(ctx context.Context, cfg *config.Config, gdb *db.DB, store *storage.Store, log *slog.Logger) {
	lock, ok, err := gdb.AcquireLeader(ctx, "mailhook:maintenance", leaderLeaseTTL)
	if err != nil {
		log.Error("daily maintenance aborted: leader lock failed", "err", err)
		return
	}
	if !ok {
		log.Info("daily maintenance is running on another instance; skipping")
		return
	}
	defer lock.Release() //nolint:errcheck
	runCtx, cancel := contextWithLeader(ctx, lock)
	defer cancel()

	day, claimed, err := claimMaintenanceDay(gdb, lock.Epoch())
	if err != nil {
		log.Error("daily maintenance aborted: could not claim the day", "err", err)
		return
	}
	if !claimed {
		log.Info("daily maintenance already finished or in progress today", "day", day)
		return
	}
	log.Info("daily maintenance starting", "day", day, "epoch", lock.Epoch())
	if !runMaintenanceSteps(runCtx, cfg, gdb, store, log) {
		log.Warn("daily maintenance aborted before completion; it will retry", "day", day)
		return
	}
	if err := finishMaintenanceDay(gdb, day); err != nil {
		log.Error("daily maintenance completed but could not be marked finished", "day", day, "err", err)
		return
	}
	log.Info("daily maintenance complete", "day", day)
}

// runMaintenanceSteps performs the integrity check and every destructive
// maintenance step. It returns false when the run was aborted (leadership lost
// or integrity check failed), in which case the day marker stays unfinished.
func runMaintenanceSteps(ctx context.Context, cfg *config.Config, gdb *db.DB, store *storage.Store, log *slog.Logger) bool {
	// One snapshot for the whole maintenance run: retention limits stay
	// consistent even if an operator reloads the config mid-run.
	hot := cfg.Hot()

	// proceed is checked before each destructive step: once the leader lease
	// is lost another replica may already be running, so this one must stop.
	proceed := func(step string) bool {
		if err := ctx.Err(); err != nil {
			log.Warn("daily maintenance aborting: leader lease lost", "step", step, "err", err)
			return false
		}
		return true
	}
	stepDone := func(step string) {
		if maintenanceStepHook != nil {
			maintenanceStepHook(step)
		}
	}

	// Full integrity check before any destructive step (retention deletes,
	// backup rotation, vacuum). On corruption, stop: continuing could destroy
	// the only recoverable copy of the data.
	if !proceed("integrity") {
		return false
	}
	if err := gdb.IntegrityCheck(); err != nil {
		log.Error("daily maintenance aborted: database integrity check failed", "err", err)
		return false
	}
	stepDone("integrity")

	// EML retention for clean mail (only stored when EMLCleanRetain=true).
	// Quarantined EML paths are excluded — they have their own longer retention below.
	if hot.EMLCleanRetain && hot.RetentionDays > 0 {
		var quarantinedPaths []string
		if err := gdb.Model(&db.Scan{}).
			Where("status = ? AND eml_path != ''", db.StatusQuarantined).
			Pluck("eml_path", &quarantinedPaths).Error; err != nil {
			// The protection set would be empty on error, turning the purge into
			// a mass deletion of quarantined evidence. Skip the destructive step.
			log.Error("eml clean retention skipped: quarantine path lookup failed", "err", err)
		} else {
			quarantineSet := make(map[string]struct{}, len(quarantinedPaths))
			for _, p := range quarantinedPaths {
				quarantineSet[p] = struct{}{}
			}
			age := time.Duration(hot.RetentionDays) * 24 * time.Hour
			if n, err := store.PurgeOlderThan(context.Background(), age, quarantineSet); err != nil {
				log.Warn("eml clean retention error", "err", err)
			} else if n > 0 {
				log.Info("eml clean retention", "deleted", n, "retention_days", hot.RetentionDays)
			}
		}
	}
	stepDone("eml-clean-retention")

	// EML retention for quarantined mail (longer retention)
	if !proceed("eml-quarantine-retention") {
		return false
	}
	if hot.EMLQuarantineRetentionDays > 0 {
		cutoff := time.Now().AddDate(0, 0, -hot.EMLQuarantineRetentionDays)
		var oldScans []db.Scan
		if err := gdb.Where("status = ? AND created_at < ? AND eml_path != ''",
			db.StatusQuarantined, cutoff).
			Select("id, eml_path").Find(&oldScans).Error; err != nil {
			log.Error("quarantined eml retention skipped: lookup failed", "err", err)
		} else {
			deleted := 0
			for _, s := range oldScans {
				if !proceed("eml-quarantine-retention") {
					return false
				}
				if err := store.Delete(context.Background(), s.EMLPath); err == nil {
					gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
						// The body index exists only as long as its EML: drop it
						// in the same transaction that clears eml_path.
						if err := tx.Where("scan_id = ?", s.ID).Delete(&db.ScanBody{}).Error; err != nil {
							return err
						}
						return tx.Model(&db.Scan{}).Where("id = ?", s.ID).
							Update("eml_path", "").Error
					})
					deleted++
				}
			}
			if deleted > 0 {
				log.Info("quarantined eml retention", "deleted", deleted,
					"retention_days", hot.EMLQuarantineRetentionDays)
			}
		}
	}
	stepDone("eml-quarantine-retention")

	// Body-content index retention follows EML retention: clean mail bodies
	// use the short cutoff, quarantined evidence the longer one. The rows are
	// deleted by scan age so a purged EML never leaves its body text behind.
	if !proceed("body-index-retention") {
		return false
	}
	purgeBodyIndex(cfg, gdb, log)
	stepDone("body-index-retention")

	if !proceed("self-service-retention") {
		return false
	}
	purgeSelfServiceArtifacts(cfg, gdb, log)
	stepDone("self-service-retention")

	// Dashboard event buffer: rows only have to outlive a listener outage, so
	// the leader drops everything past the retention window.
	if !proceed("sse-events-retention") {
		return false
	}
	if n, err := db.PurgeOldSSEEvents(gdb, time.Now().Add(-db.SSEEventRetention)); err != nil {
		log.Warn("sse event retention failed", "err", err)
	} else if n > 0 {
		log.Info("sse event retention", "deleted", n)
	}
	stepDone("sse-events-retention")

	// IP reputation cache 7-day sweep
	if !proceed("cache-sweep") {
		return false
	}
	cutoff7d := time.Now().Add(-7 * 24 * time.Hour)
	gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
		return tx.Where("fetched_at < ?", cutoff7d).Delete(&db.IPReputationCache{}).Error
	})

	// NRD cache sweep: remove expired entries
	gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
		return tx.Where("expires_at < ?", time.Now()).Delete(&db.NRDCache{}).Error
	})

	// VT hash cache: remove entries older than 7 days to prevent unbounded growth.
	// Active entries are kept alive by the TTL check in lookupHash.
	gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
		return tx.Where("fetched_at < ?", time.Now().Add(-7*24*time.Hour)).Delete(&db.VTHashCache{}).Error
	})
	stepDone("cache-sweep")

	// Daily backup via VACUUM INTO into the backup store. VacuumInto verifies
	// the snapshot, and rotation only runs after a verified replacement, so a
	// failed backup never removes the last good copy. A staged restore pauses
	// backup creation: the pending file is the operator's chosen target.
	// Postgres backups are produced by the deployment's pg_dump/pg_basebackup
	// tooling, not by the gateway.
	if !proceed("backup") {
		return false
	}
	if gdb.Dialect().Name() == db.SQLiteDriver && !handlers.HasPendingRestore(cfg.DataDir) {
		backupStore := handlers.NewBackupStore(cfg.DataDir)
		backupName := fmt.Sprintf("mailhook-backup-%s.db", time.Now().Format("2006-01-02"))
		info, err := backupStore.Create(gdb, backupName)
		if err != nil {
			// Never rotate older backups away without a verified replacement.
			log.Warn("db backup failed; skipping backup rotation", "err", err)
		} else {
			log.Info("db backup complete", "path", filepath.Join(backupStore.Dir(), info.Name))
			backupStore.Rotate(7*24*time.Hour, time.Now(), log)
		}
	}
	stepDone("backup")

	// Orphan EML sweep: remove files on disk with no matching DB record.
	// Catches EMLs written before a DB insert that then failed/panicked.
	// The known-path set is the only protection against deleting live evidence:
	// on a lookup error (or an empty set while scans exist) skip the sweep
	// rather than treating every stored EML as an orphan.
	if !proceed("orphan-eml-sweep") {
		return false
	}
	var emlPaths []string
	pluckErr := gdb.Model(&db.Scan{}).Where("eml_path != ''").Pluck("eml_path", &emlPaths).Error
	var scanCount int64
	countErr := gdb.Model(&db.Scan{}).Count(&scanCount).Error
	switch {
	case pluckErr != nil:
		log.Error("orphan eml reconciliation skipped: known path lookup failed", "err", pluckErr)
	case countErr != nil:
		log.Error("orphan eml reconciliation skipped: scan count failed", "err", countErr)
	case len(emlPaths) == 0 && scanCount > 0:
		log.Error("orphan eml reconciliation skipped: scans exist but no EML paths were loaded",
			"scans", scanCount)
	default:
		known := make(map[string]struct{}, len(emlPaths))
		for _, p := range emlPaths {
			known[p] = struct{}{}
		}
		if n, err := store.ReconcileOrphans(context.Background(), known); err != nil {
			log.Warn("orphan reconciliation error", "err", err)
		} else if n > 0 {
			log.Info("orphaned eml files removed", "count", n)
		}
	}
	stepDone("orphan-eml-sweep")

	// External audit anchor: export each organization's verified chain head so
	// truncating the newest audit rows (which in-database chain alone cannot
	// detect) is visible on the next comparison. A broken chain is not anchored.
	// After a restore the anchors are deliberately stale until an administrator
	// acknowledges them in the audit UI, so maintenance must not silently
	// re-anchor the restored chain.
	if !proceed("audit-anchor") {
		return false
	}
	if stale, err := handlers.ReadAuditAnchorStale(cfg.DataDir); err != nil {
		log.Error("audit anchor stale marker read failed", "err", err)
	} else if stale != nil {
		log.Warn("audit chain anchoring skipped: a database restore awaits acknowledgement")
	} else if anchors, err := gdb.WriteAuditAnchors(cfg.DataDir); err != nil {
		log.Error("audit anchor write failed", "err", err)
	} else if len(anchors) > 0 {
		log.Info("audit chain anchored", "organizations", len(anchors))
	}
	stepDone("audit-anchor")

	// Incremental page reclaim — releases a small batch of free pages without
	// acquiring an exclusive lock. A full VACUUM can take 15–30 s on large DBs
	// and blocks all pipeline writes for its duration; incremental_vacuum reclaims
	// 1000 pages at a time (typically < 1 ms) while WAL mode stays fully active.
	// auto_vacuum=INCREMENTAL is set in the DSN; if a legacy DB still has
	// auto_vacuum=NONE the pragma is silently a no-op — no harm done. Postgres
	// reclaims through autovacuum, so this is SQLite-only.
	if !proceed("incremental-vacuum") {
		return false
	}
	if gdb.Dialect().Name() == db.SQLiteDriver {
		if err := gdb.DB.Exec("PRAGMA incremental_vacuum(1000)").Error; err != nil {
			log.Warn("incremental vacuum failed", "err", err)
		}
	}
	stepDone("incremental-vacuum")
	return true
}

// dirSizeCache rate-limits full walks of the EML store. The gauge is sampled
// every 30s, but the store changes only as mail is processed; walking every
// file that often is O(store size) for no benefit. One TTL of staleness is
// acceptable for a capacity metric.
type dirSizeCache struct {
	mu    sync.Mutex
	ttl   time.Duration
	at    time.Time
	size  int64
	valid bool
}

func (c *dirSizeCache) get(store storage.EMLStore, now time.Time) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.valid && now.Sub(c.at) < c.ttl {
		return c.size, nil
	}
	size, err := store.DirSize(context.Background())
	if err != nil {
		return 0, err
	}
	c.size, c.at, c.valid = size, now, true
	return size, nil
}

// emlSizeCache is shared by the metrics loop: five minutes cuts the full walk
// by 10x while keeping the gauge fresh enough for capacity alerting.
var emlSizeCache = &dirSizeCache{ttl: 5 * time.Minute}

// updateMetricGauges refreshes Prometheus gauges that require periodic sampling.
func updateMetricGauges(gdb *db.DB, store *storage.Store, yara *scanners.YARA, feedMgr *feeds.Manager) {
	if n, err := emlSizeCache.get(store, time.Now()); err == nil {
		metrics.EMLStoreSizeBytes.Set(float64(n))
	}
	backend := store.Backend()
	up := 1.0
	if err := store.HealthCheck(context.Background()); err != nil {
		up = 0
	}
	metrics.EMLStoreUp.WithLabelValues(backend).Set(up)
	var queued int64
	if err := gdb.Model(&db.EMLUpload{}).Count(&queued).Error; err == nil {
		metrics.EMLUploadQueueDepth.Set(float64(queued))
	}
	if n, err := gdb.Size(); err == nil {
		metrics.DBSizeBytes.Set(float64(n))
	}

	var count int64
	gdb.Model(&db.Scan{}).Where("status = ?", db.StatusQuarantined).Count(&count)
	metrics.QuarantineQueueTotal.Set(float64(count))

	metrics.YARARulesTotal.Set(float64(yara.RuleCount()))

	counts, _ := feedMgr.FeedStats()
	for feed, n := range counts {
		metrics.FeedEntriesTotal.WithLabelValues(feed).Set(float64(n))
	}

	var mbCount int64
	gdb.Model(&db.MalwareBazaarHash{}).Count(&mbCount)
	metrics.FeedEntriesTotal.WithLabelValues("malwarebazaar").Set(float64(mbCount))
}

var encryptedSettingKeys = []string{
	"ntfy_url",
	"ntfy_token",
	"vt_api_key",
	"abuseipdb_key",
	"phishtank_key",
	"webhook_url",
}

// keyRotationBatchSize bounds one re-encryption transaction: 500 rows keeps
// Postgres row locks and the SQLite write lock short. An interrupted pass
// resumes from the first page; re-encrypting an already-rotated row is
// idempotent.
const keyRotationBatchSize = 500

// rotationBatchHook, when set by tests, runs after each committed batch.
var rotationBatchHook func(table string)

// rotateInBatches re-encrypts one table page by page. batch loads and saves one
// page inside tx and returns the cursor for the next page (or done). The cursor
// is the table's primary key, so pages never overlap.
func rotateInBatches[C comparable](ctx context.Context, gdb *db.DB, table string, batch func(tx *gorm.DB, after C, limit int) (C, bool, error)) error {
	var after C
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var next C
		var done bool
		err := gdb.Write(func(tx *gorm.DB) error {
			var err error
			next, done, err = batch(tx, after, keyRotationBatchSize)
			return err
		})
		if err != nil {
			return fmt.Errorf("rotate %s: %w", table, err)
		}
		if done {
			return nil
		}
		after = next
		if rotationBatchHook != nil {
			rotationBatchHook(table)
		}
	}
}

// rotateByID rotates a table keyed by an auto-increment id column.
func rotateByID[T any](ctx context.Context, gdb *db.DB, table string, id func(*T) uint) error {
	return rotateInBatches(ctx, gdb, table, func(tx *gorm.DB, after uint, limit int) (uint, bool, error) {
		var rows []T
		if err := tx.Where("id > ?", after).Order("id").Limit(limit).Find(&rows).Error; err != nil {
			return 0, false, err
		}
		if len(rows) == 0 {
			return 0, true, nil
		}
		for i := range rows {
			if err := tx.Save(&rows[i]).Error; err != nil {
				return 0, false, err
			}
		}
		return id(&rows[len(rows)-1]), false, nil
	})
}

// rotateEncryptedTables re-wraps every encrypted column with the active key,
// one bounded batch per transaction. It stops at the first error (including
// leadership loss), leaving the state marker untouched so the next run retries.
func rotateEncryptedTables(ctx context.Context, gdb *db.DB) error {
	if err := rotateInBatches(ctx, gdb, "accounts", func(tx *gorm.DB, after string, limit int) (string, bool, error) {
		var rows []db.Account
		if err := tx.Where("name > ?", after).Order("name").Limit(limit).Find(&rows).Error; err != nil {
			return "", false, err
		}
		if len(rows) == 0 {
			return "", true, nil
		}
		for i := range rows {
			if err := tx.Save(&rows[i]).Error; err != nil {
				return "", false, err
			}
		}
		return rows[len(rows)-1].Name, false, nil
	}); err != nil {
		return err
	}

	if err := rotateInBatches(ctx, gdb, "oauth_credentials", func(tx *gorm.DB, after uint, limit int) (uint, bool, error) {
		var rows []db.OAuthCredential
		if err := tx.Where("connector_id > ?", after).Order("connector_id").Limit(limit).Find(&rows).Error; err != nil {
			return 0, false, err
		}
		if len(rows) == 0 {
			return 0, true, nil
		}
		for i := range rows {
			if err := tx.Save(&rows[i]).Error; err != nil {
				return 0, false, err
			}
		}
		return rows[len(rows)-1].ConnectorID, false, nil
	}); err != nil {
		return err
	}

	if err := rotateByID(ctx, gdb, "sync_cursors", func(c *db.SyncCursor) uint { return c.ID }); err != nil {
		return err
	}
	if err := rotateByID(ctx, gdb, "provider_subscriptions", func(s *db.ProviderSubscription) uint { return s.ID }); err != nil {
		return err
	}
	if err := rotateByID(ctx, gdb, "users", func(u *db.User) uint { return u.ID }); err != nil {
		return err
	}
	if err := rotateByID(ctx, gdb, "notification_channels", func(c *db.NotificationChannel) uint { return c.ID }); err != nil {
		return err
	}

	return rotateInBatches(ctx, gdb, "app_settings", func(tx *gorm.DB, after string, limit int) (string, bool, error) {
		var rows []db.AppSetting
		if err := tx.Where("key IN ? AND key > ?", encryptedSettingKeys, after).
			Order("key").Limit(limit).Find(&rows).Error; err != nil {
			return "", false, err
		}
		if len(rows) == 0 {
			return "", true, nil
		}
		for i := range rows {
			rotated, err := db.ReencryptValue(rows[i].Value)
			if err != nil {
				return "", false, err
			}
			rows[i].Value = rotated
			if err := tx.Save(&rows[i]).Error; err != nil {
				return "", false, err
			}
		}
		return rows[len(rows)-1].Key, false, nil
	})
}

// rotateEncryptedData rewrites every encrypted credential and secret setting
// with the currently active key. It runs only on the cluster leader, in
// bounded batches, and records the completed key id in key_rotation_state: a
// restart does not repeat a finished rotation and an interrupted one resumes.
func rotateEncryptedData(ctx context.Context, gdb *db.DB, log *slog.Logger) error {
	lock, ok, err := gdb.AcquireLeader(ctx, "mailhook:key-rotation", leaderLeaseTTL)
	if err != nil {
		return fmt.Errorf("key rotation leader lock: %w", err)
	}
	if !ok {
		log.Info("key rotation is running on another instance; skipping")
		return nil
	}
	defer lock.Release() //nolint:errcheck
	runCtx, cancel := contextWithLeader(ctx, lock)
	defer cancel()

	activeID := db.ActiveEncryptionKeyID()
	var state db.KeyRotationState
	err = gdb.First(&state).Error
	switch {
	case err == nil && state.ActiveKeyID == activeID:
		return nil
	case err != nil && !errors.Is(err, gorm.ErrRecordNotFound):
		return fmt.Errorf("read key rotation state: %w", err)
	}
	log.Info("re-encrypting database secrets with active key",
		"key_id", activeID, "previous_key_id", state.ActiveKeyID)
	if err := rotateEncryptedTables(runCtx, gdb); err != nil {
		return fmt.Errorf("re-encrypt database secrets: %w", err)
	}
	if err := runCtx.Err(); err != nil {
		return fmt.Errorf("re-encrypt database secrets: %w", err)
	}
	// Only a fully completed pass records the key: a crash mid-rotation leaves
	// the previous marker so the next startup resumes.
	next := db.KeyRotationState{ID: 1, ActiveKeyID: activeID, Epoch: lock.Epoch(), UpdatedAt: time.Now()}
	return gdb.Write(func(tx *gorm.DB) error {
		res := tx.Model(&db.KeyRotationState{}).Where("id = ?", next.ID).Updates(map[string]any{
			"active_key_id": next.ActiveKeyID,
			"epoch":         next.Epoch,
			"updated_at":    next.UpdatedAt,
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return tx.Create(&next).Error
		}
		return nil
	})
}

// loadPersistedHotSettings re-applies database-backed settings on top of a hot
// snapshot. Database values win over environment/YAML, exactly like startup,
// so a reload never silently reverts an operator's saved choice.
func loadPersistedHotSettings(gdb *db.DB, hot *config.Hot, log *slog.Logger) {
	loadStr := func(key string, apply func(string)) {
		var s db.AppSetting
		if err := gdb.Where("key = ?", key).First(&s).Error; err == nil && s.Value != "" {
			apply(s.Value)
		}
	}
	loadFloat := func(key string, apply func(float64)) {
		var s db.AppSetting
		if err := gdb.Where("key = ?", key).First(&s).Error; err == nil {
			if v, err2 := strconv.ParseFloat(s.Value, 64); err2 == nil && v > 0 {
				apply(v)
			}
		}
	}
	loadSecret := func(key string, apply func(string)) {
		var s db.AppSetting
		if err := gdb.Where("key = ?", key).First(&s).Error; err == nil && s.Value != "" {
			var es db.EncryptedString
			if err2 := es.Scan(s.Value); err2 == nil {
				apply(string(es))
			}
		}
	}
	loadFloat("spam_score", func(v float64) { log.Info("loaded spam_score from db", "value", v); hot.SpamScore = v })
	loadFloat("reject_score", func(v float64) { log.Info("loaded reject_score from db", "value", v); hot.RejectScore = v })
	loadSecret("ntfy_url", func(v string) { hot.NtfyURL = v })
	loadStr("ntfy_topic", func(v string) { hot.NtfyTopic = v })
	loadSecret("ntfy_token", func(v string) { hot.NtfyToken = v })
	loadSecret("vt_api_key", func(v string) { hot.VTAPIKey = v })
	loadSecret("abuseipdb_key", func(v string) { hot.AbuseIPDBKey = v })
	loadSecret("phishtank_key", func(v string) { hot.PhishTankKey = v })
	loadStr("rspamd_url", func(v string) { hot.RspamdURL = v })
	loadStr("clamav_addr", func(v string) { hot.ClamAVAddr = v })
	loadStr("yara_rules_dir", func(v string) { hot.YARARulesDir = v })
}

// loadPersistedSettings publishes the startup snapshot after applying the
// database overrides, including the bootstrap administrator hash (which is
// restart-only and therefore stays on Config).
func loadPersistedSettings(gdb *db.DB, cfg *config.Config, log *slog.Logger) {
	next := cfg.Hot().Clone()
	loadPersistedHotSettings(gdb, next, log)
	var admin db.AppSetting
	if err := gdb.Where("key = ?", "admin_password_bcrypt").First(&admin).Error; err == nil && admin.Value != "" {
		cfg.AdminPasswordBcrypt = admin.Value
	}
	cfg.Publish(next)
}

// webhookSetter receives the persisted outbound webhook configuration.
type webhookSetter interface {
	SetWebhook(url, verdicts string)
}

// loadWebhookSettings applies the persisted webhook URL and verdict filter.
// webhook_url is encrypted at rest; EncryptedString.Scan also accepts legacy
// plaintext rows so databases written before encryption keep working.
func loadWebhookSettings(gdb *db.DB, setter webhookSetter, log *slog.Logger) {
	var webhookURL db.AppSetting
	if err := gdb.Where("key = ?", "webhook_url").First(&webhookURL).Error; err != nil {
		return
	}
	var urlValue db.EncryptedString
	if err := urlValue.Scan(webhookURL.Value); err != nil {
		log.Warn("stored webhook_url could not be decrypted", "err", err)
		return
	}
	if urlValue == "" {
		return
	}
	verdicts := ""
	var webhookVerdicts db.AppSetting
	if err := gdb.Where("key = ?", "webhook_verdicts").First(&webhookVerdicts).Error; err == nil {
		verdicts = webhookVerdicts.Value
	}
	setter.SetWebhook(string(urlValue), verdicts)
}

// migrateAccountsToDB upserts all accounts from config.yaml into the DB on every start.
// YAML always wins — if a credential is rotated in the config file the DB row is updated.
// Accounts managed exclusively via the Settings UI should be removed from config.yaml
// to avoid overwriting UI changes on restart.
func migrateAccountsToDB(gdb *db.DB, cfg *config.Config, log *slog.Logger) {
	for _, a := range cfg.Hot().Accounts {
		if err := upsertAccountToDB(gdb, a); err != nil {
			log.Warn("account upsert failed", "account", a.Name, "err", err)
		}
	}
}

// upsertAccountToDB writes one YAML account over its database row. Name is the
// primary key, so Save updates an existing account and never deletes one.
func upsertAccountToDB(gdb *db.DB, a config.AccountConfig) error {
	acc := db.Account{
		Name: a.Name, Host: a.Host, Port: a.Port,
		User: a.User, Pass: db.EncryptedString(a.Pass),
		Mailbox: a.Mailbox, Quarantine: a.Quarantine,
		TLSSkipVerify: a.TLSSkipVerify,
		TLSMode:       a.TLSMode, TLSCAFile: a.TLSCAFile,
		AuthMode:           a.Auth,
		OAuth2AccessToken:  db.EncryptedString(a.OAuth2AccessToken),
		OAuth2TokenCommand: db.EncryptedString(a.OAuth2TokenCommand),
		BackfillDays:       a.BackfillDays,
	}
	return gdb.Write(func(tx *gorm.DB) error {
		return tx.Save(&acc).Error
	})
}

// accountConfigFromRow converts a persisted account row into the runtime IMAP
// configuration (the inverse of upsertAccountToDB).
func accountConfigFromRow(a db.Account) config.AccountConfig {
	return config.AccountConfig{
		Name: a.Name, Host: a.Host, Port: a.Port,
		User: a.User, Pass: string(a.Pass),
		Mailbox: a.Mailbox, Quarantine: a.Quarantine,
		TLSSkipVerify: a.TLSSkipVerify,
		TLSMode:       a.TLSMode, TLSCAFile: a.TLSCAFile,
		Auth:               a.AuthMode,
		OAuth2AccessToken:  string(a.OAuth2AccessToken),
		OAuth2TokenCommand: string(a.OAuth2TokenCommand),
		BackfillDays:       a.BackfillDays,
	}
}

func initLogger(cfg *config.Config) *slog.Logger {
	var level slog.Level
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	if cfg.LogFormat == "text" {
		h = slog.NewTextHandler(os.Stdout, opts)
	} else {
		h = slog.NewJSONHandler(os.Stdout, opts)
	}
	return slog.New(h)
}

// applyMISPFeedDefinitions replaces the generic MISP/CSV feeds from one hot
// snapshot. A malformed spec is logged and ignored: a typo must never stop
// mail processing.
func applyMISPFeedDefinitions(feedManager *feeds.Manager, hot *config.Hot, log *slog.Logger) {
	defs, err := feeds.ParseFeedDefinitions(hot.MISPFeeds)
	if err != nil {
		log.Warn("ignoring invalid MAILHOOK_MISP_FEEDS", "err", err)
		return
	}
	if hot.MISPAPIKey != "" {
		for i := range defs {
			defs[i].Auth = feeds.FeedAuth{Header: "Authorization", Key: hot.MISPAPIKey}
		}
	}
	feedManager.SetExtraFeeds(defs)
}

// accountListenerManager is the slice of the IMAP manager the reconciler
// needs; *imaplib.Manager implements it and tests can substitute a fake.
type accountListenerManager interface {
	Start(account config.AccountConfig, onEmail imaplib.OnEmailFn) error
	Stop(name string)
	Restart(account config.AccountConfig, onEmail imaplib.OnEmailFn) error
	IsRunning(name string) bool
}

// accountReconciler applies YAML account changes to the live IMAP manager on
// reload. Database-only accounts are never deleted: it only iterates the YAML
// list, so an account managed from the settings UI survives a reload.
type accountReconciler struct {
	mu           sync.Mutex
	gdb          *db.DB
	mgr          accountListenerManager
	makeEmail    handlers.OnEmailFactory
	registry     *handlers.AccountRegistry
	log          *slog.Logger
	applied      map[string]config.AccountConfig
	reportFolder string
}

// newAccountReconciler seeds the applied state from the accounts started at
// boot, so the first reload does not restart every listener.
func newAccountReconciler(gdb *db.DB, mgr accountListenerManager, makeEmail handlers.OnEmailFactory, registry *handlers.AccountRegistry, log *slog.Logger, seeded []db.Account, reportFolder string) *accountReconciler {
	r := &accountReconciler{
		gdb: gdb, mgr: mgr, makeEmail: makeEmail, registry: registry, log: log,
		applied: make(map[string]config.AccountConfig, len(seeded)), reportFolder: reportFolder,
	}
	for _, a := range seeded {
		r.applied[a.Name] = accountConfigFromRow(a)
	}
	return r
}

// Apply upserts the YAML accounts and starts or restarts their listeners.
func (r *accountReconciler) Apply(hot *config.Hot) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range hot.Accounts {
		if err := upsertAccountToDB(r.gdb, a); err != nil {
			r.log.Warn("account upsert failed", "account", a.Name, "err", err)
		}
	}
	for _, a := range hot.Accounts {
		prev, seen := r.applied[a.Name]
		switch {
		case !r.mgr.IsRunning(a.Name):
			if err := r.mgr.Start(a, r.makeEmail(a)); err != nil {
				return fmt.Errorf("start account %q: %w", a.Name, err)
			}
		case !seen || prev != a:
			if err := r.mgr.Restart(a, r.makeEmail(a)); err != nil {
				return fmt.Errorf("restart account %q: %w", a.Name, err)
			}
		}
		r.applied[a.Name] = a
	}
	return nil
}

// RestartRequired reports account settings whose watcher/backfill goroutines
// are created once at boot and cannot be reconciled in place.
func (r *accountReconciler) RestartRequired(old, next *config.Hot) []string {
	prev := make(map[string]config.AccountConfig, len(old.Accounts))
	for _, a := range old.Accounts {
		prev[a.Name] = a
	}
	var backfill, reportWatcher bool
	for _, a := range next.Accounts {
		before, existed := prev[a.Name]
		if (!existed && a.BackfillDays != 0) || (existed && before.BackfillDays != a.BackfillDays) {
			backfill = true
		}
		if !existed && r.reportFolder != "" {
			reportWatcher = true
		}
	}
	var keys []string
	if backfill {
		keys = append(keys, "accounts.backfill")
	}
	if reportWatcher {
		keys = append(keys, "accounts.report_watcher")
	}
	return keys
}

package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Audit actions emitted by the reload pipeline. Key names are recorded, never
// values: an audit row must not leak a secret from the config file.
const (
	ActionConfigReloaded     = "CONFIG_RELOADED"
	ActionConfigReloadFailed = "CONFIG_RELOAD_FAILED"
)

// Applier reconciles one runtime component with a newly loaded hot snapshot.
// Apply runs in registration order; if any applier fails, the reloader calls
// Rollback on the appliers that already succeeded, in reverse order, with the
// previous snapshot. Apply must not retain or mutate the snapshot.
//
// Keys names the hot fields the applier owns. An applier with keys runs only
// when one of them changed; an applier without keys runs on every reload (for
// example account reconciliation, which also reacts to database-only edits).
type Applier struct {
	Name     string
	Keys     []string
	Apply    func(*Hot) error
	Rollback func(*Hot) error
}

// needed reports whether the applier must run for the changed keys.
func (a Applier) needed(changed []string) bool {
	if len(a.Keys) == 0 {
		return true
	}
	for _, want := range a.Keys {
		for _, key := range changed {
			if want == key {
				return true
			}
		}
	}
	return false
}

// ReloadResult describes one reload attempt as returned to the caller.
type ReloadResult struct {
	Generation      uint64   `json:"generation"`
	Applied         []string `json:"applied"`
	RestartRequired []string `json:"restart_required"`
}

// ReloadStatus is the last outcome, served to the settings UI.
type ReloadStatus struct {
	Generation      uint64    `json:"generation"`
	Applied         []string  `json:"applied"`
	RestartRequired []string  `json:"restart_required"`
	At              time.Time `json:"at"`
	Error           string    `json:"error,omitempty"`
}

// ReloaderOptions wires a Reloader to the running process. Only Load is
// required; the defaults reload from the environment/YAML file with no
// persisted overrides.
type ReloaderOptions struct {
	// Load parses and validates a complete configuration. It defaults to Load.
	Load func() (*Config, error)
	// ApplyPersisted re-applies settings stored in the database on top of the
	// freshly loaded snapshot (database values win over env/YAML, exactly like
	// startup). It mutates the snapshot before it is published.
	ApplyPersisted func(*Hot) error
	// Appliers reconcile runtime components with the new snapshot.
	Appliers []Applier
	// ExtraRestartRequired reports additional restart-only keys discovered
	// while diffing (for example account backfill settings).
	ExtraRestartRequired func(old, next *Hot) []string
	// Audit records a reload outcome. It receives key names only.
	Audit func(action string, keys []string, err error)
	// Log receives reload diagnostics.
	Log *slog.Logger
}

// Reloader serializes configuration reloads and publishes them atomically.
type Reloader struct {
	mu     sync.Mutex
	cfg    *Config
	opts   ReloaderOptions
	status ReloadStatus
}

// NewReloader creates a Reloader for cfg.
func NewReloader(cfg *Config, opts ReloaderOptions) *Reloader {
	if opts.Load == nil {
		opts.Load = Load
	}
	return &Reloader{cfg: cfg, opts: opts}
}

// Reload loads, validates and applies the configuration. A failure leaves the
// published snapshot and generation untouched.
func (r *Reloader) Reload(reason string) (*ReloadResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	oldCfg := r.cfg
	old := oldCfg.Hot()
	loaded, err := r.opts.Load()
	if err != nil {
		return nil, r.fail(nil, reason, err)
	}
	next := loaded.Hot().Clone()
	if r.opts.ApplyPersisted != nil {
		if err := r.opts.ApplyPersisted(next); err != nil {
			return nil, r.fail(nil, reason, err)
		}
	}

	changed := DiffHot(old, next)
	restart := DiffRestartOnly(oldCfg, loaded)
	if r.opts.ExtraRestartRequired != nil {
		restart = appendUnique(restart, r.opts.ExtraRestartRequired(old, next)...)
	}

	var applied []Applier
	for _, applier := range r.opts.Appliers {
		if applier.Apply == nil || !applier.needed(changed) {
			continue
		}
		if err := applier.Apply(next); err != nil {
			// Undo the failed applier's partial work too, then the successful
			// ones in reverse order.
			for i := len(applied); i >= 0; i-- {
				candidate := applier
				if i < len(applied) {
					candidate = applied[i]
				}
				if candidate.Rollback == nil {
					continue
				}
				if rbErr := candidate.Rollback(old); rbErr != nil && r.opts.Log != nil {
					r.opts.Log.Warn("config reload rollback failed", "applier", candidate.Name, "err", rbErr)
				}
			}
			return nil, r.fail(changed, reason, fmt.Errorf("apply %s: %w", applier.Name, err))
		}
		applied = append(applied, applier)
	}

	generation := oldCfg.Generation()
	if len(changed) > 0 {
		generation = oldCfg.storeHot(next)
	}
	result := &ReloadResult{Generation: generation, Applied: changed, RestartRequired: restart}
	r.status = ReloadStatus{
		Generation:      generation,
		Applied:         changed,
		RestartRequired: restart,
		At:              time.Now().UTC(),
	}
	if r.opts.Audit != nil {
		r.opts.Audit(ActionConfigReloaded, changed, nil)
	}
	if r.opts.Log != nil {
		r.opts.Log.Info("configuration reloaded", "reason", reason,
			"generation", generation, "applied", changed, "restart_required", restart)
	}
	return result, nil
}

// fail records and audits a failed reload. The previous snapshot stays live.
func (r *Reloader) fail(keys []string, reason string, err error) error {
	if r.opts.Audit != nil {
		r.opts.Audit(ActionConfigReloadFailed, keys, err)
	}
	r.status = ReloadStatus{
		Generation: r.cfg.Generation(),
		Applied:    keys,
		At:         time.Now().UTC(),
		Error:      err.Error(),
	}
	if r.opts.Log != nil {
		r.opts.Log.Warn("configuration reload failed", "reason", reason, "err", err)
	}
	return err
}

// Status returns the last reload outcome.
func (r *Reloader) Status() ReloadStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

func appendUnique(dst []string, extra ...string) []string {
	seen := make(map[string]struct{}, len(dst)+len(extra))
	for _, key := range dst {
		seen[key] = struct{}{}
	}
	for _, key := range extra {
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		dst = append(dst, key)
	}
	return dst
}

// hotField couples one Hot field with the stable key name used in API
// responses and audit entries.
type hotField struct {
	key     string
	changed func(a, b *Hot) bool
}

var hotFields = []hotField{
	{"spam_score", func(a, b *Hot) bool { return a.SpamScore != b.SpamScore }},
	{"reject_score", func(a, b *Hot) bool { return a.RejectScore != b.RejectScore }},
	{"accounts", func(a, b *Hot) bool { return !reflect.DeepEqual(a.Accounts, b.Accounts) }},
	{"rspamd_url", func(a, b *Hot) bool { return a.RspamdURL != b.RspamdURL }},
	{"clamav_addr", func(a, b *Hot) bool { return a.ClamAVAddr != b.ClamAVAddr }},
	{"yara_rules_dir", func(a, b *Hot) bool { return a.YARARulesDir != b.YARARulesDir }},
	{"vt_api_key", func(a, b *Hot) bool { return a.VTAPIKey != b.VTAPIKey }},
	{"abuseipdb_key", func(a, b *Hot) bool { return a.AbuseIPDBKey != b.AbuseIPDBKey }},
	{"phishtank_key", func(a, b *Hot) bool { return a.PhishTankKey != b.PhishTankKey }},
	{"misp_feeds", func(a, b *Hot) bool { return a.MISPFeeds != b.MISPFeeds }},
	{"misp_api_key", func(a, b *Hot) bool { return a.MISPAPIKey != b.MISPAPIKey }},
	{"ntfy_url", func(a, b *Hot) bool { return a.NtfyURL != b.NtfyURL }},
	{"ntfy_topic", func(a, b *Hot) bool { return a.NtfyTopic != b.NtfyTopic }},
	{"ntfy_token", func(a, b *Hot) bool { return a.NtfyToken != b.NtfyToken }},
	{"ntfy_allowed_private_hosts", func(a, b *Hot) bool {
		return !reflect.DeepEqual(a.NtfyAllowedPrivateHosts, b.NtfyAllowedPrivateHosts)
	}},
	{"max_concurrent_notifications", func(a, b *Hot) bool { return a.MaxConcurrentNotifications != b.MaxConcurrentNotifications }},
	{"feed_refresh_interval", func(a, b *Hot) bool { return a.FeedRefreshInterval != b.FeedRefreshInterval }},
	{"feed_max_staleness", func(a, b *Hot) bool { return a.FeedMaxStaleness != b.FeedMaxStaleness }},
	{"retention_days", func(a, b *Hot) bool { return a.RetentionDays != b.RetentionDays }},
	{"eml_clean_retain", func(a, b *Hot) bool { return a.EMLCleanRetain != b.EMLCleanRetain }},
	{"eml_quarantine_retention_days", func(a, b *Hot) bool { return a.EMLQuarantineRetentionDays != b.EMLQuarantineRetentionDays }},
	{"body_index_enabled", func(a, b *Hot) bool { return a.BodyIndexEnabled != b.BodyIndexEnabled }},
	{"body_index_max_bytes", func(a, b *Hot) bool { return a.BodyIndexMaxBytes != b.BodyIndexMaxBytes }},
	{"bec_enabled", func(a, b *Hot) bool { return a.BECEnabled != b.BECEnabled }},
	{"bec_thread_lookup", func(a, b *Hot) bool { return a.BECThreadLookup != b.BECThreadLookup }},
	{"bec_score_threshold", func(a, b *Hot) bool { return a.BECScoreThreshold != b.BECScoreThreshold }},
}

// DiffHot returns the key names of every Hot field that differs between two
// snapshots, in a stable order.
func DiffHot(old, next *Hot) []string {
	if old == nil || next == nil {
		return []string{"all"}
	}
	var changed []string
	for _, field := range hotFields {
		if field.changed(old, next) {
			changed = append(changed, field.key)
		}
	}
	return changed
}

// HotFieldKeys returns every hot key name, in diff order. Used by the UI and
// tests to assert the hot/restart split.
func HotFieldKeys() []string {
	keys := make([]string, 0, len(hotFields))
	for _, field := range hotFields {
		keys = append(keys, field.key)
	}
	return keys
}

// restartOnlyField couples one process-lifetime Config field with its key.
type restartOnlyField struct {
	key     string
	changed func(a, b *Config) bool
}

var restartOnlyFields = []restartOnlyField{
	{"listen_addr", func(a, b *Config) bool { return a.ListenAddr != b.ListenAddr }},
	{"admin_user", func(a, b *Config) bool { return a.AdminUser != b.AdminUser }},
	{"data_dir", func(a, b *Config) bool { return a.DataDir != b.DataDir }},
	{"feeds_cache_dir", func(a, b *Config) bool { return a.FeedsCacheDir != b.FeedsCacheDir }},
	{"db_path", func(a, b *Config) bool { return a.DBPath != b.DBPath }},
	{"db_driver", func(a, b *Config) bool { return a.DBDriver != b.DBDriver }},
	{"db_dsn", func(a, b *Config) bool { return a.DatabaseDSN() != b.DatabaseDSN() }},
	{"db_pool", func(a, b *Config) bool {
		return a.DBMaxOpenConns != b.DBMaxOpenConns || a.DBMaxIdleConns != b.DBMaxIdleConns ||
			a.DBConnMaxLifetime != b.DBConnMaxLifetime || a.DBConnMaxIdleTime != b.DBConnMaxIdleTime ||
			a.DBStatementTimeout != b.DBStatementTimeout
	}},
	{"db_encryption_key", func(a, b *Config) bool {
		return a.DBEncryptionKey != b.DBEncryptionKey || a.DBEncryptionKeyID != b.DBEncryptionKeyID ||
			a.DBEncryptionPreviousKeys != b.DBEncryptionPreviousKeys
	}},
	{"csrf_secret", func(a, b *Config) bool { return a.CSRFSecret != b.CSRFSecret }},
	{"insecure_cookies", func(a, b *Config) bool { return a.InsecureCookies != b.InsecureCookies }},
	{"trusted_proxies", func(a, b *Config) bool { return !reflect.DeepEqual(a.TrustedProxies, b.TrustedProxies) }},
	{"metrics_allowed_cidrs", func(a, b *Config) bool { return !reflect.DeepEqual(a.MetricsAllowedCIDRs, b.MetricsAllowedCIDRs) }},
	{"log_level", func(a, b *Config) bool { return a.LogLevel != b.LogLevel }},
	{"log_format", func(a, b *Config) bool { return a.LogFormat != b.LogFormat }},
	{"public_base_url", func(a, b *Config) bool { return a.PublicBaseURL != b.PublicBaseURL }},
	{"enterprise_sync_interval", func(a, b *Config) bool { return a.EnterpriseSyncInterval != b.EnterpriseSyncInterval }},
	{"max_concurrent_scans", func(a, b *Config) bool { return a.MaxConcurrentScans != b.MaxConcurrentScans }},
	{"report_folder", func(a, b *Config) bool { return a.ReportFolder != b.ReportFolder }},
	// Secrets are deliberately excluded from these comparisons: main blanks
	// provider credentials after provisioning them into the database, so
	// comparing them would report a restart on every reload. Non-secret
	// identity fields still catch real connector changes.
	{"m365_connector", func(a, b *Config) bool {
		return a.M365Enabled != b.M365Enabled || a.M365TenantID != b.M365TenantID ||
			a.M365ClientID != b.M365ClientID ||
			!reflect.DeepEqual(a.M365Mailboxes, b.M365Mailboxes) || a.M365InitialLookback != b.M365InitialLookback
	}},
	{"google_connector", func(a, b *Config) bool {
		return a.GoogleEnabled != b.GoogleEnabled || a.GoogleServiceAccountEmail != b.GoogleServiceAccountEmail ||
			!reflect.DeepEqual(a.GoogleMailboxes, b.GoogleMailboxes) ||
			a.GoogleInitialLookback != b.GoogleInitialLookback
	}},
	{"oidc", func(a, b *Config) bool {
		return a.OIDCEnabled != b.OIDCEnabled || a.OIDCIssuerURL != b.OIDCIssuerURL ||
			a.OIDCClientID != b.OIDCClientID
	}},
	{"webauthn", func(a, b *Config) bool {
		return a.WebAuthnEnabled != b.WebAuthnEnabled || a.WebAuthnRPID != b.WebAuthnRPID ||
			!reflect.DeepEqual(a.WebAuthnRPOrigins, b.WebAuthnRPOrigins)
	}},
	{"scim", func(a, b *Config) bool {
		return a.SCIMEnabled != b.SCIMEnabled || a.SCIMBaseURL != b.SCIMBaseURL
	}},
	{"sandbox", func(a, b *Config) bool { return a.SandboxURL != b.SandboxURL }},
	// Headless rendering owns a Chromium process, a profile directory and a
	// proxy listener: every setting is process-lifetime.
	{"headless", func(a, b *Config) bool {
		return a.HeadlessEnabled != b.HeadlessEnabled || a.HeadlessBrowserPath != b.HeadlessBrowserPath ||
			a.HeadlessProfileRoot != b.HeadlessProfileRoot || a.HeadlessScreenshotDir != b.HeadlessScreenshotDir ||
			a.HeadlessMaxTabs != b.HeadlessMaxTabs || a.HeadlessMemoryMB != b.HeadlessMemoryMB ||
			a.HeadlessNoSandbox != b.HeadlessNoSandbox ||
			!reflect.DeepEqual(a.HeadlessAllowPrivateHosts, b.HeadlessAllowPrivateHosts) ||
			a.HeadlessTimeout != b.HeadlessTimeout || a.HeadlessMaxURLs != b.HeadlessMaxURLs ||
			a.HeadlessMaxScreenshotBytes != b.HeadlessMaxScreenshotBytes ||
			a.HeadlessBrandIcons != b.HeadlessBrandIcons
	}},
	// The OCR client is built with the headless options and holds its own
	// timeout and size caps: changing any of them needs a restart.
	{"ocr", func(a, b *Config) bool {
		return a.OCREnabled != b.OCREnabled || a.OCREndpoint != b.OCREndpoint ||
			a.OCRTimeout != b.OCRTimeout || a.OCRMaxBytes != b.OCRMaxBytes ||
			!reflect.DeepEqual(a.OCRLanguages, b.OCRLanguages)
	}},
	{"siem", func(a, b *Config) bool {
		return a.SIEMEnabled != b.SIEMEnabled || !reflect.DeepEqual(a.SIEMSinks, b.SIEMSinks) ||
			a.SIEMWebhookURL != b.SIEMWebhookURL || a.SIEMSyslogAddr != b.SIEMSyslogAddr
	}},
}

// DiffRestartOnly returns the key names of process-lifetime settings that
// changed. They are reported to the operator but never applied in place.
func DiffRestartOnly(old, next *Config) []string {
	if old == nil || next == nil {
		return []string{"all"}
	}
	var changed []string
	for _, field := range restartOnlyFields {
		if field.changed(old, next) {
			changed = append(changed, field.key)
		}
	}
	return changed
}

// RestartOnlyKeys returns every restart-only key name.
func RestartOnlyKeys() []string {
	keys := make([]string, 0, len(restartOnlyFields))
	for _, field := range restartOnlyFields {
		keys = append(keys, field.key)
	}
	return keys
}

// Watcher follows the configuration directory with fsnotify and calls reload
// after the content settles. Watching the directory (not the file) keeps
// editor and Kubernetes-style rename/symlink swaps working: the new file is
// picked up by path, and identical content is ignored by hash.
type Watcher struct {
	dir      string
	file     string
	debounce time.Duration
	reload   func()
	log      *slog.Logger
}

// NewWatcher creates a Watcher for file inside dir. A non-positive debounce
// falls back to two seconds.
func NewWatcher(dir, file string, debounce time.Duration, reload func(), log *slog.Logger) *Watcher {
	if debounce <= 0 {
		debounce = 2 * time.Second
	}
	return &Watcher{dir: dir, file: file, debounce: debounce, reload: reload, log: log}
}

// Run watches until ctx is cancelled. A missing directory is not fatal: the
// watcher logs and returns so the process keeps running with the last config.
func (w *Watcher) Run(ctx context.Context) error {
	if w.dir == "" || w.reload == nil {
		return nil
	}
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close()
	if err := watcher.Add(w.dir); err != nil {
		return fmt.Errorf("watch config dir %s: %w", w.dir, err)
	}

	lastHash := w.contentHash()
	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timerC = nil
	}
	defer stopTimer()

	for {
		select {
		case <-ctx.Done():
			return nil
		case event, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			if event.Name == w.dir && event.Op.Has(fsnotify.Remove|fsnotify.Rename) {
				// The directory itself was replaced (ConfigMap symlink swap):
				// re-register the path for the next generation.
				if err := watcher.Add(w.dir); err != nil && w.log != nil {
					w.log.Warn("config watcher re-add failed", "dir", w.dir, "err", err)
				}
				continue
			}
			if event.Op == fsnotify.Chmod {
				continue
			}
			// Debounce every file event; the content hash is compared when the
			// burst settles. Hashing on event arrival races a non-atomic write
			// (WriteFile truncates then writes): a mid-write read can look like
			// new content for an identical rewrite and arm a spurious reload.
			if timer == nil {
				timer = time.NewTimer(w.debounce)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(w.debounce)
			}
			timerC = timer.C
		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			if w.log != nil {
				w.log.Warn("config watcher error", "err", err)
			}
		case <-timerC:
			timerC = nil
			hash := w.contentHash()
			if hash == "" || hash == lastHash {
				// Unreadable (rename in progress) or unchanged content: a later
				// event retries.
				continue
			}
			lastHash = hash
			w.reload()
		}
	}
}

// contentHash returns the hex SHA-256 of the current file content, or "" when
// the file cannot be read (a rename is in progress; a later event retries).
func (w *Watcher) contentHash() string {
	if w.file == "" {
		return ""
	}
	data, err := os.ReadFile(w.file)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// RunSignalLoop triggers reload for every signal received on ch until ctx is
// done. The channel is injected so the loop is testable without real signals.
func RunSignalLoop(ctx context.Context, ch <-chan os.Signal, trigger func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ch:
			if !ok {
				return
			}
			if trigger != nil {
				trigger()
			}
		}
	}
}

// ConfigFilePath returns the configuration file path Load would read.
func ConfigFilePath() string {
	if path, ok := os.LookupEnv("MAILHOOK_CONFIG"); ok {
		return path
	}
	return "config.yaml"
}

// ConfigDir returns the directory watched for configuration changes.
func ConfigDir() string {
	return filepath.Dir(ConfigFilePath())
}

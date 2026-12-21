package handlers

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	imaplib "github.com/izm1chael/mailhook/imap"
	"github.com/izm1chael/mailhook/notify"
	"github.com/izm1chael/mailhook/util"
	"github.com/izm1chael/mailhook/web"
	"github.com/izm1chael/mailhook/web/i18n"
)

// FeedRefresher can trigger an immediate feed refresh.
type FeedRefresher interface {
	Refresh(ctx context.Context)
}

// YARAReloader can reload YARA rules from disk on demand.
type YARAReloader interface {
	ReloadRules() error
	SetRulesDir(dir string) error
}

// APIKeyUpdater allows runtime API key rotation without restarting.
type APIKeyUpdater interface {
	SetAPIKey(key string)
}

// PhishTankKeySetter allows updating the PhishTank feed API key at runtime.
type PhishTankKeySetter interface {
	SetPhishTankKey(key string)
}

// ScannerEnabler allows the settings UI to enable or disable individual scanners at runtime.
type ScannerEnabler interface {
	Name() string
	IsEnabled() bool
	SetEnabled(enabled bool)
}

// RspamdURLSetter allows updating the Rspamd endpoint URL at runtime.
type RspamdURLSetter interface {
	SetURL(url string)
}

// ClamAVAddrSetter allows updating the ClamAV daemon address at runtime.
type ClamAVAddrSetter interface {
	SetAddr(addr string)
}

// AccountManager manages live IMAP listener goroutines.
type AccountManager interface {
	Start(account config.AccountConfig, onEmail imaplib.OnEmailFn) error
	Stop(name string)
	Restart(account config.AccountConfig, onEmail imaplib.OnEmailFn) error
	IsRunning(name string) bool
	Test(ctx context.Context, account config.AccountConfig) error
}

// OnEmailFactory creates the per-account email processing callback.
type OnEmailFactory func(config.AccountConfig) imaplib.OnEmailFn

// SessionInvalidator can invalidate all active sessions (e.g. after a password change).
type SessionInvalidator interface {
	DeleteAll()
}

// ConfigReloader reloads the runtime configuration from the environment,
// YAML file and persisted settings. It is implemented by *config.Reloader.
type ConfigReloader interface {
	Reload(reason string) (*config.ReloadResult, error)
	Status() config.ReloadStatus
}

// SettingsHandler serves the settings page and settings mutation API.
type SettingsHandler struct {
	gdb        *db.DB
	cfg        *config.Config
	feeds      FeedRefresher
	phishTank  PhishTankKeySetter
	yara       YARAReloader
	notifier   *notify.Notifier
	vt         APIKeyUpdater
	ipRep      APIKeyUpdater
	scanners   []ScannerEnabler
	rspamd     RspamdURLSetter
	clamav     ClamAVAddrSetter
	accountMgr AccountManager
	makeEmail  OnEmailFactory
	registry   *AccountRegistry
	sessions   SessionInvalidator
	middleware *auth.Middleware
	reloader   ConfigReloader
	log        *slog.Logger
}

// NewSettingsHandler creates a SettingsHandler.
func NewSettingsHandler(
	gdb *db.DB,
	cfg *config.Config,
	feeds FeedRefresher,
	phishTank PhishTankKeySetter,
	yara YARAReloader,
	notifier *notify.Notifier,
	vt APIKeyUpdater,
	ipRep APIKeyUpdater,
	scanners []ScannerEnabler,
	rspamd RspamdURLSetter,
	clamav ClamAVAddrSetter,
	accountMgr AccountManager,
	makeEmail OnEmailFactory,
	registry *AccountRegistry,
	sessions SessionInvalidator,
	middleware *auth.Middleware,
	log *slog.Logger,
) *SettingsHandler {
	return &SettingsHandler{
		gdb: gdb, cfg: cfg, feeds: feeds, phishTank: phishTank, yara: yara, notifier: notifier,
		vt: vt, ipRep: ipRep, scanners: scanners,
		rspamd: rspamd, clamav: clamav,
		accountMgr: accountMgr, makeEmail: makeEmail,
		registry:   registry,
		sessions:   sessions,
		middleware: middleware,
		log:        log,
	}
}

// SetReloader wires the configuration reloader. Without one, settings
// mutations still persist to the database but do not take effect until the
// next process start (used by unit tests that only exercise persistence).
func (h *SettingsHandler) SetReloader(r ConfigReloader) { h.reloader = r }

// reload applies persisted settings through the single reload path. It
// returns nil when no reloader is wired.
func (h *SettingsHandler) reload(reason string) (*config.ReloadResult, error) {
	if h.reloader == nil {
		return nil, nil
	}
	return h.reloader.Reload(reason)
}

type scannerState struct {
	Name    string
	Enabled bool
}

// GetSettings renders the settings page.
func (h *SettingsHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	csrfToken := csrfFromRequest(h.middleware, w, r)
	var scannerStates []scannerState
	for _, s := range h.scanners {
		scannerStates = append(scannerStates, scannerState{Name: s.Name(), Enabled: s.IsEnabled()})
	}
	assignableRoles := []string{}
	defaultTokenRole := ""
	localePref := ""
	if sess := auth.SessionFromContext(r); sess != nil {
		assignableRoles = auth.AssignableRoles(sess.Role)
		if len(assignableRoles) > 0 {
			// Least privilege by default: the lowest role the caller may grant.
			defaultTokenRole = assignableRoles[len(assignableRoles)-1]
		}
		var user db.User
		if err := h.gdb.Select("locale").First(&user, sess.UserID).Error; err == nil {
			localePref = user.Locale
		}
	}
	hot := h.cfg.Hot()
	web.Render(w, r, "settings.html", map[string]interface{}{
		"CSRFToken":           csrfToken,
		"SpamScore":           hot.SpamScore,
		"RejectScore":         hot.RejectScore,
		"NtfyURL":             hot.NtfyURL,
		"NtfyTopic":           hot.NtfyTopic,
		"VTConfigured":        hot.VTAPIKey != "",
		"IPRepConfigured":     hot.AbuseIPDBKey != "",
		"PhishTankConfigured": hot.PhishTankKey != "",
		"RspamdURL":           hot.RspamdURL,
		"ClamAVAddr":          hot.ClamAVAddr,
		"YARARulesDir":        hot.YARARulesDir,
		"DataDir":             h.cfg.DataDir,
		"ConfigGeneration":    h.cfg.Generation(),
		"ConfigStatus":        h.configStatus(),
		"Nav":                 "settings",
		"Scanners":            scannerStates,
		"AssignableRoles":     assignableRoles,
		"DefaultTokenRole":    defaultTokenRole,
		"LocalePref":          localePref,
	})
}

// configStatus merges the reloader's last outcome with the live generation.
func (h *SettingsHandler) configStatus() config.ReloadStatus {
	status := config.ReloadStatus{}
	if h.reloader != nil {
		status = h.reloader.Status()
	}
	status.Generation = h.cfg.Generation()
	return status
}

// ReloadConfig handles POST /api/settings/reload (admin + CSRF). It re-reads
// the environment, YAML file and persisted settings and applies every hot
// value; restart-only changes are reported, never applied.
func (h *SettingsHandler) ReloadConfig(w http.ResponseWriter, r *http.Request) {
	if h.reloader == nil {
		respondJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "configuration reload is unavailable"})
		return
	}
	result, err := h.reloader.Reload("settings")
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]interface{}{
			"error":      err.Error(),
			"generation": h.cfg.Generation(),
		})
		return
	}
	respondJSON(w, http.StatusOK, result)
}

// GetConfigStatus handles GET /api/settings/config-status (admin).
func (h *SettingsHandler) GetConfigStatus(w http.ResponseWriter, r *http.Request) {
	respondJSON(w, http.StatusOK, h.configStatus())
}

// UpdateLocale handles POST /api/settings/locale. It changes only the
// signed-in user's own UI language, validates the tag against the compiled
// catalogs and mirrors the choice into the mailhook_lang cookie.
func (h *SettingsHandler) UpdateLocale(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	if sess == nil {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	var req struct {
		Locale string `json:"locale"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	locale := strings.TrimSpace(req.Locale)
	if locale != "" && !i18n.Supported(locale) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported locale"})
		return
	}
	if err := h.gdb.Model(&db.User{}).Where("id = ?", sess.UserID).Update("locale", locale).Error; err != nil {
		h.log.Error("save user locale failed", "err", err, "user_id", sess.UserID)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save locale"})
		return
	}
	if locale == "" {
		// Clearing the preference returns the user to Accept-Language
		// negotiation, so expire the cookie instead of storing an empty value.
		http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly + SameSite=Lax always set; Secure follows the request scheme
			Name: i18n.CookieName, Value: "", Path: "/", MaxAge: -1,
			HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil,
		})
	} else {
		i18n.SetCookie(w, r, locale)
	}
	respondJSON(w, http.StatusOK, map[string]string{"locale": locale})
}

// UpdateThresholds handles POST /api/settings/thresholds. It persists the
// verdict thresholds and applies them through the reload pipeline, so the
// settings handlers never mutate the live config directly.
func (h *SettingsHandler) UpdateThresholds(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SpamScore   float64 `json:"spam_score"`
		RejectScore float64 `json:"reject_score"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.SpamScore <= 0 || req.RejectScore <= 0 || req.SpamScore >= req.RejectScore {
		respondJSON(w, http.StatusBadRequest, map[string]string{
			"error": "spam_score must be > 0 and < reject_score",
		})
		return
	}

	actor := actorFromRequest(r)
	now := time.Now()
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Save(&db.AppSetting{Key: "spam_score", Value: fmt.Sprintf("%.4f", req.SpamScore), UpdatedAt: now, UpdatedBy: actor}).Error; err != nil {
			return err
		}
		return tx.Save(&db.AppSetting{Key: "reject_score", Value: fmt.Sprintf("%.4f", req.RejectScore), UpdatedAt: now, UpdatedBy: actor}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db write failed"})
		return
	}
	if _, err := h.reload("settings"); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	h.log.Info("thresholds updated",
		"spam", util.LogSafe(strconv.FormatFloat(req.SpamScore, 'f', -1, 64)),
		"reject", util.LogSafe(strconv.FormatFloat(req.RejectScore, 'f', -1, 64)),
		"by", util.LogSafe(actor))
	hot := h.cfg.Hot()
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"spam_score":   hot.SpamScore,
		"reject_score": hot.RejectScore,
		"generation":   h.cfg.Generation(),
	})
}

// encryptSetting encrypts plaintext using EncryptedString (AES-256-GCM) when a
// key is configured; returns plaintext unchanged if no encryption key is set.
func encryptSetting(plaintext string) string {
	es := db.EncryptedString(plaintext)
	v, err := es.Value()
	if err != nil || v == nil {
		return plaintext
	}
	if s, ok := v.(string); ok {
		return s
	}
	return plaintext
}

// UpdateAPIKeys handles POST /api/settings/api-keys
// Persists VirusTotal, AbuseIPDB, and PhishTank keys to DB and applies them
// through the reload pipeline.
func (h *SettingsHandler) UpdateAPIKeys(w http.ResponseWriter, r *http.Request) {
	var req struct {
		VTAPIKey     string `json:"vt_api_key"`
		AbuseIPDBKey string `json:"abuseipdb_key"`
		PhishTankKey string `json:"phishtank_key"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	actor := actorFromRequest(r)
	now := time.Now()
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Save(&db.AppSetting{Key: "vt_api_key", Value: encryptSetting(req.VTAPIKey), UpdatedAt: now, UpdatedBy: actor}).Error; err != nil {
			return err
		}
		if err := tx.Save(&db.AppSetting{Key: "abuseipdb_key", Value: encryptSetting(req.AbuseIPDBKey), UpdatedAt: now, UpdatedBy: actor}).Error; err != nil {
			return err
		}
		return tx.Save(&db.AppSetting{Key: "phishtank_key", Value: encryptSetting(req.PhishTankKey), UpdatedAt: now, UpdatedBy: actor}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db write failed"})
		return
	}
	if _, err := h.reload("settings"); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	h.log.Info("api keys updated", "by", actor)
	hot := h.cfg.Hot()
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"vt_configured":        hot.VTAPIKey != "",
		"ipRep_configured":     hot.AbuseIPDBKey != "",
		"phishTank_configured": hot.PhishTankKey != "",
		"generation":           h.cfg.Generation(),
	})
}

// UpdateNotifications handles POST /api/settings/notifications
// Persists ntfy configuration to DB and applies it through the reload pipeline.
func (h *SettingsHandler) UpdateNotifications(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NtfyURL   string `json:"ntfy_url"`
		NtfyTopic string `json:"ntfy_topic"`
		NtfyToken string `json:"ntfy_token"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	actor := actorFromRequest(r)
	now := time.Now()
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Save(&db.AppSetting{Key: "ntfy_url", Value: encryptSetting(req.NtfyURL), UpdatedAt: now, UpdatedBy: actor}).Error; err != nil {
			return err
		}
		if err := tx.Save(&db.AppSetting{Key: "ntfy_topic", Value: req.NtfyTopic, UpdatedAt: now, UpdatedBy: actor}).Error; err != nil {
			return err
		}
		return tx.Save(&db.AppSetting{Key: "ntfy_token", Value: encryptSetting(req.NtfyToken), UpdatedAt: now, UpdatedBy: actor}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db write failed"})
		return
	}
	if _, err := h.reload("settings"); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	h.log.Info("notifications updated", "by", actor)
	hot := h.cfg.Hot()
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"ntfy_url":   hot.NtfyURL,
		"ntfy_topic": hot.NtfyTopic,
		"enabled":    hot.NtfyURL != "",
		"generation": h.cfg.Generation(),
	})
}

// NotifyTest handles POST /api/settings/notify-test
// Sends a test notification to confirm ntfy is reachable.
func (h *SettingsHandler) NotifyTest(w http.ResponseWriter, r *http.Request) {
	if h.notifier == nil || h.cfg.Hot().NtfyURL == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "notifications not configured"})
		return
	}
	if err := h.notifier.SendTest(r.Context()); err != nil {
		h.log.Warn("notify test failed", "err", err)
		respondJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

// FeedsRefresh handles POST /api/settings/feeds-refresh
// Triggers an immediate out-of-band threat feed refresh.
func (h *SettingsHandler) FeedsRefresh(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Minute)
	go func() {
		defer cancel()
		h.feeds.Refresh(ctx)
	}()
	respondJSON(w, http.StatusAccepted, map[string]string{"status": "refresh triggered"})
}

// YARAReload handles POST /api/settings/yara-reload
// Recompiles YARA rules from disk without restarting the process.
func (h *SettingsHandler) YARAReload(w http.ResponseWriter, r *http.Request) {
	if err := h.yara.ReloadRules(); err != nil {
		h.log.Warn("YARA reload failed", "err", err)
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}

// UpdateScanners handles POST /api/settings/scanners
// Enables or disables individual scanners at runtime.
func (h *SettingsHandler) UpdateScanners(w http.ResponseWriter, r *http.Request) {
	var req map[string]bool // scanner name → enabled
	if !decodeJSON(w, r, &req) {
		return
	}
	actor := actorFromRequest(r)
	now := time.Now()
	result := make(map[string]bool)
	for _, s := range h.scanners {
		if enabled, ok := req[s.Name()]; ok {
			s.SetEnabled(enabled)
			key := "scanner_" + s.Name() + "_enabled"
			val := "false"
			if enabled {
				val = "true"
			}
			h.gdb.Write(func(tx *gorm.DB) error { //nolint:errcheck
				return tx.Save(&db.AppSetting{Key: key, Value: val, UpdatedAt: now, UpdatedBy: actor}).Error
			})
		}
		result[s.Name()] = s.IsEnabled()
	}
	h.log.Info("scanners updated", "by", actor, "states", result)
	respondJSON(w, http.StatusOK, result)
}

// UpdateEndpoints handles POST /api/settings/endpoints
// Updates rspamd URL, ClamAV address, and YARA rules directory through the
// reload pipeline so every reader sees one consistent snapshot.
func (h *SettingsHandler) UpdateEndpoints(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RspamdURL    string `json:"rspamd_url"`
		ClamAVAddr   string `json:"clamav_addr"`
		YARARulesDir string `json:"yara_rules_dir"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	actor := actorFromRequest(r)
	now := time.Now()
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Save(&db.AppSetting{Key: "rspamd_url", Value: req.RspamdURL, UpdatedAt: now, UpdatedBy: actor}).Error; err != nil {
			return err
		}
		if err := tx.Save(&db.AppSetting{Key: "clamav_addr", Value: req.ClamAVAddr, UpdatedAt: now, UpdatedBy: actor}).Error; err != nil {
			return err
		}
		return tx.Save(&db.AppSetting{Key: "yara_rules_dir", Value: req.YARARulesDir, UpdatedAt: now, UpdatedBy: actor}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db write failed"})
		return
	}
	if _, err := h.reload("settings"); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	h.log.Info("endpoints updated", "by", actor)
	hot := h.cfg.Hot()
	respondJSON(w, http.StatusOK, map[string]string{
		"rspamd_url":     hot.RspamdURL,
		"clamav_addr":    hot.ClamAVAddr,
		"yara_rules_dir": hot.YARARulesDir,
	})
}

type accountResponse struct {
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	Mailbox       string `json:"mailbox"`
	Quarantine    string `json:"quarantine"`
	TLSSkipVerify bool   `json:"tls_skip_verify"`
	TLSMode       string `json:"tls_mode"`
	TLSCAFile     string `json:"tls_ca_file"`
	AuthMode      string `json:"auth_mode"`
	// Secrets are never echoed back; the UI only needs to know whether they are set.
	OAuth2AccessTokenSet  bool `json:"oauth2_access_token_set"`
	OAuth2TokenCommandSet bool `json:"oauth2_token_command_set"`
	Running               bool `json:"running"`
}

func newAccountResponse(a db.Account, running bool) accountResponse {
	return accountResponse{
		Name: a.Name, Host: a.Host, Port: a.Port,
		User: a.User, Mailbox: a.Mailbox, Quarantine: a.Quarantine,
		TLSSkipVerify: a.TLSSkipVerify,
		TLSMode:       a.TLSMode, TLSCAFile: a.TLSCAFile, AuthMode: a.AuthMode,
		OAuth2AccessTokenSet:  a.OAuth2AccessToken != "",
		OAuth2TokenCommandSet: a.OAuth2TokenCommand != "",
		Running:               running,
	}
}

// accountConfig converts a persisted account row into the runtime IMAP config.
func accountConfig(a db.Account) config.AccountConfig {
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

func validAccountTLSMode(mode string) bool {
	return mode == "" || mode == config.TLSModeImplicit || mode == config.TLSModeStartTLS
}

func validAccountAuthMode(mode string) bool {
	return mode == "" || mode == config.AuthPassword || mode == config.AuthXOAuth2
}

func effectiveAccountTLSMode(mode string) string {
	if mode == "" {
		return config.TLSModeImplicit
	}
	return mode
}

func effectiveAccountAuthMode(mode string) string {
	if mode == "" {
		return config.AuthPassword
	}
	return mode
}

// defaultAccountPort picks the conventional port for the TLS mode when the
// request does not specify one.
func defaultAccountPort(mode string, port int) int {
	if port != 0 {
		return port
	}
	if effectiveAccountTLSMode(mode) == config.TLSModeStartTLS {
		return 143
	}
	return 993
}

// GetAccounts handles GET /api/settings/accounts
func (h *SettingsHandler) GetAccounts(w http.ResponseWriter, r *http.Request) {
	var accounts []db.Account
	if err := h.gdb.Find(&accounts).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	resp := make([]accountResponse, 0, len(accounts))
	for _, a := range accounts {
		resp = append(resp, newAccountResponse(a, h.accountMgr != nil && h.accountMgr.IsRunning(a.Name)))
	}
	respondJSON(w, http.StatusOK, resp)
}

// CreateAccount handles POST /api/settings/accounts
func (h *SettingsHandler) CreateAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name               string `json:"name"`
		Host               string `json:"host"`
		Port               int    `json:"port"`
		User               string `json:"user"`
		Pass               string `json:"pass"`
		Mailbox            string `json:"mailbox"`
		Quarantine         string `json:"quarantine"`
		TLSSkipVerify      bool   `json:"tls_skip_verify"`
		TLSMode            string `json:"tls_mode"`
		TLSCAFile          string `json:"tls_ca_file"`
		AuthMode           string `json:"auth_mode"`
		OAuth2AccessToken  string `json:"oauth2_access_token"`
		OAuth2TokenCommand string `json:"oauth2_token_command"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == "" || req.Host == "" || req.User == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "name, host, and user are required"})
		return
	}
	if strings.ContainsAny(req.Name, " /\\") {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "name must not contain spaces or slashes"})
		return
	}
	if !validAccountTLSMode(req.TLSMode) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "tls_mode must be implicit or starttls"})
		return
	}
	if !validAccountAuthMode(req.AuthMode) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "auth_mode must be password or xoauth2"})
		return
	}
	if effectiveAccountAuthMode(req.AuthMode) == config.AuthXOAuth2 {
		if req.OAuth2AccessToken == "" && req.OAuth2TokenCommand == "" {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "xoauth2 requires an access token or token command"})
			return
		}
	} else if req.Pass == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "pass is required for password authentication"})
		return
	}
	req.Port = defaultAccountPort(req.TLSMode, req.Port)
	if req.Mailbox == "" {
		req.Mailbox = "INBOX"
	}
	if req.Quarantine == "" {
		req.Quarantine = "Quarantine"
	}

	acc := db.Account{
		Name: req.Name, Host: req.Host, Port: req.Port,
		User: req.User, Pass: db.EncryptedString(req.Pass),
		Mailbox: req.Mailbox, Quarantine: req.Quarantine,
		TLSSkipVerify: req.TLSSkipVerify,
		TLSMode:       req.TLSMode, TLSCAFile: strings.TrimSpace(req.TLSCAFile),
		AuthMode:           req.AuthMode,
		OAuth2AccessToken:  db.EncryptedString(req.OAuth2AccessToken),
		OAuth2TokenCommand: db.EncryptedString(req.OAuth2TokenCommand),
	}
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		return tx.Create(&acc).Error
	}); err != nil {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "account name already exists"})
		return
	}

	cfg := accountConfig(acc)
	if h.accountMgr != nil && h.makeEmail != nil {
		if err := h.accountMgr.Start(cfg, h.makeEmail(cfg)); err != nil {
			h.log.Warn("account created but listener failed to start", "account", util.LogSafe(acc.Name), "err", util.LogSafe(err.Error()))
		}
	}
	h.log.Info("account created", "account", util.LogSafe(acc.Name), "by", util.LogSafe(actorFromRequest(r)))
	respondJSON(w, http.StatusCreated, newAccountResponse(acc, h.accountMgr != nil && h.accountMgr.IsRunning(acc.Name)))
}

// UpdateAccount handles PUT /api/settings/accounts/{name}
func (h *SettingsHandler) UpdateAccount(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/settings/accounts/")
	if name == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "account name required"})
		return
	}
	var req struct {
		Host               string  `json:"host"`
		Port               int     `json:"port"`
		User               string  `json:"user"`
		Pass               string  `json:"pass"`
		Mailbox            string  `json:"mailbox"`
		Quarantine         string  `json:"quarantine"`
		TLSSkipVerify      *bool   `json:"tls_skip_verify"`
		TLSMode            string  `json:"tls_mode"`
		TLSCAFile          *string `json:"tls_ca_file"`
		AuthMode           string  `json:"auth_mode"`
		OAuth2AccessToken  string  `json:"oauth2_access_token"`
		OAuth2TokenCommand string  `json:"oauth2_token_command"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	var acc db.Account
	if err := h.gdb.Where("name = ?", name).First(&acc).Error; err != nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "account not found"})
		return
	}
	if req.Host != "" {
		acc.Host = req.Host
	}
	if req.Port != 0 {
		acc.Port = req.Port
	}
	if req.User != "" {
		acc.User = req.User
	}
	if req.Pass != "" {
		acc.Pass = db.EncryptedString(req.Pass)
	}
	if req.Mailbox != "" {
		acc.Mailbox = req.Mailbox
	}
	if req.Quarantine != "" {
		acc.Quarantine = req.Quarantine
	}
	if req.TLSSkipVerify != nil {
		acc.TLSSkipVerify = *req.TLSSkipVerify
	}
	if req.TLSMode != "" {
		if !validAccountTLSMode(req.TLSMode) {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "tls_mode must be implicit or starttls"})
			return
		}
		acc.TLSMode = req.TLSMode
	}
	if req.TLSCAFile != nil {
		acc.TLSCAFile = strings.TrimSpace(*req.TLSCAFile)
	}
	if req.AuthMode != "" {
		if !validAccountAuthMode(req.AuthMode) {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "auth_mode must be password or xoauth2"})
			return
		}
		acc.AuthMode = req.AuthMode
	}
	if req.OAuth2AccessToken != "" {
		acc.OAuth2AccessToken = db.EncryptedString(req.OAuth2AccessToken)
	}
	if req.OAuth2TokenCommand != "" {
		acc.OAuth2TokenCommand = db.EncryptedString(req.OAuth2TokenCommand)
	}
	switch effectiveAccountAuthMode(acc.AuthMode) {
	case config.AuthXOAuth2:
		if acc.OAuth2AccessToken == "" && acc.OAuth2TokenCommand == "" {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "xoauth2 requires an access token or token command"})
			return
		}
	default:
		if acc.Pass == "" {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "pass is required for password authentication"})
			return
		}
	}
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		return tx.Save(&acc).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	cfg := accountConfig(acc)
	if h.accountMgr != nil && h.makeEmail != nil {
		if err := h.accountMgr.Restart(cfg, h.makeEmail(cfg)); err != nil {
			h.log.Warn("account updated but listener restart failed", "account", acc.Name, "err", err)
		}
	}
	h.log.Info("account updated", "account", acc.Name, "by", actorFromRequest(r))
	respondJSON(w, http.StatusOK, newAccountResponse(acc, h.accountMgr != nil && h.accountMgr.IsRunning(acc.Name)))
}

// DeleteAccount handles DELETE /api/settings/accounts/{name}
func (h *SettingsHandler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/settings/accounts/")
	if name == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "account name required"})
		return
	}
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		return tx.Delete(&db.Account{}, "name = ?", name).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	if h.accountMgr != nil {
		h.accountMgr.Stop(name)
	}
	if h.registry != nil {
		h.registry.Remove(name)
	}
	h.log.Info("account deleted", "account", util.LogSafe(name), "by", util.LogSafe(actorFromRequest(r)))
	respondJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// UpdateWebhook handles POST /api/settings/webhook
// Configures the outbound webhook URL and verdict filter.
func (h *SettingsHandler) UpdateWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL      string `json:"url"`
		Verdicts string `json:"verdicts"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	actor := actorFromRequest(r)
	now := time.Now()
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Save(&db.AppSetting{Key: "webhook_url", Value: encryptSetting(req.URL), UpdatedAt: now, UpdatedBy: actor}).Error; err != nil {
			return err
		}
		return tx.Save(&db.AppSetting{Key: "webhook_verdicts", Value: req.Verdicts, UpdatedAt: now, UpdatedBy: actor}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db write failed"})
		return
	}
	if h.notifier != nil {
		h.notifier.SetWebhook(req.URL, req.Verdicts)
	}
	h.log.Info("webhook updated", "by", actor)
	respondJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ChangePassword handles POST /api/settings/password
// Verifies the current password and replaces the bcrypt hash.
func (h *SettingsHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
		Confirm string `json:"confirm"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	sess := auth.SessionFromContext(r)
	if sess == nil || sess.UserID == 0 {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "named user session required"})
		return
	}
	var user db.User
	if err := h.gdb.First(&user, sess.UserID).Error; err != nil || !auth.VerifyPassword(req.Current, user.PasswordHash) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "current password incorrect"})
		return
	}
	if req.New != req.Confirm {
		respondJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "passwords do not match"})
		return
	}
	if len(req.New) < 12 {
		respondJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "password must be at least 12 characters"})
		return
	}
	hash, err := auth.HashPassword(req.New)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "hash error"})
		return
	}
	actor := actorFromRequest(r)
	now := time.Now().UTC()
	user.PasswordHash = string(hash)
	user.PasswordChangedAt = &now
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Save(&user).Error; err != nil {
			return err
		}
		if user.Role != db.RoleAdmin {
			// Non-admin users may change their own password, but must never
			// rotate the bootstrap administrator setting below.
			return nil
		}
		// Keep the bootstrap AppSetting in sync with the User row. On startup
		// loadPersistedSettings re-applies it to cfg.AdminPasswordBcrypt and
		// EnsureBootstrapAdmin would otherwise rotate the User row back to the
		// old hash, silently reverting the password after a restart.
		// This value is plaintext because main.go loads the key with loadStr;
		// if it is ever encrypted, add "admin_password_bcrypt" to
		// encryptedSettingKeys and switch that loader to loadSecret.
		return tx.Save(&db.AppSetting{Key: "admin_password_bcrypt", Value: string(hash), UpdatedAt: now, UpdatedBy: actor}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "password update failed"})
		return
	}
	_ = h.gdb.AuditEnterprise(&db.EnterpriseAuditLog{OrganizationID: user.OrganizationID, UserID: user.ID, Actor: actor, Action: "USER_PASSWORD_CHANGED", ResourceType: "user", ResourceID: user.Username, IPAddress: h.middleware.ClientIP(r), UserAgent: r.UserAgent()})
	// Invalidate all active sessions so anyone holding an old session must re-authenticate.
	h.sessions.DeleteAll()
	w.WriteHeader(http.StatusNoContent)
}

// maxTokenExpiryDays bounds token lifetime to avoid time.AddDate overflow and
// accidental effectively-eternal credentials.
const maxTokenExpiryDays = 3650

// apiTokenResponse is the safe projection of an API token for the management
// UI and API. Neither the raw token nor its hash is ever part of it.
type apiTokenResponse struct {
	ID         uint       `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Role       string     `json:"role"`
	Username   string     `json:"username,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

func apiTokenView(tok db.APIToken) apiTokenResponse {
	return apiTokenResponse{
		ID: tok.ID, Name: tok.Name, Prefix: tok.Prefix, Role: tok.Role,
		LastUsedAt: tok.LastUsedAt, ExpiresAt: tok.ExpiresAt,
		RevokedAt: tok.RevokedAt, CreatedAt: tok.CreatedAt,
	}
}

// clientIP is nil-safe so handlers remain usable in unit tests without a
// middleware.
func (h *SettingsHandler) clientIP(r *http.Request) string {
	if h.middleware == nil {
		return ""
	}
	return h.middleware.ClientIP(r)
}

// ListAPITokens handles GET /api/settings/tokens. Administrators see every
// token in their organization; other roles see only their own.
func (h *SettingsHandler) ListAPITokens(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	if sess == nil {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	query := h.gdb.Where("organization_id = ?", sess.OrganizationID)
	if sess.Role != db.RoleAdmin {
		query = query.Where("user_id = ?", sess.UserID)
	}
	var tokens []db.APIToken
	if err := query.Order("created_at DESC, id DESC").Find(&tokens).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}

	usernames := make(map[uint]string)
	if len(tokens) > 0 {
		ids := make([]uint, 0, len(tokens))
		seen := make(map[uint]struct{}, len(tokens))
		for _, tok := range tokens {
			if _, ok := seen[tok.UserID]; !ok {
				seen[tok.UserID] = struct{}{}
				ids = append(ids, tok.UserID)
			}
		}
		var users []db.User
		if err := h.gdb.Where("id IN ?", ids).Find(&users).Error; err == nil {
			for _, u := range users {
				usernames[u.ID] = u.Username
			}
		}
	}

	resp := make([]apiTokenResponse, 0, len(tokens))
	for _, tok := range tokens {
		view := apiTokenView(tok)
		view.Username = usernames[tok.UserID]
		resp = append(resp, view)
	}
	respondJSON(w, http.StatusOK, resp)
}

// CreateAPIToken handles POST /api/settings/tokens. The raw token is returned
// exactly once; the database stores only its SHA-256 digest.
func (h *SettingsHandler) CreateAPIToken(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	if sess == nil || sess.UserID == 0 {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "named user session required"})
		return
	}
	var req struct {
		Name          string `json:"name"`
		Role          string `json:"role"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required (max 100 characters)"})
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = sess.Role
	}
	if !db.ValidRole(role) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid role"})
		return
	}
	if !auth.RoleAtMost(role, sess.Role) {
		respondJSON(w, http.StatusForbidden, map[string]string{"error": "token role may not exceed your own role"})
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > maxTokenExpiryDays {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "expires_in_days must be between 0 and 3650"})
		return
	}

	raw, prefix, hash := auth.GenerateAPIToken()
	now := time.Now().UTC()
	tok := db.APIToken{
		OrganizationID: sess.OrganizationID,
		UserID:         sess.UserID,
		Name:           name,
		Prefix:         prefix,
		TokenHash:      hash,
		Role:           role,
		CreatedAt:      now,
	}
	if req.ExpiresInDays > 0 {
		expires := now.AddDate(0, 0, req.ExpiresInDays)
		tok.ExpiresAt = &expires
	}
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Create(&tok).Error; err != nil {
			return err
		}
		return tx.Create(&db.EnterpriseAuditLog{
			OrganizationID: sess.OrganizationID,
			UserID:         sess.UserID,
			Actor:          "user:" + sess.Username,
			Action:         "TOKEN_CREATE",
			ResourceType:   "api_token",
			ResourceID:     strconv.FormatUint(uint64(tok.ID), 10),
			IPAddress:      h.clientIP(r),
			UserAgent:      r.UserAgent(),
			Details:        db.AuditDetails(map[string]any{"name": name, "role": role, "prefix": prefix}),
			CreatedAt:      now,
		}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db write failed"})
		return
	}
	h.log.Info("api token created", "token_id", tok.ID, "role", util.LogSafe(role), "by", util.LogSafe(actorFromRequest(r)))
	respondJSON(w, http.StatusCreated, map[string]any{
		"token":      raw,
		"token_type": "Bearer",
		"id":         tok.ID,
		"name":       tok.Name,
		"prefix":     tok.Prefix,
		"role":       tok.Role,
		"expires_at": tok.ExpiresAt,
		"created_at": tok.CreatedAt,
	})
}

// RevokeAPIToken handles DELETE /api/settings/tokens/{id}. Administrators may
// revoke any token in their organization; other roles only their own.
func (h *SettingsHandler) RevokeAPIToken(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	if sess == nil {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	idVal, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil || idVal <= 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	query := h.gdb.Where("id = ? AND organization_id = ?", uint(idVal), sess.OrganizationID)
	if sess.Role != db.RoleAdmin {
		query = query.Where("user_id = ?", sess.UserID)
	}
	var tok db.APIToken
	if err := query.First(&tok).Error; err != nil {
		// Same response for missing, foreign-org and other-user tokens so an
		// id probe cannot reveal what exists elsewhere.
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
		return
	}
	now := time.Now().UTC()
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		res := tx.Model(&db.APIToken{}).
			Where("id = ? AND revoked_at IS NULL", tok.ID).
			Update("revoked_at", now)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return nil // already revoked: idempotent, no duplicate audit row
		}
		return tx.Create(&db.EnterpriseAuditLog{
			OrganizationID: sess.OrganizationID,
			UserID:         sess.UserID,
			Actor:          "user:" + sess.Username,
			Action:         "TOKEN_REVOKE",
			ResourceType:   "api_token",
			ResourceID:     strconv.FormatUint(uint64(tok.ID), 10),
			IPAddress:      h.clientIP(r),
			UserAgent:      r.UserAgent(),
			Details:        db.AuditDetails(map[string]any{"name": tok.Name, "role": tok.Role, "prefix": tok.Prefix}),
			CreatedAt:      now,
		}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db write failed"})
		return
	}
	h.log.Info("api token revoked", "token_id", tok.ID, "by", actorFromRequest(r))
	respondJSON(w, http.StatusOK, map[string]any{"status": "revoked", "id": tok.ID})
}

// scimTokenResponse is the safe projection of a SCIM provisioning token for
// the settings UI/API. Neither the raw token nor its hash is ever part of it.
type scimTokenResponse struct {
	ID         uint       `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

func scimTokenView(tok db.SCIMToken) scimTokenResponse {
	return scimTokenResponse{
		ID: tok.ID, Name: tok.Name, Prefix: tok.Prefix,
		Scopes:     auth.ParseSCIMScopes(tok.Scopes),
		LastUsedAt: tok.LastUsedAt, ExpiresAt: tok.ExpiresAt,
		RevokedAt: tok.RevokedAt, CreatedAt: tok.CreatedAt,
	}
}

// ListSCIMTokens handles GET /api/settings/scim-tokens (admin).
func (h *SettingsHandler) ListSCIMTokens(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	if sess == nil {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	var tokens []db.SCIMToken
	if err := h.gdb.Where("organization_id = ?", sess.OrganizationID).
		Order("created_at DESC, id DESC").Find(&tokens).Error; err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	resp := make([]scimTokenResponse, 0, len(tokens))
	for _, tok := range tokens {
		resp = append(resp, scimTokenView(tok))
	}
	respondJSON(w, http.StatusOK, resp)
}

// CreateSCIMToken handles POST /api/settings/scim-tokens (admin). The raw token
// is returned exactly once; only its SHA-256 digest is stored.
func (h *SettingsHandler) CreateSCIMToken(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	if sess == nil || sess.UserID == 0 {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "named user session required"})
		return
	}
	var req struct {
		Name          string   `json:"name"`
		Scopes        []string `json:"scopes"`
		ExpiresInDays int      `json:"expires_in_days"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required (max 100 characters)"})
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > maxTokenExpiryDays {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "expires_in_days must be between 0 and 3650"})
		return
	}
	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = auth.SCIMScopes()
	}
	normalizedScopes := make([]string, 0, len(scopes))
	seen := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		scope = strings.ToLower(strings.TrimSpace(scope))
		if !auth.ValidSCIMScope(scope) {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scope: " + scope})
			return
		}
		if !seen[scope] {
			seen[scope] = true
			normalizedScopes = append(normalizedScopes, scope)
		}
	}

	raw, prefix, hash := auth.GenerateSCIMToken()
	now := time.Now().UTC()
	tok := db.SCIMToken{
		OrganizationID: sess.OrganizationID,
		Name:           name,
		Prefix:         prefix,
		TokenHash:      hash,
		Scopes:         strings.Join(normalizedScopes, ","),
		CreatedAt:      now,
	}
	if req.ExpiresInDays > 0 {
		expires := now.AddDate(0, 0, req.ExpiresInDays)
		tok.ExpiresAt = &expires
	}
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		if err := tx.Create(&tok).Error; err != nil {
			return err
		}
		return tx.Create(&db.EnterpriseAuditLog{
			OrganizationID: sess.OrganizationID,
			UserID:         sess.UserID,
			Actor:          "user:" + sess.Username,
			Action:         ActionSCIMTokenCreated,
			ResourceType:   "scim_token",
			ResourceID:     strconv.FormatUint(uint64(tok.ID), 10),
			IPAddress:      h.clientIP(r),
			UserAgent:      r.UserAgent(),
			Details:        db.AuditDetails(map[string]any{"name": name, "prefix": prefix, "scopes": normalizedScopes}),
			CreatedAt:      now,
		}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db write failed"})
		return
	}
	h.log.Info("scim token created", "token_id", tok.ID, "by", actorFromRequest(r))
	respondJSON(w, http.StatusCreated, map[string]any{
		"token":      raw,
		"token_type": "Bearer",
		"id":         tok.ID,
		"name":       tok.Name,
		"prefix":     tok.Prefix,
		"scopes":     normalizedScopes,
		"expires_at": tok.ExpiresAt,
		"created_at": tok.CreatedAt,
	})
}

// RevokeSCIMToken handles DELETE /api/settings/scim-tokens/{id} (admin). It is
// idempotent: an already-revoked token answers 200 without a duplicate audit row.
func (h *SettingsHandler) RevokeSCIMToken(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r)
	if sess == nil {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	idVal, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil || idVal <= 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	var tok db.SCIMToken
	if err := h.gdb.Where("id = ? AND organization_id = ?", uint(idVal), sess.OrganizationID).First(&tok).Error; err != nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
		return
	}
	now := time.Now().UTC()
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		res := tx.Model(&db.SCIMToken{}).Where("id = ? AND revoked_at IS NULL", tok.ID).Update("revoked_at", now)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return nil // already revoked: idempotent, no duplicate audit row
		}
		return tx.Create(&db.EnterpriseAuditLog{
			OrganizationID: sess.OrganizationID,
			UserID:         sess.UserID,
			Actor:          "user:" + sess.Username,
			Action:         ActionSCIMTokenRevoked,
			ResourceType:   "scim_token",
			ResourceID:     strconv.FormatUint(uint64(tok.ID), 10),
			IPAddress:      h.clientIP(r),
			UserAgent:      r.UserAgent(),
			Details:        db.AuditDetails(map[string]any{"name": tok.Name, "prefix": tok.Prefix}),
			CreatedAt:      now,
		}).Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db write failed"})
		return
	}
	h.log.Info("scim token revoked", "token_id", tok.ID, "by", actorFromRequest(r))
	respondJSON(w, http.StatusOK, map[string]any{"status": "revoked", "id": tok.ID})
}

// ListCustomFeed handles GET /api/settings/custom-feed
func (h *SettingsHandler) ListCustomFeed(w http.ResponseWriter, r *http.Request) {
	var entries []db.CustomFeedEntry
	h.gdb.Order("added_at desc").Find(&entries)
	respondJSON(w, http.StatusOK, entries)
}

// AddCustomFeed handles POST /api/settings/custom-feed
func (h *SettingsHandler) AddCustomFeed(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Entry     string `json:"entry"`
		EntryType string `json:"entry_type"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Entry == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "entry is required"})
		return
	}
	if req.EntryType != "domain" && req.EntryType != "url" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "entry_type must be domain or url"})
		return
	}
	// Domain entries are used in a SQL LIKE suffix match; reject LIKE wildcards.
	if req.EntryType == "domain" && (strings.ContainsAny(req.Entry, "%_")) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "domain entry must not contain wildcard characters"})
		return
	}
	entry := db.CustomFeedEntry{
		Entry:     strings.ToLower(strings.TrimSpace(req.Entry)),
		EntryType: req.EntryType,
		AddedAt:   time.Now(),
		AddedBy:   actorFromRequest(r),
	}
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		return tx.Create(&entry).Error
	}); err != nil {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "entry already exists"})
		return
	}
	respondJSON(w, http.StatusCreated, entry)
}

// DeleteCustomFeed handles DELETE /api/settings/custom-feed/{id}
func (h *SettingsHandler) DeleteCustomFeed(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/"), "/")
	if len(parts) == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "id required"})
		return
	}
	idStr := parts[len(parts)-1]
	idVal, parseErr := strconv.ParseUint(idStr, 10, 64)
	if parseErr != nil || idVal == 0 {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	var result *gorm.DB
	if err := h.gdb.Write(func(tx *gorm.DB) error {
		result = tx.Delete(&db.CustomFeedEntry{}, idVal)
		return result.Error
	}); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	if result == nil || result.RowsAffected == 0 {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "entry not found"})
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// TestAccount handles POST /api/settings/accounts/test
// Dials the IMAP server and attempts login to verify credentials without saving.
// When editing an existing account (name provided) with no password supplied,
// the stored password is looked up from the DB so the user doesn't need to re-enter it.
func (h *SettingsHandler) TestAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name               string `json:"name"`
		Host               string `json:"host"`
		Port               int    `json:"port"`
		User               string `json:"user"`
		Pass               string `json:"pass"`
		TLSSkipVerify      bool   `json:"tls_skip_verify"`
		TLSMode            string `json:"tls_mode"`
		TLSCAFile          string `json:"tls_ca_file"`
		AuthMode           string `json:"auth_mode"`
		OAuth2AccessToken  string `json:"oauth2_access_token"`
		OAuth2TokenCommand string `json:"oauth2_token_command"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Host == "" || req.User == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "host and user are required"})
		return
	}
	// When editing an existing account, secret fields may be blank (the UI never
	// receives them) — fill them from the stored row.
	if req.Name != "" {
		var acc db.Account
		if err := h.gdb.Where("name = ?", req.Name).First(&acc).Error; err == nil {
			if req.Pass == "" {
				req.Pass = string(acc.Pass)
			}
			if req.TLSMode == "" {
				req.TLSMode = acc.TLSMode
			}
			if req.TLSCAFile == "" {
				req.TLSCAFile = acc.TLSCAFile
			}
			if req.AuthMode == "" {
				req.AuthMode = acc.AuthMode
			}
			if req.OAuth2AccessToken == "" {
				req.OAuth2AccessToken = string(acc.OAuth2AccessToken)
			}
			if req.OAuth2TokenCommand == "" {
				req.OAuth2TokenCommand = string(acc.OAuth2TokenCommand)
			}
		}
	}
	if !validAccountTLSMode(req.TLSMode) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "tls_mode must be implicit or starttls"})
		return
	}
	if !validAccountAuthMode(req.AuthMode) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "auth_mode must be password or xoauth2"})
		return
	}
	if effectiveAccountAuthMode(req.AuthMode) == config.AuthXOAuth2 {
		if req.OAuth2AccessToken == "" && req.OAuth2TokenCommand == "" {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "xoauth2 requires an access token or token command"})
			return
		}
	} else if req.Pass == "" {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "password is required"})
		return
	}
	req.Port = defaultAccountPort(req.TLSMode, req.Port)
	cfg := config.AccountConfig{
		Host: req.Host, Port: req.Port, User: req.User, Pass: req.Pass,
		TLSSkipVerify: req.TLSSkipVerify,
		TLSMode:       req.TLSMode, TLSCAFile: req.TLSCAFile,
		Auth:               req.AuthMode,
		OAuth2AccessToken:  req.OAuth2AccessToken,
		OAuth2TokenCommand: req.OAuth2TokenCommand,
	}
	if h.accountMgr == nil {
		respondJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "account manager unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := h.accountMgr.Test(ctx, cfg); err != nil {
		respondJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	respondJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

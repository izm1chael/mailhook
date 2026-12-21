package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	netmail "net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

// TLS and authentication modes for an IMAP account. Empty values keep the
// historical behaviour (implicit TLS on 993 with LOGIN password auth), so
// existing configs and accounts created before these fields existed keep
// working.
const (
	TLSModeImplicit = "implicit"
	TLSModeStartTLS = "starttls"
	AuthPassword    = "password"
	AuthXOAuth2     = "xoauth2"
)

// Body-index size bounds in bytes. Below the minimum a body is barely
// searchable; above the maximum the index outweighs its investigative value.
const (
	DefaultBodyIndexMaxBytes = 128 << 10
	MinBodyIndexMaxBytes     = 16 << 10
	MaxBodyIndexMaxBytes     = 1 << 20
)

// AccountConfig holds the IMAP credentials and folder settings for one mailbox.
type AccountConfig struct {
	Name          string `yaml:"name"`
	Host          string `yaml:"host"`
	Port          int    `yaml:"port"`
	User          string `yaml:"user"`
	Pass          string `yaml:"pass"`
	Mailbox       string `yaml:"mailbox"`
	Quarantine    string `yaml:"quarantine"`
	TLSSkipVerify bool   `yaml:"tls_skip_verify"`
	// TLSMode is "implicit" (TLS from the first byte, usually port 993; the
	// default) or "starttls" (plain connection upgraded with STARTTLS, e.g.
	// Proton Bridge on port 1143 or Exchange on 143).
	TLSMode string `yaml:"tls_mode"`
	// TLSCAFile optionally points at a PEM CA bundle used in addition to the
	// system roots to verify the server certificate (private CA / bridge).
	TLSCAFile string `yaml:"tls_ca_file"`
	// Auth is "password" (LOGIN, the default) or "xoauth2" (SASL XOAUTH2,
	// required by Exchange Online / Microsoft 365 and Gmail when OAuth is
	// enforced).
	Auth string `yaml:"auth"`
	// OAuth2AccessToken is the bearer token for auth: xoauth2. Prefer
	// OAuth2TokenCommand for short-lived tokens that must be refreshed.
	OAuth2AccessToken string `yaml:"oauth2_access_token"`
	// OAuth2TokenCommand is a shell command whose trimmed stdout is used as
	// the XOAUTH2 access token; it runs for every new connection.
	OAuth2TokenCommand string `yaml:"oauth2_token_command"`
	// BackfillDays controls the one-shot historical scan run at startup.
	// 0 = disabled, N = scan last N days, -1 = scan all messages.
	BackfillDays int `yaml:"backfill_days"`
}

// EffectiveTLSMode returns the configured TLS mode, defaulting to implicit TLS.
func (a AccountConfig) EffectiveTLSMode() string {
	if a.TLSMode == "" {
		return TLSModeImplicit
	}
	return a.TLSMode
}

// EffectiveAuth returns the configured authentication mechanism, defaulting to
// LOGIN password auth.
func (a AccountConfig) EffectiveAuth() string {
	if a.Auth == "" {
		return AuthPassword
	}
	return a.Auth
}

// Hot is the immutable snapshot of every configuration value that can be
// reloaded while MailHook runs. It is published atomically through
// Config.hot and must never be mutated after Store: writers clone it,
// change the clone, and publish that (see Reloader).
//
// Slices are deep-copied by Clone, so a reader holding a snapshot can
// iterate them without racing a reload.
type Hot struct {
	// SpamScore and RejectScore are the verdict thresholds.
	SpamScore   float64
	RejectScore float64

	// Accounts are the IMAP accounts from config.yaml. Settings-UI accounts
	// live only in the database; the reloader reconciles both.
	Accounts []AccountConfig

	// Scanner endpoints and API keys.
	RspamdURL    string
	ClamAVAddr   string
	YARARulesDir string
	VTAPIKey     string
	AbuseIPDBKey string
	PhishTankKey string

	// MISPFeeds is the raw MAILHOOK_MISP_FEEDS specification and MISPAPIKey
	// the credential sent with every MISP feed request.
	MISPFeeds  string
	MISPAPIKey string

	// Notifications.
	NtfyURL                    string
	NtfyTopic                  string
	NtfyToken                  string
	NtfyAllowedPrivateHosts    []string
	MaxConcurrentNotifications int

	// Feed scheduling.
	FeedRefreshInterval time.Duration
	FeedMaxStaleness    time.Duration

	// Retention.
	RetentionDays              int
	EMLCleanRetain             bool
	EMLQuarantineRetentionDays int

	// Body-content search index.
	BodyIndexEnabled  bool
	BodyIndexMaxBytes int

	// Business email compromise detection.
	BECEnabled        bool
	BECThreadLookup   bool
	BECScoreThreshold float64
}

// Clone returns a deep copy of the snapshot. The copy shares no slice or map
// storage with the original, so a writer may mutate it before publishing.
func (h *Hot) Clone() *Hot {
	if h == nil {
		return &Hot{}
	}
	next := *h
	next.Accounts = append([]AccountConfig(nil), h.Accounts...)
	next.NtfyAllowedPrivateHosts = append([]string(nil), h.NtfyAllowedPrivateHosts...)
	return &next
}

// Config is the complete runtime configuration for MailHook.
// Global settings are read from environment variables.
// Per-account IMAP settings are read from the YAML config file.
//
// Values that can change at runtime live in Hot and are read through Hot();
// the fields below are fixed for the process lifetime.
type Config struct {
	// hot is the current immutable snapshot; generation counts publications.
	hot        atomic.Pointer[Hot]
	generation atomic.Uint64

	// Scanners
	// AbuseCHAuthKey authenticates URLhaus, ThreatFox and MalwareBazaar exports.
	// abuse.ch has required an Auth-Key for all exports since 21 Oct 2026.
	AbuseCHAuthKey string

	// MISP publishing (outbound). An empty MISP publish URL disables sharing.
	// The publish API key falls back to MISPAPIKey when unset. Distribution is
	// the MISP sharing scope (0-5), ThreatLevel 1-4, and Verdicts is the
	// allowlist of verdicts worth sharing. RedactSubject keeps the subject out
	// of the event; IncludeSender shares the sender address instead of only its
	// domain. Published marks newly created events as published, and
	// InsecureTLS accepts self-signed MISP certificates.
	MISPPublishURL           string
	MISPPublishAPIKey        string
	MISPPublishEventID       string
	MISPPublishDistribution  int
	MISPPublishThreatLevel   int
	MISPPublishTLP           string
	MISPPublishVerdicts      []string
	MISPPublishRedactSubject bool
	MISPPublishIncludeSender bool
	MISPPublishInsecureTLS   bool
	MISPPublishPublished     bool

	// Web
	ListenAddr          string
	AdminUser           string
	AdminPasswordBcrypt string
	MetricsAllowedCIDRs []string

	// Storage
	DataDir       string
	FeedsCacheDir string
	DBPath        string
	// Database backend. SQLite (DBPath) remains the default; Postgres is
	// selected with MAILHOOK_DB_DRIVER=postgres and configured either by a
	// full DSN or by host/port/database/user/password/sslmode parts.
	DBDriver           string
	PostgresDSN        string
	PostgresHost       string
	PostgresPort       int
	PostgresDatabase   string
	PostgresUser       string
	PostgresPassword   string
	PostgresSSLMode    string
	DBMaxOpenConns     int
	DBMaxIdleConns     int
	DBConnMaxLifetime  time.Duration
	DBConnMaxIdleTime  time.Duration
	DBStatementTimeout time.Duration
	// ReportFolder is the IMAP folder watched for abuse reports. Empty
	// disables the report watcher.
	ReportFolder string

	// EML object storage. EMLStore is "local" (filesystem under DataDir/emls,
	// the default) or "s3" (S3-compatible bucket). Keys are identical for both
	// backends, so switching never rewrites the database.
	EMLStore string
	// S3Bucket is required for the s3 backend. S3Region is required for AWS,
	// S3Endpoint for S3-compatible services (when neither region nor endpoint
	// is set the AWS default endpoint is used with an empty region).
	S3Bucket string
	S3Region string
	// S3Endpoint accepts "host:port", "https://host" or "http://host" (http
	// requires S3Insecure).
	S3Endpoint string
	// S3Prefix namespaces every object key inside the bucket (default
	// "mailhook").
	S3Prefix string
	// S3AccessKeyID/S3SecretAccessKey/S3SessionToken are optional: when the
	// access key is empty the standard AWS credential chain (environment,
	// shared credentials file, IAM role) is used.
	S3AccessKeyID     string
	S3SecretAccessKey string
	S3SessionToken    string
	S3ForcePathStyle  bool
	// S3SSE is the server-side encryption mode: "AES256" (SSE-S3), "aws:kms"
	// (SSE-KMS, needs S3KMSKeyID) or "none".
	S3SSE      string
	S3KMSKeyID string
	// S3Insecure accepts http endpoints and self-signed TLS certificates.
	S3Insecure bool
	S3Timeout  time.Duration
	// S3MaxRetries is the retry count after the first attempt (0 disables).
	S3MaxRetries int
	// S3SpoolDir holds EMLs whose upload failed; the worker retries them.
	S3SpoolDir string
	// S3PresignDownloads makes the EML download endpoint redirect to a
	// short-lived presigned S3 URL instead of streaming through MailHook.
	S3PresignDownloads bool

	// Timing
	ScanTimeout      time.Duration
	IMAPReconnectMax time.Duration

	// Concurrency
	MaxConcurrentScans int

	// Security
	TrustedProxies           []string // CIDRs whose X-Forwarded-For headers are honoured
	CSRFSecret               string   // HMAC key for signing CSRF tokens (MAILHOOK_CSRF_SECRET)
	InsecureCookies          bool     // disable Secure flag on cookies (dev/HTTP-only environments)
	DBEncryptionKey          string   // hex-encoded 32-byte active AES-256 key
	DBEncryptionKeyID        string   // non-secret key identifier written into ciphertext envelopes
	DBEncryptionPreviousKeys string   // comma-separated key-id:hex-key pairs accepted during rotation
	RedactWebhookPII         bool     // mask From/Subject in ntfy and webhook payloads

	// End-user self-service (release/report links). Disabled by default: no
	// link is minted and the public pages answer 404 until enabled. The
	// dedicated action key is separate from the CSRF and audit keys so it can
	// be rotated independently; previous keys only verify already-sent links.
	SelfServiceEnabled             bool
	UserActionKey                  string
	UserActionPreviousKeys         []string
	UserActionTTL                  time.Duration
	SelfServiceAutoApprove         bool
	SelfServiceAutoApproveDailyCap int

	// Limits
	MaxEmailSizeMB int // total attachment bytes per email before truncation (0 = unlimited)

	// DMARC aggregate-report (RUA) ingestion. Reports arrive as XML, gzip or
	// zip attachments; MaxReportBytes caps the decompressed report size.
	DMARCIngestEnabled  bool
	DMARCMaxReportBytes int64

	// Logging
	LogLevel  string
	LogFormat string

	// URL Unshortening
	URLUnshortenEnabled       bool
	URLUnshortenMaxHops       int
	URLUnshortenPerURLTimeout time.Duration
	URLUnshortenRateLimit     int // requests/second
	URLUnshortenRateBurst     int // token bucket burst size

	// URL Page Analysis fetches the landing pages behind a bounded subset of
	// message URLs and inspects their HTML for credential-phishing structure.
	// It is opt-in because it performs outbound network requests.
	// AllowPrivateHosts exempts specific hosts from the SSRF guard for tests
	// and self-hosted intranet pages.
	PageAnalysisEnabled           bool
	PageAnalysisMaxURLs           int
	PageAnalysisTimeout           time.Duration
	PageAnalysisMaxBytes          int64
	PageAnalysisAllowPrivateHosts []string

	// Headless page analysis renders message URLs in a confined Chromium and
	// inspects the post-JavaScript DOM. It is opt-in (it needs a browser) and
	// every setting is process-lifetime: changing them requires a restart.
	// BrowserPath is auto-detected when empty; ProfileRoot defaults to
	// $HOME/.cache/mailhook/headless (never /tmp: the Chromium snap has a
	// private /tmp); ScreenshotDir defaults to DataDir/headless. BrandIcons is a
	// comma-separated list of substrings matched against favicon URLs.
	HeadlessEnabled            bool
	HeadlessTimeout            time.Duration
	HeadlessMaxURLs            int
	HeadlessBrowserPath        string
	HeadlessAllowPrivateHosts  []string
	HeadlessScreenshotDir      string
	HeadlessMaxScreenshotBytes int64
	HeadlessMaxTabs            int
	HeadlessMemoryMB           int
	HeadlessNoSandbox          bool
	HeadlessProfileRoot        string
	HeadlessBrandIcons         string

	// OCR of headless screenshots. Endpoint is the sidecar base URL (/ocr is
	// appended); it is required when enabled. Languages are Tesseract codes
	// installed in the sidecar. Screenshots are POSTed to the sidecar over the
	// private backend network and never leave the deployment.
	OCREnabled   bool
	OCREndpoint  string
	OCRTimeout   time.Duration
	OCRMaxBytes  int64
	OCRLanguages []string

	// NRD Detection
	NRDEnabled       bool
	NRDMaxAgeDays    int
	NRDCacheTTLHours int
	NRDRDAPBaseURL   string

	// VirusTotal cache TTL
	VTCacheTTLHours         int // positive result cache TTL, default 24h
	VTNotFoundCacheTTLHours int // 0/0 not-found result cache TTL, default 4h

	// HTML Smuggling Detection
	HTMLSmugglingEnabled  bool
	HTMLSmugglingMinB64KB int // minimum base64 blob size (KB) to flag

	// Hidden Text / ZeroFont Detection
	HiddenTextEnabled bool

	// URL lexical heuristics and header anomaly analysis (both local-only,
	// no network I/O). Disabling them removes the urllexical and
	// headeranomaly scanners' signals from the verdict.
	URLHeuristicsEnabled bool
	HeaderAnomalyEnabled bool

	// ONNX AI scanner (only active with -tags ai). PlattA/PlattB are the
	// Platt-scaling parameters applied to raw model scores; 1/0 is the
	// identity.
	ONNXModelsDir     string
	ONNXBERTThreshold float64
	ONNXDGAThreshold  float64
	ONNXPlattA        float64
	ONNXPlattB        float64

	// Analyst-feedback learning model. Disabled by default: the gateway runs
	// exactly as before until an operator trains, promotes and enables it.
	// Mode is off, shadow (score and audit but never change the verdict) or
	// enforce (bounded verdict adjustment). Model is an explicit artifact
	// path; empty means DataDir/learning/models/active.json.
	LearningEnabled   bool
	LearningMode      string
	LearningModel     string
	LearningMaxAdjust float64
	LearningMinProb   float64

	// Enterprise provider connectors. Microsoft 365 is seeded from environment
	// variables for the first corporate pilot; credentials are then encrypted in DB.
	PublicBaseURL          string
	EnterpriseSyncInterval time.Duration
	M365Enabled            bool
	M365OrganizationSlug   string
	M365OrganizationName   string
	M365ConnectorName      string
	M365TenantID           string
	M365ClientID           string
	M365ClientSecret       string
	M365Mailboxes          []string
	M365InitialLookback    time.Duration

	GoogleEnabled                 bool
	GoogleOrganizationSlug        string
	GoogleOrganizationName        string
	GoogleConnectorName           string
	GoogleServiceAccountEmail     string
	GooglePrivateKey              string
	GooglePrivateKeyID            string
	GooglePubSubTopic             string
	GooglePubSubVerificationToken string
	GooglePushAudience            string
	GooglePushServiceAccount      string
	GoogleMailboxes               []string
	GoogleInitialLookback         time.Duration

	// Account-takeover (ATO) detection polls provider mailbox configuration
	// and correlates findings with PHISH/SUSPICIOUS verdicts. SecurityAlerts
	// additionally reads Microsoft Graph security alerts, which needs the
	// SecurityEvents.Read.All permission.
	ATOEnabled           bool
	ATOInterval          time.Duration
	ATOCorrelationWindow time.Duration
	ATOSecurityAlerts    bool

	// Enterprise SSO (OIDC) and WebAuthn/passkey login. Both are opt-in.
	// OIDCRedirectURL defaults to PublicBaseURL + /auth/oidc/callback.
	OIDCEnabled         bool
	OIDCIssuerURL       string
	OIDCClientID        string
	OIDCClientSecret    string
	OIDCRedirectURL     string
	OIDCScopes          []string
	OIDCDefaultRole     string
	OIDCAllowedDomains  []string
	OIDCAllowedGroups   []string
	OIDCAutoCreateUsers bool
	OIDCGroupRoleClaim  string
	// OIDCRoleMap maps IdP group name to MailHook role, parsed from
	// MAILHOOK_OIDC_ROLE_MAP ("group=admin,group2=analyst").
	OIDCRoleMap map[string]string

	WebAuthnEnabled       bool
	WebAuthnRPID          string
	WebAuthnRPOrigins     []string
	WebAuthnRPDisplayName string

	// SCIM 2.0 provisioning. Disabled by default: the /scim endpoint answers
	// 404 until enabled. SCIMBaseURL defaults to PublicBaseURL + "/scim/v2"
	// and is only used for resource meta.location values. GroupRoleMap maps
	// IdP group names to MailHook roles; DefaultRole applies when no group maps.
	SCIMEnabled      bool
	SCIMBaseURL      string
	SCIMGroupRoleMap map[string]string
	SCIMDefaultRole  string

	// Enterprise identity and detection tuning.
	ProtectedDomains []string // domains attackers may impersonate
	VIPIdentities    []string // "Display Name <address>" or "Display Name=@domain"

	// Business email compromise (BEC) detection tuning lives in Hot.

	// Email authentication
	// TrustedAuthservID is the authserv-id whose Authentication-Results headers
	// are trusted. If empty, Authentication-Results headers are parsed for
	// diagnostics but never trusted as authentication: MailHook relies on its
	// own SPF/DKIM/DMARC verification instead.
	TrustedAuthservID string

	// Domain reputation / blocklists (DNSBL).
	// DNSBLZones lists the blocklist zones to query. IP zones (e.g.
	// zen.spamhaus.org) are queried with the sending IP; well-known domain
	// zones (e.g. dbl.spamhaus.org, multi.surbl.org) are queried with the
	// From/URL domains. Entries may be forced with an "ip:" or "domain:"
	// prefix. Empty disables the scanner.
	//
	// NOTE: the free Spamhaus and SURBL tiers are for NON-COMMERCIAL use only;
	// commercial deployments need their paid data feed subscriptions.
	DNSBLZones   []string
	DNSBLTimeout time.Duration
	DNSBLTTL     time.Duration

	// Google threat-intelligence lookups (optional; API keys required).
	// Safe Browsing is NON-COMMERCIAL use only; Web Risk is the commercial
	// equivalent. Both are disabled when their key is empty.
	SafeBrowsingKey     string
	WebRiskKey          string
	SafeBrowsingTimeout time.Duration

	// Sandbox detonation (optional dynamic attachment analysis). SandboxURL
	// empty disables the integration; MailHook only talks to an independently
	// operated CAPE-like sandbox and never executes samples itself.
	// SandboxProvider selects the API preset (generic, cape or cuckoo); the
	// path fields override that preset when set.
	SandboxURL               string
	SandboxProvider          string
	SandboxSubmitPath        string
	SandboxStatusPath        string
	SandboxReportPath        string
	SandboxAPIKey            string
	SandboxAPIKeyHeader      string
	SandboxAPIKeyPrefix      string
	SandboxPollInterval      time.Duration
	SandboxTimeout           time.Duration
	SandboxRateLimit         float64
	SandboxRateBurst         int
	SandboxMaxFileBytes      int64
	SandboxAllowPrivateHosts []string

	// SIEM export (optional). Structured security events are delivered
	// asynchronously and bounded to webhook, syslog and CEF sinks.
	SIEMEnabled           bool
	SIEMSinks             []string
	SIEMWebhookURL        string
	SIEMWebhookSecret     string
	SIEMSyslogAddr        string
	SIEMSyslogNetwork     string // tcp | udp | tls
	SIEMSyslogInsecureTLS bool
	SIEMEvents            []string // verdict | action | audit | ato
	SIEMRedactPII         bool
	SIEMSeverityMap       map[string]string
	SIEMQueueSize         int
	SIEMRetries           int
	SIEMRetryBackoff      time.Duration
	SIEMDeadLetterSize    int
	SIEMTimeout           time.Duration
}

// yamlFile is the on-disk structure of config.yaml.
type yamlFile struct {
	Accounts []struct {
		Name               string `yaml:"name"`
		Host               string `yaml:"host"`
		Port               int    `yaml:"port"`
		User               string `yaml:"user"`
		Pass               string `yaml:"pass"`
		Mailbox            string `yaml:"mailbox"`
		Quarantine         string `yaml:"quarantine"`
		TLSSkipVerify      bool   `yaml:"tls_skip_verify"`
		TLSMode            string `yaml:"tls_mode"`
		TLSCAFile          string `yaml:"tls_ca_file"`
		Auth               string `yaml:"auth"`
		OAuth2AccessToken  string `yaml:"oauth2_access_token"`
		OAuth2TokenCommand string `yaml:"oauth2_token_command"`
		BackfillDays       int    `yaml:"backfill_days"`
	} `yaml:"accounts"`
}

// Load reads configuration from the YAML file (path from MAILHOOK_CONFIG env var,
// default ./config.yaml) and environment variables. Env vars take precedence over
// YAML defaults for global settings. Returns an error if required fields are missing
// or validation fails.
func Load() (*Config, error) {
	cfg := &Config{
		AbuseCHAuthKey:      getEnv("MAILHOOK_ABUSECH_AUTH_KEY", ""),
		ListenAddr:          getEnv("MAILHOOK_LISTEN", "0.0.0.0:8080"),
		AdminUser:           getEnv("MAILHOOK_ADMIN_USER", "admin"),
		AdminPasswordBcrypt: getEnv("MAILHOOK_ADMIN_PASSWORD_BCRYPT", ""),
		DataDir:             getEnv("MAILHOOK_DATA_DIR", "/data"),
		FeedsCacheDir:       getEnv("MAILHOOK_FEEDS_CACHE_DIR", "/feeds-cache"),
		DBPath:              getEnv("MAILHOOK_DB_PATH", "/data/mailhook.db"),
		LogLevel:            getEnv("MAILHOOK_LOG_LEVEL", "info"),
		LogFormat:           getEnv("MAILHOOK_LOG_FORMAT", "json"),
	}
	hot := &Hot{
		RspamdURL:    getEnv("MAILHOOK_RSPAMD_URL", "http://rspamd:11333"),
		ClamAVAddr:   getEnv("MAILHOOK_CLAMAV_ADDR", "clamav:3310"),
		YARARulesDir: getEnv("MAILHOOK_YARA_RULES_DIR", "/rules"),
		VTAPIKey:     getEnv("MAILHOOK_VT_API_KEY", ""),
		AbuseIPDBKey: getEnv("MAILHOOK_ABUSEIPDB_KEY", ""),
		PhishTankKey: getEnv("MAILHOOK_PHISHTANK_KEY", ""),
		NtfyURL:      getEnv("MAILHOOK_NTFY_URL", ""),
		NtfyTopic:    getEnv("MAILHOOK_NTFY_TOPIC", "mailhook"),
		NtfyToken:    getEnv("MAILHOOK_NTFY_TOKEN", ""),
	}

	cfg.PublicBaseURL = strings.TrimRight(getEnv("MAILHOOK_PUBLIC_BASE_URL", ""), "/")
	cfg.ReportFolder = strings.TrimSpace(getEnv("MAILHOOK_REPORT_FOLDER", ""))
	for _, host := range strings.Split(getEnv("MAILHOOK_NTFY_ALLOWED_PRIVATE_HOSTS", ""), ",") {
		if host = strings.TrimSpace(host); host != "" {
			hot.NtfyAllowedPrivateHosts = append(hot.NtfyAllowedPrivateHosts, host)
		}
	}
	cfg.M365OrganizationSlug = getEnv("MAILHOOK_M365_ORGANIZATION_SLUG", "default")
	cfg.M365OrganizationName = getEnv("MAILHOOK_M365_ORGANIZATION_NAME", "Default Organization")
	cfg.M365ConnectorName = getEnv("MAILHOOK_M365_CONNECTOR_NAME", "Microsoft 365")
	cfg.M365TenantID = getEnv("MAILHOOK_M365_TENANT_ID", "")
	cfg.M365ClientID = getEnv("MAILHOOK_M365_CLIENT_ID", "")
	cfg.M365ClientSecret = getEnv("MAILHOOK_M365_CLIENT_SECRET", "")
	for _, mailbox := range strings.Split(getEnv("MAILHOOK_M365_MAILBOXES", ""), ",") {
		if mailbox = strings.TrimSpace(mailbox); mailbox != "" {
			cfg.M365Mailboxes = append(cfg.M365Mailboxes, mailbox)
		}
	}

	cfg.GoogleOrganizationSlug = getEnv("MAILHOOK_GOOGLE_ORGANIZATION_SLUG", cfg.M365OrganizationSlug)
	cfg.GoogleOrganizationName = getEnv("MAILHOOK_GOOGLE_ORGANIZATION_NAME", cfg.M365OrganizationName)
	cfg.GoogleConnectorName = getEnv("MAILHOOK_GOOGLE_CONNECTOR_NAME", "Google Workspace")
	cfg.GoogleServiceAccountEmail = getEnv("MAILHOOK_GOOGLE_SERVICE_ACCOUNT_EMAIL", "")
	cfg.GooglePrivateKey = strings.ReplaceAll(getEnv("MAILHOOK_GOOGLE_PRIVATE_KEY", ""), `\n`, "\n")
	cfg.GooglePrivateKeyID = getEnv("MAILHOOK_GOOGLE_PRIVATE_KEY_ID", "")
	cfg.GooglePubSubTopic = getEnv("MAILHOOK_GOOGLE_PUBSUB_TOPIC", "")
	cfg.GooglePubSubVerificationToken = getEnv("MAILHOOK_GOOGLE_PUBSUB_VERIFICATION_TOKEN", "")
	cfg.GooglePushAudience = getEnv("MAILHOOK_GOOGLE_PUSH_AUDIENCE", "")
	cfg.GooglePushServiceAccount = getEnv("MAILHOOK_GOOGLE_PUSH_SERVICE_ACCOUNT", "")
	for _, mailbox := range strings.Split(getEnv("MAILHOOK_GOOGLE_MAILBOXES", ""), ",") {
		if mailbox = strings.TrimSpace(mailbox); mailbox != "" {
			cfg.GoogleMailboxes = append(cfg.GoogleMailboxes, mailbox)
		}
	}
	for _, domain := range strings.Split(getEnv("MAILHOOK_PROTECTED_DOMAINS", ""), ",") {
		if domain = strings.TrimSpace(domain); domain != "" {
			cfg.ProtectedDomains = append(cfg.ProtectedDomains, domain)
		}
	}
	for _, identity := range strings.Split(getEnv("MAILHOOK_VIP_IDENTITIES", ""), ";") {
		if identity = strings.TrimSpace(identity); identity != "" {
			cfg.VIPIdentities = append(cfg.VIPIdentities, identity)
		}
	}
	if serviceAccountFile := strings.TrimSpace(getEnv("MAILHOOK_GOOGLE_SERVICE_ACCOUNT_FILE", "")); serviceAccountFile != "" {
		if err := cfg.loadGoogleServiceAccount(serviceAccountFile); err != nil {
			return nil, err
		}
	}

	var parseErr error
	// Database backend and connection pool. SQLite keeps its historical pool
	// (4 readers); Postgres defaults to a larger pool with a bounded statement
	// timeout. Every value stays overridable.
	cfg.DBDriver = strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_DB_DRIVER", "sqlite")))
	cfg.PostgresDSN = strings.TrimSpace(getEnv("MAILHOOK_POSTGRES_DSN", ""))
	cfg.PostgresHost = strings.TrimSpace(getEnv("MAILHOOK_POSTGRES_HOST", "127.0.0.1"))
	cfg.PostgresDatabase = strings.TrimSpace(getEnv("MAILHOOK_POSTGRES_DATABASE", "mailhook"))
	cfg.PostgresUser = strings.TrimSpace(getEnv("MAILHOOK_POSTGRES_USER", "mailhook"))
	cfg.PostgresPassword = getEnv("MAILHOOK_POSTGRES_PASSWORD", "")
	cfg.PostgresSSLMode = strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_POSTGRES_SSLMODE", "disable")))
	if cfg.PostgresPort, parseErr = getEnvInt("MAILHOOK_POSTGRES_PORT", 5432); parseErr != nil {
		return nil, parseErr
	}
	defaultOpen, defaultIdle := 4, 4
	var defaultLifetime, defaultIdleTime, defaultStatement time.Duration
	if cfg.DBDriver == "postgres" {
		defaultOpen, defaultIdle = 20, 10
		defaultLifetime, defaultIdleTime, defaultStatement = 30*time.Minute, 5*time.Minute, 30*time.Second
	}
	if cfg.DBMaxOpenConns, parseErr = getEnvInt("MAILHOOK_DB_MAX_OPEN_CONNS", defaultOpen); parseErr != nil {
		return nil, parseErr
	}
	if cfg.DBMaxIdleConns, parseErr = getEnvInt("MAILHOOK_DB_MAX_IDLE_CONNS", defaultIdle); parseErr != nil {
		return nil, parseErr
	}
	if cfg.DBConnMaxLifetime, parseErr = getEnvDuration("MAILHOOK_DB_CONN_MAX_LIFETIME", defaultLifetime); parseErr != nil {
		return nil, parseErr
	}
	if cfg.DBConnMaxIdleTime, parseErr = getEnvDuration("MAILHOOK_DB_CONN_MAX_IDLE_TIME", defaultIdleTime); parseErr != nil {
		return nil, parseErr
	}
	if cfg.DBStatementTimeout, parseErr = getEnvDuration("MAILHOOK_DB_STATEMENT_TIMEOUT", defaultStatement); parseErr != nil {
		return nil, parseErr
	}

	// EML object storage. Local filesystem stays the default so existing
	// deployments keep working without any new configuration.
	cfg.EMLStore = strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_EML_STORE", "local")))
	cfg.S3Bucket = strings.TrimSpace(getEnv("MAILHOOK_S3_BUCKET", ""))
	cfg.S3Region = strings.TrimSpace(getEnv("MAILHOOK_S3_REGION", ""))
	cfg.S3Endpoint = strings.TrimRight(strings.TrimSpace(getEnv("MAILHOOK_S3_ENDPOINT", "")), "/")
	cfg.S3Prefix = strings.Trim(strings.TrimSpace(getEnv("MAILHOOK_S3_PREFIX", "mailhook")), "/")
	cfg.S3AccessKeyID = strings.TrimSpace(getEnv("MAILHOOK_S3_ACCESS_KEY_ID", ""))
	cfg.S3SecretAccessKey = getEnv("MAILHOOK_S3_SECRET_ACCESS_KEY", "")
	cfg.S3SessionToken = getEnv("MAILHOOK_S3_SESSION_TOKEN", "")
	if cfg.S3ForcePathStyle, parseErr = getEnvBool("MAILHOOK_S3_FORCE_PATH_STYLE", false); parseErr != nil {
		return nil, parseErr
	}
	cfg.S3SSE = "AES256"
	switch strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_S3_SSE", "AES256"))) {
	case "", "aes256":
		cfg.S3SSE = "AES256"
	case "aws:kms", "kms":
		cfg.S3SSE = "aws:kms"
	case "none":
		cfg.S3SSE = "none"
	default:
		cfg.S3SSE = strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_S3_SSE", "")))
	}
	cfg.S3KMSKeyID = strings.TrimSpace(getEnv("MAILHOOK_S3_KMS_KEY_ID", ""))
	if cfg.S3Insecure, parseErr = getEnvBool("MAILHOOK_S3_INSECURE", false); parseErr != nil {
		return nil, parseErr
	}
	if cfg.S3Timeout, parseErr = getEnvDuration("MAILHOOK_S3_TIMEOUT", 30*time.Second); parseErr != nil {
		return nil, parseErr
	}
	if cfg.S3MaxRetries, parseErr = getEnvInt("MAILHOOK_S3_MAX_RETRIES", 3); parseErr != nil {
		return nil, parseErr
	}
	cfg.S3SpoolDir = strings.TrimSpace(getEnv("MAILHOOK_S3_SPOOL_DIR", ""))
	if cfg.S3SpoolDir == "" {
		cfg.S3SpoolDir = filepath.Join(cfg.DataDir, "s3-spool")
	}
	if cfg.S3PresignDownloads, parseErr = getEnvBool("MAILHOOK_S3_PRESIGN_DOWNLOADS", false); parseErr != nil {
		return nil, parseErr
	}
	if hot.SpamScore, parseErr = getEnvFloat("MAILHOOK_SPAM_SCORE", 5.0); parseErr != nil {
		return nil, parseErr
	}
	if hot.RejectScore, parseErr = getEnvFloat("MAILHOOK_REJECT_SCORE", 15.0); parseErr != nil {
		return nil, parseErr
	}
	if hot.BECEnabled, parseErr = getEnvBool("MAILHOOK_BEC_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}
	if hot.BECThreadLookup, parseErr = getEnvBool("MAILHOOK_BEC_THREAD_LOOKUP", true); parseErr != nil {
		return nil, parseErr
	}
	if hot.BECScoreThreshold, parseErr = getEnvFloat("MAILHOOK_BEC_SCORE_THRESHOLD", 20); parseErr != nil {
		return nil, parseErr
	}
	if hot.RetentionDays, parseErr = getEnvInt("MAILHOOK_RETENTION_DAYS", 30); parseErr != nil {
		return nil, parseErr
	}
	// Keep clean EMLs by default: a later AV/feed update must be able to rescan
	// mail that was clean when it was first seen. They are purged after
	// MAILHOOK_RETENTION_DAYS by daily maintenance. Set to false to delete
	// clean EMLs immediately after scanning.
	if hot.EMLCleanRetain, parseErr = getEnvBool("MAILHOOK_EML_CLEAN_RETAIN", true); parseErr != nil {
		return nil, parseErr
	}
	if hot.EMLQuarantineRetentionDays, parseErr = getEnvInt("MAILHOOK_EML_QUARANTINE_RETENTION_DAYS", 90); parseErr != nil {
		return nil, parseErr
	}
	if cfg.ScanTimeout, parseErr = getEnvDuration("MAILHOOK_SCAN_TIMEOUT", 60*time.Second); parseErr != nil {
		return nil, parseErr
	}
	if hot.FeedRefreshInterval, parseErr = getEnvDuration("MAILHOOK_FEED_REFRESH_INTERVAL", 6*time.Hour); parseErr != nil {
		return nil, parseErr
	}
	if hot.FeedMaxStaleness, parseErr = getEnvDuration("MAILHOOK_FEED_MAX_STALENESS", 24*time.Hour); parseErr != nil {
		return nil, parseErr
	}
	if hot.FeedMaxStaleness <= 0 {
		return nil, fmt.Errorf("MAILHOOK_FEED_MAX_STALENESS must be greater than zero")
	}
	if cfg.IMAPReconnectMax, parseErr = getEnvDuration("MAILHOOK_IMAP_RECONNECT_MAX", 5*time.Minute); parseErr != nil {
		return nil, parseErr
	}
	if cfg.MaxConcurrentScans, parseErr = getEnvInt("MAILHOOK_MAX_CONCURRENT_SCANS", 20); parseErr != nil {
		return nil, parseErr
	}
	if hot.MaxConcurrentNotifications, parseErr = getEnvInt("MAILHOOK_MAX_CONCURRENT_NOTIFICATIONS", 8); parseErr != nil {
		return nil, parseErr
	}
	if cfg.MaxEmailSizeMB, parseErr = getEnvInt("MAILHOOK_MAX_EMAIL_SIZE_MB", 100); parseErr != nil {
		return nil, parseErr
	}
	if cfg.DMARCIngestEnabled, parseErr = getEnvBool("MAILHOOK_DMARC_INGEST_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}
	if cfg.DMARCMaxReportBytes, parseErr = getEnvInt64("MAILHOOK_DMARC_MAX_REPORT_BYTES", 10<<20); parseErr != nil {
		return nil, parseErr
	}
	if hot.BodyIndexEnabled, parseErr = getEnvBool("MAILHOOK_BODY_INDEX_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}
	if hot.BodyIndexMaxBytes, parseErr = getEnvInt("MAILHOOK_BODY_INDEX_MAX_BYTES", DefaultBodyIndexMaxBytes); parseErr != nil {
		return nil, parseErr
	}
	if cfg.InsecureCookies, parseErr = getEnvBool("MAILHOOK_INSECURE_COOKIES", false); parseErr != nil {
		return nil, parseErr
	}
	if cfg.RedactWebhookPII, parseErr = getEnvBool("MAILHOOK_REDACT_WEBHOOK_PII", true); parseErr != nil {
		return nil, parseErr
	}
	// End-user self-service links. The key is a dedicated secret: rotating it
	// keeps old links valid through MAILHOOK_USER_ACTION_PREVIOUS_KEYS until
	// they expire (MAILHOOK_USER_ACTION_TTL, default 72h, max 30 days).
	if cfg.SelfServiceEnabled, parseErr = getEnvBool("MAILHOOK_SELF_SERVICE_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	cfg.UserActionKey = strings.TrimSpace(getEnv("MAILHOOK_USER_ACTION_KEY", ""))
	for _, key := range strings.Split(getEnv("MAILHOOK_USER_ACTION_PREVIOUS_KEYS", ""), ",") {
		if key = strings.TrimSpace(key); key != "" {
			cfg.UserActionPreviousKeys = append(cfg.UserActionPreviousKeys, key)
		}
	}
	if cfg.UserActionTTL, parseErr = getEnvDuration("MAILHOOK_USER_ACTION_TTL", 72*time.Hour); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SelfServiceAutoApprove, parseErr = getEnvBool("MAILHOOK_SELF_SERVICE_AUTO_APPROVE", false); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SelfServiceAutoApproveDailyCap, parseErr = getEnvInt("MAILHOOK_SELF_SERVICE_AUTO_APPROVE_DAILY_CAP", 10); parseErr != nil {
		return nil, parseErr
	}
	if cfg.M365Enabled, parseErr = getEnvBool("MAILHOOK_M365_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	if cfg.GoogleEnabled, parseErr = getEnvBool("MAILHOOK_GOOGLE_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	if cfg.EnterpriseSyncInterval, parseErr = getEnvDuration("MAILHOOK_ENTERPRISE_SYNC_INTERVAL", time.Minute); parseErr != nil {
		return nil, parseErr
	}
	if cfg.M365InitialLookback, parseErr = getEnvDuration("MAILHOOK_M365_INITIAL_LOOKBACK", 15*time.Minute); parseErr != nil {
		return nil, parseErr
	}
	if cfg.GoogleInitialLookback, parseErr = getEnvDuration("MAILHOOK_GOOGLE_INITIAL_LOOKBACK", 15*time.Minute); parseErr != nil {
		return nil, parseErr
	}
	if cfg.ATOEnabled, parseErr = getEnvBool("MAILHOOK_ATO_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}
	if cfg.ATOInterval, parseErr = getEnvDuration("MAILHOOK_ATO_INTERVAL", 15*time.Minute); parseErr != nil {
		return nil, parseErr
	}
	if cfg.ATOCorrelationWindow, parseErr = getEnvDuration("MAILHOOK_ATO_CORRELATION_WINDOW", 24*time.Hour); parseErr != nil {
		return nil, parseErr
	}
	if cfg.ATOSecurityAlerts, parseErr = getEnvBool("MAILHOOK_ATO_SECURITY_ALERTS", false); parseErr != nil {
		return nil, parseErr
	}

	// Enterprise SSO (OIDC). The redirect URL defaults to the public origin so
	// a reverse-proxy deployment only has to set MAILHOOK_PUBLIC_BASE_URL.
	if cfg.OIDCEnabled, parseErr = getEnvBool("MAILHOOK_OIDC_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	cfg.OIDCIssuerURL = strings.TrimRight(strings.TrimSpace(getEnv("MAILHOOK_OIDC_ISSUER_URL", "")), "/")
	cfg.OIDCClientID = strings.TrimSpace(getEnv("MAILHOOK_OIDC_CLIENT_ID", ""))
	cfg.OIDCClientSecret = getEnv("MAILHOOK_OIDC_CLIENT_SECRET", "")
	cfg.OIDCRedirectURL = strings.TrimSpace(getEnv("MAILHOOK_OIDC_REDIRECT_URL", ""))
	if cfg.OIDCRedirectURL == "" && cfg.PublicBaseURL != "" {
		cfg.OIDCRedirectURL = cfg.PublicBaseURL + "/auth/oidc/callback"
	}
	for _, scope := range strings.FieldsFunc(getEnv("MAILHOOK_OIDC_SCOPES", "openid email profile"), func(r rune) bool { return r == ' ' || r == ',' }) {
		if scope = strings.TrimSpace(scope); scope != "" {
			cfg.OIDCScopes = append(cfg.OIDCScopes, scope)
		}
	}
	cfg.OIDCDefaultRole = strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_OIDC_DEFAULT_ROLE", "viewer")))
	for _, domain := range strings.Split(getEnv("MAILHOOK_OIDC_ALLOWED_DOMAINS", ""), ",") {
		if domain = strings.TrimSpace(strings.ToLower(domain)); domain != "" {
			cfg.OIDCAllowedDomains = append(cfg.OIDCAllowedDomains, domain)
		}
	}
	for _, group := range strings.Split(getEnv("MAILHOOK_OIDC_ALLOWED_GROUPS", ""), ",") {
		if group = strings.TrimSpace(group); group != "" {
			cfg.OIDCAllowedGroups = append(cfg.OIDCAllowedGroups, group)
		}
	}
	if cfg.OIDCAutoCreateUsers, parseErr = getEnvBool("MAILHOOK_OIDC_AUTO_CREATE_USERS", true); parseErr != nil {
		return nil, parseErr
	}
	cfg.OIDCGroupRoleClaim = strings.TrimSpace(getEnv("MAILHOOK_OIDC_GROUP_ROLE_CLAIM", ""))
	roleMap, roleMapErr := parseOIDCRoleMap(getEnv("MAILHOOK_OIDC_ROLE_MAP", ""))
	if roleMapErr != nil && cfg.OIDCEnabled {
		return nil, roleMapErr
	}
	cfg.OIDCRoleMap = roleMap

	// WebAuthn/passkeys. RP ID and origins derive from the public origin when
	// not set explicitly; the RP ID is the origin's hostname (no port).
	if cfg.WebAuthnEnabled, parseErr = getEnvBool("MAILHOOK_WEBAUTHN_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	cfg.WebAuthnRPID = strings.TrimSpace(getEnv("MAILHOOK_WEBAUTHN_RP_ID", ""))
	cfg.WebAuthnRPDisplayName = strings.TrimSpace(getEnv("MAILHOOK_WEBAUTHN_RP_DISPLAY_NAME", "MailHook"))
	for _, origin := range strings.Split(getEnv("MAILHOOK_WEBAUTHN_RP_ORIGINS", ""), ",") {
		if origin = strings.TrimSpace(origin); origin != "" {
			cfg.WebAuthnRPOrigins = append(cfg.WebAuthnRPOrigins, origin)
		}
	}
	if base, err := url.Parse(cfg.PublicBaseURL); err == nil && base.Hostname() != "" {
		if cfg.WebAuthnRPID == "" {
			cfg.WebAuthnRPID = base.Hostname()
		}
		if len(cfg.WebAuthnRPOrigins) == 0 {
			cfg.WebAuthnRPOrigins = []string{cfg.PublicBaseURL}
		}
	}

	// SCIM 2.0 provisioning. The base URL is only advertised in meta.location;
	// the routes themselves live under /scim.
	if cfg.SCIMEnabled, parseErr = getEnvBool("MAILHOOK_SCIM_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	cfg.SCIMBaseURL = strings.TrimRight(strings.TrimSpace(getEnv("MAILHOOK_SCIM_BASE_URL", "")), "/")
	if cfg.SCIMBaseURL == "" && cfg.PublicBaseURL != "" {
		cfg.SCIMBaseURL = cfg.PublicBaseURL + "/scim/v2"
	}
	groupRoleMap, groupRoleErr := parseSCIMGroupRoleMap(getEnv("MAILHOOK_SCIM_GROUP_ROLE_MAP", ""))
	if groupRoleErr != nil && cfg.SCIMEnabled {
		return nil, groupRoleErr
	}
	cfg.SCIMGroupRoleMap = groupRoleMap
	cfg.SCIMDefaultRole = strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_SCIM_DEFAULT_ROLE", "")))

	cfg.DBEncryptionKey = getEnv("MAILHOOK_DB_ENCRYPTION_KEY", "")
	cfg.DBEncryptionKeyID = getEnv("MAILHOOK_DB_ENCRYPTION_KEY_ID", "")
	cfg.DBEncryptionPreviousKeys = getEnv("MAILHOOK_DB_ENCRYPTION_PREVIOUS_KEYS", "")

	if cfg.URLUnshortenEnabled, parseErr = getEnvBool("MAILHOOK_URLUNSHORTEN_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}
	if cfg.URLUnshortenMaxHops, parseErr = getEnvInt("MAILHOOK_URLUNSHORTEN_MAX_HOPS", 3); parseErr != nil {
		return nil, parseErr
	}
	if cfg.URLUnshortenPerURLTimeout, parseErr = getEnvDuration("MAILHOOK_URLUNSHORTEN_PER_URL_TIMEOUT", 5*time.Second); parseErr != nil {
		return nil, parseErr
	}
	if cfg.URLUnshortenRateLimit, parseErr = getEnvInt("MAILHOOK_URLUNSHORTEN_RATE_LIMIT", 10); parseErr != nil {
		return nil, parseErr
	}
	if cfg.URLUnshortenRateBurst, parseErr = getEnvInt("MAILHOOK_URLUNSHORTEN_RATE_BURST", 5); parseErr != nil {
		return nil, parseErr
	}
	// Page analysis is off by default: it makes outbound requests to URLs an
	// attacker controls the selection of, so operators opt in explicitly.
	if cfg.PageAnalysisEnabled, parseErr = getEnvBool("MAILHOOK_PAGE_ANALYSIS_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	if cfg.PageAnalysisMaxURLs, parseErr = getEnvInt("MAILHOOK_PAGE_ANALYSIS_MAX_URLS", 3); parseErr != nil {
		return nil, parseErr
	}
	if cfg.PageAnalysisTimeout, parseErr = getEnvDuration("MAILHOOK_PAGE_ANALYSIS_TIMEOUT", 5*time.Second); parseErr != nil {
		return nil, parseErr
	}
	if cfg.PageAnalysisMaxBytes, parseErr = getEnvInt64("MAILHOOK_PAGE_ANALYSIS_MAX_BYTES", 2<<20); parseErr != nil {
		return nil, parseErr
	}
	for _, host := range strings.Split(getEnv("MAILHOOK_PAGE_ANALYSIS_ALLOW_PRIVATE_HOSTS", ""), ",") {
		if host = strings.TrimSpace(host); host != "" {
			cfg.PageAnalysisAllowPrivateHosts = append(cfg.PageAnalysisAllowPrivateHosts, host)
		}
	}
	// Headless rendering is off by default: it needs a Chromium binary and is
	// much heavier than the static fetch, so operators opt in explicitly.
	if cfg.HeadlessEnabled, parseErr = getEnvBool("MAILHOOK_HEADLESS_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	if cfg.HeadlessTimeout, parseErr = getEnvDuration("MAILHOOK_HEADLESS_TIMEOUT", 10*time.Second); parseErr != nil {
		return nil, parseErr
	}
	if cfg.HeadlessMaxURLs, parseErr = getEnvInt("MAILHOOK_HEADLESS_MAX_URLS", 3); parseErr != nil {
		return nil, parseErr
	}
	cfg.HeadlessBrowserPath = strings.TrimSpace(getEnv("MAILHOOK_HEADLESS_BROWSER_PATH", ""))
	for _, host := range strings.Split(getEnv("MAILHOOK_HEADLESS_ALLOW_PRIVATE_HOSTS", ""), ",") {
		if host = strings.TrimSpace(host); host != "" {
			cfg.HeadlessAllowPrivateHosts = append(cfg.HeadlessAllowPrivateHosts, host)
		}
	}
	cfg.HeadlessScreenshotDir = strings.TrimSpace(getEnv("MAILHOOK_HEADLESS_SCREENSHOT_DIR", ""))
	if cfg.HeadlessMaxScreenshotBytes, parseErr = getEnvInt64("MAILHOOK_HEADLESS_MAX_SCREENSHOT_BYTES", 2<<20); parseErr != nil {
		return nil, parseErr
	}
	if cfg.HeadlessMaxTabs, parseErr = getEnvInt("MAILHOOK_HEADLESS_MAX_TABS", 4); parseErr != nil {
		return nil, parseErr
	}
	if cfg.HeadlessMemoryMB, parseErr = getEnvInt("MAILHOOK_HEADLESS_MEMORY_MB", 512); parseErr != nil {
		return nil, parseErr
	}
	if cfg.HeadlessNoSandbox, parseErr = getEnvBool("MAILHOOK_HEADLESS_NO_SANDBOX", false); parseErr != nil {
		return nil, parseErr
	}
	cfg.HeadlessProfileRoot = strings.TrimSpace(getEnv("MAILHOOK_HEADLESS_PROFILE_ROOT", ""))
	cfg.HeadlessBrandIcons = strings.TrimSpace(getEnv("MAILHOOK_HEADLESS_BRAND_ICONS", ""))

	// OCR of headless screenshots is off by default and needs a sidecar.
	if cfg.OCREnabled, parseErr = getEnvBool("MAILHOOK_OCR_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	cfg.OCREndpoint = strings.TrimRight(strings.TrimSpace(getEnv("MAILHOOK_OCR_ENDPOINT", "")), "/")
	if cfg.OCRTimeout, parseErr = getEnvDuration("MAILHOOK_OCR_TIMEOUT", 10*time.Second); parseErr != nil {
		return nil, parseErr
	}
	if cfg.OCRMaxBytes, parseErr = getEnvInt64("MAILHOOK_OCR_MAX_BYTES", 2<<20); parseErr != nil {
		return nil, parseErr
	}
	cfg.OCRLanguages = nil
	for _, lang := range strings.Split(getEnv("MAILHOOK_OCR_LANGUAGES", "eng"), ",") {
		if lang = strings.TrimSpace(lang); lang != "" {
			cfg.OCRLanguages = append(cfg.OCRLanguages, lang)
		}
	}
	if cfg.NRDEnabled, parseErr = getEnvBool("MAILHOOK_NRD_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}
	if cfg.NRDMaxAgeDays, parseErr = getEnvInt("MAILHOOK_NRD_MAX_AGE_DAYS", 14); parseErr != nil {
		return nil, parseErr
	}
	if cfg.NRDCacheTTLHours, parseErr = getEnvInt("MAILHOOK_NRD_CACHE_TTL_HOURS", 24); parseErr != nil {
		return nil, parseErr
	}
	cfg.NRDRDAPBaseURL = getEnv("MAILHOOK_NRD_RDAP_BASE_URL", "https://rdap.org/domain/")

	if cfg.VTCacheTTLHours, parseErr = getEnvInt("MAILHOOK_VT_CACHE_TTL_HOURS", 24); parseErr != nil {
		return nil, parseErr
	}
	if cfg.VTNotFoundCacheTTLHours, parseErr = getEnvInt("MAILHOOK_VT_NOTFOUND_CACHE_TTL_HOURS", 4); parseErr != nil {
		return nil, parseErr
	}

	if cfg.HTMLSmugglingEnabled, parseErr = getEnvBool("MAILHOOK_HTML_SMUGGLING_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}
	if cfg.HTMLSmugglingMinB64KB, parseErr = getEnvInt("MAILHOOK_HTML_SMUGGLING_MIN_B64_KB", 10); parseErr != nil {
		return nil, parseErr
	}
	if cfg.HiddenTextEnabled, parseErr = getEnvBool("MAILHOOK_HIDDEN_TEXT_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}
	if cfg.URLHeuristicsEnabled, parseErr = getEnvBool("MAILHOOK_URL_HEURISTICS_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}
	if cfg.HeaderAnomalyEnabled, parseErr = getEnvBool("MAILHOOK_HEADER_ANOMALY_ENABLED", true); parseErr != nil {
		return nil, parseErr
	}

	// DNSBL zones are opt-in: the free Spamhaus/SURBL tiers are non-commercial,
	// so enabling them by default would silently put commercial deployments in
	// breach of their terms. Operators list the zones they are licensed to use.
	for _, zone := range strings.Split(getEnv("MAILHOOK_DNSBL_ZONES", ""), ",") {
		if zone = strings.TrimSpace(zone); zone != "" {
			cfg.DNSBLZones = append(cfg.DNSBLZones, zone)
		}
	}
	if cfg.DNSBLTimeout, parseErr = getEnvDuration("MAILHOOK_DNSBL_TIMEOUT", 5*time.Second); parseErr != nil {
		return nil, parseErr
	}
	if cfg.DNSBLTTL, parseErr = getEnvDuration("MAILHOOK_DNSBL_TTL", time.Hour); parseErr != nil {
		return nil, parseErr
	}
	cfg.SafeBrowsingKey = getEnv("MAILHOOK_SAFEBROWSING_KEY", "")
	cfg.WebRiskKey = getEnv("MAILHOOK_WEBRISK_KEY", "")
	if cfg.SafeBrowsingTimeout, parseErr = getEnvDuration("MAILHOOK_SAFEBROWSING_TIMEOUT", 5*time.Second); parseErr != nil {
		return nil, parseErr
	}
	// Optional MISP/CSV feeds. Parsing happens in main so an invalid spec is a
	// warning that skips the feeds, never a startup failure.
	hot.MISPFeeds = getEnv("MAILHOOK_MISP_FEEDS", "")
	hot.MISPAPIKey = getEnv("MAILHOOK_MISP_API_KEY", "")

	// Outbound MISP sharing is opt-in through MAILHOOK_MISP_PUBLISH_URL. The
	// publish key falls back to the feed key so one MISP credential is enough.
	cfg.MISPPublishURL = strings.TrimRight(strings.TrimSpace(getEnv("MAILHOOK_MISP_PUBLISH_URL", "")), "/")
	cfg.MISPPublishAPIKey = getEnv("MAILHOOK_MISP_PUBLISH_API_KEY", hot.MISPAPIKey)
	cfg.MISPPublishEventID = strings.TrimSpace(getEnv("MAILHOOK_MISP_PUBLISH_EVENT_ID", ""))
	if cfg.MISPPublishDistribution, parseErr = getEnvInt("MAILHOOK_MISP_PUBLISH_DISTRIBUTION", 0); parseErr != nil {
		return nil, parseErr
	}
	if cfg.MISPPublishThreatLevel, parseErr = getEnvInt("MAILHOOK_MISP_PUBLISH_THREAT_LEVEL", 2); parseErr != nil {
		return nil, parseErr
	}
	cfg.MISPPublishTLP = strings.TrimSpace(getEnv("MAILHOOK_MISP_PUBLISH_TLP", "tlp:amber"))
	for _, verdict := range strings.Split(getEnv("MAILHOOK_MISP_PUBLISH_VERDICTS", "MALWARE,PHISH,SUSPICIOUS"), ",") {
		if verdict = strings.ToUpper(strings.TrimSpace(verdict)); verdict != "" {
			cfg.MISPPublishVerdicts = append(cfg.MISPPublishVerdicts, verdict)
		}
	}
	if cfg.MISPPublishRedactSubject, parseErr = getEnvBool("MAILHOOK_MISP_PUBLISH_REDACT_SUBJECT", true); parseErr != nil {
		return nil, parseErr
	}
	if cfg.MISPPublishIncludeSender, parseErr = getEnvBool("MAILHOOK_MISP_PUBLISH_SENDER", false); parseErr != nil {
		return nil, parseErr
	}
	if cfg.MISPPublishInsecureTLS, parseErr = getEnvBool("MAILHOOK_MISP_PUBLISH_INSECURE_TLS", false); parseErr != nil {
		return nil, parseErr
	}
	if cfg.MISPPublishPublished, parseErr = getEnvBool("MAILHOOK_MISP_PUBLISH_PUBLISHED", false); parseErr != nil {
		return nil, parseErr
	}

	cfg.SandboxURL = strings.TrimRight(strings.TrimSpace(getEnv("MAILHOOK_SANDBOX_URL", "")), "/")
	cfg.SandboxProvider = strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_SANDBOX_PROVIDER", "generic")))
	cfg.SandboxSubmitPath = strings.TrimSpace(getEnv("MAILHOOK_SANDBOX_SUBMIT_PATH", ""))
	cfg.SandboxStatusPath = strings.TrimSpace(getEnv("MAILHOOK_SANDBOX_STATUS_PATH", ""))
	cfg.SandboxReportPath = strings.TrimSpace(getEnv("MAILHOOK_SANDBOX_REPORT_PATH", ""))
	cfg.SandboxAPIKey = getEnv("MAILHOOK_SANDBOX_API_KEY", "")
	cfg.SandboxAPIKeyHeader = getEnv("MAILHOOK_SANDBOX_API_KEY_HEADER", "Authorization")
	// LookupEnv rather than getEnv: an operator using a custom header may
	// deliberately want an empty prefix (X-API-Key: <key>).
	cfg.SandboxAPIKeyPrefix = "Bearer "
	if cfg.SandboxProvider == "cuckoo" {
		cfg.SandboxAPIKeyPrefix = "Token "
	}
	if v, ok := os.LookupEnv("MAILHOOK_SANDBOX_API_KEY_PREFIX"); ok {
		cfg.SandboxAPIKeyPrefix = v
	}
	for _, host := range strings.Split(getEnv("MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS", ""), ",") {
		if host = strings.TrimSpace(host); host != "" {
			cfg.SandboxAllowPrivateHosts = append(cfg.SandboxAllowPrivateHosts, host)
		}
	}
	if cfg.SandboxPollInterval, parseErr = getEnvDuration("MAILHOOK_SANDBOX_POLL_INTERVAL", 10*time.Second); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SandboxTimeout, parseErr = getEnvDuration("MAILHOOK_SANDBOX_TIMEOUT", 5*time.Minute); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SandboxRateLimit, parseErr = getEnvFloat("MAILHOOK_SANDBOX_RATE_LIMIT", 1); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SandboxRateBurst, parseErr = getEnvInt("MAILHOOK_SANDBOX_RATE_BURST", 1); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SandboxMaxFileBytes, parseErr = getEnvInt64("MAILHOOK_SANDBOX_MAX_FILE_BYTES", 25<<20); parseErr != nil {
		return nil, parseErr
	}

	// SIEM export. Sinks, events and the optional tuning knobs are parsed even
	// when disabled so validate() can reject typos at startup.
	if cfg.SIEMEnabled, parseErr = getEnvBool("MAILHOOK_SIEM_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	for _, sink := range strings.Split(getEnv("MAILHOOK_SIEM_SINKS", ""), ",") {
		if sink = strings.ToLower(strings.TrimSpace(sink)); sink != "" {
			cfg.SIEMSinks = append(cfg.SIEMSinks, sink)
		}
	}
	cfg.SIEMWebhookURL = strings.TrimSpace(getEnv("MAILHOOK_SIEM_WEBHOOK_URL", ""))
	cfg.SIEMWebhookSecret = getEnv("MAILHOOK_SIEM_WEBHOOK_SECRET", "")
	cfg.SIEMSyslogAddr = strings.TrimSpace(getEnv("MAILHOOK_SIEM_SYSLOG_ADDR", ""))
	cfg.SIEMSyslogNetwork = strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_SIEM_SYSLOG_NETWORK", "tcp")))
	if cfg.SIEMSyslogInsecureTLS, parseErr = getEnvBool("MAILHOOK_SIEM_SYSLOG_INSECURE_TLS", false); parseErr != nil {
		return nil, parseErr
	}
	for _, event := range strings.Split(getEnv("MAILHOOK_SIEM_EVENTS", "verdict,action,audit,ato"), ",") {
		if event = strings.ToLower(strings.TrimSpace(event)); event != "" {
			cfg.SIEMEvents = append(cfg.SIEMEvents, event)
		}
	}
	if cfg.SIEMRedactPII, parseErr = getEnvBool("MAILHOOK_SIEM_REDACT_PII", true); parseErr != nil {
		return nil, parseErr
	}
	cfg.SIEMSeverityMap = map[string]string{}
	for _, pair := range strings.Split(getEnv("MAILHOOK_SIEM_SEVERITY_MAP", ""), ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			continue
		}
		if key = strings.TrimSpace(key); key != "" {
			cfg.SIEMSeverityMap[key] = strings.ToLower(strings.TrimSpace(value))
		}
	}
	if cfg.SIEMQueueSize, parseErr = getEnvInt("MAILHOOK_SIEM_QUEUE_SIZE", 1024); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SIEMRetries, parseErr = getEnvInt("MAILHOOK_SIEM_RETRIES", 3); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SIEMRetryBackoff, parseErr = getEnvDuration("MAILHOOK_SIEM_RETRY_BACKOFF", 250*time.Millisecond); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SIEMDeadLetterSize, parseErr = getEnvInt("MAILHOOK_SIEM_DEAD_LETTER_SIZE", 64); parseErr != nil {
		return nil, parseErr
	}
	if cfg.SIEMTimeout, parseErr = getEnvDuration("MAILHOOK_SIEM_TIMEOUT", 5*time.Second); parseErr != nil {
		return nil, parseErr
	}

	cfg.ONNXModelsDir = getEnv("MAILHOOK_ONNX_MODELS_DIR", "")
	if cfg.ONNXBERTThreshold, parseErr = getEnvFloat("MAILHOOK_ONNX_BERT_THRESHOLD", 0.92); parseErr != nil {
		return nil, parseErr
	}
	if cfg.ONNXDGAThreshold, parseErr = getEnvFloat("MAILHOOK_ONNX_DGA_THRESHOLD", 0.80); parseErr != nil {
		return nil, parseErr
	}
	if cfg.ONNXPlattA, parseErr = getEnvFloat("MAILHOOK_ONNX_PLATT_A", 1); parseErr != nil {
		return nil, parseErr
	}
	if cfg.ONNXPlattB, parseErr = getEnvFloat("MAILHOOK_ONNX_PLATT_B", 0); parseErr != nil {
		return nil, parseErr
	}

	// Learning model: parsed even when disabled so a typo fails at startup
	// rather than on the first reload that enables it.
	if cfg.LearningEnabled, parseErr = getEnvBool("MAILHOOK_LEARNING_ENABLED", false); parseErr != nil {
		return nil, parseErr
	}
	cfg.LearningMode = strings.ToLower(strings.TrimSpace(getEnv("MAILHOOK_LEARNING_MODE", "off")))
	cfg.LearningModel = strings.TrimSpace(getEnv("MAILHOOK_LEARNING_MODEL", ""))
	if cfg.LearningMaxAdjust, parseErr = getEnvFloat("MAILHOOK_LEARNING_MAX_ADJUST", 10); parseErr != nil {
		return nil, parseErr
	}
	if cfg.LearningMinProb, parseErr = getEnvFloat("MAILHOOK_LEARNING_MIN_PROB", 0.5); parseErr != nil {
		return nil, parseErr
	}

	// Default to loopback only — operators must explicitly opt in to wider ranges.
	// These endpoints (/metrics, /api/scan) are unauthenticated and must not be
	// proxied to untrusted clients.
	rawCIDRs := getEnv("MAILHOOK_METRICS_ALLOWED_CIDRS", "127.0.0.1/32,::1/128")
	for _, cidr := range strings.Split(rawCIDRs, ",") {
		if cidr = strings.TrimSpace(cidr); cidr != "" {
			cfg.MetricsAllowedCIDRs = append(cfg.MetricsAllowedCIDRs, cidr)
		}
	}

	rawProxies := getEnv("MAILHOOK_TRUSTED_PROXIES", "")
	for _, cidr := range strings.Split(rawProxies, ",") {
		if cidr = strings.TrimSpace(cidr); cidr != "" {
			cfg.TrustedProxies = append(cfg.TrustedProxies, cidr)
		}
	}

	cfg.CSRFSecret = getEnv("MAILHOOK_CSRF_SECRET", "")
	cfg.TrustedAuthservID = getEnv("MAILHOOK_TRUSTED_AUTHSERV_ID", "")

	// Load accounts from YAML config file.
	// If MAILHOOK_CONFIG is not set and the default config.yaml is absent, skip
	// gracefully — env-only deployments with no IMAP accounts are valid.
	cfgPath, cfgExplicit := os.LookupEnv("MAILHOOK_CONFIG")
	if !cfgExplicit {
		cfgPath = "config.yaml"
	}
	accounts, err := loadYAML(cfgPath)
	if err != nil {
		if !cfgExplicit && errors.Is(err, os.ErrNotExist) {
			// Default path absent: run without IMAP accounts.
		} else {
			return nil, fmt.Errorf("config file: %w", err)
		}
	}
	hot.Accounts = accounts
	cfg.hot.Store(hot)

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("config validation: %w", err)
	}

	return cfg, nil
}

func loadYAML(path string) ([]AccountConfig, error) {
	f, err := os.Open(path) // #nosec G304 -- path is the operator-provided config file path, not request input
	if err != nil {
		return nil, err // preserve os.ErrNotExist for caller to inspect
	}
	defer f.Close()

	var yf yamlFile
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&yf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	var accounts []AccountConfig
	for i, a := range yf.Accounts {
		ac := AccountConfig{
			Name:               a.Name,
			Host:               a.Host,
			Port:               a.Port,
			User:               a.User,
			Pass:               a.Pass,
			Mailbox:            a.Mailbox,
			Quarantine:         a.Quarantine,
			TLSSkipVerify:      a.TLSSkipVerify,
			TLSMode:            a.TLSMode,
			TLSCAFile:          a.TLSCAFile,
			Auth:               a.Auth,
			OAuth2AccessToken:  a.OAuth2AccessToken,
			OAuth2TokenCommand: a.OAuth2TokenCommand,
			BackfillDays:       a.BackfillDays,
		}
		if ac.Port == 0 {
			// STARTTLS deployments conventionally use the plaintext port 143;
			// implicit TLS uses 993.
			if ac.EffectiveTLSMode() == TLSModeStartTLS {
				ac.Port = 143
			} else {
				ac.Port = 993
			}
		}
		if ac.Mailbox == "" {
			ac.Mailbox = "INBOX"
		}
		if ac.Quarantine == "" {
			ac.Quarantine = "Quarantine"
		}
		if ac.Name == "" {
			ac.Name = fmt.Sprintf("account%d", i+1)
		}
		accounts = append(accounts, ac)
	}

	return accounts, nil
}

func (c *Config) loadGoogleServiceAccount(path string) error {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-controlled secret path, never request input.
	if err != nil {
		return fmt.Errorf("read Google service account file: %w", err)
	}
	if len(data) > 1<<20 {
		return fmt.Errorf("Google service account file exceeds 1 MiB")
	}
	var key struct {
		ClientEmail  string `json:"client_email"`
		PrivateKey   string `json:"private_key"`
		PrivateKeyID string `json:"private_key_id"`
		ProjectID    string `json:"project_id"`
	}
	if err := yaml.Unmarshal(data, &key); err != nil { // JSON is valid YAML; avoids another decoder dependency.
		return fmt.Errorf("parse Google service account file: %w", err)
	}
	if c.GoogleServiceAccountEmail == "" {
		c.GoogleServiceAccountEmail = key.ClientEmail
	}
	if c.GooglePrivateKey == "" {
		c.GooglePrivateKey = key.PrivateKey
	}
	if c.GooglePrivateKeyID == "" {
		c.GooglePrivateKeyID = key.PrivateKeyID
	}
	return nil
}

func (c *Config) validate() error {
	hot := c.Hot()
	seen := make(map[string]bool)
	for i, a := range hot.Accounts {
		if a.Host == "" {
			return fmt.Errorf("accounts[%d].host is required", i)
		}
		if a.User == "" {
			return fmt.Errorf("accounts[%d].user is required", i)
		}
		switch a.EffectiveTLSMode() {
		case TLSModeImplicit, TLSModeStartTLS:
		default:
			return fmt.Errorf("accounts[%d].tls_mode %q must be %q or %q", i, a.TLSMode, TLSModeImplicit, TLSModeStartTLS)
		}
		switch a.EffectiveAuth() {
		case AuthPassword:
			if a.Pass == "" {
				return fmt.Errorf("accounts[%d].pass is required for password authentication", i)
			}
		case AuthXOAuth2:
			if a.OAuth2AccessToken == "" && a.OAuth2TokenCommand == "" {
				return fmt.Errorf("accounts[%d] uses auth xoauth2 but has neither oauth2_access_token nor oauth2_token_command", i)
			}
		default:
			return fmt.Errorf("accounts[%d].auth %q must be %q or %q", i, a.Auth, AuthPassword, AuthXOAuth2)
		}
		if seen[a.Name] {
			return fmt.Errorf("duplicate account name %q", a.Name)
		}
		seen[a.Name] = true
	}

	if c.AdminPasswordBcrypt == "" {
		return fmt.Errorf("MAILHOOK_ADMIN_PASSWORD_BCRYPT is required")
	}
	if !validAdminPasswordHash(c.AdminPasswordBcrypt) {
		return fmt.Errorf("MAILHOOK_ADMIN_PASSWORD_BCRYPT is not a valid bcrypt or Argon2id hash")
	}

	if hot.SpamScore >= hot.RejectScore {
		return fmt.Errorf("MAILHOOK_SPAM_SCORE (%.1f) must be less than MAILHOOK_REJECT_SCORE (%.1f)",
			hot.SpamScore, hot.RejectScore)
	}
	if hot.BECScoreThreshold <= 0 || hot.BECScoreThreshold > 100 {
		return fmt.Errorf("MAILHOOK_BEC_SCORE_THRESHOLD must be greater than zero and at most 100")
	}
	if c.ATOInterval <= 0 {
		return fmt.Errorf("MAILHOOK_ATO_INTERVAL must be greater than zero")
	}
	if c.ATOCorrelationWindow <= 0 {
		return fmt.Errorf("MAILHOOK_ATO_CORRELATION_WINDOW must be greater than zero")
	}

	// A negative retention turns the purge cutoff into the future, which would
	// delete every stored EML (including quarantined evidence) on the next run.
	if hot.RetentionDays < 0 {
		return fmt.Errorf("MAILHOOK_RETENTION_DAYS must be greater than or equal to 0")
	}
	if hot.EMLQuarantineRetentionDays < 0 {
		return fmt.Errorf("MAILHOOK_EML_QUARANTINE_RETENTION_DAYS must be greater than or equal to 0")
	}

	// Database backend. A typo in the driver must fail at startup, not fall
	// back silently to SQLite and lose the configured Postgres data.
	switch c.DBDriver {
	case "sqlite", "postgres":
	default:
		return fmt.Errorf("MAILHOOK_DB_DRIVER must be sqlite or postgres")
	}
	if c.DBDriver == "postgres" {
		if c.PostgresDSN == "" {
			if c.PostgresHost == "" || c.PostgresDatabase == "" || c.PostgresUser == "" {
				return fmt.Errorf("MAILHOOK_POSTGRES_DSN or MAILHOOK_POSTGRES_HOST, MAILHOOK_POSTGRES_DATABASE and MAILHOOK_POSTGRES_USER are required for postgres")
			}
			switch c.PostgresSSLMode {
			case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
			default:
				return fmt.Errorf("MAILHOOK_POSTGRES_SSLMODE must be disable, allow, prefer, require, verify-ca or verify-full")
			}
		}
		if c.PostgresPort < 1 || c.PostgresPort > 65535 {
			return fmt.Errorf("MAILHOOK_POSTGRES_PORT must be between 1 and 65535")
		}
	}
	if c.DBMaxOpenConns < 1 {
		return fmt.Errorf("MAILHOOK_DB_MAX_OPEN_CONNS must be at least 1")
	}
	if c.DBMaxIdleConns < 0 || c.DBMaxIdleConns > c.DBMaxOpenConns {
		return fmt.Errorf("MAILHOOK_DB_MAX_IDLE_CONNS must be between 0 and MAILHOOK_DB_MAX_OPEN_CONNS")
	}
	if c.DBConnMaxLifetime < 0 {
		return fmt.Errorf("MAILHOOK_DB_CONN_MAX_LIFETIME must be greater than or equal to 0")
	}
	if c.DBConnMaxIdleTime < 0 {
		return fmt.Errorf("MAILHOOK_DB_CONN_MAX_IDLE_TIME must be greater than or equal to 0")
	}
	if c.DBStatementTimeout < 0 {
		return fmt.Errorf("MAILHOOK_DB_STATEMENT_TIMEOUT must be greater than or equal to 0")
	}

	// EML object storage. S3 settings are validated even with the local
	// backend selected so a typo surfaces at startup instead of on the day an
	// operator flips MAILHOOK_EML_STORE=s3.
	switch c.EMLStore {
	case "local":
	case "s3":
		if c.S3Bucket == "" {
			return fmt.Errorf("MAILHOOK_S3_BUCKET is required when MAILHOOK_EML_STORE=s3")
		}
	default:
		return fmt.Errorf("MAILHOOK_EML_STORE must be local or s3")
	}
	if c.S3AccessKeyID != "" && c.S3SecretAccessKey == "" {
		return fmt.Errorf("MAILHOOK_S3_SECRET_ACCESS_KEY is required when MAILHOOK_S3_ACCESS_KEY_ID is set")
	}
	if c.S3AccessKeyID == "" && c.S3SecretAccessKey != "" {
		return fmt.Errorf("MAILHOOK_S3_ACCESS_KEY_ID is required when MAILHOOK_S3_SECRET_ACCESS_KEY is set")
	}
	if c.S3Endpoint != "" {
		raw := c.S3Endpoint
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("MAILHOOK_S3_ENDPOINT must be an http(s) URL or host:port")
		}
		if u.Scheme != "https" && !c.S3Insecure {
			return fmt.Errorf("MAILHOOK_S3_ENDPOINT must use https unless MAILHOOK_S3_INSECURE=true")
		}
	} else if c.S3Region == "" && c.EMLStore == "s3" {
		return fmt.Errorf("MAILHOOK_S3_REGION or MAILHOOK_S3_ENDPOINT is required when MAILHOOK_EML_STORE=s3")
	}
	switch c.S3SSE {
	case "AES256", "aws:kms", "none":
	default:
		return fmt.Errorf("MAILHOOK_S3_SSE must be AES256, aws:kms or none")
	}
	if c.S3SSE == "aws:kms" && c.S3KMSKeyID == "" {
		return fmt.Errorf("MAILHOOK_S3_KMS_KEY_ID is required when MAILHOOK_S3_SSE=aws:kms")
	}
	if c.S3Timeout <= 0 {
		return fmt.Errorf("MAILHOOK_S3_TIMEOUT must be greater than zero")
	}
	if c.S3MaxRetries < 0 {
		return fmt.Errorf("MAILHOOK_S3_MAX_RETRIES must be greater than or equal to 0")
	}

	if hot.NtfyURL != "" {
		if _, err := url.ParseRequestURI(hot.NtfyURL); err != nil {
			return fmt.Errorf("MAILHOOK_NTFY_URL is not a valid URL: %w", err)
		}
	}
	if hot.MaxConcurrentNotifications < 1 {
		return fmt.Errorf("MAILHOOK_MAX_CONCURRENT_NOTIFICATIONS must be at least 1")
	}

	// DMARC ingestion is validated even when disabled so a bad size fails at
	// startup instead of at the first report.
	if c.DMARCMaxReportBytes <= 0 {
		return fmt.Errorf("MAILHOOK_DMARC_MAX_REPORT_BYTES must be greater than zero")
	}
	// The body index bounds are validated even when indexing is disabled so a
	// typo fails at startup rather than at the first backfill.
	if hot.BodyIndexMaxBytes < MinBodyIndexMaxBytes || hot.BodyIndexMaxBytes > MaxBodyIndexMaxBytes {
		return fmt.Errorf("MAILHOOK_BODY_INDEX_MAX_BYTES must be between %d and %d",
			MinBodyIndexMaxBytes, MaxBodyIndexMaxBytes)
	}

	if c.DNSBLTimeout <= 0 {
		return fmt.Errorf("MAILHOOK_DNSBL_TIMEOUT must be greater than zero")
	}
	if c.DNSBLTTL <= 0 {
		return fmt.Errorf("MAILHOOK_DNSBL_TTL must be greater than zero")
	}
	if c.SafeBrowsingTimeout <= 0 {
		return fmt.Errorf("MAILHOOK_SAFEBROWSING_TIMEOUT must be greater than zero")
	}

	// MISP publish settings are validated even when publishing is disabled so
	// a bad value fails at startup rather than at the first shared verdict.
	if c.MISPPublishDistribution < 0 || c.MISPPublishDistribution > 5 {
		return fmt.Errorf("MAILHOOK_MISP_PUBLISH_DISTRIBUTION must be between 0 and 5")
	}
	if c.MISPPublishThreatLevel < 1 || c.MISPPublishThreatLevel > 4 {
		return fmt.Errorf("MAILHOOK_MISP_PUBLISH_THREAT_LEVEL must be between 1 and 4")
	}
	if c.MISPPublishURL != "" {
		u, err := url.Parse(c.MISPPublishURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("MAILHOOK_MISP_PUBLISH_URL must be an absolute http(s) URL")
		}
		if len(c.MISPPublishVerdicts) == 0 {
			return fmt.Errorf("MAILHOOK_MISP_PUBLISH_VERDICTS must list at least one verdict")
		}
	}

	// Page analysis settings are validated even when disabled so a typo in a
	// duration or size fails at startup instead of at the first fetched page.
	if c.PageAnalysisMaxURLs < 1 {
		return fmt.Errorf("MAILHOOK_PAGE_ANALYSIS_MAX_URLS must be at least 1")
	}
	if c.PageAnalysisTimeout <= 0 {
		return fmt.Errorf("MAILHOOK_PAGE_ANALYSIS_TIMEOUT must be greater than zero")
	}
	if c.PageAnalysisMaxBytes <= 0 {
		return fmt.Errorf("MAILHOOK_PAGE_ANALYSIS_MAX_BYTES must be greater than zero")
	}

	// Headless settings are validated even when disabled so a typo fails at
	// startup rather than on the first rendered URL.
	if c.HeadlessMaxURLs < 1 || c.HeadlessMaxURLs > 3 {
		return fmt.Errorf("MAILHOOK_HEADLESS_MAX_URLS must be between 1 and 3")
	}
	if c.HeadlessMaxTabs < 1 || c.HeadlessMaxTabs > 8 {
		return fmt.Errorf("MAILHOOK_HEADLESS_MAX_TABS must be between 1 and 8")
	}
	if c.HeadlessTimeout <= 0 {
		return fmt.Errorf("MAILHOOK_HEADLESS_TIMEOUT must be greater than zero")
	}
	if c.HeadlessMaxScreenshotBytes <= 0 {
		return fmt.Errorf("MAILHOOK_HEADLESS_MAX_SCREENSHOT_BYTES must be greater than zero")
	}
	if c.HeadlessMemoryMB < 64 {
		return fmt.Errorf("MAILHOOK_HEADLESS_MEMORY_MB must be at least 64")
	}

	// OCR settings are validated even when disabled so a typo fails at
	// startup rather than on the first screenshot.
	if c.OCRTimeout <= 0 {
		return fmt.Errorf("MAILHOOK_OCR_TIMEOUT must be greater than zero")
	}
	if c.OCRMaxBytes <= 0 {
		return fmt.Errorf("MAILHOOK_OCR_MAX_BYTES must be greater than zero")
	}
	if len(c.OCRLanguages) == 0 {
		return fmt.Errorf("MAILHOOK_OCR_LANGUAGES must list at least one language")
	}
	for _, lang := range c.OCRLanguages {
		if !validOCRLanguage(lang) {
			return fmt.Errorf("MAILHOOK_OCR_LANGUAGES contains invalid language %q", lang)
		}
	}
	if c.OCREndpoint != "" {
		u, err := url.Parse(c.OCREndpoint)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("MAILHOOK_OCR_ENDPOINT must be an absolute http(s) URL")
		}
	}
	if c.OCREnabled && c.OCREndpoint == "" {
		return fmt.Errorf("MAILHOOK_OCR_ENDPOINT is required when MAILHOOK_OCR_ENABLED=true")
	}

	// Sandbox settings are validated even when disabled so a typo in a
	// duration or rate fails at startup instead of the first detonation.
	switch c.SandboxProvider {
	case "", "generic", "cape", "cuckoo":
	default:
		return fmt.Errorf("MAILHOOK_SANDBOX_PROVIDER %q is not supported (want generic, cape or cuckoo)", c.SandboxProvider)
	}
	if c.SandboxURL != "" {
		if _, err := url.ParseRequestURI(c.SandboxURL); err != nil {
			return fmt.Errorf("MAILHOOK_SANDBOX_URL is not a valid URL: %w", err)
		}
	}
	if c.SandboxPollInterval <= 0 {
		return fmt.Errorf("MAILHOOK_SANDBOX_POLL_INTERVAL must be greater than zero")
	}
	if c.SandboxTimeout <= 0 {
		return fmt.Errorf("MAILHOOK_SANDBOX_TIMEOUT must be greater than zero")
	}
	if c.SandboxRateLimit <= 0 {
		return fmt.Errorf("MAILHOOK_SANDBOX_RATE_LIMIT must be greater than zero")
	}
	if c.SandboxRateBurst < 1 {
		return fmt.Errorf("MAILHOOK_SANDBOX_RATE_BURST must be at least 1")
	}
	if c.SandboxMaxFileBytes <= 0 {
		return fmt.Errorf("MAILHOOK_SANDBOX_MAX_FILE_BYTES must be greater than zero")
	}

	// SIEM export is validated even when disabled so a bad sink, event name or
	// tuning value fails at startup instead of when the first event fires.
	validSIEMEvents := map[string]bool{"verdict": true, "action": true, "audit": true, "ato": true}
	for _, event := range c.SIEMEvents {
		if !validSIEMEvents[event] {
			return fmt.Errorf("MAILHOOK_SIEM_EVENTS contains unknown event %q (want verdict, action, audit or ato)", event)
		}
	}
	validSIEMSinks := map[string]bool{"webhook": true, "syslog": true, "cef": true}
	for _, sink := range c.SIEMSinks {
		if !validSIEMSinks[sink] {
			return fmt.Errorf("MAILHOOK_SIEM_SINKS contains unknown sink %q (want webhook, syslog or cef)", sink)
		}
	}
	switch c.SIEMSyslogNetwork {
	case "tcp", "udp", "tls":
	default:
		return fmt.Errorf("MAILHOOK_SIEM_SYSLOG_NETWORK must be tcp, udp or tls")
	}
	for key, severity := range c.SIEMSeverityMap {
		switch severity {
		case "info", "low", "medium", "high", "critical":
		default:
			return fmt.Errorf("MAILHOOK_SIEM_SEVERITY_MAP[%s] has unknown severity %q", key, severity)
		}
	}
	if c.SIEMQueueSize < 1 {
		return fmt.Errorf("MAILHOOK_SIEM_QUEUE_SIZE must be at least 1")
	}
	if c.SIEMRetries < 0 {
		return fmt.Errorf("MAILHOOK_SIEM_RETRIES must be greater than or equal to 0")
	}
	if c.SIEMRetryBackoff <= 0 {
		return fmt.Errorf("MAILHOOK_SIEM_RETRY_BACKOFF must be greater than zero")
	}
	if c.SIEMDeadLetterSize < 1 {
		return fmt.Errorf("MAILHOOK_SIEM_DEAD_LETTER_SIZE must be at least 1")
	}
	if c.SIEMTimeout <= 0 {
		return fmt.Errorf("MAILHOOK_SIEM_TIMEOUT must be greater than zero")
	}
	if c.SIEMEnabled {
		if len(c.SIEMSinks) == 0 {
			return fmt.Errorf("MAILHOOK_SIEM_ENABLED requires at least one sink in MAILHOOK_SIEM_SINKS")
		}
		for _, sink := range c.SIEMSinks {
			switch sink {
			case "webhook":
				u, err := url.Parse(c.SIEMWebhookURL)
				if c.SIEMWebhookURL == "" || err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
					return fmt.Errorf("MAILHOOK_SIEM_WEBHOOK_URL must be an absolute http(s) URL for the webhook sink")
				}
			case "syslog", "cef":
				if c.SIEMSyslogAddr == "" {
					return fmt.Errorf("MAILHOOK_SIEM_SYSLOG_ADDR is required for the %s sink", sink)
				}
			}
		}
	}

	if c.DBEncryptionKey == "" {
		return fmt.Errorf("MAILHOOK_DB_ENCRYPTION_KEY is required; generate with: openssl rand -hex 32")
	}
	if c.DBEncryptionKey == "REPLACE_WITH_HEX_KEY" || strings.HasPrefix(c.DBEncryptionKey, "changeme") {
		return fmt.Errorf("MAILHOOK_DB_ENCRYPTION_KEY is still set to a placeholder — replace it before running")
	}
	if _, _, _, err := c.EncryptionKeyring(); err != nil {
		return err
	}

	if c.CSRFSecret == "" {
		return fmt.Errorf("MAILHOOK_CSRF_SECRET is required; generate with: openssl rand -hex 32")
	}
	if c.CSRFSecret == "REPLACE_WITH_HEX_SECRET" || strings.HasPrefix(c.CSRFSecret, "changeme") {
		return fmt.Errorf("MAILHOOK_CSRF_SECRET is still set to a placeholder — replace it before running")
	}
	if len(c.CSRFSecret) < 32 {
		return fmt.Errorf("MAILHOOK_CSRF_SECRET must be at least 32 characters; generate with: openssl rand -hex 32")
	}

	// End-user self-service. The action key is validated whenever it is set so
	// a short secret fails at startup, and enabling the feature additionally
	// requires the public origin that links are built from and a sane TTL.
	if key := strings.TrimSpace(c.UserActionKey); key != "" && len(key) < 32 {
		return fmt.Errorf("MAILHOOK_USER_ACTION_KEY must be at least 32 bytes; generate with: openssl rand -hex 32")
	}
	for _, key := range c.UserActionPreviousKeys {
		if len(key) < 32 {
			return fmt.Errorf("MAILHOOK_USER_ACTION_PREVIOUS_KEYS entries must be at least 32 bytes")
		}
	}
	if c.UserActionTTL <= 0 || c.UserActionTTL > 30*24*time.Hour {
		return fmt.Errorf("MAILHOOK_USER_ACTION_TTL must be greater than zero and at most 30 days")
	}
	if c.SelfServiceAutoApproveDailyCap < 0 {
		return fmt.Errorf("MAILHOOK_SELF_SERVICE_AUTO_APPROVE_DAILY_CAP must be greater than or equal to 0")
	}
	if c.SelfServiceEnabled {
		if strings.TrimSpace(c.UserActionKey) == "" {
			return fmt.Errorf("MAILHOOK_SELF_SERVICE_ENABLED requires MAILHOOK_USER_ACTION_KEY; generate with: openssl rand -hex 32")
		}
		if c.PublicBaseURL == "" {
			return fmt.Errorf("MAILHOOK_SELF_SERVICE_ENABLED requires MAILHOOK_PUBLIC_BASE_URL so links are absolute")
		}
		u, err := url.Parse(c.PublicBaseURL)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("MAILHOOK_PUBLIC_BASE_URL must be an absolute URL without credentials, query or fragment")
		}
		if u.Scheme != "https" && !c.InsecureCookies {
			return fmt.Errorf("MAILHOOK_PUBLIC_BASE_URL must use https for self-service links (set MAILHOOK_INSECURE_COOKIES=true only for local development)")
		}
	}

	if c.M365Enabled && c.GoogleEnabled && (!strings.EqualFold(c.M365OrganizationSlug, c.GoogleOrganizationSlug) || c.M365OrganizationName != c.GoogleOrganizationName) {
		return fmt.Errorf("Microsoft 365 and Google Workspace must target the same organization in a single-customer deployment")
	}

	if c.M365Enabled {
		if c.M365TenantID == "" || c.M365ClientID == "" || c.M365ClientSecret == "" {
			return fmt.Errorf("Microsoft 365 connector requires MAILHOOK_M365_TENANT_ID, MAILHOOK_M365_CLIENT_ID and MAILHOOK_M365_CLIENT_SECRET")
		}
		if len(c.M365Mailboxes) == 0 {
			return fmt.Errorf("Microsoft 365 connector requires MAILHOOK_M365_MAILBOXES")
		}
		for _, mailbox := range c.M365Mailboxes {
			parsed, err := netmail.ParseAddress(mailbox)
			if err != nil || !strings.EqualFold(parsed.Address, mailbox) {
				return fmt.Errorf("MAILHOOK_M365_MAILBOXES contains invalid mailbox address %q", mailbox)
			}
		}
		if c.M365InitialLookback <= 0 || c.M365InitialLookback > 30*24*time.Hour {
			return fmt.Errorf("MAILHOOK_M365_INITIAL_LOOKBACK must be greater than zero and no more than 30d")
		}
		if c.PublicBaseURL != "" {
			u, err := url.Parse(c.PublicBaseURL)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
				return fmt.Errorf("MAILHOOK_PUBLIC_BASE_URL must be an absolute HTTPS origin without credentials, path, query, or fragment")
			}
		}
		if c.EnterpriseSyncInterval < 15*time.Second {
			return fmt.Errorf("MAILHOOK_ENTERPRISE_SYNC_INTERVAL must be at least 15s")
		}
	}

	if c.GoogleEnabled {
		if c.GoogleServiceAccountEmail == "" || c.GooglePrivateKey == "" {
			return fmt.Errorf("Google Workspace connector requires a service account email and private key")
		}
		if len(c.GoogleMailboxes) == 0 {
			return fmt.Errorf("Google Workspace connector requires MAILHOOK_GOOGLE_MAILBOXES")
		}
		for _, mailbox := range c.GoogleMailboxes {
			parsed, err := netmail.ParseAddress(mailbox)
			if err != nil || !strings.EqualFold(parsed.Address, mailbox) {
				return fmt.Errorf("MAILHOOK_GOOGLE_MAILBOXES contains invalid mailbox address %q", mailbox)
			}
		}
		if c.GoogleInitialLookback <= 0 || c.GoogleInitialLookback > 30*24*time.Hour {
			return fmt.Errorf("MAILHOOK_GOOGLE_INITIAL_LOOKBACK must be greater than zero and no more than 30d")
		}
		if c.GooglePubSubTopic != "" && !strings.HasPrefix(c.GooglePubSubTopic, "projects/") {
			return fmt.Errorf("MAILHOOK_GOOGLE_PUBSUB_TOPIC must be a full projects/<project>/topics/<topic> name")
		}
		if c.GooglePubSubTopic != "" && len(c.GooglePubSubVerificationToken) < 32 {
			return fmt.Errorf("MAILHOOK_GOOGLE_PUBSUB_VERIFICATION_TOKEN must contain at least 32 characters when push is enabled")
		}
		if c.EnterpriseSyncInterval < 15*time.Second {
			return fmt.Errorf("MAILHOOK_ENTERPRISE_SYNC_INTERVAL must be at least 15s")
		}
	}

	if c.OIDCEnabled {
		issuer, err := url.Parse(c.OIDCIssuerURL)
		if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil {
			return fmt.Errorf("MAILHOOK_OIDC_ISSUER_URL must be an absolute https URL")
		}
		if c.OIDCClientID == "" || c.OIDCClientSecret == "" {
			return fmt.Errorf("OIDC requires MAILHOOK_OIDC_CLIENT_ID and MAILHOOK_OIDC_CLIENT_SECRET")
		}
		redirect, err := url.Parse(c.OIDCRedirectURL)
		if err != nil || !redirect.IsAbs() || redirect.Host == "" || (redirect.Scheme != "https" && redirect.Scheme != "http") {
			return fmt.Errorf("MAILHOOK_OIDC_REDIRECT_URL must be an absolute http(s) URL (set MAILHOOK_PUBLIC_BASE_URL to derive it)")
		}
		if !validRoleName(c.OIDCDefaultRole) {
			return fmt.Errorf("MAILHOOK_OIDC_DEFAULT_ROLE %q must be one of admin, analyst, auditor, viewer", c.OIDCDefaultRole)
		}
		for group, role := range c.OIDCRoleMap {
			if group == "" || !validRoleName(role) {
				return fmt.Errorf("MAILHOOK_OIDC_ROLE_MAP entry %q=%q must map a non-empty group to admin, analyst, auditor or viewer", group, role)
			}
		}
		if len(c.OIDCScopes) == 0 || !slicesContains(c.OIDCScopes, "openid") {
			return fmt.Errorf("MAILHOOK_OIDC_SCOPES must include openid")
		}
	}

	if c.WebAuthnEnabled {
		if c.WebAuthnRPID == "" {
			return fmt.Errorf("MAILHOOK_WEBAUTHN_RP_ID is required (set MAILHOOK_PUBLIC_BASE_URL to derive it)")
		}
		if len(c.WebAuthnRPOrigins) == 0 {
			return fmt.Errorf("MAILHOOK_WEBAUTHN_RP_ORIGINS is required (set MAILHOOK_PUBLIC_BASE_URL to derive it)")
		}
		for _, origin := range c.WebAuthnRPOrigins {
			u, err := url.Parse(origin)
			if err != nil || !u.IsAbs() || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" && u.Path != "/" {
				return fmt.Errorf("MAILHOOK_WEBAUTHN_RP_ORIGINS entry %q must be an absolute http(s) origin", origin)
			}
		}
	}

	// SCIM settings are validated when enabled: a malformed base URL or role
	// map would otherwise surface only when an IdP first connects.
	if c.SCIMEnabled {
		if c.SCIMBaseURL != "" {
			u, err := url.Parse(c.SCIMBaseURL)
			if err != nil || !u.IsAbs() || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") ||
				u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return fmt.Errorf("MAILHOOK_SCIM_BASE_URL must be an absolute http(s) URL without credentials, query or fragment")
			}
		}
		if c.SCIMDefaultRole != "" && !validRoleName(c.SCIMDefaultRole) {
			return fmt.Errorf("MAILHOOK_SCIM_DEFAULT_ROLE %q must be one of admin, analyst, auditor, viewer", c.SCIMDefaultRole)
		}
		for group, role := range c.SCIMGroupRoleMap {
			if group == "" || !validRoleName(role) {
				return fmt.Errorf("MAILHOOK_SCIM_GROUP_ROLE_MAP entry %q=%q must map a non-empty group to admin, analyst, auditor or viewer", group, role)
			}
		}
	}

	// Learning model settings are validated even when disabled so a bad value
	// cannot sit dormant until someone flips MAILHOOK_LEARNING_ENABLED.
	switch c.LearningMode {
	case "", "off", "shadow", "enforce":
	default:
		return fmt.Errorf("MAILHOOK_LEARNING_MODE %q must be off, shadow or enforce", c.LearningMode)
	}
	if c.LearningMaxAdjust < 0 || c.LearningMaxAdjust > 20 {
		return fmt.Errorf("MAILHOOK_LEARNING_MAX_ADJUST must be between 0 and 20, got %g", c.LearningMaxAdjust)
	}
	if c.LearningMinProb < 0 || c.LearningMinProb > 1 {
		return fmt.Errorf("MAILHOOK_LEARNING_MIN_PROB must be between 0 and 1, got %g", c.LearningMinProb)
	}

	return nil
}

// validRoleName mirrors db.ValidRole for startup validation without making the
// config package depend on the database layer.
func validRoleName(role string) bool {
	switch role {
	case "admin", "analyst", "auditor", "viewer":
		return true
	}
	return false
}

func slicesContains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// parseOIDCRoleMap parses "group=admin,group2=analyst" into a map.
func parseOIDCRoleMap(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		group, role, ok := strings.Cut(item, "=")
		group = strings.TrimSpace(group)
		role = strings.ToLower(strings.TrimSpace(role))
		if !ok || group == "" || role == "" {
			return nil, fmt.Errorf("MAILHOOK_OIDC_ROLE_MAP entry %q must be group=role", item)
		}
		out[group] = role
	}
	return out, nil
}

// parseSCIMGroupRoleMap parses "group=admin,group2=analyst" into a map. Group
// names are matched exactly against a SCIM group's displayName (or externalId);
// role names are validated by Config.validate.
func parseSCIMGroupRoleMap(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		group, role, ok := strings.Cut(item, "=")
		group = strings.TrimSpace(group)
		role = strings.ToLower(strings.TrimSpace(role))
		if !ok || group == "" || role == "" {
			return nil, fmt.Errorf("MAILHOOK_SCIM_GROUP_ROLE_MAP entry %q must be group=role", item)
		}
		out[group] = role
	}
	return out, nil
}

// DatabaseDSN returns the connection string for the configured driver: the
// SQLite file path, or the Postgres DSN (verbatim when MAILHOOK_POSTGRES_DSN is
// set, otherwise assembled from the host/port/database/user/password/sslmode
// parts with proper URL escaping).
func (c *Config) DatabaseDSN() string {
	if c.DBDriver != "postgres" {
		return c.DBPath
	}
	if c.PostgresDSN != "" {
		return c.PostgresDSN
	}
	u := &url.URL{
		Scheme: "postgres",
		Host:   net.JoinHostPort(c.PostgresHost, strconv.Itoa(c.PostgresPort)),
		Path:   "/" + c.PostgresDatabase,
	}
	if c.PostgresUser != "" {
		if c.PostgresPassword != "" {
			u.User = url.UserPassword(c.PostgresUser, c.PostgresPassword)
		} else {
			u.User = url.User(c.PostgresUser)
		}
	}
	query := u.Query()
	query.Set("sslmode", c.PostgresSSLMode)
	u.RawQuery = query.Encode()
	return u.String()
}

// EncryptionKeyring parses the active and previous database encryption keys.
// Previous keys are accepted only for decrypting and re-encrypting existing
// records; all new writes use the active key and ID.
func (c *Config) EncryptionKeyring() (string, []byte, map[string][]byte, error) {
	active, err := hex.DecodeString(c.DBEncryptionKey)
	if err != nil || len(active) != 32 {
		return "", nil, nil, fmt.Errorf("MAILHOOK_DB_ENCRYPTION_KEY must be exactly 64 hexadecimal characters")
	}
	activeID := strings.TrimSpace(c.DBEncryptionKeyID)
	if activeID == "" {
		sum := sha256.Sum256(active)
		activeID = hex.EncodeToString(sum[:6])
	}
	if !validKeyID(activeID) {
		return "", nil, nil, fmt.Errorf("MAILHOOK_DB_ENCRYPTION_KEY_ID must contain only letters, digits, dot, underscore, or hyphen (1-32 chars)")
	}

	previous := make(map[string][]byte)
	for _, item := range strings.Split(c.DBEncryptionPreviousKeys, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, ":", 2)
		if len(parts) != 2 || !validKeyID(parts[0]) {
			return "", nil, nil, fmt.Errorf("MAILHOOK_DB_ENCRYPTION_PREVIOUS_KEYS entry %q must be key-id:64-hex-key", item)
		}
		if parts[0] == activeID {
			return "", nil, nil, fmt.Errorf("previous encryption key ID %q duplicates the active key ID", activeID)
		}
		key, decodeErr := hex.DecodeString(parts[1])
		if decodeErr != nil || len(key) != 32 {
			return "", nil, nil, fmt.Errorf("previous encryption key %q must contain exactly 64 hexadecimal characters", parts[0])
		}
		if _, exists := previous[parts[0]]; exists {
			return "", nil, nil, fmt.Errorf("duplicate previous encryption key ID %q", parts[0])
		}
		previous[parts[0]] = key
	}
	return activeID, active, previous, nil
}

func validKeyID(value string) bool {
	if len(value) < 1 || len(value) > 32 {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvFloat(key string, def float64) (float64, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("env %s=%q: %w", key, v, err)
	}
	return f, nil
}

func getEnvInt(key string, def int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	i, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("env %s=%q: %w", key, v, err)
	}
	return i, nil
}

func getEnvInt64(key string, def int64) (int64, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	i, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("env %s=%q: %w", key, v, err)
	}
	return i, nil
}

func getEnvBool(key string, def bool) (bool, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("env %s=%q: %w", key, v, err)
	}
	return b, nil
}

func getEnvDuration(key string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("env %s=%q: %w", key, v, err)
	}
	return d, nil
}

// Hot returns the current immutable configuration snapshot. It is never nil
// for a Config built by Load. Callers that need several values for one
// operation must capture it once and read from the returned value so the
// operation sees one consistent policy.
func (c *Config) Hot() *Hot {
	if h := c.hot.Load(); h != nil {
		return h
	}
	return &Hot{}
}

// Generation returns the number of hot snapshots published since startup.
func (c *Config) Generation() uint64 {
	return c.generation.Load()
}

// Publish replaces the hot snapshot and returns the new generation. It is for
// startup bootstrap (environment/YAML plus database overrides) and for the
// Reloader; runtime code must go through the Reloader so appliers run too.
func (c *Config) Publish(h *Hot) uint64 {
	return c.storeHot(h)
}

// storeHot publishes an immutable snapshot and increments the generation.
// Callers must pass a value that is no longer mutated (see Hot.Clone).
func (c *Config) storeHot(h *Hot) uint64 {
	c.hot.Store(h)
	return c.generation.Add(1)
}

// validAdminPasswordHash accepts a legacy bcrypt hash or a modern Argon2id PHC
// string for MAILHOOK_ADMIN_PASSWORD_BCRYPT (the environment variable name is
// historic; the value may be either scheme).
func validAdminPasswordHash(hash string) bool {
	if strings.HasPrefix(hash, "$argon2id$") {
		return true
	}
	_, err := bcrypt.Cost([]byte(hash))
	return err == nil
}

// validOCRLanguage accepts a Tesseract language code ("eng", "chi_sim",
// "srp+hrv") and rejects anything that could confuse the sidecar's argument
// list.
func validOCRLanguage(lang string) bool {
	if lang == "" {
		return false
	}
	for _, r := range lang {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '+' || r == '-' || r == '.':
		default:
			return false
		}
	}
	return true
}

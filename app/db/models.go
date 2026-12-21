package db

import (
	"database/sql/driver"
	"fmt"
	"time"

	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// Scan is the primary record created for every email processed by the pipeline.
// Scanner results are stored as JSON columns to avoid a complex join schema.
type Scan struct {
	ID        uint      `gorm:"primaryKey"`
	CreatedAt time.Time `gorm:"index;index:idx_scan_verdict_created,priority:2"`
	UpdatedAt time.Time

	// Provider-neutral ownership and identity. The legacy IMAP fields remain
	// populated for existing deployments and compatibility with older reports.
	OrganizationID    uint   `gorm:"index;index:idx_scan_org_message,priority:1"`
	ConnectorID       uint   `gorm:"index"`
	MailboxID         uint   `gorm:"index"`
	Provider          string `gorm:"index;not null;default:imap"`
	ProviderMessageID string `gorm:"index"`
	ProviderFolderID  string

	// Legacy IMAP context. AccountUID is now the provider-neutral dedup key;
	// its physical name is retained to avoid a destructive table rebuild.
	AccountName string `gorm:"index;not null"`
	IMAPMailbox string
	IMAPUID     uint32 `gorm:"uniqueIndex:idx_account_uid,priority:2"`
	AccountUID  string `gorm:"uniqueIndex:idx_account_uid,priority:1"`

	// Immutable origin identity: where the message was first observed. The
	// current-location columns above are rewritten after a provider move
	// (quarantine/release), so traceability and INBOX dedup must use these.
	// They are populated by BeforeCreate and never updated afterwards.
	OriginAccountUID        string `gorm:"index"`
	OriginIMAPUID           uint32
	OriginIMAPMailbox       string
	OriginProviderFolderID  string
	OriginProviderMessageID string

	// Message identity
	MessageID string `gorm:"index;index:idx_scan_org_message,priority:2"`
	Subject   string `gorm:"index"`
	From      string `gorm:"index"`
	To        string `gorm:"index"` // comma-separated if multiple
	Date      time.Time
	SizeBytes int64
	EMLPath   string // relative path under DataDir/emls/

	// Authentication headers
	SPFResult   string
	DKIMResult  string
	DMARCResult string
	SendingIP   string

	// Rspamd
	RspamdScore   float64
	RspamdAction  string
	RspamdSymbols datatypes.JSON // []RspamdSymbol

	// ClamAV
	ClamAVStatus string // CLEAN | VIRUS:<name> | ERROR | TIMEOUT | UNAVAILABLE

	// YARA
	YARAMatches datatypes.JSON // []string

	// URL reputation
	URLHits         datatypes.JSON // []URLHit
	ResolvedURLHits datatypes.JSON // []ResolvedURLHit

	// Attachments
	AttachmentCount int
	Attachments     datatypes.JSON // []AttachmentInfo

	// IP reputation (optional)
	IPReputation datatypes.JSON // *IPReputationResult or null

	// VirusTotal (optional)
	VTResults datatypes.JSON // []VTResult

	// MalwareBazaar (optional)
	MBResults datatypes.JSON // []MBResult

	// NRD detection (optional)
	NRDHits datatypes.JSON // []NRDHit

	// HTML smuggling detection (optional)
	HTMLSmugglingHits datatypes.JSON // []HTMLSmugglingHit

	// Hidden text / zero-font detection (optional)
	HiddenTextHits datatypes.JSON // []HiddenTextHit

	// Attachment static analysis: OLE/OOXML macros and embedded objects.
	AttachmentFindings datatypes.JSON // []AttachmentFinding
	// PDF static analysis (JavaScript, OpenAction, Launch, embedded files).
	PDFFindings datatypes.JSON // []PDFFinding
	// QR URLs decoded from PDF attachments.
	PDFQRHits datatypes.JSON // []PDFQRHit
	// 1D barcode payloads decoded from image attachments.
	BarcodeHits datatypes.JSON // []BarcodeHit
	// Sandbox detonation results. Written asynchronously by the sandbox
	// worker after the scan row exists, so it is deliberately not part of the
	// rescan upsert columns (a rescan must not erase an in-flight verdict).
	SandboxResults datatypes.JSON // []SandboxResult

	// Full URL list for retrospective re-checking against updated threat feeds.
	ScannedURLs datatypes.JSON // []string

	// Headless browser page-analysis evidence: rendered page summaries and
	// signal tokens from the confined Chromium scanner.
	HeadlessResults datatypes.JSON

	// Verdict
	Verdict       string `gorm:"index:idx_scan_verdict_created,priority:1"` // CLEAN | SPAM | PHISH | MALWARE | SUSPICIOUS
	VerdictReason string
	Confidence    float64 // 0.0–1.0

	// Enterprise detection and policy context. These fields make every verdict
	// reproducible after rules change and support monitor-only policy rollout.
	RiskScore        float64
	DetectionSignals datatypes.JSON // []DetectionSignal
	PolicySetID      uint           `gorm:"index"`
	PolicyVersion    int
	PolicyMode       string
	PolicyDecision   string
	PolicyMatches    datatypes.JSON // []PolicyMatch

	// DMARCReportCount is the number of DMARC aggregate reports ingested from
	// this message's attachments. It is independent of the message verdict.
	DMARCReportCount int

	// Lifecycle
	Status     string `gorm:"index"` // INBOX | QUARANTINED | RELEASED | DELETED | LEARNED_HAM | LEARNED_SPAM
	ActionedBy string // "auto" or "user:<username>"
	ActionedAt *time.Time

	// Origin
	Source string `gorm:"index"` // "" (live) | "backfill"
}

// BeforeCreate snapshots the first-seen provider identity into the immutable
// origin_* columns. Updates (including the pipeline upsert's DoUpdates clause)
// never touch them, so a quarantine/release move cannot erase where the
// message originally came from.
func (s *Scan) BeforeCreate(*gorm.DB) error {
	if s.OriginAccountUID == "" {
		s.OriginAccountUID = s.AccountUID
		s.OriginIMAPUID = s.IMAPUID
		s.OriginIMAPMailbox = s.IMAPMailbox
		s.OriginProviderFolderID = s.ProviderFolderID
		s.OriginProviderMessageID = s.ProviderMessageID
	}
	return nil
}

// MakeAccountUID builds the globally-unique dedup key for a message.
// IMAP UIDs are only unique within a (mailbox, UIDVALIDITY), so the mailbox
// MUST be included — otherwise INBOX UID 1 and Quarantine UID 1 collide (F-056).
func MakeAccountUID(account, mailbox string, uid uint32) string {
	return fmt.Sprintf("%s:%s:%d", account, mailbox, uid)
}

// RspamdSymbol is stored inside Scan.RspamdSymbols as JSON.
type RspamdSymbol struct {
	Name        string  `json:"name"`
	Score       float64 `json:"score"`
	Description string  `json:"description,omitempty"`
}

// URLHit is stored inside Scan.URLHits as JSON.
type URLHit struct {
	URL        string `json:"url"`
	Domain     string `json:"domain"`
	Feed       string `json:"feed"`        // urlhaus | phishtank | openphish
	ThreatType string `json:"threat_type"` // malware | phishing
}

// ResolvedURLHit is stored inside Scan.ResolvedURLHits as JSON.
// It records the result of following HTTP redirects for a URL found in the email.
type ResolvedURLHit struct {
	OriginalURL string `json:"original_url"`
	ResolvedURL string `json:"resolved_url"`
	Hops        int    `json:"hops"`
	Feed        string `json:"feed,omitempty"`
	ThreatType  string `json:"threat_type,omitempty"`
	Blocked     bool   `json:"blocked,omitempty"` // true if redirect chain hit a private IP (SSRF guard)
}

// NRDHit is stored inside Scan.NRDHits as JSON.
// It records a domain (From: or URL) found to be newly registered.
type NRDHit struct {
	Domain           string `json:"domain"`
	RegistrationDate string `json:"registration_date"` // ISO8601
	AgeDays          int    `json:"age_days"`
	Source           string `json:"source"` // "from" | "url"
}

// HTMLSmugglingHit is stored inside Scan.HTMLSmugglingHits as JSON.
// It records a source (HTML attachment or body) where smuggling indicators were found.
type HTMLSmugglingHit struct {
	Source    string   `json:"source"`      // "body" or "attachment:<filename>"
	BlobAPIs  []string `json:"blob_apis"`   // matched Blob API names
	B64SizeKB int      `json:"b64_size_kb"` // largest base64 chunk converted to KB
}

// HiddenTextHit is stored inside Scan.HiddenTextHits as JSON.
// It records a CSS hiding technique found in the HTML body.
type HiddenTextHit struct {
	Technique string `json:"technique"` // zero_font | display_none | visibility_hidden | opacity_zero | color_match
	Count     int    `json:"count"`     // number of matching elements
	Sample    string `json:"sample"`    // first 80 chars of matching text content
}

// AttachmentInfo is stored inside Scan.Attachments as JSON.
type AttachmentInfo struct {
	Filename     string   `json:"filename"`
	ContentType  string   `json:"content_type"`
	SizeBytes    int64    `json:"size_bytes"`
	SHA256       string   `json:"sha256"`
	Extension    string   `json:"extension"`
	IsDangerous  bool     `json:"is_dangerous"`
	ClamAVResult string   `json:"clamav_result,omitempty"`
	YARAMatches  []string `json:"yara_matches,omitempty"`
	VTPositives  int      `json:"vt_positives,omitempty"`
	VTTotal      int      `json:"vt_total,omitempty"`
	MBSignature  string   `json:"mb_signature,omitempty"` // non-empty if MalwareBazaar matched
}

// IPReputationResult is stored inside Scan.IPReputation as JSON.
type IPReputationResult struct {
	IP           string `json:"ip"`
	AbuseScore   int    `json:"abuse_score"`
	TotalReports int    `json:"total_reports"`
	CountryCode  string `json:"country_code,omitempty"`
	ISP          string `json:"isp,omitempty"`
	Source       string `json:"source"` // api | cache | unavailable
}

// VTResult is stored inside Scan.VTResults as JSON.
type VTResult struct {
	SHA256    string `json:"sha256"`
	Filename  string `json:"filename,omitempty"`
	Positives int    `json:"positives"`
	Total     int    `json:"total"`
	Permalink string `json:"permalink,omitempty"`
	Source    string `json:"source"` // api | cache | unavailable
}

// MBResult is stored inside Scan.MBResults as JSON.
type MBResult struct {
	SHA256    string `json:"sha256"`
	Filename  string `json:"filename,omitempty"`
	Signature string `json:"signature,omitempty"` // AV family label from feed
	Source    string `json:"source"`              // "feed"
}

// SandboxResult is stored inside Scan.SandboxResults as JSON. It mirrors the
// provider-neutral scanners.SandboxVerdict without making the db package
// depend on the scanner package.
type SandboxResult struct {
	SHA256      string    `json:"sha256"`
	Filename    string    `json:"filename,omitempty"`
	TaskID      string    `json:"task_id,omitempty"`
	Status      string    `json:"status,omitempty"`
	Verdict     string    `json:"verdict"`
	Score       float64   `json:"score"`
	ReportURL   string    `json:"report_url,omitempty"`
	Signatures  []string  `json:"signatures,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	CompletedAt time.Time `json:"completed_at"`
}

// IPReputationCache stores AbuseIPDB results to avoid redundant API calls.
type IPReputationCache struct {
	IP           string `gorm:"primaryKey"`
	AbuseScore   int
	TotalReports int
	CountryCode  string
	ISP          string
	FetchedAt    time.Time
	ExpiresAt    time.Time `gorm:"index"`
}

// NRDCache stores RDAP domain registration lookup results to avoid redundant external calls.
type NRDCache struct {
	Domain           string    `gorm:"primaryKey"`
	RegistrationDate time.Time // zero if RDAP returned no registration event
	LookupSuccess    bool      // false = RDAP 404 or returned no date
	FetchedAt        time.Time
	ExpiresAt        time.Time `gorm:"index"`
}

// VTHashCache stores VirusTotal hash lookup results.
type VTHashCache struct {
	SHA256    string `gorm:"primaryKey"`
	Positives int
	Total     int
	FetchedAt time.Time
}

// MalwareBazaarHash stores hashes from the MalwareBazaar feed.
type MalwareBazaarHash struct {
	SHA256    string    `gorm:"primaryKey"`
	Signature string    // AV family / malware name (may be empty)
	FileType  string    // e.g. "exe", "dll", "doc"
	Tags      string    // raw comma-separated tags from CSV
	AddedAt   time.Time // upload timestamp from feed
	SeenAt    time.Time // when this row was first inserted locally
}

// FeedMeta records the last refresh time and size of each threat feed.
type FeedMeta struct {
	Name          string `gorm:"primaryKey"`
	LastRefreshed time.Time
	EntryCount    int
	LoadedAt      time.Time
}

// Session persists authenticated web sessions across restarts.
type Session struct {
	ID             uint   `gorm:"primaryKey"`
	TokenHash      string `gorm:"column:token;uniqueIndex;not null"` // SHA-256 of bearer token; legacy column name retained for migration safety
	UserID         uint   `gorm:"index"`
	OrganizationID uint   `gorm:"index"`
	Username       string `gorm:"not null"`
	Role           string `gorm:"not null;default:viewer"`
	IPAddr         string
	CreatedAt      time.Time
	LastSeenAt     time.Time `gorm:"index"`
	ExpiresAt      time.Time `gorm:"index"`
}

// APIToken is a long-lived bearer credential for automation and API clients.
// Only the SHA-256 digest of the raw token is stored: the raw value is returned
// exactly once at creation and can never be recovered from the database.
// Role is the effective privilege of the token and may never exceed the
// owning user's current role (re-checked on every request).
type APIToken struct {
	ID             uint       `gorm:"primaryKey"`
	OrganizationID uint       `gorm:"index:idx_api_token_org_user,priority:1;not null"`
	UserID         uint       `gorm:"index:idx_api_token_org_user,priority:2;not null"`
	Name           string     `gorm:"not null"`
	Prefix         string     `gorm:"not null"`             // first 8 characters of the raw token, safe to display
	TokenHash      string     `gorm:"uniqueIndex;not null"` // SHA-256 hex of the raw token
	Role           string     `gorm:"not null;default:viewer"`
	ExpiresAt      *time.Time `gorm:"index"`
	LastUsedAt     *time.Time
	RevokedAt      *time.Time `gorm:"index"`
	CreatedAt      time.Time
}

// WebAuthnCredential is one registered passkey. CredentialID is the raw
// authenticator credential ID (bytes, unique across the deployment);
// PublicKey is the COSE-encoded public key. Flags is the raw WebAuthn
// authenticator-flags byte (UP/UV/BE/BS) as defined by the webauthn library's
// CredentialFlags.ProtocolValue, persisted so the credential record round-trips
// exactly. SignCount is the last accepted signature counter: a non-increasing
// counter is rejected as a possible cloned authenticator.
type WebAuthnCredential struct {
	ID             uint   `gorm:"primaryKey"`
	UserID         uint   `gorm:"index:idx_webauthn_user,priority:1;not null"`
	OrganizationID uint   `gorm:"index;not null"`
	CredentialID   []byte `gorm:"uniqueIndex;not null"`
	PublicKey      []byte `gorm:"not null"`
	SignCount      uint32 `gorm:"not null;default:0"`
	Flags          uint8  `gorm:"not null;default:0"`
	Transports     string // comma-separated protocol.AuthenticatorTransport values
	AAGUID         []byte
	Name           string `gorm:"not null"`
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

// AuditLog records every action taken on a scan (quarantine, release, delete, learn).
// Rows are append-only (enforced by SQLite triggers) and hash-chained per
// organization: EntryHash = HMAC-SHA256(canonical row fields || PrevHash).
type AuditLog struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"index"`
	ScanID         uint   `gorm:"index;not null"`
	Action         string `gorm:"not null"` // QUARANTINE | RELEASE | DELETE | LEARN_HAM | LEARN_SPAM | RESCAN
	Actor          string `gorm:"not null"` // "auto" or "user:<name>"
	Note           string
	PrevHash       string    `gorm:"not null;default:''"`
	EntryHash      string    `gorm:"index;not null;default:''"`
	CreatedAt      time.Time `gorm:"index"`
}

// Whitelist entries cause matching emails to bypass or scan-and-release.
// Entry is a full address (user@domain.com) or domain prefix (@domain.com).
// Entries belong to one organization; the same entry may exist in another
// organization with a different policy. OrganizationID 0 is the legacy
// single-tenant owner used by pre-enterprise rows and deployments without an
// organization.
type Whitelist struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"uniqueIndex:idx_org_whitelist_entry,priority:1;index;not null;default:0"`
	Entry          string `gorm:"uniqueIndex:idx_org_whitelist_entry,priority:2;not null"`
	EntryType      string `gorm:"not null"` // "address" | "domain"
	BypassScan     bool   // true = skip all scanning; false = scan but force INBOX
	AddedAt        time.Time
	AddedReason    string
}

// Blocklist entries trigger immediate quarantine without scanning.
// Entry is a full address or domain prefix. Like Whitelist, entries are owned
// by one organization (0 = legacy single-tenant).
type Blocklist struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"uniqueIndex:idx_org_blocklist_entry,priority:1;index;not null;default:0"`
	Entry          string `gorm:"uniqueIndex:idx_org_blocklist_entry,priority:2;not null"`
	EntryType      string `gorm:"not null"` // "address" | "domain"
	AddedAt        time.Time
	AddedReason    string
}

// DailyStat aggregates per-day verdict counts per organization for the stats
// page and health endpoint. The composite primary key (organization_id, date)
// gives each organization its own row per day; the key's leading column also
// serves organization-scoped lookups.
type DailyStat struct {
	OrganizationID uint   `gorm:"primaryKey;autoIncrement:false"`
	Date           string `gorm:"primaryKey"` // YYYY-MM-DD
	Total          int
	Clean          int
	Spam           int
	Phish          int
	Malware        int
	Suspicious     int
	Released       int
	Deleted        int
	LearnedHam     int
	LearnedSpam    int
}

// Account stores IMAP account configuration. Accounts from config.yaml are upserted
// at startup so the DB is always the live source of truth.
//
// Pass is encrypted at rest using AES-256-GCM when MAILHOOK_DB_ENCRYPTION_KEY is set.
// Legacy plaintext rows are read transparently and re-encrypted on next write.
type Account struct {
	Name          string          `gorm:"primaryKey"`
	Host          string          `gorm:"not null"`
	Port          int             `gorm:"not null"`
	User          string          `gorm:"not null"`
	Pass          EncryptedString `gorm:"not null"`
	Mailbox       string          `gorm:"not null;default:INBOX"`
	Quarantine    string          `gorm:"not null;default:Quarantine"`
	TLSSkipVerify bool            `gorm:"default:false"`
	// TLSMode, TLSCAFile, AuthMode, OAuth2AccessToken and OAuth2TokenCommand
	// mirror config.AccountConfig. Empty values keep the historical implicit-TLS
	// LOGIN behaviour. The OAuth fields are encrypted at rest like Pass.
	TLSMode            string          `gorm:"not null;default:''"` // implicit | starttls
	TLSCAFile          string          `gorm:"not null;default:''"`
	AuthMode           string          `gorm:"not null;default:''"` // password | xoauth2
	OAuth2AccessToken  EncryptedString `gorm:"not null;default:''"`
	OAuth2TokenCommand EncryptedString `gorm:"not null;default:''"`
	BackfillDays       int             `gorm:"default:0"` // 0 = disabled, N = last N days, -1 = all time
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// Organization is the top-level isolation boundary. The first enterprise
// release creates one default organization so existing single-user installs
// upgrade without changing behaviour.
type Organization struct {
	ID   uint   `gorm:"primaryKey"`
	Slug string `gorm:"uniqueIndex;not null"`
	Name string `gorm:"not null"`
	// No default:true: GORM omits zero-valued fields that carry a default tag,
	// which makes Enabled=false impossible to persist on Create.
	Enabled   bool `gorm:"not null"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Connector stores one provider connection belonging to an organization.
type Connector struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"uniqueIndex:idx_org_provider_name,priority:1;index;not null"`
	Provider       string `gorm:"uniqueIndex:idx_org_provider_name,priority:2;index;not null"`
	Name           string `gorm:"uniqueIndex:idx_org_provider_name,priority:3;not null"`
	Mode           string `gorm:"not null;default:delegated"` // legacy | delegated | application
	Enabled        bool   `gorm:"not null"`                   // no default:true, see Organization.Enabled
	Status         string `gorm:"index;not null;default:pending"`
	LastError      string
	LastSyncAt     *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// ManagedMailbox is a mailbox explicitly placed under MailHook management.
type ManagedMailbox struct {
	ID                 uint   `gorm:"primaryKey"`
	OrganizationID     uint   `gorm:"index;not null"`
	ConnectorID        uint   `gorm:"uniqueIndex:idx_connector_external_mailbox,priority:1;index;not null"`
	ExternalID         string `gorm:"uniqueIndex:idx_connector_external_mailbox,priority:2;not null"`
	Address            string `gorm:"index;not null"`
	DisplayName        string
	InboxFolderID      string
	QuarantineFolderID string
	Enabled            bool `gorm:"not null"` // no default:true, see Organization.Enabled
	// UIDValidity is the last IMAP UIDVALIDITY observed for InboxFolderID.
	// IMAP UIDs are only meaningful while it is unchanged; a different value
	// means the mailbox was rebuilt and stored UIDs identify other messages.
	UIDValidity uint32
	SyncFrom    time.Time
	LastSyncAt  *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// OAuthCredential stores provider authorization material encrypted at rest.
// App-only Microsoft 365 deployments populate TenantID, ClientID and
// ClientSecret; delegated providers may additionally use refresh/access tokens.
type OAuthCredential struct {
	ConnectorID    uint `gorm:"primaryKey"`
	TenantID       string
	ClientID       string
	ClientSecret   EncryptedString
	AccessToken    EncryptedString
	RefreshToken   EncryptedString
	TokenExpiresAt *time.Time
	Scopes         string
	Metadata       EncryptedString // provider-specific bootstrap metadata (JSON)
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// SyncCursor stores an opaque provider continuation token or delta/history URL.
type SyncCursor struct {
	ID          uint   `gorm:"primaryKey"`
	ConnectorID uint   `gorm:"uniqueIndex:idx_sync_cursor_scope,priority:1;index;not null"`
	MailboxID   uint   `gorm:"uniqueIndex:idx_sync_cursor_scope,priority:2;index;not null"`
	Scope       string `gorm:"uniqueIndex:idx_sync_cursor_scope,priority:3;not null"`
	Cursor      EncryptedString
	UpdatedAt   time.Time
}

// ProviderSubscription tracks webhook/watch registrations and their renewal state.
type ProviderSubscription struct {
	ID            uint   `gorm:"primaryKey"`
	ConnectorID   uint   `gorm:"index;not null"`
	MailboxID     uint   `gorm:"index;not null"`
	ExternalID    string `gorm:"uniqueIndex;not null"`
	Resource      string
	ClientState   EncryptedString
	ExpiresAt     time.Time `gorm:"index"`
	Status        string    `gorm:"index;not null;default:active"`
	LastRenewedAt *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// IngestionEvent is the durable webhook/dead-letter queue. Webhook handlers
// acknowledge quickly after inserting an event; workers perform provider sync.
type IngestionEvent struct {
	ID              uint   `gorm:"primaryKey"`
	ConnectorID     uint   `gorm:"index;not null"`
	MailboxID       uint   `gorm:"index"`
	Provider        string `gorm:"index;not null"`
	ExternalEventID string `gorm:"uniqueIndex;not null"`
	EventType       string `gorm:"index;not null"`
	Payload         datatypes.JSON
	Status          string `gorm:"index;not null;default:pending"`
	Attempts        int
	NextAttemptAt   time.Time `gorm:"index"`
	LastError       string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	CompletedAt     *time.Time
}

// MessageReceipt is the provider-neutral ingestion dedup ledger.
type MessageReceipt struct {
	ID                uint   `gorm:"primaryKey"`
	ConnectorID       uint   `gorm:"uniqueIndex:idx_provider_message_receipt,priority:1;index;not null"`
	MailboxID         uint   `gorm:"uniqueIndex:idx_provider_message_receipt,priority:2;index;not null"`
	ProviderMessageID string `gorm:"uniqueIndex:idx_provider_message_receipt,priority:3;not null"`
	InternetMessageID string `gorm:"index"`
	ScanID            uint   `gorm:"index"`
	Status            string `gorm:"index;not null;default:processing"`
	Attempts          int
	LastError         string
	FirstSeenAt       time.Time
	LastSeenAt        time.Time
	CompletedAt       *time.Time
}

// SandboxJob is the durable detonation queue. A row is written when a risky
// attachment is seen and claimed by the sandbox worker with a lease; artifact
// bytes live on disk (ArtifactPath, relative to DataDir) so SQLite never holds
// multi-megabyte samples. Jobs survive restarts and a crashed worker's lease is
// reclaimed after LeaseUntil.
type SandboxJob struct {
	ID             uint   `gorm:"primaryKey"`
	ScanID         uint   `gorm:"not null;uniqueIndex:idx_sandbox_job_scan_sha,priority:1;index"`
	OrganizationID uint   `gorm:"not null;index"`
	SHA256         string `gorm:"not null;uniqueIndex:idx_sandbox_job_scan_sha,priority:2;index"`
	Filename       string
	ContentType    string
	Size           int64
	// ArtifactPath is the content-addressed file under DataDir/sandbox/,
	// stored 0600. It is never the artifact bytes themselves.
	ArtifactPath string `gorm:"not null"`
	Status       string `gorm:"not null;default:pending;index:idx_sandbox_job_claim,priority:1"`
	Attempts     int
	LeaseUntil   *time.Time `gorm:"index:idx_sandbox_job_claim,priority:2"`
	// LeaseOwner is the queue instance that claimed the job. Completion,
	// failure, heartbeat and release are fenced on it, so a worker whose lease
	// expired and was reclaimed cannot overwrite the new owner's outcome.
	LeaseOwner    string `gorm:"index"`
	SandboxTaskID string
	Verdict       string `gorm:"index"`
	Score         float64
	ReportURL     string
	Details       datatypes.JSON // full provider verdict (signatures, detail)
	LastError     string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	CompletedAt   *time.Time
}

// ConnectorHealth stores the latest operational snapshot for dashboards and alerts.
type ConnectorHealth struct {
	ConnectorID    uint   `gorm:"primaryKey"`
	Status         string `gorm:"index;not null"`
	Message        string
	LastSuccessAt  *time.Time
	LastFailureAt  *time.Time
	ThrottledUntil *time.Time
	UpdatedAt      time.Time
}

// User is a named operator inside one customer deployment. Password hashes
// remain bcrypt; TOTP seeds and recovery material are encrypted with the database
// keyring. Roles are admin, analyst, viewer, or auditor.
type User struct {
	ID                uint   `gorm:"primaryKey"`
	OrganizationID    uint   `gorm:"uniqueIndex:idx_org_username,priority:1;index;not null"`
	Username          string `gorm:"uniqueIndex:idx_org_username,priority:2;not null"`
	DisplayName       string
	PasswordHash      string `gorm:"not null"`
	Role              string `gorm:"index;not null;default:viewer"`
	TOTPSecret        EncryptedString
	TOTPSecretPending EncryptedString
	MFAEnabled        bool  `gorm:"not null;default:false"`
	TOTPLastStep      int64 `gorm:"not null;default:0"` // last accepted TOTP time step; codes at or below it are replays
	Disabled          bool  `gorm:"index;not null;default:false"`
	LastLoginAt       *time.Time
	PasswordChangedAt *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time

	// SCIM provisioning identity. ExternalID is the IdP's stable identifier
	// (indexed, unique per organization when non-empty via a partial index);
	// Email mirrors the primary SCIM email address. Both are empty for users
	// that were never provisioned.
	ExternalID string `gorm:"index"`
	Email      string `gorm:"index"`

	// Locale is the user's preferred UI language (BCP 47, e.g. "de" or
	// "pt-BR"). Empty means "follow the browser".
	Locale string `gorm:"not null;default:''"`
}

// AuditJSON is datatypes.JSON whose Postgres column type is json, not jsonb.
// jsonb normalizes whitespace and key order, so a value written as
// {"a":1,"b":2} reads back as {"a": 1, "b": 2} and the audit hash chain would
// no longer verify after a round-trip. SQLite keeps its historical JSON type.
type AuditJSON datatypes.JSON

func (AuditJSON) GormDataType() string { return "json" }

func (AuditJSON) GormDBDataType(gdb *gorm.DB, _ *schema.Field) string {
	if gdb != nil && gdb.Dialector != nil && gdb.Dialector.Name() == PostgresDriver {
		return "json"
	}
	return "JSON"
}

func (j AuditJSON) Value() (driver.Value, error) { return datatypes.JSON(j).Value() }

func (j *AuditJSON) Scan(value any) error { return (*datatypes.JSON)(j).Scan(value) }

// EnterpriseAuditLog records administrative and connector operations that are
// not tied to one scan. Details must contain redacted JSON only. Like AuditLog
// it is append-only (SQLite triggers) and hash-chained per organization:
// EntryHash = HMAC-SHA256(canonical row fields || PrevHash).
type EnterpriseAuditLog struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"index"`
	UserID         uint   `gorm:"index"`
	Actor          string `gorm:"index;not null"`
	Action         string `gorm:"index;not null"`
	ResourceType   string `gorm:"index"`
	ResourceID     string
	IPAddress      string
	UserAgent      string
	Details        AuditJSON
	PrevHash       string    `gorm:"not null;default:''"`
	EntryHash      string    `gorm:"index;not null;default:''"`
	CreatedAt      time.Time `gorm:"index"`
}

// PolicySet is an immutable versioned rule document. Updating policy creates a
// new row/version so historical scan decisions remain explainable.
type PolicySet struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"uniqueIndex:idx_org_policy_version,priority:1;index;not null"`
	Name           string `gorm:"uniqueIndex:idx_org_policy_version,priority:2;not null"`
	Version        int    `gorm:"uniqueIndex:idx_org_policy_version,priority:3;not null"`
	Description    string
	Priority       int    `gorm:"index;not null;default:100"`
	Mode           string `gorm:"index;not null;default:monitor"` // monitor | enforce
	Enabled        bool   `gorm:"index;not null"`                 // no default:true, see Organization.Enabled
	Rules          datatypes.JSON
	DocumentSHA256 string `gorm:"not null"`
	CreatedBy      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// PolicyAssignment scopes a policy to an organization, connector, or mailbox.
// The most specific enabled assignment wins; priority resolves ties.
type PolicyAssignment struct {
	ID             uint `gorm:"primaryKey"`
	PolicySetID    uint `gorm:"uniqueIndex:idx_policy_assignment_scope,priority:1;index;not null"`
	OrganizationID uint `gorm:"uniqueIndex:idx_policy_assignment_scope,priority:2;index;not null"`
	ConnectorID    uint `gorm:"uniqueIndex:idx_policy_assignment_scope,priority:3;index"`
	MailboxID      uint `gorm:"uniqueIndex:idx_policy_assignment_scope,priority:4;index"`
	Enabled        bool `gorm:"index;not null"` // no default:true, see Organization.Enabled
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// DetectionFeedback captures analyst dispositions for tuning and reporting.
// A row starts pending: it only becomes a learning label after a second person
// (or an administrator who is not its author) confirms it. Weight is the
// dataset weight of the resulting label, and ConfirmedBy/ConfirmedAt name the
// reviewer and the decision time.
type DetectionFeedback struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"index"`
	ScanID         uint   `gorm:"index;not null"`
	UserID         uint   `gorm:"index"`
	Disposition    string `gorm:"index;not null"` // true_positive | false_positive | false_negative | benign
	Note           string
	CreatedAt      time.Time `gorm:"index"`

	// Learning label lifecycle (appended for the analyst-feedback model).
	Source      string     `gorm:"index;not null;default:analyst"` // analyst | report | release | auto
	Status      string     `gorm:"index;not null;default:pending"` // pending | confirmed | rejected
	ConfirmedBy string     // username of the reviewer
	ConfirmedAt *time.Time // when the review decision was recorded
	Weight      float64    `gorm:"not null;default:1"`
}

// DetectionFeedback.Source values.
const (
	FeedbackSourceAnalyst = "analyst"
	FeedbackSourceReport  = "report"
	FeedbackSourceRelease = "release"
	FeedbackSourceAuto    = "auto"
)

// DetectionFeedback.Status values. Only confirmed rows become learning labels.
const (
	FeedbackStatusPending   = "pending"
	FeedbackStatusConfirmed = "confirmed"
	FeedbackStatusRejected  = "rejected"
)

// Enterprise audit actions for the learning pipeline and feedback review.
const (
	ActionLearningExport        = "LEARNING_EXPORT"
	ActionLearningTrain         = "LEARNING_TRAIN"
	ActionLearningModelPromote  = "LEARNING_MODEL_PROMOTED"
	ActionLearningModelRollback = "LEARNING_MODEL_ROLLED_BACK"
	ActionLearningModelReject   = "LEARNING_MODEL_REJECTED"
	ActionFeedbackConfirmed     = "FEEDBACK_CONFIRMED"
	ActionFeedbackRejected      = "FEEDBACK_REJECTED"
)

// NotificationChannel stores per-organization outbound alert integrations.
type NotificationChannel struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"uniqueIndex:idx_org_channel_name,priority:1;index;not null"`
	Name           string `gorm:"uniqueIndex:idx_org_channel_name,priority:2;not null"`
	Kind           string `gorm:"index;not null"` // webhook | slack | teams | ntfy
	Endpoint       EncryptedString
	Secret         EncryptedString
	Verdicts       string
	Enabled        bool `gorm:"index;not null"` // no default:true, see Organization.Enabled
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// SchemaVersion tracks applied migrations so AutoMigrate is not the only guard.
type SchemaVersion struct {
	Version   int `gorm:"primaryKey"`
	AppliedAt time.Time
	Note      string
}

// CustomFeedEntry stores user-defined domain or URL threat indicators.
type CustomFeedEntry struct {
	ID        uint   `gorm:"primaryKey"`
	Entry     string `gorm:"uniqueIndex"`
	EntryType string // "domain" | "url"
	AddedAt   time.Time
	AddedBy   string
}

// AppSetting persists runtime-tunable configuration values (e.g. thresholds).
type AppSetting struct {
	Key       string `gorm:"primaryKey"`
	Value     string `gorm:"not null"`
	UpdatedAt time.Time
	UpdatedBy string
}

// Source constants for Scan.Source.
const (
	SourceLive     = ""         // normal live processing
	SourceBackfill = "backfill" // historical scan — no IMAP actions taken automatically
)

// Action constants for AuditLog.Action.
const (
	ActionQuarantine       = "QUARANTINE"
	ActionBackfill         = "BACKFILL"
	ActionRelease          = "RELEASE"
	ActionDelete           = "DELETE"
	ActionLearnHam         = "LEARN_HAM"
	ActionLearnSpam        = "LEARN_SPAM"
	ActionRescan           = "RESCAN"
	ActionWhitelist        = "WHITELIST"
	ActionBlocklist        = "BLOCKLIST"
	ActionRetroQuarantine  = "RETRO_QUARANTINE"
	ActionSandboxMalicious = "SANDBOX_MALICIOUS"
)

// Sandbox job lifecycle states (see SandboxJob.Status).
const (
	SandboxJobPending    = "pending"
	SandboxJobRunning    = "running"
	SandboxJobCompleted  = "completed"
	SandboxJobFailed     = "failed"
	SandboxJobDeadLetter = "dead_letter"
)

// Verdict constants.
const (
	VerdictClean      = "CLEAN"
	VerdictSpam       = "SPAM"
	VerdictPhish      = "PHISH"
	VerdictMalware    = "MALWARE"
	VerdictSuspicious = "SUSPICIOUS"
)

// Status constants.
const (
	StatusInbox       = "INBOX"
	StatusQuarantined = "QUARANTINED"
	StatusReleased    = "RELEASED"
	StatusDeleted     = "DELETED"
	StatusLearnedHam  = "LEARNED_HAM"
	StatusLearnedSpam = "LEARNED_SPAM"
)

// DMARCAggregateReport is one DMARC aggregate (RUA) report parsed from an
// email attachment. The unique identity includes the receiving organization
// so two tenants that receive the same report both keep a copy, while a
// re-delivered report is stored once. Records holds the per-source-IP rows.
type DMARCAggregateReport struct {
	ID        uint `gorm:"primaryKey"`
	CreatedAt time.Time
	UpdatedAt time.Time

	OrganizationID uint      `gorm:"uniqueIndex:idx_dmarc_report_identity,priority:1;index;not null"`
	ReportID       string    `gorm:"uniqueIndex:idx_dmarc_report_identity,priority:2;not null"`
	OrgName        string    `gorm:"index"`
	Domain         string    `gorm:"uniqueIndex:idx_dmarc_report_identity,priority:3;index:idx_dmarc_report_domain_date,priority:1;not null"`
	DateBegin      time.Time `gorm:"uniqueIndex:idx_dmarc_report_identity,priority:4;index:idx_dmarc_report_domain_date,priority:2;index"`
	DateEnd        time.Time

	// Published policy (policy_published).
	Policy          string // p
	SubdomainPolicy string // sp
	NP              string // np
	ADKIM           string
	ASPF            string
	FO              string
	Pct             int

	// Source is where the report was ingested from (attachment filename);
	// ReporterEmail is report_metadata/email.
	Source        string
	ReporterEmail string

	Records []DMARCRecord `gorm:"foreignKey:ReportID;constraint:OnDelete:CASCADE"`
}

// DMARCRecord is one <record> row of a DMARCAggregateReport: the messages seen
// from one source IP with their DMARC-evaluated results.
type DMARCRecord struct {
	ID       uint `gorm:"primaryKey"`
	ReportID uint `gorm:"index;not null"` // FK to dmarc_aggregate_reports.id

	SourceIP      string `gorm:"index;not null"`
	Count         int64  `gorm:"not null"`
	Disposition   string // none | quarantine | reject
	DKIMResult    string // policy_evaluated/dkim
	SPFResult     string // policy_evaluated/spf
	HeaderFrom    string `gorm:"index"`
	EnvelopeFrom  string
	ReasonType    string
	ReasonComment string
}

// Campaign groups related malicious or suspicious messages that share
// clustering indicators (an exact URL, an attachment hash, or the same sender
// domain with the same subject skeleton). One campaign is one incident: an
// analyst can quarantine or delete every still-inbox member in one action.
//
// Key is the indicator that seeded the campaign (see CampaignKind* constants)
// and is stored normalized so matching is deterministic. The composite index
// (organization_id, key, last_seen) serves the bounded match query.
type Campaign struct {
	ID             uint      `gorm:"primaryKey"`
	OrganizationID uint      `gorm:"not null;index:idx_campaign_org_key_last_seen,priority:1;index:idx_campaign_org_status,priority:1;index"`
	Key            string    `gorm:"not null;index:idx_campaign_org_key_last_seen,priority:2;index"`
	Kind           string    `gorm:"not null;index"`
	FirstSeen      time.Time `gorm:"index"`
	LastSeen       time.Time `gorm:"index:idx_campaign_org_key_last_seen,priority:3;index:idx_campaign_org_status,priority:2"`
	MessageCount   int       `gorm:"not null;default:0"`
	Verdict        string    `gorm:"index"`
	Status         string    `gorm:"not null;default:open;index"`
	Risk           float64
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// CampaignMember links one scan to a campaign. ScanID is globally unique: a
// message belongs to at most one campaign, which makes re-clustering a rescan
// idempotent and guarantees a message can never be counted (or purged) twice.
type CampaignMember struct {
	ID         uint   `gorm:"primaryKey"`
	CampaignID uint   `gorm:"not null;index:idx_campaign_member_campaign,priority:1;index"`
	ScanID     uint   `gorm:"not null;uniqueIndex"`
	Indicator  string `gorm:"index"` // the normalized indicator that matched
	AddedAt    time.Time
}

// Campaign kinds identify the indicator family that seeded a campaign.
const (
	CampaignKindAttachment    = "attachment"
	CampaignKindURL           = "url"
	CampaignKindSenderSubject = "sender_subject"
	CampaignKindURLHost       = "url_host"
	CampaignKindSender        = "sender"
)

// Campaign lifecycle states. Joined messages reopen a purged campaign so the
// list never shows a stale "purged" label for an incident that is active again.
const (
	CampaignStatusOpen   = "open"
	CampaignStatusPurged = "purged"
)

// UserReport is a message report submitted by a user (API, Outlook add-in) or
// arriving through the abuse mailbox. ScanID is nullable: a report is kept even
// when the message is not in the local scan database, and RawEMLPath then holds
// the supplied RFC822 message under DataDir/reports for later analysis.
// Status moves new -> triaged -> confirmed|false_positive and is the CAS field
// for triage actions, exactly like the sandbox followthrough claims a scan.
type UserReport struct {
	ID                uint       `gorm:"primaryKey" json:"id"`
	OrganizationID    uint       `gorm:"not null;index;index:idx_user_report_org_status,priority:1;index:idx_user_report_org_reported,priority:1" json:"organization_id"`
	ScanID            *uint      `gorm:"index" json:"scan_id"`
	ReporterEmail     string     `gorm:"index" json:"reporter_email"`
	ReporterName      string     `json:"reporter_name"`
	Source            string     `gorm:"not null;default:api;index" json:"source"` // api | addin | abuse_mailbox
	ReportedAt        time.Time  `gorm:"index;index:idx_user_report_org_reported,priority:2" json:"reported_at"`
	Status            string     `gorm:"not null;default:new;index:idx_user_report_org_status,priority:2" json:"status"`
	VerdictAtReport   string     `json:"verdict_at_report"`
	Notes             string     `json:"notes"`
	HandledBy         string     `json:"handled_by"`
	HandledAt         *time.Time `json:"handled_at"`
	MessageID         string     `gorm:"index" json:"message_id"`
	ProviderMessageID string     `gorm:"index" json:"provider_message_id"`
	RawEMLPath        string     `json:"raw_eml_path"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// ATOEvent is one account-takeover indicator observed in a mailbox's provider
// configuration (inbox rule, forwarding, filter, send-as identity, POP/IMAP
// toggle) or in provider sign-in alerts. Rows are deduplicated per
// (mailbox, kind, fingerprint): a repeated observation only refreshes LastSeen.
// Severity is raised to critical when a PHISH/SUSPICIOUS scan for the same
// mailbox falls inside the correlation window (see ato.CorrelateMailbox).
type ATOEvent struct {
	ID             uint   `gorm:"primaryKey" json:"id"`
	OrganizationID uint   `gorm:"index:idx_ato_org_status_seen,priority:1;index:idx_ato_org_mailbox,priority:1" json:"organization_id"`
	ConnectorID    uint   `gorm:"index" json:"connector_id"`
	MailboxID      uint   `gorm:"uniqueIndex:idx_ato_event_dedup,priority:1;index:idx_ato_org_mailbox,priority:2" json:"mailbox_id"`
	MailboxAddress string `gorm:"index" json:"mailbox_address"`
	Provider       string `gorm:"index" json:"provider"`

	// Kind is the ato.Kind* value (inbox_rule_forward, filter_trash, ...).
	Kind        string         `gorm:"uniqueIndex:idx_ato_event_dedup,priority:2;index" json:"kind"`
	Severity    string         `gorm:"index:idx_ato_org_status_seen,priority:2" json:"severity"` // low | medium | high | critical
	RiskScore   float64        `json:"risk_score"`
	Fingerprint string         `gorm:"uniqueIndex:idx_ato_event_dedup,priority:3" json:"-"`
	Details     datatypes.JSON `json:"details"`

	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `gorm:"index:idx_ato_org_status_seen,priority:3" json:"last_seen"`
	Status     string    `gorm:"index;not null;default:open" json:"status"` // open | acknowledged | resolved
	ResolvedBy string
	ResolvedAt *time.Time

	// CorrelatedScanID is the first PHISH/SUSPICIOUS scan that escalated this
	// event. The compare-and-set update on this column guarantees exactly one
	// alert per event even when the poller and the pipeline race.
	CorrelatedScanID uint `gorm:"index" json:"correlated_scan_id"`
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// ATOPollState is the per-mailbox incremental cursor and health snapshot for
// ATO configuration polling. LastSuccessAt bounds how far back the next poll
// asks the provider for changes (mailboxes are polled once per cycle), and
// Status records a missing-scope (forbidden) or partial (degraded) poll without
// failing the connector's mail processing.
type ATOPollState struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"index"`
	ConnectorID    uint   `gorm:"uniqueIndex:idx_ato_poll_mailbox,priority:1;index"`
	MailboxID      uint   `gorm:"uniqueIndex:idx_ato_poll_mailbox,priority:2"`
	MailboxAddress string `gorm:"index"`
	LastPolledAt   *time.Time
	LastSuccessAt  *time.Time
	Status         string `gorm:"index"` // healthy | degraded | forbidden
	LastError      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// ATO event lifecycle states.
const (
	ATOStatusOpen         = "open"
	ATOStatusAcknowledged = "acknowledged"
	ATOStatusResolved     = "resolved"
)

// ATO event severities, ordered low -> critical.
const (
	ATOSeverityLow      = "low"
	ATOSeverityMedium   = "medium"
	ATOSeverityHigh     = "high"
	ATOSeverityCritical = "critical"
)

// ATO poll health states.
const (
	ATOPollHealthy   = "healthy"
	ATOPollDegraded  = "degraded"
	ATOPollForbidden = "forbidden"
)

// Enterprise audit actions for ATO events.
const (
	ActionATOSuspected    = "ATO_SUSPECTED"
	ActionATOAcknowledged = "ATO_ACKNOWLEDGED"
	ActionATOResolved     = "ATO_RESOLVED"
)

// SavedSearch is a named, reusable scan filter set owned by one user. Query is
// stored in canonical url.Values.Encode form (see CanonicalScanFilterQuery) so
// equivalent searches compare byte-for-byte. A shared search is visible to
// every user of the organization; Name stays unique per (organization, owner).
type SavedSearch struct {
	ID             uint      `gorm:"primaryKey" json:"id"`
	OrganizationID uint      `gorm:"uniqueIndex:idx_saved_search_owner_name,priority:1;index:idx_saved_search_org_shared,priority:1;not null" json:"organization_id"`
	OwnerID        uint      `gorm:"uniqueIndex:idx_saved_search_owner_name,priority:2;index;not null" json:"owner_id"`
	Owner          string    `gorm:"not null" json:"owner"` // username snapshot at write time
	Name           string    `gorm:"uniqueIndex:idx_saved_search_owner_name,priority:3;not null" json:"name"`
	Query          string    `gorm:"not null" json:"query"`
	Shared         bool      `gorm:"index:idx_saved_search_org_shared,priority:2;not null" json:"shared"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// Case is an investigation grouping linked evidence (scans, campaigns, ATO
// events, user reports, audit entries) into one incident with a status,
// severity, assignee and an append-only note trail. Tags are deliberately not
// a column on this model: they live in CaseTag and are projected when read, so
// tag add/remove never rewrites the case row.
type Case struct {
	ID             uint      `gorm:"primaryKey" json:"id"`
	OrganizationID uint      `gorm:"not null;index;index:idx_case_org_status,priority:1;index:idx_case_org_severity,priority:1;index:idx_case_org_assignee,priority:1;index:idx_case_org_updated,priority:1" json:"organization_id"`
	Title          string    `gorm:"not null" json:"title"`
	Status         string    `gorm:"not null;default:open;index:idx_case_org_status,priority:2" json:"status"`
	Severity       string    `gorm:"not null;default:medium;index:idx_case_org_severity,priority:2" json:"severity"`
	Assignee       string    `gorm:"index:idx_case_org_assignee,priority:2" json:"assignee"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `gorm:"index:idx_case_org_updated,priority:2" json:"updated_at"`
}

// CaseLink attaches one piece of evidence to a case. (LinkType, LinkID) is
// unique: it is the idempotency key that makes auto-opening a case for an
// incident safe to retry (and safe to race).
type CaseLink struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CaseID    uint      `gorm:"not null;index" json:"case_id"`
	LinkType  string    `gorm:"not null;uniqueIndex:idx_case_link_unique,priority:1" json:"link_type"`
	LinkID    uint      `gorm:"not null;uniqueIndex:idx_case_link_unique,priority:2" json:"link_id"`
	AddedBy   string    `json:"added_by"`
	CreatedAt time.Time `json:"created_at"`
}

// CaseNote is one append-only note on a case. There is intentionally no
// update or delete API: an investigation trail must not be rewritten.
type CaseNote struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CaseID    uint      `gorm:"not null;index" json:"case_id"`
	Author    string    `gorm:"not null" json:"author"`
	Body      string    `gorm:"type:text;not null" json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// CaseTag is a free-form label on a case. The composite primary key
// (case_id, tag) makes adding the same tag twice a no-op.
type CaseTag struct {
	CaseID uint   `gorm:"primaryKey;autoIncrement:false" json:"case_id"`
	Tag    string `gorm:"primaryKey;index" json:"tag"`
}

// Case lifecycle states.
const (
	CaseStatusOpen          = "open"
	CaseStatusInvestigating = "investigating"
	CaseStatusResolved      = "resolved"
	CaseStatusClosed        = "closed"
)

// CaseSeverities is ordered low -> critical for display and rank comparison.
var CaseSeverities = []string{CaseSeverityLow, CaseSeverityMedium, CaseSeverityHigh, CaseSeverityCritical}

// Case severities, ordered low -> critical.
const (
	CaseSeverityLow      = "low"
	CaseSeverityMedium   = "medium"
	CaseSeverityHigh     = "high"
	CaseSeverityCritical = "critical"
)

// CaseStatuses is the ordered list of valid case statuses.
var CaseStatuses = []string{CaseStatusOpen, CaseStatusInvestigating, CaseStatusResolved, CaseStatusClosed}

// Case link types identify which table LinkID refers to.
const (
	CaseLinkScan     = "scan"
	CaseLinkCampaign = "campaign"
	CaseLinkATOEvent = "ato_event"
	CaseLinkReport   = "report"
	CaseLinkAudit    = "audit"
)

// CaseLinkTypes is the ordered list of valid link types.
var CaseLinkTypes = []string{CaseLinkScan, CaseLinkCampaign, CaseLinkATOEvent, CaseLinkReport, CaseLinkAudit}

// Enterprise audit actions for case management.
const (
	ActionCaseOpened      = "CASE_OPENED"
	ActionCaseAutoOpened  = "CASE_AUTO_OPENED"
	ActionCaseUpdated     = "CASE_UPDATED"
	ActionCaseNoteAdded   = "CASE_NOTE_ADDED"
	ActionCaseLinkAdded   = "CASE_LINK_ADDED"
	ActionCaseLinkRemoved = "CASE_LINK_REMOVED"
	ActionCaseTagAdded    = "CASE_TAG_ADDED"
	ActionCaseTagRemoved  = "CASE_TAG_REMOVED"
)

// ScanBody holds the bounded, searchable body text extracted from one scan's
// stored EML. ScanID is the primary key and mirrors scans.id (one body per
// scan), OrganizationID duplicates the scan owner so retention and tenancy
// checks never need the join. Extractor records what the row means: "v1" for
// text extracted by the current converter, "empty" when the message had no
// readable body, and "missing" when the EML file was already gone during a
// backfill. Content is the only PII-bearing column and follows EML retention.
type ScanBody struct {
	ScanID         uint      `gorm:"primaryKey;autoIncrement:false" json:"scan_id"`
	OrganizationID uint      `gorm:"index:idx_scan_body_org_indexed,priority:1" json:"organization_id"`
	Content        string    `gorm:"type:text" json:"-"`
	ContentBytes   int       `json:"content_bytes"`
	Truncated      bool      `json:"truncated"`
	HasHTML        bool      `json:"has_html"`
	Extractor      string    `json:"extractor"` // v1 | empty | missing
	IndexedAt      time.Time `gorm:"index:idx_scan_body_org_indexed,priority:2" json:"indexed_at"`
}

// ScanBody.Extractor values.
const (
	BodyExtractorV1      = "v1"
	BodyExtractorEmpty   = "empty"
	BodyExtractorMissing = "missing"
)

// ActionEMLBodySearch is the enterprise audit action for a body-content search.
const ActionEMLBodySearch = "EML_BODY_SEARCH"

// SCIMToken is a bearer credential for the SCIM 2.0 provisioning API. Only the
// SHA-256 digest of the raw token is stored: the raw value is shown exactly once
// at creation. Scopes is a comma-separated list of provisioning scopes; empty
// means unrestricted. Revoking sets RevokedAt instead of deleting the row so
// the audit trail keeps naming the token.
type SCIMToken struct {
	ID             uint       `gorm:"primaryKey" json:"id"`
	OrganizationID uint       `gorm:"index;not null" json:"organization_id"`
	Name           string     `gorm:"not null" json:"name"`
	Prefix         string     `gorm:"not null" json:"prefix"`        // first 8 characters, safe to display
	TokenHash      string     `gorm:"uniqueIndex;not null" json:"-"` // SHA-256 hex of the raw token
	Scopes         string     `json:"scopes"`
	ExpiresAt      *time.Time `gorm:"index" json:"expires_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	RevokedAt      *time.Time `gorm:"index" json:"revoked_at"`
	CreatedAt      time.Time  `json:"created_at"`
}

// SCIMGroup is an IdP-provisioned group. Groups are scoped to one organization
// and carry the IdP's externalId (unique per organization when non-empty, via a
// partial unique index created by migration v26) plus a display name that the
// group-to-role map matches against.
type SCIMGroup struct {
	ID             uint   `gorm:"primaryKey"`
	OrganizationID uint   `gorm:"index;not null"`
	ExternalID     string `gorm:"index;default:''"`
	DisplayName    string `gorm:"index;not null"`
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// SCIMGroupMember links a provisioned group to a local user. The composite
// primary key makes repeated membership pushes idempotent.
type SCIMGroupMember struct {
	GroupID uint `gorm:"primaryKey;autoIncrement:false"`
	UserID  uint `gorm:"primaryKey;autoIncrement:false;index"`
}

// UserActionToken is the server-side half of a signed end-user self-service
// link. Only the random jti is stored: the token itself is never persisted or
// logged, so a database leak cannot be replayed as a working link. ActionedAt
// is the compare-and-set field that makes every link single-use, and the
// organization/scan/purpose columns are re-checked against the signed payload
// on every request so a token can never act outside the scan it was minted
// for.
type UserActionToken struct {
	ID             uint   `gorm:"primaryKey"`
	JTI            string `gorm:"uniqueIndex;not null"`
	OrganizationID uint   `gorm:"index;not null"`
	ScanID         uint   `gorm:"index:idx_user_action_scan_purpose,priority:1;not null"`
	Purpose        string `gorm:"index:idx_user_action_scan_purpose,priority:2;not null"` // release | report
	Recipient      string // intended end-user recipient shown on the confirmation page
	ExpiresAt      time.Time
	ActionedAt     *time.Time `gorm:"index"`
	CreatedAt      time.Time
}

// ReleaseRequest is one end-user release awaiting an analyst decision (or
// already decided). It is created by consuming a self-service release token,
// so the token is single-use even though the request itself may be retried
// after a denied or failed provider action. Status is the compare-and-set
// field for approve/deny: a second analyst can never decide the same request.
type ReleaseRequest struct {
	ID             uint       `gorm:"primaryKey" json:"id"`
	OrganizationID uint       `gorm:"index;not null" json:"organization_id"`
	ScanID         uint       `gorm:"index;not null" json:"scan_id"`
	TokenID        uint       `gorm:"index" json:"token_id"`
	RequestedBy    string     `json:"requested_by"` // intended recipient from the token
	Source         string     `gorm:"not null;default:user_action" json:"source"`
	Status         string     `gorm:"not null;default:pending;index" json:"status"`
	DecidedBy      string     `json:"decided_by"`
	DecidedAt      *time.Time `json:"decided_at"`
	Note           string     `json:"note"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// MaintenanceRun is the once-per-day marker for scheduled maintenance. Day is
// the DATABASE's current date (YYYY-MM-DD), so replicas with skewed clocks
// agree on which run is "today". FinishedAt is written only after every step
// succeeded: a failed or interrupted run leaves it NULL and is retried, while a
// run that started less than two hours ago is assumed to still be in progress.
// Epoch is the leader fencing token that owned the run.
type MaintenanceRun struct {
	Day        string `gorm:"primaryKey"`
	StartedAt  time.Time
	FinishedAt *time.Time
	Epoch      int64
}

// KeyRotationState is the singleton marker of the last completed re-encryption
// pass. ActiveKeyID names the key every encrypted column was wrapped with; a
// startup whose keyring active id differs starts a new (resumable) rotation.
// It is written only after all batches completed, never mid-rotation.
type KeyRotationState struct {
	ID          uint   `gorm:"primaryKey"`
	ActiveKeyID string `gorm:"not null"`
	Epoch       int64
	UpdatedAt   time.Time
}

// TableName keeps the operational table name used in runbooks and the review
// spec (key_rotation_state.active_key_id) instead of GORM's plural form.
func (KeyRotationState) TableName() string { return "key_rotation_state" }

// WorkLease is a named, fenced ownership token for one unit of background work
// (an IMAP account, a connector's subscription renewal, one mailbox sync).
// Name is the lease identity, Owner the process holding it, and Fence a
// monotonically increasing token: a replica that lost the lease must compare
// its fence before trusting side effects it started earlier. ExpiresAt is
// written with the database clock, so replicas with skewed clocks agree on
// when a lease may be taken over. See worklease.go.
type WorkLease struct {
	Name        string `gorm:"primaryKey"`
	Owner       string `gorm:"not null;index"`
	Fence       int64  `gorm:"not null;default:0"`
	AcquiredAt  time.Time
	HeartbeatAt time.Time
	ExpiresAt   time.Time `gorm:"index"`
}

// SSEEvent is one dashboard event queued for cross-replica delivery. It exists
// because Postgres NOTIFY is capped at 8000 bytes while a scan event is often a
// whole Scan row: the payload is stored here and the notification carries only
// the row id. OrganizationID is the event owner (nil for system-wide payloads
// such as ATO alerts that have no top-level organization field); the
// per-connection filter still runs on the payload itself. Rows are a short
// delivery buffer, not history: maintenance deletes them after
// SSEEventRetention. See ssebus.go.
type SSEEvent struct {
	ID             uint64    `gorm:"primaryKey"`
	OrganizationID *uint     `gorm:"index"`
	Payload        []byte    // bounded by SSEMaxPayloadBytes at publish time
	CreatedAt      time.Time `gorm:"index"`
}

// AuthFlow is one in-flight authentication ceremony (OIDC authorization or a
// WebAuthn registration/login). ID is the unguessable value the client echoes
// back (OIDC state, WebAuthn ceremony id), so any replica can finish a ceremony
// another replica started. Payload holds the ceremony secrets (OIDC nonce and
// PKCE verifier, WebAuthn session data) encrypted at rest with the database
// keyring; it is deleted on the first successful Consume, which makes replay
// fail even when two replicas race. ExpiresAt bounds how long a stolen or
// abandoned flow stays usable. See authflow.go.
type AuthFlow struct {
	ID             string          `gorm:"primaryKey"`
	Kind           string          `gorm:"not null;index"`
	UserID         uint            `gorm:"not null;default:0"`
	OrganizationID uint            `gorm:"not null;default:0"`
	Payload        EncryptedString `gorm:"type:text;not null"`
	ExpiresAt      time.Time       `gorm:"index"`
	CreatedAt      time.Time
}

// RateLimitBucket is one fixed window of attempts for a limiter bucket (a
// client IP, optionally namespaced as "api-token:" or "scim:"). The composite
// key (bucket, window_start) lets an atomic upsert increment the counter and
// stop at the limit in a single statement shared by every replica. LockedUntil
// is the lockout applied once the window's budget is exhausted; it is checked
// across all of a bucket's windows so a 15-minute lockout outlives a 5-minute
// window. See ratelimit.go.
type RateLimitBucket struct {
	Bucket      string     `gorm:"primaryKey;column:bucket"`
	WindowStart time.Time  `gorm:"primaryKey;column:window_start"`
	Count       int        `gorm:"not null;default:0"`
	LockedUntil *time.Time `gorm:"column:locked_until"`
}

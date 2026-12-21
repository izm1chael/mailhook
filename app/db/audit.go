package db

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Audit chain canonical encoding version. Bump only together with a migration
// that re-seals every existing row.
const auditCanonicalVersion = "v1"

// enterpriseAuditCanonicalVersion is the EnterpriseAuditLog counterpart. The
// two chains are independent (separate tables, separate canonical payloads) so
// their versions can evolve separately.
const enterpriseAuditCanonicalVersion = "v1"

// auditKeyEnv is read directly by the db package because the audit HMAC key is
// a database-integrity secret, not a user-facing setting. A dedicated key is
// strongly preferred: deriving from the DB encryption key means a key rotation
// invalidates every historical audit hash.
const auditKeyEnv = "MAILHOOK_AUDIT_KEY"

// Anchor configuration is read from the environment because app/config is a
// separate ownership boundary. An empty URL keeps the local file sink only.
const (
	auditAnchorURLEnv   = "MAILHOOK_AUDIT_ANCHOR_URL"
	auditAnchorTokenEnv = "MAILHOOK_AUDIT_ANCHOR_TOKEN" // #nosec G101 -- environment variable name, not a credential value
)

// Chain names identify the two independent hash chains. They are part of the
// anchor JSON, so a consumer can tell which chain a checkpoint covers.
const (
	AuditChainActions    = "audit"      // AuditLog: scan actions
	AuditChainEnterprise = "enterprise" // EnterpriseAuditLog: admin/connector actions
)

// AuditHMACKey returns the key used to authenticate audit entries. It prefers
// the dedicated MAILHOOK_AUDIT_KEY and falls back to the active database
// encryption key (then its environment value) so existing deployments get
// tamper-evidence without new configuration.
func AuditHMACKey() []byte {
	if v := strings.TrimSpace(os.Getenv(auditKeyEnv)); v != "" {
		return []byte(v)
	}
	encryptionState.RLock()
	active := append([]byte(nil), encryptionState.active...)
	encryptionState.RUnlock()
	if len(active) > 0 {
		return active
	}
	// Tests and key-less databases: keep the chain deterministic instead of
	// silently keying HMAC with an empty string.
	return []byte("mailhook-audit-chain-no-keyring")
}

// auditEntryMAC is the shared HMAC construction: canonical payload, a newline
// separator, then the previous entry hash. The separator prevents ambiguity
// between a payload ending in bytes that could be read as part of prev.
func auditEntryMAC(canonical []byte, prev string) string {
	mac := hmac.New(sha256.New, AuditHMACKey())
	mac.Write(canonical)
	mac.Write([]byte("\n"))
	mac.Write([]byte(prev))
	return hex.EncodeToString(mac.Sum(nil))
}

// AuditCanonical encodes the authenticated fields of one audit row. JSON is
// used as the canonical form so field values containing separators or control
// characters cannot make two different rows encode identically.
func AuditCanonical(entry *AuditLog) ([]byte, error) {
	return json.Marshal([]any{
		auditCanonicalVersion,
		entry.ID,
		entry.OrganizationID,
		entry.ScanID,
		entry.CreatedAt.UTC().Format(time.RFC3339Nano),
		entry.Action,
		entry.Actor,
		entry.Note,
	})
}

// ComputeAuditEntryHash returns the keyed hash of one entry chained to prev.
func ComputeAuditEntryHash(entry *AuditLog, prev string) (string, error) {
	canonical, err := AuditCanonical(entry)
	if err != nil {
		return "", err
	}
	return auditEntryMAC(canonical, prev), nil
}

// EnterpriseAuditCanonical encodes the authenticated fields of one
// EnterpriseAuditLog row. Empty Details is normalized to {} so a row inserted
// as NULL by a legacy writer hashes exactly like one inserted as {}.
func EnterpriseAuditCanonical(entry *EnterpriseAuditLog) ([]byte, error) {
	details := string(entry.Details)
	if details == "" {
		details = "{}"
	}
	return json.Marshal([]any{
		enterpriseAuditCanonicalVersion,
		entry.ID,
		entry.OrganizationID,
		entry.UserID,
		entry.CreatedAt.UTC().Format(time.RFC3339Nano),
		entry.Actor,
		entry.Action,
		entry.ResourceType,
		entry.ResourceID,
		entry.IPAddress,
		entry.UserAgent,
		details,
	})
}

// ComputeEnterpriseAuditEntryHash returns the keyed hash of one enterprise
// audit entry chained to prev.
func ComputeEnterpriseAuditEntryHash(entry *EnterpriseAuditLog, prev string) (string, error) {
	canonical, err := EnterpriseAuditCanonical(entry)
	if err != nil {
		return "", err
	}
	return auditEntryMAC(canonical, prev), nil
}

// BeforeCreate seals every audit row, no matter which package created it, so a
// writer cannot bypass the chain by using tx.Create directly. The write
// mutex (or the enclosing serialized transaction) makes the head lookup safe.
func (a *AuditLog) BeforeCreate(tx *gorm.DB) error {
	return sealAuditEntry(tx, a)
}

func sealAuditEntry(tx *gorm.DB, entry *AuditLog) error {
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC()
	}
	postgres := IsPostgres(tx)
	if postgres {
		// timestamptz stores microseconds, so hash the value that will be read
		// back instead of the nanosecond-precision Go time.
		entry.CreatedAt = entry.CreatedAt.Truncate(time.Microsecond)
	}
	// Derive ownership from the scan when the caller did not supply it. This
	// keeps legacy writers (and any future one) inside the right org chain.
	if entry.OrganizationID == 0 && entry.ScanID != 0 {
		var orgID uint
		if err := tx.Model(&Scan{}).Where("id = ?", entry.ScanID).Pluck("organization_id", &orgID).Error; err == nil {
			entry.OrganizationID = orgID
		}
	}
	if postgres {
		// Serialize appends to this organization's chain for the whole
		// transaction: the head lookup, id assignment and insert must not
		// interleave with another writer or the chain would fork.
		if err := (postgresDialect{}).LockXact(tx, auditLockKey("audit", entry.OrganizationID)); err != nil {
			return err
		}
	}
	var last AuditLog
	if err := tx.Where("organization_id = ? AND entry_hash <> ?", entry.OrganizationID, "").
		Order("id DESC").Limit(1).Find(&last).Error; err != nil {
		return fmt.Errorf("audit chain head: %w", err)
	}
	// The row id is part of the authenticated payload, so it must be known
	// before insert. On SQLite writes are serialized, making MAX(id)+1 stable;
	// on Postgres the per-organization advisory lock makes it stable and the
	// table sequence keeps ids unique across organizations.
	if postgres {
		if err := tx.Raw("SELECT nextval(pg_get_serial_sequence('audit_logs', 'id'))").Scan(&entry.ID).Error; err != nil {
			return fmt.Errorf("audit chain id: %w", err)
		}
	} else {
		var maxID uint
		if err := tx.Model(&AuditLog{}).Select("COALESCE(MAX(id), 0)").Scan(&maxID).Error; err != nil {
			return fmt.Errorf("audit chain id: %w", err)
		}
		entry.ID = maxID + 1
	}
	entry.PrevHash = last.EntryHash
	hash, err := ComputeAuditEntryHash(entry, entry.PrevHash)
	if err != nil {
		return err
	}
	entry.EntryHash = hash
	return nil
}

// auditLockKey namespaces the advisory lock keys of the two independent audit
// chains so an action append and an enterprise append never share a lock.
func auditLockKey(chain string, orgID uint) string {
	return fmt.Sprintf("mailhook:%s-audit:%d", chain, orgID)
}

// BeforeCreate seals EnterpriseAuditLog rows the same way AuditLog does, so
// AuditEnterprise and any direct tx.Create writer stay inside the chain.
func (e *EnterpriseAuditLog) BeforeCreate(tx *gorm.DB) error {
	return sealEnterpriseAuditEntry(tx, e)
}

func sealEnterpriseAuditEntry(tx *gorm.DB, entry *EnterpriseAuditLog) error {
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	} else {
		entry.CreatedAt = entry.CreatedAt.UTC()
	}
	postgres := IsPostgres(tx)
	if postgres {
		// timestamptz stores microseconds; hash exactly what will be stored.
		entry.CreatedAt = entry.CreatedAt.Truncate(time.Microsecond)
	}
	if len(entry.Details) == 0 {
		entry.Details = AuditJSON(`{}`)
	}
	if postgres {
		if err := (postgresDialect{}).LockXact(tx, auditLockKey("enterprise", entry.OrganizationID)); err != nil {
			return err
		}
	}
	var last EnterpriseAuditLog
	if err := tx.Where("organization_id = ? AND entry_hash <> ?", entry.OrganizationID, "").
		Order("id DESC").Limit(1).Find(&last).Error; err != nil {
		return fmt.Errorf("enterprise audit chain head: %w", err)
	}
	if postgres {
		if err := tx.Raw("SELECT nextval(pg_get_serial_sequence('enterprise_audit_logs', 'id'))").Scan(&entry.ID).Error; err != nil {
			return fmt.Errorf("enterprise audit chain id: %w", err)
		}
	} else {
		var maxID uint
		if err := tx.Model(&EnterpriseAuditLog{}).Select("COALESCE(MAX(id), 0)").Scan(&maxID).Error; err != nil {
			return fmt.Errorf("enterprise audit chain id: %w", err)
		}
		entry.ID = maxID + 1
	}
	entry.PrevHash = last.EntryHash
	hash, err := ComputeEnterpriseAuditEntryHash(entry, entry.PrevHash)
	if err != nil {
		return err
	}
	entry.EntryHash = hash
	return nil
}

// AppendAuditTx appends one sealed entry inside an existing write transaction.
// Use it when the audit row must commit atomically with the action it records.
func AppendAuditTx(tx *gorm.DB, entry *AuditLog) error {
	return tx.Create(entry).Error
}

// AppendAudit appends one sealed entry in its own serialized write transaction.
func (d *DB) AppendAudit(entry *AuditLog) error {
	return d.Write(func(tx *gorm.DB) error { return tx.Create(entry).Error })
}

// AuditChainStatus is the result of verifying one organization's hash chain.
type AuditChainStatus struct {
	OrganizationID uint   `json:"organization_id"`
	Chain          string `json:"chain"`
	Entries        int    `json:"entries"`
	HeadHash       string `json:"head_hash"`
	OK             bool   `json:"ok"`
	BrokenAt       uint   `json:"broken_at,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

func (s *AuditChainStatus) fail(id uint, format string, args ...any) {
	s.OK = false
	s.BrokenAt = id
	s.Reason = fmt.Sprintf(format, args...)
}

// auditChainRow is the chain-independent view of one row used by the shared
// verifier. compute re-derives the expected hash from the stored row fields.
type auditChainRow struct {
	id      uint
	prev    string
	hash    string
	compute func() (string, error)
}

// verifyAuditRows walks rows in id order and checks both the link to the
// previous hash and the keyed hash of each row. It detects edited rows,
// inserted rows, reordered rows and deleted middle rows. Deleting the newest
// row can only be detected against an external anchor.
func verifyAuditRows(orgID uint, chain string, rows []auditChainRow) *AuditChainStatus {
	status := &AuditChainStatus{OrganizationID: orgID, Chain: chain, Entries: len(rows), OK: true}
	prev := ""
	for _, row := range rows {
		if row.prev != prev {
			status.fail(row.id, "previous hash mismatch (chain was truncated, reordered or a row was deleted)")
			break
		}
		want, err := row.compute()
		if err != nil {
			status.fail(row.id, "entry hash computation failed: %v", err)
			break
		}
		if !hmac.Equal([]byte(want), []byte(row.hash)) {
			status.fail(row.id, "entry hash mismatch (row content was modified)")
			break
		}
		prev = row.hash
	}
	status.HeadHash = prev
	return status
}

// VerifyAuditChain recomputes one organization's AuditLog chain in id order.
func (d *DB) VerifyAuditChain(orgID uint) (*AuditChainStatus, error) {
	var rows []AuditLog
	if err := d.Where("organization_id = ?", orgID).Order("id ASC").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("load audit chain: %w", err)
	}
	chainRows := make([]auditChainRow, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		chainRows = append(chainRows, auditChainRow{
			id: row.ID, prev: row.PrevHash, hash: row.EntryHash,
			compute: func() (string, error) { return ComputeAuditEntryHash(row, row.PrevHash) },
		})
	}
	return verifyAuditRows(orgID, AuditChainActions, chainRows), nil
}

// VerifyEnterpriseAuditChain recomputes one organization's EnterpriseAuditLog
// chain in id order.
func (d *DB) VerifyEnterpriseAuditChain(orgID uint) (*AuditChainStatus, error) {
	var rows []EnterpriseAuditLog
	if err := d.Where("organization_id = ?", orgID).Order("id ASC").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("load enterprise audit chain: %w", err)
	}
	chainRows := make([]auditChainRow, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		chainRows = append(chainRows, auditChainRow{
			id: row.ID, prev: row.PrevHash, hash: row.EntryHash,
			compute: func() (string, error) { return ComputeEnterpriseAuditEntryHash(row, row.PrevHash) },
		})
	}
	return verifyAuditRows(orgID, AuditChainEnterprise, chainRows), nil
}

// AuditVerification is the per-organization result across both chains.
type AuditVerification struct {
	OrganizationID uint              `json:"organization_id"`
	Audit          *AuditChainStatus `json:"audit"`
	Enterprise     *AuditChainStatus `json:"enterprise"`
	OK             bool              `json:"ok"`
}

// VerifyAuditChains verifies both audit chains for one organization and
// reports each chain's status. OK requires every chain to be intact.
func (d *DB) VerifyAuditChains(orgID uint) (*AuditVerification, error) {
	auditStatus, err := d.VerifyAuditChain(orgID)
	if err != nil {
		return nil, err
	}
	enterpriseStatus, err := d.VerifyEnterpriseAuditChain(orgID)
	if err != nil {
		return nil, err
	}
	return &AuditVerification{
		OrganizationID: orgID,
		Audit:          auditStatus,
		Enterprise:     enterpriseStatus,
		OK:             auditStatus.OK && enterpriseStatus.OK,
	}, nil
}

// verifyChain dispatches to the verifier for one named chain.
func (d *DB) verifyChain(orgID uint, chain string) (*AuditChainStatus, error) {
	if chain == AuditChainEnterprise {
		return d.VerifyEnterpriseAuditChain(orgID)
	}
	return d.VerifyAuditChain(orgID)
}

// AuditAnchor is an external checkpoint of one organization's chain head. It
// lives outside SQLite so an attacker who rewrites the database (including the
// newest rows) cannot make the live chain agree with the last trusted state.
// Chain is "" in anchors written before the enterprise chain existed; readers
// treat that as AuditChainActions.
type AuditAnchor struct {
	OrganizationID uint      `json:"organization_id"`
	Chain          string    `json:"chain"`
	Count          int       `json:"count"`
	HeadHash       string    `json:"head_hash"`
	Timestamp      time.Time `json:"timestamp"`
}

// AnchorSink persists chain-head anchors outside the database. The local file
// sink is the default; the HTTP sink forwards anchors to an external service.
type AnchorSink interface {
	WriteAnchor(ctx context.Context, anchor AuditAnchor) error
}

// AnchorSource reads back the last anchor for one chain. Write-only sinks
// (HTTP) do not implement it; CompareAnchor accepts any readable source.
type AnchorSource interface {
	ReadAnchor(ctx context.Context, orgID uint, chain string) (*AuditAnchor, error)
}

// AuditAnchorPath returns the legacy anchor file for one organization's
// AuditLog chain under dataDir.
func AuditAnchorPath(dataDir string, orgID uint) string {
	return AuditAnchorPathForChain(dataDir, AuditChainActions, orgID)
}

// AuditAnchorPathForChain returns the anchor file for one chain. The AuditLog
// name is kept unchanged so existing deployments keep reading their anchors.
func AuditAnchorPathForChain(dataDir, chain string, orgID uint) string {
	name := fmt.Sprintf("audit-anchor-%d.json", orgID)
	if chain == AuditChainEnterprise {
		name = fmt.Sprintf("enterprise-audit-anchor-%d.json", orgID)
	}
	return filepath.Join(dataDir, name)
}

// FileAnchorSink writes anchors as 0600 JSON files under DataDir. It is the
// default sink and also implements AnchorSource.
type FileAnchorSink struct {
	DataDir string
}

// WriteAnchor persists one anchor, replacing the previous one for its chain.
func (s FileAnchorSink) WriteAnchor(_ context.Context, anchor AuditAnchor) error {
	if strings.TrimSpace(s.DataDir) == "" {
		return errors.New("audit anchor data directory is required")
	}
	if anchor.Chain == "" {
		anchor.Chain = AuditChainActions
	}
	payload, err := json.Marshal(anchor)
	if err != nil {
		return err
	}
	path := AuditAnchorPathForChain(s.DataDir, anchor.Chain, anchor.OrganizationID)
	// Write-then-rename so a crash cannot leave a truncated anchor that would
	// later look like tampering. The temp file is created 0600 in the same
	// directory so the rename stays atomic.
	tmp, err := os.CreateTemp(s.DataDir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create audit anchor %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("secure audit anchor %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		return fmt.Errorf("write audit anchor %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync audit anchor %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close audit anchor %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("publish audit anchor %s: %w", path, err)
	}
	return nil
}

// ReadAnchor loads the last anchor for one chain, if any.
func (s FileAnchorSink) ReadAnchor(_ context.Context, orgID uint, chain string) (*AuditAnchor, error) {
	if strings.TrimSpace(s.DataDir) == "" {
		return nil, nil
	}
	payload, err := os.ReadFile(AuditAnchorPathForChain(s.DataDir, chain, orgID))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var anchor AuditAnchor
	if err := json.Unmarshal(payload, &anchor); err != nil {
		return nil, fmt.Errorf("parse audit anchor: %w", err)
	}
	if anchor.Chain == "" {
		anchor.Chain = chain
	}
	return &anchor, nil
}

// HTTPAnchorSink POSTs anchor JSON to an external anchor service. The remote
// service is write-only from MailHook's perspective (it owns retention and any
// read-back API), so it implements AnchorSink but not AnchorSource.
type HTTPAnchorSink struct {
	URL    string
	Token  string
	Client *http.Client
}

// WriteAnchor sends one anchor as JSON with an optional bearer token.
func (s *HTTPAnchorSink) WriteAnchor(ctx context.Context, anchor AuditAnchor) error {
	if strings.TrimSpace(s.URL) == "" {
		return errors.New("audit anchor URL is required")
	}
	payload, err := json.Marshal(anchor)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build audit anchor request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token := strings.TrimSpace(s.Token); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("post audit anchor: %w", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("post audit anchor: %s: %s", res.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// DefaultAnchorSinks returns the configured sinks: the local file sink when
// dataDir is set, plus the HTTP sink when MAILHOOK_AUDIT_ANCHOR_URL is set.
func DefaultAnchorSinks(dataDir string) []AnchorSink {
	var sinks []AnchorSink
	if strings.TrimSpace(dataDir) != "" {
		sinks = append(sinks, FileAnchorSink{DataDir: dataDir})
	}
	if url := strings.TrimSpace(os.Getenv(auditAnchorURLEnv)); url != "" {
		sinks = append(sinks, &HTTPAnchorSink{URL: url, Token: strings.TrimSpace(os.Getenv(auditAnchorTokenEnv))})
	}
	return sinks
}

// WriteAuditAnchors records the current head of every organization's chains
// using the default sinks (local file under dataDir and, when configured, the
// HTTP anchor service). It refuses to anchor a broken chain: an anchor over
// tampered data would launder the tampering.
func (d *DB) WriteAuditAnchors(dataDir string) ([]AuditAnchor, error) {
	sinks := DefaultAnchorSinks(dataDir)
	if len(sinks) == 0 {
		return nil, errors.New("audit anchor sink is required (data directory or " + auditAnchorURLEnv + ")")
	}
	return d.WriteAnchorsTo(context.Background(), sinks...)
}

// WriteAnchorsTo verifies both chains per organization and writes one anchor
// per non-empty chain to every sink. Chains are verified before anything is
// written, so a broken chain never produces a trusted-looking anchor.
func (d *DB) WriteAnchorsTo(ctx context.Context, sinks ...AnchorSink) ([]AuditAnchor, error) {
	orgSet := make(map[uint]struct{})
	for _, model := range []any{&AuditLog{}, &EnterpriseAuditLog{}} {
		var orgIDs []uint
		if err := d.Model(model).Distinct().Pluck("organization_id", &orgIDs).Error; err != nil {
			return nil, fmt.Errorf("list audit organizations: %w", err)
		}
		for _, orgID := range orgIDs {
			orgSet[orgID] = struct{}{}
		}
	}
	orgIDs := make([]uint, 0, len(orgSet))
	for orgID := range orgSet {
		orgIDs = append(orgIDs, orgID)
	}
	slices.Sort(orgIDs)

	var anchors []AuditAnchor
	for _, orgID := range orgIDs {
		for _, chain := range []string{AuditChainActions, AuditChainEnterprise} {
			status, err := d.verifyChain(orgID, chain)
			if err != nil {
				return nil, err
			}
			if status.Entries == 0 {
				continue
			}
			if !status.OK {
				return nil, fmt.Errorf("%s audit chain for organization %d is broken at %d: %s",
					chain, orgID, status.BrokenAt, status.Reason)
			}
			anchor := AuditAnchor{
				OrganizationID: orgID,
				Chain:          chain,
				Count:          status.Entries,
				HeadHash:       status.HeadHash,
				Timestamp:      time.Now().UTC(),
			}
			for _, sink := range sinks {
				if sink == nil {
					continue
				}
				if err := sink.WriteAnchor(ctx, anchor); err != nil {
					return nil, err
				}
			}
			anchors = append(anchors, anchor)
		}
	}
	return anchors, nil
}

// ReadAuditAnchor loads an organization's last AuditLog anchor from the file
// sink, if any. Kept for callers that only know about the local anchor.
func (d *DB) ReadAuditAnchor(dataDir string, orgID uint) (*AuditAnchor, error) {
	return FileAnchorSink{DataDir: dataDir}.ReadAnchor(context.Background(), orgID, AuditChainActions)
}

// AuditAnchorStatus compares the live chain with the last external anchor.
// Status is one of no_anchor, match, extended, mismatch.
type AuditAnchorStatus struct {
	Status    string       `json:"status"`
	Chain     string       `json:"chain"`
	Anchor    *AuditAnchor `json:"anchor,omitempty"`
	LiveCount int          `json:"live_count"`
	LiveHead  string       `json:"live_head"`
	Reason    string       `json:"reason,omitempty"`
}

// chainPrefixHead returns the entry hash at position count in one chain, so an
// anchor can be checked as a prefix of the live chain.
func (d *DB) chainPrefixHead(orgID uint, chain string, count int) (string, error) {
	if count <= 0 {
		return "", nil
	}
	if chain == AuditChainEnterprise {
		var rows []EnterpriseAuditLog
		if err := d.Where("organization_id = ?", orgID).Order("id ASC").Limit(count).Find(&rows).Error; err != nil {
			return "", err
		}
		if len(rows) < count {
			return "", nil
		}
		return rows[count-1].EntryHash, nil
	}
	var rows []AuditLog
	if err := d.Where("organization_id = ?", orgID).Order("id ASC").Limit(count).Find(&rows).Error; err != nil {
		return "", err
	}
	if len(rows) < count {
		return "", nil
	}
	return rows[count-1].EntryHash, nil
}

// CompareAnchor verifies the live chain and checks that the newest anchor from
// any readable source is still a prefix of it. A longer chain is "extended";
// any disagreement is a "mismatch", including a deletion followed by new
// entries. Sources are read in order and the anchor with the latest timestamp
// wins, so adding a remote source later needs no caller changes.
func (d *DB) CompareAnchor(ctx context.Context, orgID uint, chain string, sources ...AnchorSource) (*AuditAnchorStatus, error) {
	var anchor *AuditAnchor
	for _, source := range sources {
		if source == nil {
			continue
		}
		candidate, err := source.ReadAnchor(ctx, orgID, chain)
		if err != nil {
			return nil, err
		}
		if candidate != nil && (anchor == nil || candidate.Timestamp.After(anchor.Timestamp)) {
			anchor = candidate
		}
	}
	status, err := d.verifyChain(orgID, chain)
	if err != nil {
		return nil, err
	}
	out := &AuditAnchorStatus{Chain: chain, Anchor: anchor, LiveCount: status.Entries, LiveHead: status.HeadHash}
	if anchor == nil {
		out.Status = "no_anchor"
		return out, nil
	}
	if !status.OK {
		out.Status = "mismatch"
		out.Reason = fmt.Sprintf("live chain is broken at %d: %s", status.BrokenAt, status.Reason)
		return out, nil
	}
	if anchor.Count > status.Entries {
		out.Status = "mismatch"
		out.Reason = fmt.Sprintf("anchor has %d entries but only %d remain", anchor.Count, status.Entries)
		return out, nil
	}
	prefixHead, err := d.chainPrefixHead(orgID, chain, anchor.Count)
	if err != nil {
		return nil, err
	}
	if prefixHead != anchor.HeadHash {
		out.Status = "mismatch"
		out.Reason = "anchored chain head does not match the live chain"
		return out, nil
	}
	if status.Entries == anchor.Count {
		out.Status = "match"
	} else {
		out.Status = "extended"
	}
	return out, nil
}

// CompareAuditAnchor is the local-file AuditLog comparison kept for existing
// callers. New code should call CompareAnchor with explicit sources.
func (d *DB) CompareAuditAnchor(dataDir string, orgID uint) (*AuditAnchorStatus, error) {
	return d.CompareAnchor(context.Background(), orgID, AuditChainActions, FileAnchorSink{DataDir: dataDir})
}

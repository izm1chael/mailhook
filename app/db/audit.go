package db

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Audit chain canonical encoding version. Bump only together with a migration
// that re-seals every existing row.
const auditCanonicalVersion = "v1"

// auditKeyEnv is read directly by the db package because the audit HMAC key is
// a database-integrity secret, not a user-facing setting. A dedicated key is
// strongly preferred: deriving from the DB encryption key means a key rotation
// invalidates every historical audit hash.
const auditKeyEnv = "MAILHOOK_AUDIT_KEY"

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
	mac := hmac.New(sha256.New, AuditHMACKey())
	mac.Write(canonical)
	mac.Write([]byte("\n"))
	mac.Write([]byte(prev))
	return hex.EncodeToString(mac.Sum(nil)), nil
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
	// Derive ownership from the scan when the caller did not supply it. This
	// keeps legacy writers (and any future one) inside the right org chain.
	if entry.OrganizationID == 0 && entry.ScanID != 0 {
		var orgID uint
		if err := tx.Model(&Scan{}).Where("id = ?", entry.ScanID).Pluck("organization_id", &orgID).Error; err == nil {
			entry.OrganizationID = orgID
		}
	}
	var last AuditLog
	if err := tx.Where("organization_id = ? AND entry_hash <> ?", entry.OrganizationID, "").
		Order("id DESC").Limit(1).Find(&last).Error; err != nil {
		return fmt.Errorf("audit chain head: %w", err)
	}
	// The row id is part of the authenticated payload, so it must be known
	// before insert. Writes are serialized, making MAX(id)+1 stable. The
	// append-only triggers prevent any later renumbering.
	var maxID uint
	if err := tx.Model(&AuditLog{}).Select("COALESCE(MAX(id), 0)").Scan(&maxID).Error; err != nil {
		return fmt.Errorf("audit chain id: %w", err)
	}
	entry.ID = maxID + 1
	entry.PrevHash = last.EntryHash
	hash, err := ComputeAuditEntryHash(entry, entry.PrevHash)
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

// VerifyAuditChain recomputes one organization's audit chain in id order. It
// detects edited rows, inserted rows, reordered rows and deleted middle rows.
// Deleting the newest row can only be detected against an external anchor.
func (d *DB) VerifyAuditChain(orgID uint) (*AuditChainStatus, error) {
	var rows []AuditLog
	if err := d.Where("organization_id = ?", orgID).Order("id ASC").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("load audit chain: %w", err)
	}
	status := &AuditChainStatus{OrganizationID: orgID, Entries: len(rows), OK: true}
	prev := ""
	for i := range rows {
		row := &rows[i]
		if row.PrevHash != prev {
			status.fail(row.ID, "previous hash mismatch (chain was truncated, reordered or a row was deleted)")
			break
		}
		want, err := ComputeAuditEntryHash(row, row.PrevHash)
		if err != nil {
			return nil, err
		}
		if !hmac.Equal([]byte(want), []byte(row.EntryHash)) {
			status.fail(row.ID, "entry hash mismatch (row content was modified)")
			break
		}
		prev = row.EntryHash
	}
	status.HeadHash = prev
	return status, nil
}

// AuditAnchor is an external checkpoint of one organization's chain head. It
// lives outside SQLite so an attacker who rewrites the database (including the
// newest rows) cannot make the live chain agree with the last trusted state.
type AuditAnchor struct {
	OrganizationID uint      `json:"organization_id"`
	Count          int       `json:"count"`
	HeadHash       string    `json:"head_hash"`
	Timestamp      time.Time `json:"timestamp"`
}

// AuditAnchorPath returns the anchor file for one organization under dataDir.
func AuditAnchorPath(dataDir string, orgID uint) string {
	return filepath.Join(dataDir, fmt.Sprintf("audit-anchor-%d.json", orgID))
}

// WriteAuditAnchors records the current chain head of every organization that
// has audit entries. It refuses to anchor a broken chain: an anchor over
// tampered data would launder the tampering. Anchor files are written 0600.
func (d *DB) WriteAuditAnchors(dataDir string) ([]AuditAnchor, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("audit anchor data directory is required")
	}
	var orgIDs []uint
	if err := d.Model(&AuditLog{}).Distinct().Pluck("organization_id", &orgIDs).Error; err != nil {
		return nil, fmt.Errorf("list audit organizations: %w", err)
	}
	anchors := make([]AuditAnchor, 0, len(orgIDs))
	for _, orgID := range orgIDs {
		status, err := d.VerifyAuditChain(orgID)
		if err != nil {
			return nil, err
		}
		if !status.OK {
			return nil, fmt.Errorf("audit chain for organization %d is broken at %d: %s", orgID, status.BrokenAt, status.Reason)
		}
		anchor := AuditAnchor{
			OrganizationID: orgID,
			Count:          status.Entries,
			HeadHash:       status.HeadHash,
			Timestamp:      time.Now().UTC(),
		}
		payload, err := json.Marshal(anchor)
		if err != nil {
			return nil, err
		}
		path := AuditAnchorPath(dataDir, orgID)
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			return nil, fmt.Errorf("write audit anchor %s: %w", path, err)
		}
		// WriteFile honours the umask; chmod makes 0600 explicit.
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("secure audit anchor %s: %w", path, err)
		}
		anchors = append(anchors, anchor)
	}
	return anchors, nil
}

// ReadAuditAnchor loads an organization's last anchor, if any.
func (d *DB) ReadAuditAnchor(dataDir string, orgID uint) (*AuditAnchor, error) {
	payload, err := os.ReadFile(AuditAnchorPath(dataDir, orgID))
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
	return &anchor, nil
}

// AuditAnchorStatus compares the live chain with the last external anchor.
// Status is one of no_anchor, match, extended, mismatch.
type AuditAnchorStatus struct {
	Status    string       `json:"status"`
	Anchor    *AuditAnchor `json:"anchor,omitempty"`
	LiveCount int          `json:"live_count"`
	LiveHead  string       `json:"live_head"`
	Reason    string       `json:"reason,omitempty"`
}

// CompareAuditAnchor verifies the live chain and checks that the anchored head
// is still a prefix of it. A longer chain is "extended"; any disagreement is a
// "mismatch", including a deletion followed by new entries.
func (d *DB) CompareAuditAnchor(dataDir string, orgID uint) (*AuditAnchorStatus, error) {
	var anchor *AuditAnchor
	if strings.TrimSpace(dataDir) != "" {
		var err error
		anchor, err = d.ReadAuditAnchor(dataDir, orgID)
		if err != nil {
			return nil, err
		}
	}
	status, err := d.VerifyAuditChain(orgID)
	if err != nil {
		return nil, err
	}
	out := &AuditAnchorStatus{Anchor: anchor, LiveCount: status.Entries, LiveHead: status.HeadHash}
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
	var rows []AuditLog
	if err := d.Where("organization_id = ?", orgID).Order("id ASC").Limit(anchor.Count).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) < anchor.Count || rows[anchor.Count-1].EntryHash != anchor.HeadHash {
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

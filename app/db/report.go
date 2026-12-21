package db

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Report sources record where a user report entered MailHook.
const (
	ReportSourceAPI          = "api"
	ReportSourceAddin        = "addin"
	ReportSourceAbuseMailbox = "abuse_mailbox"
	// ReportSourceEndUser is a report confirmed through a self-service link.
	ReportSourceEndUser = "end_user"
)

// Report lifecycle. A report is claimed by a CAS on Status before any provider
// action, so two analysts can never act on the same report twice.
const (
	ReportStatusNew           = "new"
	ReportStatusTriaged       = "triaged"
	ReportStatusConfirmed     = "confirmed"
	ReportStatusFalsePositive = "false_positive"
)

// Audit actions written for report lifecycle events.
const (
	ActionReportReceived      = "REPORT_RECEIVED"
	ActionReportTriaged       = "REPORT_TRIAGED"
	ActionReportConfirmed     = "REPORT_CONFIRMED"
	ActionReportFalsePositive = "REPORT_FALSE_POSITIVE"
	ActionReportEMLDownload   = "REPORT_EML_DOWNLOAD"
)

// reportDedupWindow is how long an identical reporter+message submission is
// treated as a duplicate of the existing report.
const reportDedupWindow = 24 * time.Hour

// reportEMLDir is the DataDir-relative root for raw EMLs supplied for messages
// that are not in the local scan database.
const reportEMLDir = "reports"

var (
	// ErrReportNoIdentifier rejects a submission that names no message.
	ErrReportNoIdentifier = errors.New("report needs message_id, provider_message_id or scan_id")
	// ErrReportNoEML is returned when raw content was requested but never stored.
	ErrReportNoEML = errors.New("report has no raw EML")
)

// ReportSources lists every accepted report source.
func ReportSources() []string {
	return []string{ReportSourceAPI, ReportSourceAddin, ReportSourceAbuseMailbox, ReportSourceEndUser}
}

// ReportStatuses lists every accepted report status.
func ReportStatuses() []string {
	return []string{ReportStatusNew, ReportStatusTriaged, ReportStatusConfirmed, ReportStatusFalsePositive}
}

// ValidReportSource reports whether s is a known source.
func ValidReportSource(s string) bool {
	switch s {
	case ReportSourceAPI, ReportSourceAddin, ReportSourceAbuseMailbox, ReportSourceEndUser:
		return true
	default:
		return false
	}
}

// ValidReportStatus reports whether s is a known lifecycle status.
func ValidReportStatus(s string) bool {
	switch s {
	case ReportStatusNew, ReportStatusTriaged, ReportStatusConfirmed, ReportStatusFalsePositive:
		return true
	default:
		return false
	}
}

// NormalizeMessageID strips RFC 5322 angle brackets and surrounding space.
// Message-IDs are stored bare in scans.message_id.
func NormalizeMessageID(id string) string {
	return strings.Trim(strings.TrimSpace(id), "<>")
}

// ReportSubmission is one inbound report before resolution, deduplication and
// persistence. RawEML is optional; when supplied for a message that is not in
// the local scan database it is kept under DataDir/reports.
type ReportSubmission struct {
	OrganizationID    uint
	ScanID            uint
	MessageID         string
	ProviderMessageID string
	ReporterEmail     string
	ReporterName      string
	Source            string
	Note              string
	RawEML            []byte
	ReportedAt        time.Time
}

// ReportIntake is the single writer for UserReport rows. The HTTP intake, the
// Outlook add-in and the IMAP abuse mailbox all go through it so resolution,
// deduplication, raw-EML storage and auditing stay identical.
type ReportIntake struct {
	gdb     *DB
	dataDir string
	now     func() time.Time // test hook; nil means time.Now
}

// NewReportIntake creates an intake backed by gdb. dataDir is the root for raw
// EML storage; it may be empty when callers never supply raw content.
func NewReportIntake(gdb *DB, dataDir string) *ReportIntake {
	return &ReportIntake{gdb: gdb, dataDir: dataDir}
}

func (i *ReportIntake) clock() time.Time {
	if i.now != nil {
		return i.now()
	}
	return time.Now()
}

// Intake resolves, deduplicates and stores one report. It returns the stored
// report and whether a new row was created (false means an existing report
// from the last 24h matched the same reporter and message).
func (i *ReportIntake) Intake(sub ReportSubmission, actor string) (*UserReport, bool, error) {
	if i == nil || i.gdb == nil {
		return nil, false, errors.New("report intake has no database")
	}
	now := i.clock()
	if sub.ReportedAt.IsZero() {
		sub.ReportedAt = now
	}
	sub.MessageID = NormalizeMessageID(sub.MessageID)
	sub.ProviderMessageID = strings.TrimSpace(sub.ProviderMessageID)
	sub.ReporterEmail = strings.ToLower(strings.TrimSpace(sub.ReporterEmail))
	sub.ReporterName = strings.TrimSpace(sub.ReporterName)
	sub.Note = strings.TrimSpace(sub.Note)
	if sub.Source == "" {
		sub.Source = ReportSourceAPI
	}
	if !ValidReportSource(sub.Source) {
		return nil, false, fmt.Errorf("unknown report source %q", sub.Source)
	}
	if sub.ScanID == 0 && sub.MessageID == "" && sub.ProviderMessageID == "" {
		return nil, false, ErrReportNoIdentifier
	}
	if actor == "" {
		actor = "system"
	}

	scan, err := i.resolveScan(sub)
	if err != nil {
		return nil, false, err
	}
	report := UserReport{
		OrganizationID:    sub.OrganizationID,
		ReporterEmail:     sub.ReporterEmail,
		ReporterName:      sub.ReporterName,
		Source:            sub.Source,
		ReportedAt:        sub.ReportedAt,
		Status:            ReportStatusNew,
		Notes:             sub.Note,
		MessageID:         sub.MessageID,
		ProviderMessageID: sub.ProviderMessageID,
	}
	if scan != nil {
		id := scan.ID
		report.ScanID = &id
		report.VerdictAtReport = scan.Verdict
		if report.MessageID == "" {
			report.MessageID = NormalizeMessageID(scan.MessageID)
		}
		if report.ProviderMessageID == "" {
			report.ProviderMessageID = scan.ProviderMessageID
		}
	}

	var existing *UserReport
	err = i.gdb.Write(func(tx *gorm.DB) error {
		dup, err := findDuplicateReport(tx, report, now)
		if err != nil {
			return err
		}
		if dup != nil {
			existing = dup
			return nil
		}
		// Only messages without local evidence need their raw content kept.
		if len(sub.RawEML) > 0 && (scan == nil || scan.EMLPath == "") {
			path, err := i.storeRawEML(sub.RawEML, now)
			if err != nil {
				return err
			}
			report.RawEMLPath = path
		}
		if err := tx.Create(&report).Error; err != nil {
			return err
		}
		scanID := uint(0)
		if report.ScanID != nil {
			scanID = *report.ScanID
		}
		return AppendAuditTx(tx, &AuditLog{
			OrganizationID: report.OrganizationID,
			ScanID:         scanID,
			Action:         ActionReportReceived,
			Actor:          actor,
			Note:           fmt.Sprintf("report %d from %s via %s", report.ID, report.ReporterEmail, report.Source),
			CreatedAt:      now,
		})
	})
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		return existing, false, nil
	}
	return &report, true, nil
}

// resolveScan applies the documented precedence: scan_id, then
// provider_message_id, then message_id. Every lookup is organization-scoped, so
// an identifier from another organization can never link a report to its scan.
func (i *ReportIntake) resolveScan(sub ReportSubmission) (*Scan, error) {
	lookups := []struct {
		column string
		value  string
	}{
		{"id", ""},
		{"provider_message_id", sub.ProviderMessageID},
		{"message_id", sub.MessageID},
	}
	if sub.ScanID != 0 {
		lookups[0].value = fmt.Sprintf("%d", sub.ScanID)
	}
	for _, lookup := range lookups {
		if lookup.value == "" {
			continue
		}
		var scan Scan
		err := i.gdb.Where("organization_id = ? AND "+lookup.column+" = ?", sub.OrganizationID, lookup.value).
			Order("id DESC").First(&scan).Error
		if err == nil {
			return &scan, nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
	}
	return nil, nil
}

// findDuplicateReport matches the same reporter and message identity inside the
// dedup window. Any non-empty identity field shared with the new report counts
// as the same message.
func findDuplicateReport(tx *gorm.DB, report UserReport, now time.Time) (*UserReport, error) {
	q := tx.Where("organization_id = ? AND reporter_email = ? AND reported_at >= ?",
		report.OrganizationID, report.ReporterEmail, now.Add(-reportDedupWindow))
	var conds []string
	var args []any
	if report.ScanID != nil {
		conds = append(conds, "scan_id = ?")
		args = append(args, *report.ScanID)
	}
	if report.MessageID != "" {
		conds = append(conds, "message_id = ?")
		args = append(args, report.MessageID)
	}
	if report.ProviderMessageID != "" {
		conds = append(conds, "provider_message_id = ?")
		args = append(args, report.ProviderMessageID)
	}
	if len(conds) == 0 {
		return nil, nil
	}
	var existing UserReport
	err := q.Where("("+strings.Join(conds, " OR ")+")", args...).Order("id DESC").First(&existing).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &existing, nil
}

// storeRawEML writes raw once under DataDir/reports/YYYY/MM/DD/<sha256>.eml with
// mode 0600. The content-addressed name makes retries idempotent.
func (i *ReportIntake) storeRawEML(raw []byte, now time.Time) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	if strings.TrimSpace(i.dataDir) == "" {
		return "", errors.New("raw report EML needs a data directory")
	}
	sum := sha256.Sum256(raw)
	rel := filepath.Join(reportEMLDir, now.Format("2006"), now.Format("01"), now.Format("02"),
		hex.EncodeToString(sum[:])+".eml")
	abs := filepath.Join(i.dataDir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return "", fmt.Errorf("create report EML dir: %w", err)
	}
	f, err := os.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- abs is the data dir joined with a date path and the content sha256
	if err != nil {
		if os.IsExist(err) {
			return rel, nil
		}
		return "", fmt.Errorf("write report EML: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return "", fmt.Errorf("write report EML: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", fmt.Errorf("sync report EML: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close report EML: %w", err)
	}
	return rel, nil
}

// ReadRawEML returns the stored raw message for a report. The path is confined
// to DataDir/reports so a corrupted row can never read arbitrary files.
func (i *ReportIntake) ReadRawEML(rel string) ([]byte, error) {
	if strings.TrimSpace(rel) == "" {
		return nil, ErrReportNoEML
	}
	if i == nil || strings.TrimSpace(i.dataDir) == "" {
		return nil, errors.New("raw report EML needs a data directory")
	}
	clean := filepath.Clean(rel)
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("invalid report EML path %q", rel)
	}
	if first, _, _ := strings.Cut(clean, string(os.PathSeparator)); first != reportEMLDir {
		return nil, fmt.Errorf("invalid report EML path %q", rel)
	}
	return os.ReadFile(filepath.Join(i.dataDir, clean)) // #nosec G304 -- confined to DataDir/reports above
}

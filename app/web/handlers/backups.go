package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/web"
	"github.com/izm1chael/mailhook/web/i18n"
)

// Backup and staged-restore vocabulary. A restore is never applied in process:
// the request only stages a verified file and writes restore.pending.json, and
// the next startup swaps the database file before opening it.
const (
	BackupDirName       = "backups"
	backupFilePrefix    = "mailhook-backup-"
	restoreMarkerName   = "restore.pending.json"
	restoreStagedName   = "restore-staged.db"
	restoreUploadPrefix = "restore-upload-"
	auditStaleName      = "audit-anchors-stale.json"

	// BackupMaxUploadEnv overrides the restore upload cap. It is read per
	// request so a deployment can tune it without a new binary.
	BackupMaxUploadEnv = "MAILHOOK_BACKUP_MAX_UPLOAD_BYTES"
	// DefaultBackupMaxUploadBytes is the 2 GiB cap applied when the env var is
	// unset or invalid.
	DefaultBackupMaxUploadBytes int64 = 2 << 30

	// Enterprise audit actions. Details carry only the backup basename, size,
	// schema version and a short sha256 prefix.
	AuditBackupCreated          = "BACKUP_CREATED"
	AuditBackupDownloaded       = "BACKUP_DOWNLOADED"
	AuditBackupDeleted          = "BACKUP_DELETED"
	AuditBackupRestoreStaged    = "BACKUP_RESTORE_STAGED"
	AuditBackupRestoreCancelled = "BACKUP_RESTORE_CANCELLED"
	AuditBackupRestoreCompleted = "BACKUP_RESTORE_COMPLETED"
)

const (
	// restoreFormOverhead leaves room for the multipart envelope and the
	// password/confirm fields on top of the file itself.
	restoreFormOverhead int64 = 1 << 20
	// restoreDiskMargin keeps a little headroom for the SQLite WAL and
	// temporary files created after the swap.
	restoreDiskMarginBytes uint64 = 64 << 20
	sqliteHeader                  = "SQLite format 3\x00"
)

var (
	// ErrInvalidBackupName is returned for anything that is not a plain
	// mailhook-backup-*.db basename.
	ErrInvalidBackupName = errors.New("invalid backup name")
	// ErrBackupsUnsupported is returned when the deployment runs Postgres:
	// backups and restores there are the DBA's job (pg_dump/pg_basebackup).
	ErrBackupsUnsupported = errors.New("file backups are not supported for Postgres; use pg_dump or pg_basebackup")

	backupNameRE = regexp.MustCompile(`^mailhook-backup-[A-Za-z0-9][A-Za-z0-9._-]*\.db$`)
)

// BackupInfo is the safe projection of one backup file for the UI and API.
type BackupInfo struct {
	Name          string    `json:"name"`
	Size          int64     `json:"size"`
	ModTime       time.Time `json:"mod_time"`
	Verified      bool      `json:"verified"`
	SchemaVersion int       `json:"schema_version"`
	Error         string    `json:"error,omitempty"`
}

// SizeLabel is a compact human-readable size for the template.
func (b BackupInfo) SizeLabel() string {
	const unit = 1024
	if b.Size < unit {
		return fmt.Sprintf("%d B", b.Size)
	}
	div, exp := int64(unit), 0
	for n := b.Size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b.Size)/float64(div), "KMGTPE"[exp])
}

// PendingRestore is the durable marker written before the app enters
// maintenance mode. Staged is a basename inside the backup directory, never a
// caller-supplied path.
type PendingRestore struct {
	Staged         string    `json:"staged"`
	SHA256         string    `json:"sha256"`
	SchemaVersion  int       `json:"schema_version"`
	Actor          string    `json:"actor"`
	OrganizationID uint      `json:"organization_id"`
	CreatedAt      time.Time `json:"created_at"`
}

func (p *PendingRestore) validate() error {
	if p == nil {
		return errors.New("restore marker is empty")
	}
	if p.Staged != restoreStagedName {
		return fmt.Errorf("restore marker staged file %q is not allowed", p.Staged)
	}
	if len(p.SHA256) != sha256.Size*2 {
		return errors.New("restore marker sha256 is malformed")
	}
	if _, err := hex.DecodeString(p.SHA256); err != nil {
		return fmt.Errorf("restore marker sha256: %w", err)
	}
	if p.SchemaVersion <= 0 {
		return errors.New("restore marker schema version is missing")
	}
	return nil
}

// BackupStore owns DataDir/backups. mu serializes mutations (create, delete,
// rotate, stage, cancel) so a restore can never be staged while a snapshot is
// being written.
type BackupStore struct {
	dataDir string
	mu      sync.Mutex
}

// NewBackupStore binds a store to a data directory.
func NewBackupStore(dataDir string) *BackupStore { return &BackupStore{dataDir: dataDir} }

// Dir is the backup directory.
func (s *BackupStore) Dir() string { return filepath.Join(s.dataDir, BackupDirName) }

// MarkerPath is the pending-restore marker (in DataDir, next to the live DB).
func (s *BackupStore) MarkerPath() string { return filepath.Join(s.dataDir, restoreMarkerName) }

// StagedPath is the verified database waiting for the next startup swap.
func (s *BackupStore) StagedPath() string { return filepath.Join(s.Dir(), restoreStagedName) }

// Ensure creates the backup directory with owner-only permissions.
func (s *BackupStore) Ensure() error {
	if err := os.MkdirAll(s.Dir(), 0o750); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	return nil
}

// MigrateLegacy moves pre-store backups from DataDir into DataDir/backups once.
// Existing destinations win so a name collision never overwrites a backup.
func (s *BackupStore) MigrateLegacy(log *slog.Logger) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Ensure(); err != nil {
		return err
	}
	matches, err := filepath.Glob(filepath.Join(s.dataDir, backupFilePrefix+"*.db"))
	if err != nil {
		return err
	}
	for _, src := range matches {
		base := filepath.Base(src)
		if !backupNameRE.MatchString(base) {
			continue
		}
		dst := filepath.Join(s.Dir(), base)
		if _, err := os.Lstat(dst); err == nil {
			if log != nil {
				log.Warn("legacy backup left in place: a backup with the same name already exists", "path", src)
			}
			continue
		}
		if err := os.Rename(src, dst); err != nil {
			if log != nil {
				log.Warn("legacy backup move failed", "path", src, "err", err)
			}
			continue
		}
		if log != nil {
			log.Info("legacy backup moved into backup store", "from", src, "to", dst)
		}
	}
	return nil
}

// Create writes a verified VACUUM INTO snapshot. name is generated when empty.
func (s *BackupStore) Create(gdb *db.DB, name string) (BackupInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createLocked(gdb, name)
}

func (s *BackupStore) createLocked(gdb *db.DB, name string) (BackupInfo, error) {
	if gdb == nil {
		return BackupInfo{}, errors.New("database handle is required")
	}
	if gdb.Dialect().Name() != db.SQLiteDriver {
		return BackupInfo{}, ErrBackupsUnsupported
	}
	if err := s.Ensure(); err != nil {
		return BackupInfo{}, err
	}
	if name == "" {
		name = backupFilePrefix + time.Now().UTC().Format("2006-01-02T15-04-05.000000000Z") + ".db"
	}
	if !backupNameRE.MatchString(name) || filepath.Base(name) != name {
		return BackupInfo{}, ErrInvalidBackupName
	}
	dest := filepath.Join(s.Dir(), name)
	if _, err := os.Lstat(dest); err == nil {
		return BackupInfo{}, fmt.Errorf("backup %q already exists", name)
	}
	if err := gdb.VacuumInto(dest); err != nil {
		_ = os.Remove(dest)
		return BackupInfo{}, err
	}
	info := s.inspect(name)
	if !info.Verified {
		_ = os.Remove(dest)
		return BackupInfo{}, fmt.Errorf("new backup failed verification: %s", info.Error)
	}
	return info, nil
}

// List returns every allowlisted backup, newest first. Each file is opened
// read-only and integrity-checked so the UI never offers a corrupt download as
// verified.
func (s *BackupStore) List() ([]BackupInfo, error) {
	if err := s.Ensure(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(s.Dir())
	if err != nil {
		return nil, err
	}
	infos := make([]BackupInfo, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !backupNameRE.MatchString(name) || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		infos = append(infos, s.inspect(name))
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].ModTime.After(infos[j].ModTime) })
	return infos, nil
}

// inspect Lstats one backup and fills its metadata. A symlink or a non-regular
// file is reported as an error entry, never followed.
func (s *BackupStore) inspect(name string) BackupInfo {
	info := BackupInfo{Name: name}
	path, fi, err := s.resolve(name)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	info.Size = fi.Size()
	info.ModTime = fi.ModTime().UTC()
	ro, err := db.OpenReadOnly(path)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer ro.Close() //nolint:errcheck
	if err := ro.IntegrityCheck(); err != nil {
		info.Error = err.Error()
		return info
	}
	info.Verified = true
	if version, err := ro.SchemaVersion(); err == nil {
		info.SchemaVersion = version
	}
	return info
}

// Inspect returns the metadata of one named backup.
func (s *BackupStore) Inspect(name string) (BackupInfo, error) {
	if !backupNameRE.MatchString(name) {
		return BackupInfo{}, ErrInvalidBackupName
	}
	info := s.inspect(name)
	if info.Error != "" {
		return info, errors.New(info.Error)
	}
	return info, nil
}

// Open resolves and opens one backup for download.
func (s *BackupStore) Open(name string) (*os.File, os.FileInfo, error) {
	path, fi, err := s.resolve(name)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(path) // #nosec G304 -- path comes from resolve(), which allowlists the basename and rejects symlinks
	if err != nil {
		return nil, nil, err
	}
	return f, fi, nil
}

// Delete removes one backup. Symlinks are rejected by resolve.
func (s *BackupStore) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, _, err := s.resolve(name)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

// Rotate removes backups older than keep. It is called by daily maintenance
// after a successful new snapshot.
func (s *BackupStore) Rotate(keep time.Duration, now time.Time, log *slog.Logger) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.Dir())
	if err != nil {
		return
	}
	cutoff := now.Add(-keep)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !backupNameRE.MatchString(name) {
			continue
		}
		// A pre-restore safety snapshot is the operator's fallback if the
		// restored database turns out to be wrong; never rotate it away
		// automatically. It stays visible for manual download/delete.
		if strings.Contains(name, "pre-restore-") {
			continue
		}
		fi, err := entry.Info()
		if err != nil || !fi.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(s.Dir(), name)); err != nil {
			if log != nil {
				log.Warn("backup rotation failed", "path", name, "err", err)
			}
		} else if log != nil {
			log.Info("backup rotated", "path", name)
		}
	}
}

// resolve validates an allowlisted basename and Lstats it. It rejects symlinks
// and non-regular files so a download or delete can never escape the store.
func (s *BackupStore) resolve(name string) (string, os.FileInfo, error) {
	if !backupNameRE.MatchString(name) || filepath.Base(name) != name {
		return "", nil, ErrInvalidBackupName
	}
	path := filepath.Join(s.Dir(), name)
	if filepath.Dir(path) != filepath.Clean(s.Dir()) {
		return "", nil, ErrInvalidBackupName
	}
	fi, err := os.Lstat(path) // #nosec G703 -- name is allowlisted by backupNameRE and contained under the backup dir before Lstat
	if err != nil {
		return "", nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("backup %q is a symlink", name)
	}
	if !fi.Mode().IsRegular() {
		return "", nil, fmt.Errorf("backup %q is not a regular file", name)
	}
	return path, fi, nil
}

// WritePending atomically publishes the restore marker.
func (s *BackupStore) WritePending(p *PendingRestore) error {
	if err := p.validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.MarkerPath(), data, 0o600)
}

// ReadPending loads the marker. A missing marker returns os.ErrNotExist.
func (s *BackupStore) ReadPending() (*PendingRestore, error) {
	data, err := os.ReadFile(s.MarkerPath())
	if err != nil {
		return nil, err
	}
	var pending PendingRestore
	if err := json.Unmarshal(data, &pending); err != nil {
		return nil, fmt.Errorf("parse restore marker: %w", err)
	}
	if err := pending.validate(); err != nil {
		return nil, err
	}
	return &pending, nil
}

// RemovePending clears the marker.
func (s *BackupStore) RemovePending() error {
	err := os.Remove(s.MarkerPath())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// HasPendingRestore reports whether a staged restore waits for a restart.
func HasPendingRestore(dataDir string) bool {
	_, err := os.Stat(NewBackupStore(dataDir).MarkerPath())
	return err == nil
}

// RestoreGate is the in-memory maintenance gate. It is entered when a restore
// is staged and only cleared by cancelling or by a restart.
type RestoreGate struct {
	active atomic.Bool
}

// NewRestoreGate creates an open gate.
func NewRestoreGate() *RestoreGate { return &RestoreGate{} }

// Active reports whether maintenance mode is on.
func (g *RestoreGate) Active() bool { return g != nil && g.active.Load() }

// Enter turns maintenance mode on.
func (g *RestoreGate) Enter() { g.active.Store(true) }

// Exit turns maintenance mode off.
func (g *RestoreGate) Exit() { g.active.Store(false) }

// Middleware rejects mutating requests while a restore is pending. GET/HEAD
// (including /healthz and the restore status page) stay available; the cancel
// endpoint is the only non-GET API allowed through.
func (g *RestoreGate) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.Active() && r.Method != http.MethodGet && r.Method != http.MethodHead {
			switch r.URL.Path {
			case "/healthz", "/api/backups/restore":
				// health probes and the pending-restore status/cancel stay reachable.
			default:
				if strings.HasPrefix(r.URL.Path, "/api/") {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":"maintenance in progress: a database restore is pending a restart"}`)) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
					return
				}
				w.Header().Set("Retry-After", "60")
				http.Error(w, "maintenance in progress: a database restore is pending a restart", http.StatusServiceUnavailable)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// RestoreValidation is the outcome of inspecting a candidate backup.
type RestoreValidation struct {
	SchemaVersion     int
	Size              int64
	EncryptionChecked bool
	Warnings          []string
}

// ForceableValidationError is a validation failure the operator may override
// with the explicit force checkbox (encryption key mismatch, broken audit chain).
type ForceableValidationError struct{ Reason string }

func (e *ForceableValidationError) Error() string { return e.Reason }

// RestoreValidationOptions configures ValidateBackup.
type RestoreValidationOptions struct {
	MaxSchemaVersion int
	OrganizationID   uint
	CheckAuditChain  bool
	Force            bool
}

// ValidateBackup runs every pre-staging check: SQLite magic, integrity,
// schema version, required tables, encryption-key compatibility and
// (optionally) the audit hash chain. It never modifies the file.
func ValidateBackup(path string, opts RestoreValidationOptions) (*RestoreValidation, error) {
	fi, err := os.Lstat(path) // #nosec G703 -- path is a server-created upload temp file or a resolve()-validated backup name
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("backup %q is a symlink", filepath.Base(path))
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("backup %q is not a regular file", filepath.Base(path))
	}
	if err := checkSQLiteMagic(path); err != nil {
		return nil, err
	}
	if err := db.VerifySQLiteFile(path); err != nil {
		return nil, fmt.Errorf("backup failed its integrity check: %w", err)
	}
	ro, err := db.OpenReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer ro.Close() //nolint:errcheck

	version, err := ro.SchemaVersion()
	if err != nil {
		return nil, err
	}
	if opts.MaxSchemaVersion > 0 && version > opts.MaxSchemaVersion {
		return nil, fmt.Errorf("backup schema version %d is newer than this MailHook binary (%d); upgrade MailHook before restoring", version, opts.MaxSchemaVersion)
	}
	required := []any{
		&db.Scan{}, &db.User{}, &db.Organization{}, &db.Account{}, &db.AppSetting{},
		&db.AuditLog{}, &db.EnterpriseAuditLog{}, &db.SchemaVersion{}, &db.Session{},
	}
	var missing []string
	for _, model := range required {
		if !ro.Migrator().HasTable(model) {
			missing = append(missing, fmt.Sprintf("%T", model))
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("backup is missing required tables: %s", strings.Join(missing, ", "))
	}

	validation := &RestoreValidation{SchemaVersion: version, Size: fi.Size()}
	if err := checkBackupEncryption(ro); err != nil {
		if !opts.Force {
			return nil, &ForceableValidationError{Reason: fmt.Sprintf("the backup's encryption key is not usable by this installation (%v); tick force to restore anyway", err)}
		}
		validation.Warnings = append(validation.Warnings, "encryption key compatibility overridden: "+err.Error())
	} else {
		validation.EncryptionChecked = true
	}

	if opts.CheckAuditChain && opts.OrganizationID != 0 {
		chains, err := ro.VerifyAuditChains(opts.OrganizationID)
		if err != nil {
			return nil, fmt.Errorf("verify backup audit chains: %w", err)
		}
		if !chains.OK {
			reason := auditVerificationProblem(chains)
			if !opts.Force {
				return nil, &ForceableValidationError{Reason: "the backup's audit chain does not verify (" + reason + "); tick force to restore anyway"}
			}
			validation.Warnings = append(validation.Warnings, "audit chain problem overridden: "+reason)
		}
	}
	return validation, nil
}

func auditVerificationProblem(v *db.AuditVerification) string {
	if v == nil {
		return "unknown audit verification result"
	}
	if v.Audit != nil && !v.Audit.OK {
		return fmt.Sprintf("action chain broken at %d: %s", v.Audit.BrokenAt, v.Audit.Reason)
	}
	if v.Enterprise != nil && !v.Enterprise.OK {
		return fmt.Sprintf("enterprise chain broken at %d: %s", v.Enterprise.BrokenAt, v.Enterprise.Reason)
	}
	return "audit verification failed"
}

// checkBackupEncryption tries to decrypt one known encrypted value with the
// configured keyring. A backup with no encrypted values is compatible.
func checkBackupEncryption(gdb *db.DB) error {
	queries := []string{
		`SELECT value AS v FROM app_settings WHERE key IN ('ntfy_url','ntfy_token','vt_api_key','abuseipdb_key','phishtank_key','webhook_url') AND value <> '' LIMIT 1`,
		`SELECT pass AS v FROM accounts WHERE pass <> '' LIMIT 1`,
		`SELECT endpoint AS v FROM notification_channels WHERE endpoint <> '' LIMIT 1`,
	}
	for _, query := range queries {
		var row struct{ V string }
		if err := gdb.Raw(query).Scan(&row).Error; err != nil || row.V == "" {
			continue
		}
		var value db.EncryptedString
		if err := value.Scan(row.V); err != nil {
			return err
		}
		return nil
	}
	return nil
}

func checkSQLiteMagic(path string) error {
	f, err := os.Open(path) // #nosec G304 G703 -- path is validated by the restore flow before it reaches this helper
	if err != nil {
		return err
	}
	defer f.Close()
	header := make([]byte, len(sqliteHeader))
	if _, err := io.ReadFull(f, header); err != nil {
		return fmt.Errorf("read SQLite header: %w", err)
	}
	if !bytes.Equal(header, []byte(sqliteHeader)) {
		return errors.New("not a SQLite database (bad magic)")
	}
	return nil
}

// RestoreCompletion is returned by ConsumePendingRestore and carries the
// marker facts forward to the post-Migrate finalisation.
type RestoreCompletion struct {
	Actor          string    `json:"actor"`
	OrganizationID uint      `json:"organization_id"`
	SchemaVersion  int       `json:"schema_version"`
	SHA256         string    `json:"sha256"`
	Staged         string    `json:"staged"`
	Size           int64     `json:"size"`
	Replaced       string    `json:"replaced"`
	CompletedAt    time.Time `json:"completed_at"`
}

// ConsumePendingRestore applies a staged restore before the database is opened.
// It re-verifies the staged file hash, keeps the live file as replaced-<ts>.db,
// moves the staged file into place and clears the marker. Any error aborts
// startup: restoring half a database is worse than not starting.
func ConsumePendingRestore(cfg *config.Config, log *slog.Logger) (*RestoreCompletion, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	store := NewBackupStore(cfg.DataDir)
	if err := store.MigrateLegacy(log); err != nil {
		return nil, fmt.Errorf("prepare backup store: %w", err)
	}
	pending, err := store.ReadPending()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("pending restore marker is invalid: %w", err)
	}
	if strings.EqualFold(cfg.DBDriver, db.PostgresDriver) {
		return nil, errors.New("a staged SQLite restore exists but the database driver is postgres; remove the marker or switch back to SQLite")
	}
	staged := store.StagedPath()
	fi, err := os.Lstat(staged)
	if err != nil {
		return nil, fmt.Errorf("staged restore file: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("staged restore file is not a regular file")
	}
	sum, err := hashFile(staged)
	if err != nil {
		return nil, fmt.Errorf("hash staged restore: %w", err)
	}
	if !strings.EqualFold(sum, pending.SHA256) {
		return nil, errors.New("staged restore file is corrupt: sha256 mismatch")
	}

	ts := time.Now().UTC().Format("20060102-150405")
	replaced := filepath.Join(filepath.Dir(cfg.DBPath), "replaced-"+ts+".db")
	for i := 1; ; i++ {
		if _, err := os.Lstat(replaced); os.IsNotExist(err) {
			break
		}
		replaced = filepath.Join(filepath.Dir(cfg.DBPath), fmt.Sprintf("replaced-%s-%d.db", ts, i))
	}

	liveExisted := true
	if _, err := os.Lstat(cfg.DBPath); err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("inspect live database: %w", err)
		}
		liveExisted = false
	}
	if liveExisted {
		if err := os.Rename(cfg.DBPath, replaced); err != nil {
			return nil, fmt.Errorf("move live database aside: %w", err)
		}
	}
	type sidecar struct{ from, to string }
	var moved []sidecar
	rollback := func() {
		for _, m := range moved {
			_ = os.Rename(m.to, m.from)
		}
		if liveExisted {
			_ = os.Rename(replaced, cfg.DBPath)
		}
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		from := cfg.DBPath + suffix
		if _, err := os.Lstat(from); err == nil {
			to := replaced + suffix
			if err := os.Rename(from, to); err != nil {
				rollback()
				return nil, fmt.Errorf("move live database sidecar %s: %w", suffix, err)
			}
			moved = append(moved, sidecar{from: from, to: to})
		}
	}
	if err := moveFile(staged, cfg.DBPath); err != nil {
		rollback()
		return nil, fmt.Errorf("install restored database: %w", err)
	}
	if err := os.Chmod(cfg.DBPath, 0o600); err != nil {
		// Put the staged file back so a retry can still succeed.
		_ = os.Rename(cfg.DBPath, staged)
		rollback()
		return nil, fmt.Errorf("secure restored database: %w", err)
	}
	if err := store.RemovePending(); err != nil {
		_ = os.Rename(cfg.DBPath, staged)
		rollback()
		return nil, fmt.Errorf("clear restore marker: %w", err)
	}
	completion := &RestoreCompletion{
		Actor: pending.Actor, OrganizationID: pending.OrganizationID,
		SchemaVersion: pending.SchemaVersion, SHA256: pending.SHA256,
		Staged: pending.Staged, Size: fi.Size(), Replaced: filepath.Base(replaced),
		CompletedAt: time.Now().UTC(),
	}
	if log != nil {
		log.Warn("staged database restore applied; the previous database was kept",
			"replaced", completion.Replaced, "schema_version", completion.SchemaVersion)
	}
	return completion, nil
}

// FinalizeRestoredDatabase runs after Migrate on the restored database: it
// revokes every persisted session, records the restore in the enterprise audit
// chain and marks the external audit anchors stale until an administrator
// acknowledges them in the audit UI.
func FinalizeRestoredDatabase(gdb *db.DB, cfg *config.Config, completion *RestoreCompletion, log *slog.Logger) error {
	if completion == nil {
		return nil
	}
	if err := gdb.Where("1 = 1").Delete(&db.Session{}).Error; err != nil {
		return fmt.Errorf("revoke sessions after restore: %w", err)
	}
	// Mark the anchors stale before recording completion: a failure here must
	// leave the warning visible, never a silently trusted restored chain.
	if err := MarkAuditAnchorsStale(cfg.DataDir, completion); err != nil {
		return fmt.Errorf("mark audit anchors stale: %w", err)
	}
	entry := &db.EnterpriseAuditLog{
		OrganizationID: completion.OrganizationID,
		Actor:          completion.Actor,
		Action:         AuditBackupRestoreCompleted,
		ResourceType:   "backup",
		Details: db.AuditDetails(map[string]any{
			"file":           filepath.Base(completion.Staged),
			"size":           completion.Size,
			"sha256_prefix":  hashPrefix(completion.SHA256),
			"schema_version": completion.SchemaVersion,
			"replaced":       completion.Replaced,
		}),
	}
	if err := gdb.AuditEnterprise(entry); err != nil {
		return fmt.Errorf("write restore-completed audit entry: %w", err)
	}
	if log != nil {
		log.Warn("database restored from backup; audit anchors are stale until acknowledged",
			"actor", completion.Actor, "schema_version", completion.SchemaVersion)
	}
	return nil
}

// AuditAnchorStale marks the external audit anchors as untrusted after a
// restore. It is a file next to the anchors so it survives a restart and is
// cleared only by an explicit acknowledgement.
type AuditAnchorStale struct {
	Stale          bool      `json:"stale"`
	Since          time.Time `json:"since"`
	Actor          string    `json:"actor"`
	OrganizationID uint      `json:"organization_id"`
	RestoredFrom   string    `json:"restored_from"`
	SchemaVersion  int       `json:"schema_version"`
}

func auditStalePath(dataDir string) string { return filepath.Join(dataDir, auditStaleName) }

// MarkAuditAnchorsStale writes the stale marker atomically.
func MarkAuditAnchorsStale(dataDir string, completion *RestoreCompletion) error {
	if completion == nil {
		return nil
	}
	marker := AuditAnchorStale{
		Stale: true, Since: completion.CompletedAt, Actor: completion.Actor,
		OrganizationID: completion.OrganizationID, RestoredFrom: completion.Replaced,
		SchemaVersion: completion.SchemaVersion,
	}
	data, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(auditStalePath(dataDir), data, 0o600)
}

// ReadAuditAnchorStale returns the stale marker, or nil when anchors are trusted.
func ReadAuditAnchorStale(dataDir string) (*AuditAnchorStale, error) {
	data, err := os.ReadFile(auditStalePath(dataDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var marker AuditAnchorStale
	if err := json.Unmarshal(data, &marker); err != nil {
		return nil, fmt.Errorf("parse audit anchor stale marker: %w", err)
	}
	return &marker, nil
}

// ClearAuditAnchorStale removes the stale marker after acknowledgement.
func ClearAuditAnchorStale(dataDir string) error {
	err := os.Remove(auditStalePath(dataDir))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// RestoreManager stages a validated restore. Hooks are fields so tests can
// simulate a full disk or a failing safety snapshot.
type RestoreManager struct {
	store          *BackupStore
	gdb            *db.DB
	gate           *RestoreGate
	log            *slog.Logger
	diskFree       func(string) (uint64, error)
	createSnapshot func(string) (BackupInfo, error)
	now            func() time.Time
}

// NewRestoreManager wires the default snapshot/disk hooks.
func NewRestoreManager(store *BackupStore, gdb *db.DB, gate *RestoreGate, log *slog.Logger) *RestoreManager {
	m := &RestoreManager{store: store, gdb: gdb, gate: gate, log: log, now: time.Now}
	m.diskFree = freeDiskBytes
	// Stage holds store.mu for the whole operation, so the safety snapshot
	// must not re-enter the exported Create (which locks again): use the
	// locked variant.
	m.createSnapshot = func(name string) (BackupInfo, error) { return store.createLocked(gdb, name) }
	return m
}

// SetDiskFree overrides the free-space probe (tests).
func (m *RestoreManager) SetDiskFree(fn func(string) (uint64, error)) { m.diskFree = fn }

// SetSnapshot overrides the pre-restore safety snapshot (tests).
func (m *RestoreManager) SetSnapshot(fn func(string) (BackupInfo, error)) { m.createSnapshot = fn }

// Stage copies the validated source into the staged path, takes the mandatory
// safety snapshot, checks free space, writes the marker and enters maintenance
// mode. On any error nothing is left staged and the gate stays open.
func (m *RestoreManager) Stage(source string, schemaVersion int, actor string, orgID uint) (*PendingRestore, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	if m.gate.Active() {
		return nil, errors.New("a restore is already pending")
	}
	if _, err := os.Stat(m.store.MarkerPath()); err == nil {
		return nil, errors.New("a restore is already pending")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := m.store.Ensure(); err != nil {
		return nil, err
	}
	staged := m.store.StagedPath()
	_ = os.Remove(staged)
	sum, size, err := copyFileHashed(source, staged)
	if err != nil {
		_ = os.Remove(staged)
		return nil, fmt.Errorf("stage restore file: %w", err)
	}
	snapshotName := backupFilePrefix + "pre-restore-" + m.now().UTC().Format("2006-01-02T15-04-05.000000000Z") + ".db"
	if _, err := m.createSnapshot(snapshotName); err != nil {
		_ = os.Remove(staged)
		return nil, fmt.Errorf("pre-restore safety snapshot failed: %w", err)
	}
	free, err := m.diskFree(m.store.dataDir)
	if err != nil {
		_ = os.Remove(staged)
		return nil, fmt.Errorf("check free disk space: %w", err)
	}
	if size < 0 {
		_ = os.Remove(staged)
		return nil, errors.New("stage restore file: negative size")
	}
	required := uint64(size) + restoreDiskMarginBytes
	if free < required {
		_ = os.Remove(staged)
		return nil, fmt.Errorf("insufficient free disk space for the restore: %d bytes free, %d required", free, required)
	}
	pending := &PendingRestore{
		Staged: restoreStagedName, SHA256: sum, SchemaVersion: schemaVersion,
		Actor: actor, OrganizationID: orgID, CreatedAt: m.now().UTC(),
	}
	if err := m.store.WritePending(pending); err != nil {
		_ = os.Remove(staged)
		return nil, fmt.Errorf("write restore marker: %w", err)
	}
	m.gate.Enter()
	return pending, nil
}

// Cancel removes the staged file and marker and leaves maintenance mode.
func (m *RestoreManager) Cancel() error {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	_ = os.Remove(m.store.StagedPath())
	if err := m.store.RemovePending(); err != nil {
		return err
	}
	m.gate.Exit()
	return nil
}

// freeDiskBytes reports the free space of the filesystem holding path.
func freeDiskBytes(path string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, err
	}
	if stat.Bsize < 0 {
		return 0, fmt.Errorf("statfs %q reported a negative block size", path)
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- path is the store's internal staged file
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// copyFileHashed copies src to a new 0600 file at dst and returns its sha256
// and size. The destination is synced before the function returns.
func copyFileHashed(src, dst string) (string, int64, error) {
	in, err := os.Open(src) // #nosec G304 G703 -- src is a validated restore source and dst is the store's internal staged path
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- dst is the store's internal staged path
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), in)
	if copyErr == nil {
		copyErr = out.Sync()
	}
	closeErr := out.Close()
	if copyErr != nil {
		return "", 0, copyErr
	}
	if closeErr != nil {
		return "", 0, closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// moveFile renames src over dst and falls back to copy+remove when the two
// paths live on different filesystems.
func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src) // #nosec G304 -- src is the store's internal staged path
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- dst is the configured database path
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Remove(src)
}

// writeFileAtomic writes data to a 0600 temp file in the destination directory
// and renames it into place so a crash cannot leave a half-written marker.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func hashPrefix(sum string) string {
	if len(sum) > 12 {
		return sum[:12]
	}
	return sum
}

// MaxBackupUploadBytes reads MAILHOOK_BACKUP_MAX_UPLOAD_BYTES per request.
func MaxBackupUploadBytes() int64 {
	raw := strings.TrimSpace(os.Getenv(BackupMaxUploadEnv))
	if raw == "" {
		return DefaultBackupMaxUploadBytes
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return DefaultBackupMaxUploadBytes
	}
	return n
}

// BackupsHandler serves the admin backup page and its API.
type BackupsHandler struct {
	gdb        *db.DB
	cfg        *config.Config
	gate       *RestoreGate
	store      *BackupStore
	restores   *RestoreManager
	middleware *auth.Middleware
	log        *slog.Logger
}

// NewBackupsHandler creates the handler and its store/manager.
func NewBackupsHandler(gdb *db.DB, cfg *config.Config, gate *RestoreGate, middleware *auth.Middleware, log *slog.Logger) *BackupsHandler {
	store := NewBackupStore(cfg.DataDir)
	return &BackupsHandler{
		gdb: gdb, cfg: cfg, gate: gate, store: store,
		restores:   NewRestoreManager(store, gdb, gate, log),
		middleware: middleware, log: log,
	}
}

// Restores exposes the staging manager (tests and main wiring).
func (h *BackupsHandler) Restores() *RestoreManager { return h.restores }

// Store exposes the backup store (tests and maintenance).
func (h *BackupsHandler) Store() *BackupStore { return h.store }

// supported reports whether file backups make sense for the configured DB.
func (h *BackupsHandler) supported() bool {
	return h.gdb != nil && h.gdb.Dialect().Name() == db.SQLiteDriver
}

// GetPage renders the admin backup page.
func (h *BackupsHandler) GetPage(w http.ResponseWriter, r *http.Request) {
	csrfToken := csrfFromRequest(h.middleware, w, r)
	data := map[string]any{
		"CSRFToken": csrfToken,
		"Nav":       "settings",
		"Title":     "Backups",
		"Supported": h.supported(),
		"Messages":  backupPageMessages(r),
	}
	if pending, err := h.store.ReadPending(); err == nil {
		data["Pending"] = pending
	}
	if h.supported() {
		if backups, err := h.store.List(); err == nil {
			data["Backups"] = backups
		} else {
			data["BackupsError"] = err.Error()
		}
	}
	if stale, err := ReadAuditAnchorStale(h.cfg.DataDir); err == nil && stale != nil {
		data["AnchorStale"] = stale
	}
	web.Render(w, r, "backups.html", data)
}

// backupPageMessages resolves the strings the backup page's inline script
// needs. Only js.* keys are bootstrapped into window.I18N, so server-rendered
// backup.* translations are passed as JSON instead.
func backupPageMessages(r *http.Request) map[string]string {
	keys := map[string]string{
		"created":         "backup.created",
		"createFailed":    "backup.createFailed",
		"deleted":         "backup.deleted",
		"deleteFailed":    "backup.deleteFailed",
		"deleteConfirm":   "backup.deleteConfirm",
		"restoreConfirm":  "backup.restoreConfirm",
		"restoreFailed":   "backup.restoreFailed",
		"cancelled":       "backup.cancelled",
		"cancelFailed":    "backup.cancelFailed",
		"forceRequired":   "backup.forceRequired",
		"restartRequired": "backup.restartRequired",
		"requestFailed":   "backup.requestFailed",
		"noSelection":     "backup.noSelection",
	}
	out := make(map[string]string, len(keys))
	tr := i18n.FromContext(r)
	for name, key := range keys {
		if tr != nil {
			out[name] = tr.T(key)
		} else {
			out[name] = key
		}
	}
	return out
}

// List handles GET /api/backups.
func (h *BackupsHandler) List(w http.ResponseWriter, r *http.Request) {
	if !h.supported() {
		respondJSON(w, http.StatusOK, map[string]any{"supported": false, "backups": []BackupInfo{}})
		return
	}
	backups, err := h.store.List()
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	pending, _ := h.store.ReadPending()
	respondJSON(w, http.StatusOK, map[string]any{
		"supported": h.supported(), "backups": backups,
		"pending": pending, "maintenance": h.gate.Active(),
	})
}

// Create handles POST /api/backups.
func (h *BackupsHandler) Create(w http.ResponseWriter, r *http.Request) {
	if !h.supported() {
		respondJSON(w, http.StatusConflict, map[string]string{"error": ErrBackupsUnsupported.Error()})
		return
	}
	info, err := h.store.Create(h.gdb, "")
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	h.audit(r, AuditBackupCreated, map[string]any{
		"file": info.Name, "size": info.Size, "schema_version": info.SchemaVersion,
	})
	respondJSON(w, http.StatusCreated, info)
}

// Download handles GET /api/backups/{name}. The file is audited and streamed
// with a no-store, attachment response.
func (h *BackupsHandler) Download(w http.ResponseWriter, r *http.Request) {
	if !h.supported() {
		respondJSON(w, http.StatusConflict, map[string]string{"error": ErrBackupsUnsupported.Error()})
		return
	}
	name := r.PathValue("name")
	f, fi, err := h.store.Open(name)
	if err != nil {
		status := http.StatusNotFound
		if errors.Is(err, ErrInvalidBackupName) {
			status = http.StatusBadRequest
		}
		respondJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	defer f.Close()
	info := BackupInfo{Name: name, Size: fi.Size(), ModTime: fi.ModTime().UTC()}
	if inspected, err := h.store.Inspect(name); err == nil {
		info = inspected
	}
	h.audit(r, AuditBackupDownloaded, map[string]any{
		"file": name, "size": info.Size, "schema_version": info.SchemaVersion,
	})
	w.Header().Set("Content-Type", "application/vnd.sqlite3")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

// Delete handles DELETE /api/backups/{name}.
func (h *BackupsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	if !h.supported() {
		respondJSON(w, http.StatusConflict, map[string]string{"error": ErrBackupsUnsupported.Error()})
		return
	}
	name := r.PathValue("name")
	info := BackupInfo{Name: name}
	if inspected, err := h.store.Inspect(name); err == nil {
		info = inspected
	}
	if err := h.store.Delete(name); err != nil {
		status := http.StatusNotFound
		if errors.Is(err, ErrInvalidBackupName) {
			status = http.StatusBadRequest
		}
		respondJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	h.audit(r, AuditBackupDeleted, map[string]any{
		"file": name, "size": info.Size, "schema_version": info.SchemaVersion,
	})
	w.WriteHeader(http.StatusNoContent)
}

// RestoreStatus handles GET /api/backups/restore. It stays available in
// maintenance mode so the UI can show the pending banner.
func (h *BackupsHandler) RestoreStatus(w http.ResponseWriter, r *http.Request) {
	pending, err := h.store.ReadPending()
	if errors.Is(err, os.ErrNotExist) {
		respondJSON(w, http.StatusOK, map[string]any{"pending": false, "maintenance": h.gate.Active()})
		return
	}
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"pending": true, "restore": pending, "maintenance": h.gate.Active()})
}

// CancelRestore handles DELETE /api/backups/restore.
func (h *BackupsHandler) CancelRestore(w http.ResponseWriter, r *http.Request) {
	pending, _ := h.store.ReadPending()
	if err := h.restores.Cancel(); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	details := map[string]any{}
	if pending != nil {
		details["file"] = pending.Staged
		details["schema_version"] = pending.SchemaVersion
	}
	h.audit(r, AuditBackupRestoreCancelled, details)
	w.WriteHeader(http.StatusNoContent)
}

// Restore handles POST /api/backups/restore (admin + CSRF + password re-auth).
// It validates an upload or a named local backup, stages it, enters maintenance
// mode and answers 202 restart_required.
func (h *BackupsHandler) Restore(w http.ResponseWriter, r *http.Request) {
	if !h.supported() {
		respondJSON(w, http.StatusConflict, map[string]string{"error": ErrBackupsUnsupported.Error()})
		return
	}
	if h.gate.Active() {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "a restore is already pending a restart"})
		return
	}
	maxBytes := MaxBackupUploadBytes()
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+restoreFormOverhead)
	var parseErr error
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		parseErr = r.ParseMultipartForm(8 << 20) // #nosec G120 -- r.Body is capped by http.MaxBytesReader just above
	} else {
		parseErr = r.ParseForm()
	}
	if parseErr != nil {
		var maxErr *http.MaxBytesError
		if errors.As(parseErr, &maxErr) {
			respondJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": fmt.Sprintf("backup exceeds the %d byte upload limit", maxBytes)})
			return
		}
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid restore request: " + parseErr.Error()})
		return
	}

	sess := auth.SessionFromContext(r)
	if sess == nil || sess.UserID == 0 {
		respondJSON(w, http.StatusUnauthorized, map[string]string{"error": "named user session required"})
		return
	}
	var user db.User
	if err := h.gdb.First(&user, sess.UserID).Error; err != nil || !auth.VerifyPassword(r.FormValue("password"), user.PasswordHash) {
		respondJSON(w, http.StatusBadRequest, map[string]string{"error": "password incorrect"})
		return
	}
	if r.FormValue("confirm") != "RESTORE" {
		respondJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": `type RESTORE to confirm`})
		return
	}
	force := parseFormBool(r.FormValue("force"))
	runningSchema, err := h.gdb.SchemaVersion()
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	sourceName, sourcePath, cleanup, err := h.restoreSource(r, maxBytes)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		var tooLarge *backupTooLargeError
		switch {
		case errors.As(err, &tooLarge):
			respondJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
		case errors.Is(err, ErrInvalidBackupName), errors.Is(err, os.ErrNotExist):
			respondJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		default:
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		}
		return
	}

	validation, err := ValidateBackup(sourcePath, RestoreValidationOptions{
		MaxSchemaVersion: runningSchema,
		OrganizationID:   sess.OrganizationID,
		CheckAuditChain:  true,
		Force:            force,
	})
	if err != nil {
		var forceable *ForceableValidationError
		if errors.As(err, &forceable) {
			respondJSON(w, http.StatusConflict, map[string]any{"error": forceable.Error(), "force_required": true})
			return
		}
		respondJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	pending, err := h.restores.Stage(sourcePath, validation.SchemaVersion, actorFromRequest(r), sess.OrganizationID)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	h.audit(r, AuditBackupRestoreStaged, map[string]any{
		"file": sourceName, "size": validation.Size,
		"sha256_prefix": hashPrefix(pending.SHA256), "schema_version": pending.SchemaVersion,
	})
	respondJSON(w, http.StatusAccepted, map[string]any{
		"status": "restart_required", "maintenance": true, "restore": pending,
		"warnings": validation.Warnings,
	})
}

// backupTooLargeError distinguishes an oversized upload from other bad input.
type backupTooLargeError struct{ max int64 }

func (e *backupTooLargeError) Error() string {
	return fmt.Sprintf("backup exceeds the %d byte upload limit", e.max)
}

// restoreSource returns the validated source file for an upload ("backup" file
// part) or a named local backup ("name" form field). The cleanup function is
// non-nil only for the temporary upload copy.
func (h *BackupsHandler) restoreSource(r *http.Request, maxBytes int64) (name, path string, cleanup func(), err error) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		file, header, fileErr := r.FormFile("backup")
		if fileErr == nil {
			defer file.Close()
			if err := h.store.Ensure(); err != nil {
				return "", "", nil, err
			}
			tmp, err := os.CreateTemp(h.store.Dir(), restoreUploadPrefix+"*.db")
			if err != nil {
				return "", "", nil, err
			}
			tmpName := tmp.Name()
			remove := func() { _ = os.Remove(tmpName) }
			n, copyErr := io.Copy(tmp, io.LimitReader(file, maxBytes+1))
			if syncErr := tmp.Sync(); copyErr == nil {
				copyErr = syncErr
			}
			if closeErr := tmp.Close(); copyErr == nil {
				copyErr = closeErr
			}
			if copyErr != nil {
				remove()
				return "", "", nil, copyErr
			}
			if n > maxBytes {
				remove()
				return "", "", nil, &backupTooLargeError{max: maxBytes}
			}
			name := filepath.Base(header.Filename)
			if name == "." || name == string(filepath.Separator) || name == "" {
				name = "upload"
			}
			return name, tmpName, remove, nil
		}
		if !errors.Is(fileErr, http.ErrMissingFile) {
			return "", "", nil, fileErr
		}
	}
	name = strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		return "", "", nil, errors.New("choose a backup file or an existing backup")
	}
	resolved, _, resolveErr := h.store.resolve(name)
	if resolveErr != nil {
		return "", "", nil, resolveErr
	}
	return name, resolved, nil, nil
}

// audit writes one enterprise audit row with only non-sensitive backup facts.
func (h *BackupsHandler) audit(r *http.Request, action string, details map[string]any) {
	if h.gdb == nil {
		return
	}
	orgID := uint(0)
	if sess := auth.SessionFromContext(r); sess != nil {
		orgID = sess.OrganizationID
	}
	entry := &db.EnterpriseAuditLog{
		OrganizationID: orgID,
		Actor:          actorFromRequest(r),
		Action:         action,
		ResourceType:   "backup",
		UserAgent:      r.UserAgent(),
		Details:        db.AuditDetails(details),
	}
	if h.middleware != nil {
		entry.IPAddress = h.middleware.ClientIP(r)
	}
	if err := h.gdb.AuditEnterprise(entry); err != nil && h.log != nil {
		h.log.Warn("backup audit write failed", "action", action, "err", err)
	}
}

func parseFormBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// AnchorStaleStatus handles GET /api/audit/anchor-stale.
func (h *BackupsHandler) AnchorStaleStatus(w http.ResponseWriter, r *http.Request) {
	marker, err := ReadAuditAnchorStale(h.cfg.DataDir)
	if err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if marker == nil {
		respondJSON(w, http.StatusOK, map[string]any{"stale": false})
		return
	}
	respondJSON(w, http.StatusOK, marker)
}

// AcknowledgeAnchorStale handles POST /api/audit/anchor-stale/ack. It writes a
// fresh anchor over the restored chain only if that chain verifies, then clears
// the stale marker; a broken chain keeps the warning in place.
func (h *BackupsHandler) AcknowledgeAnchorStale(w http.ResponseWriter, r *http.Request) {
	if _, err := h.gdb.WriteAuditAnchors(h.cfg.DataDir); err != nil {
		respondJSON(w, http.StatusConflict, map[string]string{"error": "cannot re-anchor: " + err.Error()})
		return
	}
	if err := ClearAuditAnchorStale(h.cfg.DataDir); err != nil {
		respondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Command mailhook-storage migrates stored EML objects between the local
// filesystem and an S3-compatible bucket, and verifies an existing copy.
//
// The database is never modified: object keys are identical on both backends,
// so scans.eml_path keeps pointing at the same key after the switch.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/storage"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "migrate":
		err = runMigrate(ctx, args)
	case "verify":
		err = runVerify(ctx, args)
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mailhook-storage:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  mailhook-storage migrate --from local --to s3 [--dry-run] [--delete-after] [--batch N]
  mailhook-storage verify  [--from local] [--to s3] [--batch N]

Connection settings come from the same environment as MailHook
(MAILHOOK_DATA_DIR, MAILHOOK_DB_*, MAILHOOK_S3_*). The database is only read.
`)
}

// flags shared by both subcommands.
type commonFlags struct {
	from  string
	to    string
	batch int
}

func parseCommon(fs *flag.FlagSet, args []string) (commonFlags, error) {
	var c commonFlags
	fs.StringVar(&c.from, "from", "local", "source backend (local|s3)")
	fs.StringVar(&c.to, "to", "s3", "destination backend (local|s3)")
	fs.IntVar(&c.batch, "batch", 500, "keyset page size")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if c.batch < 1 {
		return c, errors.New("--batch must be at least 1")
	}
	return c, nil
}

func runMigrate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "report planned work without writing or deleting")
	deleteAfter := fs.Bool("delete-after", false, "delete the source object after it is verified at the destination")
	common, err := parseCommon(fs, args)
	if err != nil {
		return err
	}

	log := newLogger()
	cfg, gdb, err := openEnv()
	if err != nil {
		return err
	}
	defer closeDB(gdb)
	release, err := lockStorage(gdb)
	if err != nil {
		return err
	}
	defer release() //nolint:errcheck

	src, dst, err := openStores(cfg, common.from, common.to)
	if err != nil {
		return err
	}
	stats, err := migrate(ctx, src, dst, &dbRowSource{gdb: gdb}, migrateOptions{
		DryRun:      *dryRun,
		DeleteAfter: *deleteAfter,
		BatchSize:   common.batch,
		Log:         log,
	})
	log.Info("migration finished", "rows", stats.Rows, "uploaded", stats.Uploaded,
		"already_present", stats.Present, "verified", stats.Verified, "deleted", stats.Deleted,
		"missing_source", stats.Missing, "failed", stats.Failed)
	return err
}

func runVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	common, err := parseCommon(fs, args)
	if err != nil {
		return err
	}
	log := newLogger()
	cfg, gdb, err := openEnv()
	if err != nil {
		return err
	}
	defer closeDB(gdb)
	release, err := lockStorage(gdb)
	if err != nil {
		return err
	}
	defer release() //nolint:errcheck

	src, dst, err := openStores(cfg, common.from, common.to)
	if err != nil {
		return err
	}
	stats, err := verifyMigration(ctx, src, dst, &dbRowSource{gdb: gdb}, verifyOptions{
		BatchSize: common.batch,
		Log:       log,
	})
	log.Info("verification finished", "rows", stats.Rows, "verified", stats.Verified,
		"missing_source", stats.Missing, "failed", stats.Failed)
	return err
}

func newLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// openEnv loads the MailHook configuration and opens the database read/write
// (the advisory lock needs a real connection; no row is ever written).
func openEnv() (*config.Config, *db.DB, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("load config: %w", err)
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
		return nil, nil, fmt.Errorf("open database: %w", err)
	}
	return cfg, gdb, nil
}

func closeDB(gdb *db.DB) {
	if sqlDB, err := gdb.DB.DB(); err == nil {
		_ = sqlDB.Close()
	}
}

// lockStorage serialises migration/verify against another instance (Postgres
// advisory lock; a no-op on SQLite's single-process file).
func lockStorage(gdb *db.DB) (func() error, error) {
	release, locked, err := gdb.TryLockSession("mailhook:storage-migrate")
	if err != nil {
		return nil, fmt.Errorf("acquire storage migration lock: %w", err)
	}
	if !locked {
		return nil, errors.New("another storage migration is already running")
	}
	return release, nil
}

// openStores builds the two object stores named on the command line.
func openStores(cfg *config.Config, from, to string) (storage.ObjectStore, storage.ObjectStore, error) {
	if from == to {
		return nil, nil, fmt.Errorf("--from and --to must differ (both %q)", from)
	}
	log := newLogger()
	open := func(name string) (storage.ObjectStore, error) {
		switch name {
		case "local":
			return storage.NewFSObjectStore(cfg.DataDir, log)
		case "s3":
			return storage.NewS3ObjectStore(storage.S3Config{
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
		default:
			return nil, fmt.Errorf("unknown backend %q (want local or s3)", name)
		}
	}
	src, err := open(from)
	if err != nil {
		return nil, nil, err
	}
	dst, err := open(to)
	if err != nil {
		return nil, nil, err
	}
	return src, dst, nil
}

// scanRow is the only database data the migration needs.
type scanRow struct {
	ID      uint
	EMLPath string
}

// rowIter yields scans in primary-key order (keyset pagination, resumable and
// stable while new scans are inserted).
type rowIter interface {
	Next(ctx context.Context, afterID uint, limit int) ([]scanRow, error)
}

type dbRowSource struct {
	gdb *db.DB
}

func (d *dbRowSource) Next(ctx context.Context, afterID uint, limit int) ([]scanRow, error) {
	var rows []scanRow
	err := d.gdb.WithContext(ctx).Model(&db.Scan{}).
		Select("id, eml_path").
		Where("eml_path <> '' AND id > ?", afterID).
		Order("id ASC").
		Limit(limit).
		Scan(&rows).Error
	return rows, err
}

type migrateOptions struct {
	DryRun      bool
	DeleteAfter bool
	BatchSize   int
	Log         *slog.Logger
}

type migrateStats struct {
	Rows     int
	Uploaded int
	Present  int
	Verified int
	Deleted  int
	Missing  int
	Failed   int
}

// migrate copies every referenced EML to dst, verifying size and SHA-256, and
// optionally deletes the source copy afterwards. It is resumable: existing
// verified objects are skipped, so an interrupted run can simply be repeated.
func migrate(ctx context.Context, src, dst storage.ObjectStore, rows rowIter, opts migrateOptions) (migrateStats, error) {
	var stats migrateStats
	after := uint(0)
	for {
		batch, err := rows.Next(ctx, after, opts.BatchSize)
		if err != nil {
			return stats, fmt.Errorf("load scans after id %d: %w", after, err)
		}
		if len(batch) == 0 {
			break
		}
		for _, row := range batch {
			after = row.ID
			stats.Rows++
			verified, err := migrateOne(ctx, src, dst, row.EMLPath, opts, &stats)
			switch {
			case err != nil:
				stats.Failed++
				opts.Log.Error("eml migration failed", "scan_id", row.ID, "key", row.EMLPath, "err", err)
			case verified:
				stats.Verified++
			}
			if opts.Log != nil && stats.Rows%opts.BatchSize == 0 {
				opts.Log.Info("migration progress", "rows", stats.Rows, "uploaded", stats.Uploaded,
					"present", stats.Present, "verified", stats.Verified, "deleted", stats.Deleted,
					"missing", stats.Missing, "failed", stats.Failed)
			}
		}
	}
	if stats.Failed > 0 {
		return stats, fmt.Errorf("%d EML(s) failed; the source copies were kept", stats.Failed)
	}
	return stats, nil
}

// migrateOne handles one referenced object and reports whether the destination
// copy is verified.
func migrateOne(ctx context.Context, src, dst storage.ObjectStore, key string, opts migrateOptions, stats *migrateStats) (bool, error) {
	srcInfo, err := src.Stat(ctx, key)
	if err != nil {
		if errors.Is(err, storage.ErrObjectNotFound) {
			stats.Missing++
			opts.Log.Warn("source EML missing; leaving the DB row untouched", "key", key)
			return false, nil
		}
		return false, err
	}
	if opts.DryRun {
		if _, err := dst.Stat(ctx, key); err == nil {
			opts.Log.Info("dry-run: present, would verify", "key", key)
			return false, nil
		}
		opts.Log.Info("dry-run: would upload", "key", key, "size", srcInfo.Size)
		if opts.DeleteAfter {
			opts.Log.Info("dry-run: would delete source after verification", "key", key)
		}
		return false, nil
	}

	sum, size, err := hashObject(ctx, src, key)
	if err != nil {
		return false, fmt.Errorf("hash source: %w", err)
	}
	if size != srcInfo.Size {
		return false, fmt.Errorf("source size changed while hashing: stat %d, read %d", srcInfo.Size, size)
	}

	dstInfo, dstErr := dst.Stat(ctx, key)
	switch {
	case dstErr == nil:
		if dstInfo.Size != size {
			return false, fmt.Errorf("destination exists with different size: got %d want %d", dstInfo.Size, size)
		}
		if got := dstInfo.Metadata["sha256"]; got != "" && got != sum {
			return false, fmt.Errorf("destination checksum metadata mismatch")
		}
		if err := verifyObject(ctx, dst, key, size, sum); err != nil {
			return false, err
		}
		stats.Present++
	case errors.Is(dstErr, storage.ErrObjectNotFound):
		if err := uploadObject(ctx, src, dst, key, size, sum); err != nil {
			return false, fmt.Errorf("upload: %w", err)
		}
		if err := verifyObject(ctx, dst, key, size, sum); err != nil {
			return false, fmt.Errorf("verify after upload: %w", err)
		}
		stats.Uploaded++
	default:
		return false, dstErr
	}

	if opts.DeleteAfter {
		if err := src.Delete(ctx, key); err != nil {
			return true, fmt.Errorf("delete source after verification: %w", err)
		}
		stats.Deleted++
	}
	return true, nil
}

// hashObject streams an object through SHA-256.
func hashObject(ctx context.Context, store storage.ObjectStore, key string) (string, int64, error) {
	rc, err := store.Get(ctx, key)
	if err != nil {
		return "", 0, err
	}
	defer rc.Close() //nolint:errcheck
	h := sha256.New()
	n, err := io.Copy(h, rc)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// uploadObject streams the source object into the destination with its SHA-256
// recorded as user metadata, so later verification needs only a Stat.
func uploadObject(ctx context.Context, src, dst storage.ObjectStore, key string, size int64, sum string) error {
	rc, err := src.Get(ctx, key)
	if err != nil {
		return err
	}
	defer rc.Close() //nolint:errcheck
	return dst.Put(ctx, key, rc, size, storage.PutOptions{
		ContentType: "message/rfc822",
		IfAbsent:    true,
		Metadata:    map[string]string{"sha256": sum},
	})
}

// verifyObject checks the destination by Stat size plus a checksum: metadata
// when the upload recorded one, otherwise by streaming and hashing the object.
func verifyObject(ctx context.Context, dst storage.ObjectStore, key string, wantSize int64, wantSum string) error {
	info, err := dst.Stat(ctx, key)
	if err != nil {
		return err
	}
	if info.Size != wantSize {
		return fmt.Errorf("destination size mismatch: got %d want %d", info.Size, wantSize)
	}
	if got := info.Metadata["sha256"]; got != "" {
		if got != wantSum {
			return fmt.Errorf("destination checksum metadata mismatch: got %s want %s", got, wantSum)
		}
		return nil
	}
	got, _, err := hashObject(ctx, dst, key)
	if err != nil {
		return fmt.Errorf("hash destination: %w", err)
	}
	if got != wantSum {
		return fmt.Errorf("destination checksum mismatch: got %s want %s", got, wantSum)
	}
	return nil
}

type verifyOptions struct {
	BatchSize int
	Log       *slog.Logger
}

type verifyStats struct {
	Rows     int
	Verified int
	Missing  int
	Failed   int
}

// verifyMigration re-checks every referenced EML that exists at the source.
func verifyMigration(ctx context.Context, src, dst storage.ObjectStore, rows rowIter, opts verifyOptions) (verifyStats, error) {
	var stats verifyStats
	after := uint(0)
	for {
		batch, err := rows.Next(ctx, after, opts.BatchSize)
		if err != nil {
			return stats, fmt.Errorf("load scans after id %d: %w", after, err)
		}
		if len(batch) == 0 {
			break
		}
		for _, row := range batch {
			after = row.ID
			stats.Rows++
			if _, err := src.Stat(ctx, row.EMLPath); err != nil {
				if errors.Is(err, storage.ErrObjectNotFound) {
					stats.Missing++
					opts.Log.Warn("source EML missing; cannot verify", "scan_id", row.ID, "key", row.EMLPath)
					continue
				}
				stats.Failed++
				opts.Log.Error("source stat failed", "scan_id", row.ID, "key", row.EMLPath, "err", err)
				continue
			}
			sum, size, err := hashObject(ctx, src, row.EMLPath)
			if err != nil {
				stats.Failed++
				opts.Log.Error("source hash failed", "scan_id", row.ID, "key", row.EMLPath, "err", err)
				continue
			}
			if err := verifyObject(ctx, dst, row.EMLPath, size, sum); err != nil {
				stats.Failed++
				opts.Log.Error("verification failed", "scan_id", row.ID, "key", row.EMLPath, "err", err)
				continue
			}
			stats.Verified++
			if stats.Rows%opts.BatchSize == 0 {
				opts.Log.Info("verification progress", "rows", stats.Rows, "verified", stats.Verified,
					"missing", stats.Missing, "failed", stats.Failed)
			}
		}
	}
	if stats.Failed > 0 {
		return stats, fmt.Errorf("%d EML(s) failed verification", stats.Failed)
	}
	return stats, nil
}

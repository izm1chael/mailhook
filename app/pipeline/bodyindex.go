package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-message"
	"github.com/emersion/go-message/mail"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/util"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	// bodyIndexBatchSize bounds one pending-scan query so a large backlog is
	// processed in resumable chunks instead of one unbounded result set.
	bodyIndexBatchSize = 200
	// bodyIndexPause keeps the backfill from saturating the database and the
	// disk while live mail keeps flowing.
	bodyIndexPause = 200 * time.Millisecond
	// bodyIndexLockKey serializes backfills across instances (Postgres
	// advisory lock; a no-op on single-process SQLite).
	bodyIndexLockKey = "mailhook:body-index"
	// bodyIndexMaxEMLBytes bounds which stored EMLs the backfill touches.
	// Parsing is streamed, but an absurdly large message still costs time for
	// little investigative value.
	bodyIndexMaxEMLBytes = 64 << 20
	// Backfill body-part caps mirror ParseMessage: 20 MB aggregate inline
	// body, 10 MB per part.
	bodyBackfillMaxTotalBytes = 20 << 20
	bodyBackfillMaxPartBytes  = 10 << 20
)

// Body-index backfill errors. Both leave the run resumable: already indexed
// rows are skipped on the next start.
var (
	ErrBodyIndexRunning = errors.New("body index backfill is already running")
	ErrBodyIndexLocked  = errors.New("body index backfill is running in another instance")
)

// BodyIndexStatus is the admin status snapshot of the body-index backfill.
type BodyIndexStatus struct {
	Running    bool       `json:"running"`
	Processed  int        `json:"processed"`
	Indexed    int        `json:"indexed"`
	Empty      int        `json:"empty"`
	Missing    int        `json:"missing"`
	Failed     int        `json:"failed"`
	Remaining  int64      `json:"remaining"`
	MaxBytes   int        `json:"max_bytes"`     // content cap per message
	MaxEMLSize int64      `json:"max_eml_bytes"` // stored EML size cap
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
}

// BodyIndexer backfills db.ScanBody rows from stored EML files. It is
// resumable: a scan that already has a scan_bodies row (including a marker for
// a missing or empty body) is never revisited, so a restart continues where the
// last run stopped. One instance runs at a time per database via an advisory
// lock on Postgres and the in-process guard on SQLite.
type BodyIndexer struct {
	gdb   *db.DB
	store storage.EMLStore
	cfg   *config.Config
	log   *slog.Logger

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	release func() error
	done    chan struct{}
	stats   BodyIndexStatus

	// pause and maxEMLBytes are fields so tests can shrink them.
	pause       time.Duration
	maxEMLBytes int64
}

// NewBodyIndexer creates a body-index backfill worker.
func NewBodyIndexer(gdb *db.DB, store storage.EMLStore, cfg *config.Config, log *slog.Logger) *BodyIndexer {
	return &BodyIndexer{
		gdb: gdb, store: store, cfg: cfg, log: log,
		pause:       bodyIndexPause,
		maxEMLBytes: bodyIndexMaxEMLBytes,
	}
}

func (b *BodyIndexer) maxContentBytes() int {
	if b.cfg == nil {
		return config.DefaultBodyIndexMaxBytes
	}
	return b.cfg.Hot().BodyIndexMaxBytes
}

// Start launches the backfill in the background. It returns the initial
// status; ctx only bounds the run (cancel it through Stop as well). A second
// concurrent start, locally or on another instance, returns
// ErrBodyIndexRunning/ErrBodyIndexLocked.
func (b *BodyIndexer) Start(ctx context.Context) (BodyIndexStatus, error) {
	if b == nil || b.gdb == nil || b.store == nil {
		return BodyIndexStatus{}, errors.New("body index backfill is not configured")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running {
		return b.stats, ErrBodyIndexRunning
	}
	release, locked, err := b.gdb.TryLockSession(bodyIndexLockKey)
	if err != nil {
		return b.stats, fmt.Errorf("body index lock: %w", err)
	}
	if !locked {
		return b.stats, ErrBodyIndexLocked
	}
	runCtx, cancel := context.WithCancel(ctx)
	now := time.Now().UTC()
	b.running = true
	b.cancel = cancel
	b.release = release
	b.done = make(chan struct{})
	b.stats = BodyIndexStatus{
		Running:    true,
		MaxBytes:   b.maxContentBytes(),
		MaxEMLSize: b.maxEMLBytes,
		StartedAt:  &now,
	}
	go b.run(runCtx)
	return b.stats, nil
}

// Stop cancels a running backfill and waits (bounded) for it to release its
// lock. It is safe when nothing is running.
func (b *BodyIndexer) Stop() {
	if b == nil {
		return
	}
	b.mu.Lock()
	cancel, done := b.cancel, b.done
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
	}
}

// Status returns a snapshot plus the live number of remaining candidates.
func (b *BodyIndexer) Status() BodyIndexStatus {
	if b == nil {
		return BodyIndexStatus{}
	}
	b.mu.Lock()
	status := b.stats
	b.mu.Unlock()
	status.Remaining = b.remaining()
	return status
}

func (b *BodyIndexer) remaining() int64 {
	if b.gdb == nil {
		return 0
	}
	var n int64
	err := b.gdb.Model(&db.Scan{}).
		Joins("LEFT JOIN scan_bodies ON scan_bodies.scan_id = scans.id").
		Where("scans.eml_path <> '' AND scans.size_bytes <= ? AND scan_bodies.scan_id IS NULL", b.maxEMLBytes).
		Count(&n).Error
	if err != nil {
		return 0
	}
	return n
}

// run drains the pending queue in batches until empty or cancelled, then
// releases the advisory lock and publishes the final status.
func (b *BodyIndexer) run(ctx context.Context) {
	defer func() {
		if b.release != nil {
			if err := b.release(); err != nil && b.log != nil {
				b.log.Warn("body index lock release failed", "err", err)
			}
		}
		now := time.Now().UTC()
		b.mu.Lock()
		b.running = false
		b.cancel = nil
		b.release = nil
		done := b.done
		b.done = nil
		b.stats.Running = false
		b.stats.FinishedAt = &now
		b.mu.Unlock()
		if done != nil {
			close(done)
		}
	}()

	for ctx.Err() == nil {
		rows, err := b.pending()
		if err != nil {
			b.recordError(err)
			return
		}
		if len(rows) == 0 {
			return
		}
		for _, row := range rows {
			if ctx.Err() != nil {
				return
			}
			if err := b.indexOne(ctx, row); err != nil {
				b.recordError(err)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(b.pause):
			}
		}
	}
}

// pendingBody is one scan awaiting body extraction.
type pendingBody struct {
	ID             uint
	EMLPath        string
	OrganizationID uint
}

func (b *BodyIndexer) pending() ([]pendingBody, error) {
	var rows []pendingBody
	err := b.gdb.Model(&db.Scan{}).
		Select("scans.id, scans.eml_path, scans.organization_id").
		Joins("LEFT JOIN scan_bodies ON scan_bodies.scan_id = scans.id").
		Where("scans.eml_path <> '' AND scans.size_bytes <= ? AND scan_bodies.scan_id IS NULL", b.maxEMLBytes).
		Order("scans.id ASC").
		Limit(bodyIndexBatchSize).
		Scan(&rows).Error
	return rows, err
}

// indexOne extracts one stored EML and persists its body row. A file that
// cannot be opened becomes a "missing" marker, an unreadable body an "empty"
// marker: both stop the row from being retried forever.
func (b *BodyIndexer) indexOne(ctx context.Context, row pendingBody) error {
	body := &db.ScanBody{
		ScanID:         row.ID,
		OrganizationID: row.OrganizationID,
		IndexedAt:      time.Now().UTC(),
	}
	rc, err := b.store.Open(ctx, row.EMLPath)
	if err != nil {
		// An unreachable backend must not be recorded as a permanently
		// missing EML: abort the run and resume when S3 is back.
		if errors.Is(err, storage.ErrUnavailable) {
			return fmt.Errorf("open scan %d eml: %w", row.ID, err)
		}
		body.Extractor = db.BodyExtractorMissing
		if err := b.persist(body); err != nil {
			return err
		}
		b.count(func(s *BodyIndexStatus) { s.Missing++ })
		return nil
	}
	text, html, _ := readBodies(rc)
	if err := rc.Close(); err != nil && b.log != nil {
		b.log.Debug("body index eml close failed", "path", row.EMLPath, "err", err)
	}
	content, truncated, hasHTML := util.ExtractBodyText(text, html, b.maxContentBytes())
	body.Content, body.ContentBytes = content, len(content)
	body.Truncated, body.HasHTML = truncated, hasHTML
	body.Extractor = db.BodyExtractorV1
	if content == "" {
		body.Extractor = db.BodyExtractorEmpty
	}
	if err := b.persist(body); err != nil {
		return err
	}
	b.count(func(s *BodyIndexStatus) {
		s.Indexed++
		if body.Extractor == db.BodyExtractorEmpty {
			s.Empty++
		}
	})
	return nil
}

func (b *BodyIndexer) persist(body *db.ScanBody) error {
	err := b.gdb.Write(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "scan_id"}},
			UpdateAll: true,
		}).Create(body).Error
	})
	if err != nil {
		b.count(func(s *BodyIndexStatus) { s.Failed++ })
		return fmt.Errorf("index scan %d body: %w", body.ScanID, err)
	}
	return nil
}

func (b *BodyIndexer) count(fn func(*BodyIndexStatus)) {
	b.mu.Lock()
	b.stats.Processed++
	fn(&b.stats)
	b.mu.Unlock()
}

func (b *BodyIndexer) recordError(err error) {
	if b.log != nil {
		b.log.Warn("body index backfill stopped", "err", err)
	}
	b.mu.Lock()
	b.stats.LastError = err.Error()
	b.mu.Unlock()
}

// readBodies walks a streamed RFC822 message and returns its inline text and
// HTML parts under the same caps ParseMessage applies. A malformed message
// yields whatever parts were readable; only an unreadable stream reports err.
func readBodies(r io.Reader) (text, html string, hadErr bool) {
	mr, err := mail.CreateReader(r)
	if err != nil && !message.IsUnknownCharset(err) && !message.IsUnknownEncoding(err) {
		return "", "", true
	}
	var total int64
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			hadErr = true
			if part == nil {
				// go-message keeps the failed reader in place; retrying would
				// loop forever on truncated input.
				break
			}
		}
		inline, ok := part.Header.(*mail.InlineHeader)
		if !ok {
			continue
		}
		remaining := int64(bodyBackfillMaxTotalBytes) - total
		if remaining <= 0 {
			continue
		}
		contentType, _, _ := inline.ContentType()
		body, _ := io.ReadAll(io.LimitReader(part.Body, min(int64(bodyBackfillMaxPartBytes), remaining)))
		total += int64(len(body))
		switch {
		case strings.HasPrefix(contentType, "text/plain"):
			text += string(body)
		case strings.HasPrefix(contentType, "text/html"):
			html += string(body)
		}
	}
	return text, html, hadErr
}

// indexScanBody is the pipeline hook: after a scan row is persisted, extract
// its body text and upsert db.ScanBody. Best-effort by contract: a failure is
// logged and never changes the verdict, provider action or message flow.
func (p *Pipeline) indexScanBody(scan *db.Scan, email *Email, log *slog.Logger) {
	if p == nil || p.gdb == nil || p.cfg == nil || scan == nil || scan.ID == 0 || email == nil {
		return
	}
	hot := p.cfg.Hot()
	if !hot.BodyIndexEnabled {
		return
	}
	// The body index follows the EML lifetime: when the raw message was not
	// retained (clean-retain disabled or a failed write) there is nothing for
	// retention to keep in sync, so no body row is stored.
	if scan.EMLPath == "" {
		return
	}
	content, truncated, hasHTML := util.ExtractBodyText(email.TextBody, email.HTMLBody, hot.BodyIndexMaxBytes)
	body := &db.ScanBody{
		ScanID:         scan.ID,
		OrganizationID: scan.OrganizationID,
		Content:        content,
		ContentBytes:   len(content),
		Truncated:      truncated,
		HasHTML:        hasHTML,
		Extractor:      db.BodyExtractorV1,
		IndexedAt:      time.Now().UTC(),
	}
	if content == "" {
		body.Extractor = db.BodyExtractorEmpty
	}
	if err := p.gdb.Write(func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "scan_id"}},
			UpdateAll: true,
		}).Create(body).Error
	}); err != nil {
		log.Warn("body index upsert failed", "scan_id", scan.ID, "err", err)
	}
}

package db

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// Cross-replica dashboard delivery constants.
const (
	// SSEChannel is the Postgres NOTIFY channel. It carries only the
	// sse_events row id: a NOTIFY payload is capped at 8000 bytes while one
	// scan event can be a whole Scan row.
	SSEChannel = "mailhook_sse"
	// SSEMaxPayloadBytes bounds one event (256 KiB). Publishers truncate
	// deterministically with BoundSSEPayload, so a single scan can never
	// bloat the delivery table or a slow dashboard client.
	SSEMaxPayloadBytes = 256 << 10
	// SSEEventRetention is how long published events stay readable. It only
	// has to outlive a listener outage; a replica down longer loses the
	// intermediate events and resumes at the next row.
	SSEEventRetention = time.Hour
	// sseCatchUpInterval is both the notification-free poll cadence and the
	// reconnect delay. A missed NOTIFY costs at most this much latency.
	sseCatchUpInterval = 2 * time.Second
	// sseCatchUpBatch bounds one catch-up query.
	sseCatchUpBatch = 100
	// sseConnectTimeout bounds one listener connect attempt so an
	// unreachable database cannot stall the reconnect loop.
	sseConnectTimeout = 5 * time.Second
)

// SSEBroadcaster is the local dashboard fan-out. *web.SSEHub satisfies it.
type SSEBroadcaster interface {
	Broadcast(data []byte)
}

// SSEBusHealth is the bus state exposed on /health.
type SSEBusHealth struct {
	ListenerConnected bool   `json:"listener_connected"`
	LastEventID       uint64 `json:"last_event_id"`
}

// SSEBus is the cross-replica dashboard event bus. Producers hand it the exact
// SSE payload they used to broadcast in-process. On Postgres it appends the
// payload to sse_events and NOTIFYs only the new row id; a listener on every
// replica reads the rows and fans them out to its local hub. On SQLite there is
// one process, so it is a pass-through to the hub with no table writes.
//
// Delivery is at-least-once: a NOTIFY is only a wake-up, the table is the
// queue, and the 2s tick recovers missed notifications. Duplicates are
// harmless because clients already tolerate repeated scan payloads.
type SSEBus struct {
	gdb      *DB
	hub      SSEBroadcaster
	log      *slog.Logger
	dsn      string
	postgres bool

	mu        sync.Mutex
	lastID    uint64
	connected bool
	listener  *pgx.Conn
}

// NewSSEBus creates a bus delivering into hub. log may be nil.
func NewSSEBus(gdb *DB, hub SSEBroadcaster, log *slog.Logger) *SSEBus {
	if log == nil {
		log = slog.Default()
	}
	b := &SSEBus{gdb: gdb, hub: hub, log: log}
	if gdb != nil && IsPostgres(gdb.DB) {
		b.postgres = true
		if d, ok := gdb.Dialector.(*postgres.Dialector); ok && d.Config != nil {
			b.dsn = d.Config.DSN
		}
	}
	return b
}

// Publish delivers one event. orgID 0 means system-wide (stored as NULL). On
// Postgres the row and its NOTIFY are written in one transaction, so a
// delivered notification always names a committed row.
func (b *SSEBus) Publish(ctx context.Context, orgID uint, payload []byte) error {
	if b == nil {
		return nil
	}
	payload = BoundSSEPayload(payload, SSEMaxPayloadBytes)
	if !b.postgres {
		b.hub.Broadcast(payload)
		return nil
	}
	event := SSEEvent{Payload: payload, CreatedAt: time.Now()}
	if orgID != 0 {
		org := orgID
		event.OrganizationID = &org
	}
	return b.gdb.Write(func(tx *gorm.DB) error {
		tx = tx.WithContext(ctx)
		if err := tx.Create(&event).Error; err != nil {
			return err
		}
		return tx.Exec("SELECT pg_notify(?, ?)", SSEChannel, strconv.FormatUint(event.ID, 10)).Error
	})
}

// Broadcast implements the producers' existing SSEBroadcaster interface on top
// of Publish. Wiring the bus in place of the hub therefore routes every
// producer (pipeline, sandbox worker, retro scanner, ATO alerts) through the
// durable path without touching them. The organization comes from the payload
// envelope, the same field the per-connection filter reads.
func (b *SSEBus) Broadcast(data []byte) {
	if b == nil {
		return
	}
	if err := b.Publish(context.Background(), ssePayloadOrgID(data), data); err != nil {
		b.log.Warn("sse publish failed; delivering to this replica only", "err", err)
		b.hub.Broadcast(BoundSSEPayload(data, SSEMaxPayloadBytes))
	}
}

// ssePayloadOrgID extracts the owning organization from a broadcast payload.
// Payloads without a top-level OrganizationID (for example ATO alerts, whose
// event is nested) are system-wide and stored with a NULL organization.
func ssePayloadOrgID(data []byte) uint {
	var envelope struct {
		OrganizationID *uint `json:"OrganizationID"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil || envelope.OrganizationID == nil {
		return 0
	}
	return *envelope.OrganizationID
}

// Run delivers events to the local hub until ctx is cancelled. On SQLite it
// returns immediately: Publish already fans out in-process.
func (b *SSEBus) Run(ctx context.Context) {
	if b == nil || !b.postgres {
		return
	}
	b.initLastID(ctx)
	for ctx.Err() == nil {
		err := b.listen(ctx)
		if ctx.Err() != nil {
			return
		}
		b.setConnected(false)
		if err != nil {
			b.log.Warn("sse bus listener failed; polling until it reconnects", "err", err)
		}
		// Fallback polling: LISTEN is unavailable (or just dropped), but the
		// table still delivers events at the tick cadence.
		b.poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(sseCatchUpInterval):
		}
	}
}

// initLastID skips events published before this replica started: a fresh
// dashboard wants live events, not an hour of stale ones. Reconnects do not
// re-initialize, so everything missed in between is caught up from lastID.
func (b *SSEBus) initLastID(ctx context.Context) {
	var maxID uint64
	if err := b.gdb.WithContext(ctx).Model(&SSEEvent{}).
		Select("COALESCE(MAX(id), 0)").Scan(&maxID).Error; err != nil {
		b.log.Warn("sse bus could not read the last event id; starting from zero", "err", err)
		return
	}
	b.mu.Lock()
	if b.lastID < maxID {
		b.lastID = maxID
	}
	b.mu.Unlock()
}

// listen holds one dedicated LISTEN connection. It returns on connection loss
// (the caller reconnects) or when ctx is cancelled.
func (b *SSEBus) listen(ctx context.Context) error {
	if b.dsn == "" {
		return errors.New("postgres DSN unavailable")
	}
	connectCtx, cancel := context.WithTimeout(ctx, sseConnectTimeout)
	conn, err := pgx.Connect(connectCtx, b.dsn)
	cancel()
	if err != nil {
		return err
	}
	defer conn.Close(context.Background()) //nolint:errcheck

	if _, err := conn.Exec(ctx, "LISTEN "+SSEChannel); err != nil {
		return err
	}
	b.mu.Lock()
	b.listener = conn
	b.connected = true
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		if b.listener == conn {
			b.listener = nil
		}
		b.connected = false
		b.mu.Unlock()
	}()

	// Catch up on rows written between the stored lastID and LISTEN, then wait
	// for notifications with a periodic tick so a missed NOTIFY is recovered.
	if err := b.drain(ctx); err != nil {
		return err
	}
	for {
		waitCtx, waitCancel := context.WithTimeout(ctx, sseCatchUpInterval)
		_, err := conn.WaitForNotification(waitCtx)
		waitCancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := b.drain(ctx); err != nil {
			return err
		}
	}
}

// poll drains once while LISTEN is unavailable. Delivery continues through the
// ordinary pool, so a broken listener never silences the dashboard.
func (b *SSEBus) poll(ctx context.Context) {
	if err := b.drain(ctx); err != nil && ctx.Err() == nil {
		b.log.Warn("sse bus poll failed", "err", err)
	}
}

// drain broadcasts every committed event after lastID in id order and advances
// lastID past each one. It is only called from the listener goroutine.
func (b *SSEBus) drain(ctx context.Context) error {
	for {
		last := b.LastID()
		var events []SSEEvent
		if err := b.gdb.WithContext(ctx).
			Where("id > ?", last).Order("id ASC").Limit(sseCatchUpBatch).
			Find(&events).Error; err != nil {
			return err
		}
		for i := range events {
			b.hub.Broadcast(events[i].Payload)
			b.advance(events[i].ID)
		}
		if len(events) < sseCatchUpBatch {
			return nil
		}
	}
}

// LastID is the highest event id delivered to this replica's hub.
func (b *SSEBus) LastID() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lastID
}

func (b *SSEBus) advance(id uint64) {
	b.mu.Lock()
	if id > b.lastID {
		b.lastID = id
	}
	b.mu.Unlock()
}

func (b *SSEBus) setConnected(connected bool) {
	b.mu.Lock()
	b.connected = connected
	b.mu.Unlock()
}

// Health reports listener state for /health. On SQLite the in-process bus is
// always healthy (there is nothing to listen to).
func (b *SSEBus) Health() SSEBusHealth {
	if b == nil {
		return SSEBusHealth{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return SSEBusHealth{ListenerConnected: !b.postgres || b.connected, LastEventID: b.lastID}
}

// PurgeOldSSEEvents deletes events older than cutoff and returns the count.
// Only the maintenance leader calls it: rows are a delivery buffer, not
// history.
func PurgeOldSSEEvents(gdb *DB, cutoff time.Time) (int64, error) {
	var deleted int64
	err := gdb.Write(func(tx *gorm.DB) error {
		res := tx.Where("created_at < ?", cutoff).Delete(&SSEEvent{})
		deleted = res.RowsAffected
		return res.Error
	})
	return deleted, err
}

// sseDroppableFields are the Scan columns carrying unbounded scanner JSON.
// They are the first thing truncation removes: identity and verdict fields are
// what the dashboard needs to refresh a row, the detail blobs can be refetched.
var sseDroppableFields = []string{
	"RspamdSymbols", "YARAMatches", "URLHits", "ResolvedURLHits", "Attachments",
	"IPReputation", "VTResults", "MBResults", "NRDHits", "HTMLSmugglingHits",
	"HiddenTextHits", "AttachmentFindings", "PDFFindings", "PDFQRHits",
	"BarcodeHits", "SandboxResults", "ScannedURLs", "DetectionSignals",
	"PolicyMatches", "HeadlessResults",
}

// BoundSSEPayload returns payload unchanged when it fits in limit. Otherwise it
// drops the largest scanner JSON fields first (ties by field name, so the same
// input always yields the same output), retrying after each drop, and sets a
// truncation marker. OrganizationID is never dropped: the per-connection
// filter depends on it, and losing it would leak the event to every tenant.
func BoundSSEPayload(payload []byte, limit int) []byte {
	if limit <= 0 {
		limit = SSEMaxPayloadBytes
	}
	if len(payload) <= limit {
		return payload
	}
	original := len(payload)
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(payload, &obj); err != nil {
		return []byte(`{"_truncated":true}`)
	}
	obj["_truncated"] = json.RawMessage("true")
	obj["_original_bytes"] = json.RawMessage(strconv.Itoa(original))

	candidates := make([]string, 0, len(sseDroppableFields))
	for _, name := range sseDroppableFields {
		if _, ok := obj[name]; ok {
			candidates = append(candidates, name)
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		li, lj := len(obj[candidates[i]]), len(obj[candidates[j]])
		if li != lj {
			return li > lj
		}
		return candidates[i] < candidates[j]
	})
	for _, name := range candidates {
		delete(obj, name)
		if out, err := json.Marshal(obj); err == nil && len(out) <= limit {
			return out
		}
	}
	// Still oversized: keep only what the dashboard needs to identify the row.
	keep := map[string]json.RawMessage{"_truncated": json.RawMessage("true")}
	for _, name := range []string{"ID", "OrganizationID", "Verdict", "Status", "CreatedAt"} {
		if raw, ok := obj[name]; ok {
			keep[name] = raw
		}
	}
	if out, err := json.Marshal(keep); err == nil && len(out) <= limit {
		return out
	}
	final := map[string]json.RawMessage{"_truncated": json.RawMessage("true")}
	if org, ok := obj["OrganizationID"]; ok {
		final["OrganizationID"] = org
	}
	if out, err := json.Marshal(final); err == nil && len(out) <= limit {
		return out
	}
	return []byte(`{"_truncated":true}`)
}

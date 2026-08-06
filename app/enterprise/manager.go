// Package enterprise coordinates durable provider connectors without coupling
// transport-specific behavior to the scanning pipeline or web UI.
package enterprise

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/connectors/microsoft365"
	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
)

type Processor interface {
	ProcessMessage(context.Context, connectors.InboundMessage)
}

type PipelineFactory func(db.Connector, connectors.Actions) Processor
type RegisterFunc func(string, connectors.Actions, Processor)
type UnregisterFunc func(string)

type ManagerConfig struct {
	PublicBaseURL   string
	SyncInterval    time.Duration
	PipelineFactory PipelineFactory
	Register        RegisterFunc
	Unregister      UnregisterFunc
}

type Manager struct {
	gdb         *db.DB
	log         *slog.Logger
	cfg         ManagerConfig
	wake        chan struct{}
	mu          sync.RWMutex
	reconcileMu sync.Mutex
	wg          sync.WaitGroup
	runtimes    map[uint]*runtime
}

type runtime struct {
	connector      db.Connector
	client         *microsoft365.Client
	processor      Processor
	mailboxes      []db.ManagedMailbox
	clientState    string
	ctx            context.Context
	cancel         context.CancelFunc
	syncMu         sync.Mutex
	subscriptionMu sync.Mutex
}

func NewManager(gdb *db.DB, log *slog.Logger, cfg ManagerConfig) *Manager {
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = time.Minute
	}
	return &Manager{gdb: gdb, log: log, cfg: cfg, wake: make(chan struct{}, 1), runtimes: map[uint]*runtime{}}
}

func (m *Manager) Wake() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Wait blocks until all connector and queue workers have stopped.
func (m *Manager) Wait() { m.wg.Wait() }

// Start loads enabled provider connectors, starts durable event processing and
// keeps retrying connectors that are temporarily unavailable. A provider outage
// therefore degrades health without preventing the IMAP appliance from starting.
func (m *Manager) Start(ctx context.Context) error {
	if m.cfg.PipelineFactory == nil || m.cfg.Register == nil || m.cfg.Unregister == nil {
		return errors.New("enterprise manager requires pipeline factory and registry callbacks")
	}
	if err := m.reconcile(ctx); err != nil {
		return err
	}
	m.wg.Add(2)
	go func() { defer m.wg.Done(); m.eventLoop(ctx) }()
	go func() { defer m.wg.Done(); m.supervisorLoop(ctx) }()
	return nil
}

func (m *Manager) supervisorLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			m.stopAll()
			return
		case <-ticker.C:
			if err := m.reconcile(ctx); err != nil {
				m.log.Error("enterprise connector reconciliation failed", "err", err)
			}
			m.refreshSubscriptions(ctx)
		}
	}
}

func (m *Manager) reconcile(ctx context.Context) error {
	m.reconcileMu.Lock()
	defer m.reconcileMu.Unlock()

	var rows []db.Connector
	if err := m.gdb.Where("provider = ? AND enabled = ?", connectors.ProviderMicrosoft365, true).Find(&rows).Error; err != nil {
		return err
	}
	enabled := make(map[uint]struct{}, len(rows))
	for i := range rows {
		enabled[rows[i].ID] = struct{}{}
		m.mu.RLock()
		_, running := m.runtimes[rows[i].ID]
		m.mu.RUnlock()
		if running {
			continue
		}
		if err := m.startConnector(ctx, &rows[i]); err != nil {
			m.log.Error("enterprise connector start failed", "connector", rows[i].Name, "err", err)
			_ = m.gdb.UpdateConnectorHealth(rows[i].ID, db.ConnectorStatusDegraded, err.Error(), false, nil)
		}
	}

	m.mu.Lock()
	for id, rt := range m.runtimes {
		if _, ok := enabled[id]; ok {
			continue
		}
		rt.cancel()
		_ = rt.client.Close()
		m.cfg.Unregister(registryKey(rt.connector.ID))
		delete(m.runtimes, id)
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) startConnector(ctx context.Context, row *db.Connector) error {
	var cred db.OAuthCredential
	if err := m.gdb.First(&cred, "connector_id = ?", row.ID).Error; err != nil {
		return fmt.Errorf("load oauth credential: %w", err)
	}
	clientState, err := randomState()
	if err != nil {
		return err
	}
	notificationURL := ""
	lifecycleURL := ""
	if strings.TrimSpace(m.cfg.PublicBaseURL) != "" {
		base := strings.TrimRight(m.cfg.PublicBaseURL, "/")
		notificationURL = base + "/api/connectors/microsoft365/webhook"
		lifecycleURL = base + "/api/connectors/microsoft365/lifecycle"
	}
	client, err := microsoft365.New(microsoft365.Config{
		TenantID:        cred.TenantID,
		ClientID:        cred.ClientID,
		ClientSecret:    string(cred.ClientSecret),
		NotificationURL: notificationURL,
		LifecycleURL:    lifecycleURL,
		ClientState:     clientState,
	})
	if err != nil {
		return err
	}
	testCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err = client.Test(testCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("oauth test: %w", err)
	}

	var mailboxes []db.ManagedMailbox
	if err := m.gdb.Where("connector_id = ? AND enabled = ?", row.ID, true).Find(&mailboxes).Error; err != nil {
		return err
	}
	if len(mailboxes) == 0 {
		return errors.New("connector has no enabled managed mailboxes")
	}

	proc := m.cfg.PipelineFactory(*row, client.Actions())
	runtimeCtx, runtimeCancel := context.WithCancel(ctx)
	rt := &runtime{
		connector:   *row,
		client:      client,
		processor:   proc,
		clientState: clientState,
		ctx:         runtimeCtx,
		cancel:      runtimeCancel,
	}

	// A mailbox is eligible for scanning only after its quarantine folder and
	// durable ownership row are ready. This prevents a connector from ingesting
	// malicious mail that it cannot subsequently quarantine.
	prepared := make([]db.ManagedMailbox, 0, len(mailboxes))
	degraded := false
	for i := range mailboxes {
		if err := m.prepareMailbox(runtimeCtx, rt, &mailboxes[i]); err != nil {
			degraded = true
			m.log.Warn("mailbox preparation failed", "connector", row.Name, "mailbox", mailboxes[i].Address, "err", err)
			continue
		}
		prepared = append(prepared, mailboxes[i])
	}
	if len(prepared) == 0 {
		runtimeCancel()
		_ = client.Close()
		return errors.New("no managed mailbox has a usable quarantine folder")
	}
	rt.mailboxes = prepared

	m.mu.Lock()
	if _, exists := m.runtimes[row.ID]; exists {
		m.mu.Unlock()
		runtimeCancel()
		_ = client.Close()
		return nil
	}
	m.runtimes[row.ID] = rt
	m.mu.Unlock()
	m.cfg.Register(registryKey(row.ID), client.Actions(), proc)

	// Webhooks accelerate delivery but are not the source of truth. A failed
	// subscription leaves polling/delta reconciliation active and marks health
	// degraded so operators can repair public ingress without losing messages.
	for i := range rt.mailboxes {
		if err := m.ensureSubscription(runtimeCtx, rt, &rt.mailboxes[i], false); err != nil {
			degraded = true
			m.log.Warn("mailbox subscription setup failed; delta polling remains active", "connector", row.Name, "mailbox", rt.mailboxes[i].Address, "err", err)
		}
	}
	m.wg.Add(1)
	go func() { defer m.wg.Done(); m.connectorLoop(rt) }()
	if degraded {
		_ = m.gdb.UpdateConnectorHealth(row.ID, db.ConnectorStatusDegraded, "one or more mailbox or webhook preparations require retry", false, nil)
	} else {
		_ = m.gdb.UpdateConnectorHealth(row.ID, db.ConnectorStatusActive, "", true, nil)
	}
	return nil
}

func randomState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (m *Manager) prepareMailbox(ctx context.Context, rt *runtime, mailbox *db.ManagedMailbox) error {
	if mailbox.InboxFolderID == "" {
		mailbox.InboxFolderID = "inbox"
	}
	qID, err := rt.client.EnsureMailFolder(ctx, mailbox.ExternalID, "MailHook Quarantine")
	if err != nil {
		return fmt.Errorf("ensure quarantine folder: %w", err)
	}
	mailbox.QuarantineFolderID = qID
	if mailbox.SyncFrom.IsZero() {
		mailbox.SyncFrom = time.Now().UTC().Add(-15 * time.Minute)
	}
	if err := m.gdb.UpsertManagedMailbox(mailbox); err != nil {
		return err
	}
	// Reload to obtain the canonical primary key after an upsert conflict.
	if err := m.gdb.Where("connector_id = ? AND external_id = ?", mailbox.ConnectorID, mailbox.ExternalID).First(mailbox).Error; err != nil {
		return err
	}
	return nil
}

func (m *Manager) ensureSubscription(ctx context.Context, rt *runtime, mailbox *db.ManagedMailbox, forceRenew bool) error {
	rt.subscriptionMu.Lock()
	defer rt.subscriptionMu.Unlock()
	if m.cfg.PublicBaseURL == "" {
		return nil // polling/delta mode remains fully functional without public ingress
	}
	var existing db.ProviderSubscription
	err := m.gdb.Where("connector_id = ? AND mailbox_id = ? AND status = ?", rt.connector.ID, mailbox.ID, "active").Order("expires_at desc").First(&existing).Error
	now := time.Now().UTC()
	expires := now.Add(48 * time.Hour)
	if err == nil {
		if !forceRenew && existing.ExpiresAt.After(now.Add(6*time.Hour)) {
			return nil
		}
		if existing.ExpiresAt.After(now) {
			renewed, renewErr := rt.client.RenewSubscription(ctx, existing.ExternalID, expires)
			if renewErr != nil {
				return fmt.Errorf("renew graph subscription: %w", renewErr)
			}
			existing.ExpiresAt = renewed.ExpirationDateTime
			existing.Resource = firstNonEmpty(renewed.Resource, existing.Resource)
			existing.LastRenewedAt = &now
			return m.gdb.SaveProviderSubscription(&existing)
		}
		_ = m.gdb.Write(func(tx *gorm.DB) error {
			return tx.Model(&existing).Updates(map[string]any{"status": "expired", "updated_at": now}).Error
		})
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}

	sub, err := rt.client.CreateSubscription(ctx, mailbox.ExternalID, expires)
	if err != nil {
		return fmt.Errorf("create graph subscription: %w", err)
	}
	if sub.ID == "" || sub.ExpirationDateTime.IsZero() {
		return errors.New("graph subscription response is incomplete")
	}
	return m.gdb.SaveProviderSubscription(&db.ProviderSubscription{
		ConnectorID:   rt.connector.ID,
		MailboxID:     mailbox.ID,
		ExternalID:    sub.ID,
		Resource:      sub.Resource,
		ClientState:   db.EncryptedString(rt.clientState),
		ExpiresAt:     sub.ExpirationDateTime,
		Status:        "active",
		LastRenewedAt: &now,
	})
}

func (m *Manager) refreshSubscriptions(ctx context.Context) {
	m.mu.RLock()
	runtimes := make([]*runtime, 0, len(m.runtimes))
	for _, rt := range m.runtimes {
		runtimes = append(runtimes, rt)
	}
	m.mu.RUnlock()
	for _, rt := range runtimes {
		for i := range rt.mailboxes {
			if err := m.ensureSubscription(ctx, rt, &rt.mailboxes[i], false); err != nil {
				m.log.Warn("subscription refresh failed", "connector", rt.connector.Name, "mailbox", rt.mailboxes[i].Address, "err", err)
				_ = m.gdb.UpdateConnectorHealth(rt.connector.ID, db.ConnectorStatusDegraded, err.Error(), false, throttledUntil(rt.client))
			}
		}
	}
}

func (m *Manager) connectorLoop(rt *runtime) {
	ticker := time.NewTicker(m.cfg.SyncInterval)
	defer ticker.Stop()
	m.syncRuntime(rt.ctx, rt)
	for {
		select {
		case <-rt.ctx.Done():
			_ = rt.client.Close()
			return
		case <-ticker.C:
			m.syncRuntime(rt.ctx, rt)
		}
	}
}

func (m *Manager) eventLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-m.wake:
		}
		events, err := m.gdb.ClaimIngestionEvents(100)
		if err != nil {
			m.log.Error("claim connector events failed", "err", err)
			continue
		}
		for i := range events {
			if err := m.handleEvent(ctx, &events[i]); err != nil {
				_ = m.gdb.FailIngestionEvent(events[i].ID, events[i].Attempts, err)
				continue
			}
			_ = m.gdb.CompleteIngestionEvent(events[i].ID)
		}
	}
}

func (m *Manager) handleEvent(ctx context.Context, event *db.IngestionEvent) error {
	m.mu.RLock()
	rt := m.runtimes[event.ConnectorID]
	m.mu.RUnlock()
	if rt == nil {
		return errors.New("connector runtime is not active")
	}
	mailbox := runtimeMailbox(rt, event.MailboxID)
	if mailbox == nil {
		return errors.New("managed mailbox is not active")
	}

	forceRenew := false
	if strings.HasPrefix(event.EventType, "lifecycle:") {
		var notification microsoft365.Notification
		if len(event.Payload) > 0 {
			_ = json.Unmarshal(event.Payload, &notification)
		}
		switch strings.TrimPrefix(event.EventType, "lifecycle:") {
		case "subscriptionRemoved":
			if notification.SubscriptionID != "" {
				_ = m.gdb.Write(func(tx *gorm.DB) error {
					return tx.Model(&db.ProviderSubscription{}).Where("external_id = ?", notification.SubscriptionID).Updates(map[string]any{"status": "removed", "updated_at": time.Now()}).Error
				})
			}
		case "reauthorizationRequired":
			forceRenew = true
		case "missed":
			// Delta reconciliation below is the recovery mechanism.
		}
		if err := m.ensureSubscription(ctx, rt, mailbox, forceRenew); err != nil {
			return err
		}
	}
	return m.syncOneMailbox(ctx, rt, mailbox)
}

func runtimeMailbox(rt *runtime, id uint) *db.ManagedMailbox {
	for i := range rt.mailboxes {
		if rt.mailboxes[i].ID == id {
			return &rt.mailboxes[i]
		}
	}
	return nil
}

func (m *Manager) syncRuntime(ctx context.Context, rt *runtime) {
	rt.syncMu.Lock()
	defer rt.syncMu.Unlock()
	for i := range rt.mailboxes {
		if err := m.syncMailbox(ctx, rt, &rt.mailboxes[i]); err != nil {
			m.log.Error("mailbox sync failed", "connector", rt.connector.Name, "mailbox", rt.mailboxes[i].Address, "err", err)
			_ = m.gdb.UpdateConnectorHealth(rt.connector.ID, db.ConnectorStatusDegraded, err.Error(), false, throttledUntil(rt.client))
			return
		}
	}
	now := time.Now()
	_ = m.gdb.Write(func(tx *gorm.DB) error {
		return tx.Model(&db.Connector{}).Where("id = ?", rt.connector.ID).Updates(map[string]any{"last_sync_at": now, "status": db.ConnectorStatusActive, "last_error": ""}).Error
	})
	_ = m.gdb.UpdateConnectorHealth(rt.connector.ID, db.ConnectorStatusActive, "", true, nil)
}

func (m *Manager) syncOneMailbox(ctx context.Context, rt *runtime, mailbox *db.ManagedMailbox) error {
	rt.syncMu.Lock()
	defer rt.syncMu.Unlock()
	if err := m.syncMailbox(ctx, rt, mailbox); err != nil {
		_ = m.gdb.UpdateConnectorHealth(rt.connector.ID, db.ConnectorStatusDegraded, err.Error(), false, throttledUntil(rt.client))
		return err
	}
	_ = m.gdb.UpdateConnectorHealth(rt.connector.ID, db.ConnectorStatusActive, "", true, nil)
	return nil
}

func (m *Manager) syncMailbox(ctx context.Context, rt *runtime, mailbox *db.ManagedMailbox) error {
	cursor, err := m.gdb.LoadSyncCursor(rt.connector.ID, mailbox.ID, "inbox")
	if err != nil {
		return err
	}
	cm := connectors.Mailbox{
		ID:             mailbox.ID,
		OrganizationID: mailbox.OrganizationID,
		ConnectorID:    mailbox.ConnectorID,
		ExternalID:     mailbox.ExternalID,
		Address:        mailbox.Address,
		DisplayName:    mailbox.DisplayName,
		InboxFolderID:  mailbox.InboxFolderID,
		QuarantineID:   mailbox.QuarantineFolderID,
		SyncFrom:       mailbox.SyncFrom,
	}
	for pageNo := 0; pageNo < 100; pageNo++ {
		page, err := rt.client.Sync(ctx, cm, cursor)
		if err != nil {
			return err
		}
		for _, meta := range page.Messages {
			if meta.Deleted {
				continue
			}
			reserved, err := m.gdb.ReserveMessageReceipt(rt.connector.ID, mailbox.ID, meta.ExternalID, meta.InternetMessageID)
			if err != nil {
				return err
			}
			if !reserved {
				continue
			}
			raw, err := rt.client.FetchMessage(ctx, cm, meta.ExternalID)
			if err != nil {
				_ = m.gdb.FailMessageReceipt(rt.connector.ID, mailbox.ID, meta.ExternalID, err)
				return err
			}
			ref := connectors.MessageRef{
				OrganizationID:     mailbox.OrganizationID,
				ConnectorID:        rt.connector.ID,
				MailboxID:          mailbox.ID,
				Provider:           connectors.ProviderMicrosoft365,
				AccountName:        fmt.Sprintf("microsoft365:%d", rt.connector.ID),
				MailboxAddress:     mailbox.ExternalID,
				FolderID:           firstNonEmpty(meta.FolderID, mailbox.InboxFolderID),
				InboxFolderID:      mailbox.InboxFolderID,
				QuarantineFolderID: mailbox.QuarantineFolderID,
				ExternalID:         meta.ExternalID,
			}
			rt.processor.ProcessMessage(ctx, connectors.InboundMessage{Ref: ref, Raw: raw, ReceivedAt: meta.ReceivedAt})
			var scan db.Scan
			if err := m.gdb.Where("account_uid = ?", ref.DedupKey()).Order("id desc").First(&scan).Error; err != nil {
				_ = m.gdb.FailMessageReceipt(rt.connector.ID, mailbox.ID, meta.ExternalID, fmt.Errorf("scan record missing after pipeline: %w", err))
				return err
			}
			if err := m.gdb.CompleteMessageReceipt(rt.connector.ID, mailbox.ID, meta.ExternalID, scan.ID); err != nil {
				return err
			}
		}
		if page.NextCursor != "" {
			if err := m.gdb.SaveSyncCursor(rt.connector.ID, mailbox.ID, "inbox", page.NextCursor); err != nil {
				return err
			}
			cursor = page.NextCursor
		}
		if page.Complete {
			now := time.Now()
			mailbox.LastSyncAt = &now
			return m.gdb.Write(func(tx *gorm.DB) error {
				return tx.Model(&db.ManagedMailbox{}).Where("id = ?", mailbox.ID).Update("last_sync_at", now).Error
			})
		}
		if page.NextCursor == "" {
			return errors.New("graph delta page contained neither nextLink nor deltaLink")
		}
	}
	return errors.New("graph delta sync exceeded 100 pages")
}

func throttledUntil(client *microsoft365.Client) *time.Time {
	if client == nil {
		return nil
	}
	until := client.Health().ThrottledUntil
	if until.IsZero() {
		return nil
	}
	return &until
}

func (m *Manager) stopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, rt := range m.runtimes {
		rt.cancel()
		_ = rt.client.Close()
		m.cfg.Unregister(registryKey(rt.connector.ID))
		delete(m.runtimes, id)
	}
}

func registryKey(connectorID uint) string {
	return fmt.Sprintf("%s:%d", connectors.ProviderMicrosoft365, connectorID)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

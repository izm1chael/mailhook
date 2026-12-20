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
	"github.com/izm1chael/mailhook/connectors/googleworkspace"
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
	control     chan struct{}
	mu          sync.RWMutex
	reconcileMu sync.Mutex
	wg          sync.WaitGroup
	runtimes    map[uint]*runtime
}

type runtime struct {
	connector      db.Connector
	client         connectors.Connector
	microsoft      *microsoft365.Client
	google         *googleworkspace.Client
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
	return &Manager{gdb: gdb, log: log, cfg: cfg, wake: make(chan struct{}, 1), control: make(chan struct{}, 1), runtimes: map[uint]*runtime{}}
}
func (m *Manager) Wake() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Reconfigure restarts one connector and asks the supervisor to reload its
// encrypted credentials and explicit mailbox configuration from the database.
func (m *Manager) Reconfigure(connectorID uint) {
	if connectorID != 0 {
		m.stopRuntime(connectorID)
	}
	select {
	case m.control <- struct{}{}:
	default:
	}
}
func (m *Manager) Wait() { m.wg.Wait() }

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
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			m.stopAll()
			return
		case <-t.C:
		case <-m.control:
		}
		if err := m.reconcile(ctx); err != nil {
			m.log.Error("enterprise connector reconciliation failed", "err", err)
		}
		m.refreshSubscriptions(ctx)
	}
}

func (m *Manager) reconcile(ctx context.Context) error {
	m.reconcileMu.Lock()
	defer m.reconcileMu.Unlock()
	var rows []db.Connector
	if err := m.gdb.Where("provider IN ? AND enabled = ?", []string{connectors.ProviderMicrosoft365, connectors.ProviderGoogle}, true).Find(&rows).Error; err != nil {
		return err
	}
	enabled := make(map[uint]struct{}, len(rows))
	for i := range rows {
		enabled[rows[i].ID] = struct{}{}
		m.mu.RLock()
		runningRuntime, running := m.runtimes[rows[i].ID]
		m.mu.RUnlock()
		if running && !runtimeConfigurationChanged(runningRuntime, &rows[i]) {
			continue
		}
		if running {
			m.stopRuntime(rows[i].ID)
		}
		if err := m.startConnector(ctx, &rows[i]); err != nil {
			m.log.Error("enterprise connector start failed", "provider", rows[i].Provider, "connector", rows[i].Name, "err", err)
			_ = m.gdb.UpdateConnectorHealth(rows[i].ID, db.ConnectorStatusDegraded, err.Error(), false, nil)
		}
	}
	m.mu.RLock()
	var disabled []uint
	for id := range m.runtimes {
		if _, ok := enabled[id]; !ok {
			disabled = append(disabled, id)
		}
	}
	m.mu.RUnlock()
	for _, id := range disabled {
		m.stopRuntime(id)
	}
	return nil
}

func runtimeConfigurationChanged(rt *runtime, row *db.Connector) bool {
	if rt == nil || row == nil {
		return true
	}
	return row.Provider != rt.connector.Provider || row.Name != rt.connector.Name || row.Mode != rt.connector.Mode
}

func (m *Manager) stopRuntime(id uint) {
	m.mu.Lock()
	rt := m.runtimes[id]
	delete(m.runtimes, id)
	m.mu.Unlock()
	if rt == nil {
		return
	}
	rt.cancel()
	_ = rt.client.Close()
	m.cfg.Unregister(registryKey(rt.connector.Provider, rt.connector.ID))
}

// newGoogleWorkspaceClient is a test seam; production always uses the real
// connector constructor with its Google endpoints.
var newGoogleWorkspaceClient = googleworkspace.New

func (m *Manager) startConnector(ctx context.Context, row *db.Connector) error {
	var cred db.OAuthCredential
	if err := m.gdb.First(&cred, "connector_id = ?", row.ID).Error; err != nil {
		return fmt.Errorf("load oauth credential: %w", err)
	}
	var mailboxes []db.ManagedMailbox
	if err := m.gdb.Where("connector_id = ? AND enabled = ?", row.ID, true).Order("id ASC").Find(&mailboxes).Error; err != nil {
		return err
	}
	if len(mailboxes) == 0 {
		return errors.New("connector has no enabled managed mailboxes")
	}
	state, err := randomState()
	if err != nil {
		return err
	}
	var client connectors.Connector
	rt := &runtime{connector: *row, clientState: state}
	switch row.Provider {
	case connectors.ProviderMicrosoft365:
		notifyURL, lifecycleURL := "", ""
		if strings.TrimSpace(m.cfg.PublicBaseURL) != "" {
			base := strings.TrimRight(m.cfg.PublicBaseURL, "/")
			notifyURL = base + "/api/connectors/microsoft365/webhook"
			lifecycleURL = base + "/api/connectors/microsoft365/lifecycle"
		}
		mc, err := microsoft365.New(microsoft365.Config{TenantID: cred.TenantID, ClientID: cred.ClientID, ClientSecret: string(cred.ClientSecret), NotificationURL: notifyURL, LifecycleURL: lifecycleURL, ClientState: state})
		if err != nil {
			return err
		}
		client = mc
		rt.microsoft = mc
	case connectors.ProviderGoogle:
		var meta struct {
			PrivateKeyID string `json:"private_key_id"`
			PubSubTopic  string `json:"pubsub_topic"`
		}
		if len(cred.Metadata) > 0 {
			if err := json.Unmarshal([]byte(cred.Metadata), &meta); err != nil {
				return fmt.Errorf("decode google connector metadata: %w", err)
			}
		}
		gc, err := newGoogleWorkspaceClient(googleworkspace.Config{ServiceAccountEmail: cred.ClientID, PrivateKeyPEM: string(cred.ClientSecret), PrivateKeyID: meta.PrivateKeyID, TopicName: meta.PubSubTopic, TestMailbox: mailboxes[0].Address})
		if err != nil {
			return err
		}
		client = gc
		rt.google = gc
	default:
		return fmt.Errorf("unsupported enterprise provider %q", row.Provider)
	}
	degraded := false
	testCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err = client.Test(testCtx)
	cancel()
	if err != nil {
		// Test exercises a single mailbox; prepareMailbox validates each
		// mailbox separately below, so one unreachable mailbox must not
		// disable every other mailbox on the connector.
		degraded = true
		m.log.Warn("provider credential test failed; continuing with per-mailbox preparation", "provider", row.Provider, "connector", row.Name, "err", err)
	}
	proc := m.cfg.PipelineFactory(*row, client.Actions())
	runtimeCtx, runtimeCancel := context.WithCancel(ctx)
	rt.client = client
	rt.processor = proc
	rt.ctx = runtimeCtx
	rt.cancel = runtimeCancel
	prepared := make([]db.ManagedMailbox, 0, len(mailboxes))
	for i := range mailboxes {
		if err := m.prepareMailbox(runtimeCtx, rt, &mailboxes[i]); err != nil {
			degraded = true
			m.log.Warn("mailbox preparation failed", "provider", row.Provider, "connector", row.Name, "mailbox", mailboxes[i].Address, "err", err)
			continue
		}
		prepared = append(prepared, mailboxes[i])
	}
	if len(prepared) == 0 {
		runtimeCancel()
		_ = client.Close()
		return errors.New("no managed mailbox has a usable quarantine target")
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
	m.cfg.Register(registryKey(row.Provider, row.ID), client.Actions(), proc)
	for i := range rt.mailboxes {
		if err := m.ensureSubscription(runtimeCtx, rt, &rt.mailboxes[i], false); err != nil {
			degraded = true
			m.log.Warn("mailbox subscription setup failed; reconciliation polling remains active", "provider", row.Provider, "mailbox", rt.mailboxes[i].Address, "err", err)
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
	switch rt.connector.Provider {
	case connectors.ProviderMicrosoft365:
		if mailbox.InboxFolderID == "" {
			mailbox.InboxFolderID = "inbox"
		}
		qID, err := rt.microsoft.EnsureMailFolder(ctx, mailbox.ExternalID, "MailHook Quarantine")
		if err != nil {
			return fmt.Errorf("ensure quarantine folder: %w", err)
		}
		mailbox.QuarantineFolderID = qID
	case connectors.ProviderGoogle:
		if mailbox.InboxFolderID == "" {
			mailbox.InboxFolderID = "INBOX"
		}
		qID, err := rt.google.EnsureLabel(ctx, mailbox.Address, "MailHook/Quarantine")
		if err != nil {
			return fmt.Errorf("ensure quarantine label: %w", err)
		}
		mailbox.QuarantineFolderID = qID
	default:
		return fmt.Errorf("unsupported provider %q", rt.connector.Provider)
	}
	if mailbox.SyncFrom.IsZero() {
		mailbox.SyncFrom = time.Now().UTC().Add(-15 * time.Minute)
	}
	if err := m.gdb.UpsertManagedMailbox(mailbox); err != nil {
		return err
	}
	return m.gdb.Where("connector_id = ? AND external_id = ?", mailbox.ConnectorID, mailbox.ExternalID).First(mailbox).Error
}

func (m *Manager) ensureSubscription(ctx context.Context, rt *runtime, mailbox *db.ManagedMailbox, forceRenew bool) error {
	rt.subscriptionMu.Lock()
	defer rt.subscriptionMu.Unlock()
	switch rt.connector.Provider {
	case connectors.ProviderMicrosoft365:
		return m.ensureMicrosoftSubscription(ctx, rt, mailbox, forceRenew)
	case connectors.ProviderGoogle:
		return m.ensureGoogleWatch(ctx, rt, mailbox, forceRenew)
	default:
		return nil
	}
}

func (m *Manager) ensureMicrosoftSubscription(ctx context.Context, rt *runtime, mailbox *db.ManagedMailbox, forceRenew bool) error {
	if m.cfg.PublicBaseURL == "" {
		return nil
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
			renewed, e := rt.microsoft.RenewSubscription(ctx, existing.ExternalID, expires)
			if e != nil {
				return fmt.Errorf("renew graph subscription: %w", e)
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
	sub, e := rt.microsoft.CreateSubscription(ctx, mailbox.ExternalID, expires)
	if e != nil {
		return fmt.Errorf("create graph subscription: %w", e)
	}
	if sub.ID == "" || sub.ExpirationDateTime.IsZero() {
		return errors.New("graph subscription response is incomplete")
	}
	return m.gdb.SaveProviderSubscription(&db.ProviderSubscription{ConnectorID: rt.connector.ID, MailboxID: mailbox.ID, ExternalID: sub.ID, Resource: sub.Resource, ClientState: db.EncryptedString(rt.clientState), ExpiresAt: sub.ExpirationDateTime, Status: "active", LastRenewedAt: &now})
}

func (m *Manager) ensureGoogleWatch(ctx context.Context, rt *runtime, mailbox *db.ManagedMailbox, forceRenew bool) error {
	if rt.google == nil || rt.google.TopicName() == "" {
		return nil
	}
	var existing db.ProviderSubscription
	err := m.gdb.Where("connector_id = ? AND mailbox_id = ? AND status = ?", rt.connector.ID, mailbox.ID, "active").Order("expires_at desc").First(&existing).Error
	now := time.Now().UTC()
	if err == nil && !forceRenew && existing.LastRenewedAt != nil && existing.LastRenewedAt.After(now.Add(-24*time.Hour)) {
		return nil
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	watch, e := rt.google.Watch(ctx, mailbox.Address)
	if e != nil {
		return fmt.Errorf("renew gmail watch: %w", e)
	}
	externalID := fmt.Sprintf("gmail:%d:%s", rt.connector.ID, strings.ToLower(mailbox.Address))
	row := db.ProviderSubscription{ConnectorID: rt.connector.ID, MailboxID: mailbox.ID, ExternalID: externalID, Resource: mailbox.Address, ExpiresAt: watch.Expiry(), Status: "active", LastRenewedAt: &now}
	if err == nil {
		row.ID = existing.ID
		row.CreatedAt = existing.CreatedAt
		row.ClientState = existing.ClientState
	}
	if saveErr := m.gdb.SaveProviderSubscription(&row); saveErr != nil {
		return saveErr
	}
	// Deliberately do not seed the mailbox sync cursor with watch.HistoryID.
	// googleworkspace.Sync decodes a bare history ID as a history-mode cursor,
	// which bypasses the initial INBOX listing and drops every message that
	// already existed when the watch was created. The sync loop writes the
	// first cursor once the initial listing completes.
	return nil
}

func (m *Manager) refreshSubscriptions(ctx context.Context) {
	m.mu.RLock()
	rts := make([]*runtime, 0, len(m.runtimes))
	for _, rt := range m.runtimes {
		rts = append(rts, rt)
	}
	m.mu.RUnlock()
	for _, rt := range rts {
		for i := range rt.mailboxes {
			if err := m.ensureSubscription(ctx, rt, &rt.mailboxes[i], false); err != nil {
				m.log.Warn("subscription refresh failed", "provider", rt.connector.Provider, "connector", rt.connector.Name, "mailbox", rt.mailboxes[i].Address, "err", err)
				_ = m.gdb.UpdateConnectorHealth(rt.connector.ID, db.ConnectorStatusDegraded, err.Error(), false, throttledUntil(rt.client))
			}
		}
	}
}
func (m *Manager) connectorLoop(rt *runtime) {
	t := time.NewTicker(m.cfg.SyncInterval)
	defer t.Stop()
	m.syncRuntime(rt.ctx, rt)
	for {
		select {
		case <-rt.ctx.Done():
			_ = rt.client.Close()
			return
		case <-t.C:
			m.syncRuntime(rt.ctx, rt)
		}
	}
}

func (m *Manager) eventLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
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
	if rt.connector.Provider == connectors.ProviderMicrosoft365 && strings.HasPrefix(event.EventType, "lifecycle:") {
		forceRenew := false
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
	var syncErrors []error
	for i := range rt.mailboxes {
		if err := m.syncMailbox(ctx, rt, &rt.mailboxes[i]); err != nil {
			m.log.Error("mailbox sync failed", "provider", rt.connector.Provider, "connector", rt.connector.Name, "mailbox", rt.mailboxes[i].Address, "err", err)
			syncErrors = append(syncErrors, fmt.Errorf("%s: %w", rt.mailboxes[i].Address, err))
		}
	}
	if len(syncErrors) > 0 {
		joined := errors.Join(syncErrors...)
		message := joined.Error()
		if len(message) > 2048 {
			message = message[:2048]
		}
		_ = m.gdb.Write(func(tx *gorm.DB) error {
			return tx.Model(&db.Connector{}).Where("id = ?", rt.connector.ID).Updates(map[string]any{"status": db.ConnectorStatusDegraded, "last_error": message}).Error
		})
		_ = m.gdb.UpdateConnectorHealth(rt.connector.ID, db.ConnectorStatusDegraded, message, false, throttledUntil(rt.client))
		return
	}
	now := time.Now().UTC()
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
	resetDone := false
	cm := connectors.Mailbox{ID: mailbox.ID, OrganizationID: mailbox.OrganizationID, ConnectorID: mailbox.ConnectorID, ExternalID: mailbox.ExternalID, Address: mailbox.Address, DisplayName: mailbox.DisplayName, InboxFolderID: mailbox.InboxFolderID, QuarantineID: mailbox.QuarantineFolderID, SyncFrom: mailbox.SyncFrom}
	for pageNo := 0; pageNo < 100; pageNo++ {
		page, e := rt.client.Sync(ctx, cm, cursor)
		if errors.Is(e, googleworkspace.ErrHistoryExpired) && !resetDone {
			resetDone = true
			cursor = ""
			if saveErr := m.gdb.SaveSyncCursor(rt.connector.ID, mailbox.ID, "inbox", ""); saveErr != nil {
				return saveErr
			}
			continue
		}
		if e != nil {
			return e
		}
		for _, meta := range page.Messages {
			if meta.Deleted {
				continue
			}
			reserved, e := m.gdb.ReserveMessageReceipt(rt.connector.ID, mailbox.ID, meta.ExternalID, meta.InternetMessageID)
			if e != nil {
				return e
			}
			if !reserved {
				continue
			}
			raw, e := rt.client.FetchMessage(ctx, cm, meta.ExternalID)
			if e != nil {
				_ = m.gdb.FailMessageReceipt(rt.connector.ID, mailbox.ID, meta.ExternalID, e)
				return e
			}
			ref := connectors.MessageRef{OrganizationID: mailbox.OrganizationID, ConnectorID: rt.connector.ID, MailboxID: mailbox.ID, Provider: rt.connector.Provider, AccountName: fmt.Sprintf("%s:%d", rt.connector.Provider, rt.connector.ID), MailboxAddress: mailbox.Address, FolderID: firstNonEmpty(meta.FolderID, mailbox.InboxFolderID), InboxFolderID: mailbox.InboxFolderID, QuarantineFolderID: mailbox.QuarantineFolderID, ExternalID: meta.ExternalID}
			rt.processor.ProcessMessage(ctx, connectors.InboundMessage{Ref: ref, Raw: raw, ReceivedAt: meta.ReceivedAt})
			var scan db.Scan
			if e := m.gdb.Where("account_uid = ?", ref.DedupKey()).Order("id desc").First(&scan).Error; e != nil {
				_ = m.gdb.FailMessageReceipt(rt.connector.ID, mailbox.ID, meta.ExternalID, fmt.Errorf("scan record missing after pipeline: %w", e))
				return e
			}
			if e := m.gdb.CompleteMessageReceipt(rt.connector.ID, mailbox.ID, meta.ExternalID, scan.ID); e != nil {
				return e
			}
		}
		if page.NextCursor != "" {
			if e := m.gdb.SaveSyncCursor(rt.connector.ID, mailbox.ID, "inbox", page.NextCursor); e != nil {
				return e
			}
			cursor = page.NextCursor
		}
		if page.Complete {
			now := time.Now().UTC()
			mailbox.LastSyncAt = &now
			return m.gdb.Write(func(tx *gorm.DB) error {
				return tx.Model(&db.ManagedMailbox{}).Where("id = ?", mailbox.ID).Update("last_sync_at", now).Error
			})
		}
		if page.NextCursor == "" {
			return errors.New("provider incremental page contained no continuation cursor")
		}
	}
	return errors.New("provider incremental sync exceeded 100 pages")
}

func throttledUntil(client connectors.Connector) *time.Time {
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
	m.mu.RLock()
	ids := make([]uint, 0, len(m.runtimes))
	for id := range m.runtimes {
		ids = append(ids, id)
	}
	m.mu.RUnlock()
	for _, id := range ids {
		m.stopRuntime(id)
	}
}
func registryKey(provider string, connectorID uint) string {
	return fmt.Sprintf("%s:%d", provider, connectorID)
}
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

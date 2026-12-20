package ato

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
)

// RunnerConfig bounds and wires one ATO polling runner. Zero values select the
// documented defaults.
type RunnerConfig struct {
	ClientFactory func(db.Connector, db.OAuthCredential) (MailboxClient, error)
	Alert         AlertFunc
	// SecurityAlerts enables the Microsoft Graph security-alert signal for
	// the default provider client (MAILHOOK_ATO_SECURITY_ALERTS).
	SecurityAlerts           bool
	CorrelationWindow        time.Duration
	MaxMailboxesPerConnector int
	MailboxTimeout           time.Duration
	ConnectorTimeout         time.Duration
	Now                      func() time.Time
}

// Runner polls provider mailbox configuration for ATO indicators and persists
// deduplicated events. One PollOnce is one bounded cycle.
type Runner struct {
	gdb *db.DB
	log *slog.Logger
	cfg RunnerConfig
}

// NewRunner creates a Runner, filling defaults for an unconfigured deployment.
func NewRunner(gdb *db.DB, log *slog.Logger, cfg RunnerConfig) *Runner {
	if cfg.ClientFactory == nil {
		securityAlerts := cfg.SecurityAlerts
		cfg.ClientFactory = func(conn db.Connector, cred db.OAuthCredential) (MailboxClient, error) {
			return NewProviderClient(conn, cred, ProviderConfig{SecurityAlerts: securityAlerts})
		}
	}
	if cfg.CorrelationWindow <= 0 {
		cfg.CorrelationWindow = DefaultCorrelationWindow
	}
	cfg.CorrelationWindow = NormalizeWindow(cfg.CorrelationWindow)
	if cfg.MaxMailboxesPerConnector <= 0 {
		cfg.MaxMailboxesPerConnector = 200
	}
	if cfg.MailboxTimeout <= 0 {
		cfg.MailboxTimeout = time.Minute
	}
	if cfg.ConnectorTimeout <= 0 {
		cfg.ConnectorTimeout = 5 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Runner{gdb: gdb, log: log, cfg: cfg}
}

// PollOnce polls every enabled Microsoft 365 / Google Workspace connector once.
// A failure in one connector or mailbox never stops the others: errors are
// joined for logging while per-mailbox health is persisted in ATOPollState.
func (r *Runner) PollOnce(ctx context.Context) error {
	var rows []db.Connector
	if err := r.gdb.Where("provider IN ? AND enabled = ?",
		[]string{connectors.ProviderMicrosoft365, connectors.ProviderGoogle}, true).
		Order("id ASC").Find(&rows).Error; err != nil {
		return err
	}
	var errs []error
	for i := range rows {
		if err := r.pollConnector(ctx, &rows[i]); err != nil {
			errs = append(errs, fmt.Errorf("%s connector %d: %w", rows[i].Provider, rows[i].ID, err))
			r.log.Warn("ato connector poll failed", "provider", rows[i].Provider, "connector", rows[i].Name, "err", err)
		}
	}
	return errors.Join(errs...)
}

func (r *Runner) pollConnector(ctx context.Context, conn *db.Connector) error {
	connectorCtx, cancel := context.WithTimeout(ctx, r.cfg.ConnectorTimeout)
	defer cancel()

	var cred db.OAuthCredential
	if err := r.gdb.First(&cred, "connector_id = ?", conn.ID).Error; err != nil {
		return fmt.Errorf("load oauth credential: %w", err)
	}
	var mailboxes []db.ManagedMailbox
	if err := r.gdb.Where("connector_id = ? AND enabled = ?", conn.ID, true).
		Order("id ASC").Limit(r.cfg.MaxMailboxesPerConnector).Find(&mailboxes).Error; err != nil {
		return err
	}
	if len(mailboxes) == 0 {
		return nil
	}
	client, err := r.cfg.ClientFactory(*conn, cred)
	if err != nil {
		now := r.cfg.Now()
		for i := range mailboxes {
			r.saveHealth(&mailboxes[i], conn.ID, db.ATOPollDegraded, "create connector client: "+err.Error(), now, false)
		}
		return fmt.Errorf("create client: %w", err)
	}
	defer client.Close()
	var errs []error
	for i := range mailboxes {
		if connectorCtx.Err() != nil {
			errs = append(errs, connectorCtx.Err())
			break
		}
		if err := r.pollMailbox(connectorCtx, conn, client, &mailboxes[i]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", mailboxes[i].Address, err))
		}
	}
	return errors.Join(errs...)
}

func (r *Runner) pollMailbox(ctx context.Context, conn *db.Connector, client MailboxClient, mailbox *db.ManagedMailbox) error {
	now := r.cfg.Now()
	state, err := LoadPollState(r.gdb, conn.ID, mailbox.ID)
	if err != nil {
		r.log.Warn("ato poll state load failed", "mailbox", mailbox.Address, "err", err)
	}
	if state == nil {
		state = &db.ATOPollState{OrganizationID: mailbox.OrganizationID, ConnectorID: conn.ID, MailboxID: mailbox.ID, MailboxAddress: mailbox.Address}
	}
	state.MailboxAddress = mailbox.Address
	state.LastPolledAt = &now

	// Incremental: only ask for alerts newer than the previous successful poll
	// (with an overlap for provider clock skew). Configuration endpoints return
	// the current full (small) rule/filter set and dedup absorbs repeats.
	since := now.Add(-24 * time.Hour)
	if state.LastSuccessAt != nil {
		since = state.LastSuccessAt.Add(-time.Hour)
	}

	mailboxCtx, cancel := context.WithTimeout(ctx, r.cfg.MailboxTimeout)
	snapshot, pollErr := client.Snapshot(mailboxCtx, connectors.Mailbox{
		ID: mailbox.ID, OrganizationID: mailbox.OrganizationID, ConnectorID: mailbox.ConnectorID,
		ExternalID: mailbox.ExternalID, Address: mailbox.Address, DisplayName: mailbox.DisplayName,
		InboxFolderID: mailbox.InboxFolderID, QuarantineID: mailbox.QuarantineFolderID,
		SyncFrom: mailbox.SyncFrom,
	}, since)
	cancel()

	if pollErr != nil {
		status := db.ATOPollDegraded
		message := pollErr.Error()
		if IsForbidden(pollErr) {
			status = db.ATOPollForbidden
			message = fmt.Sprintf("insufficient permissions (%s): %v", RequiredScopes(conn.Provider), pollErr)
		}
		state.Status = status
		state.LastError = truncate(message, 1024)
		r.saveState(state)
		r.log.Warn("ato mailbox poll failed", "provider", conn.Provider, "connector", conn.Name,
			"mailbox", mailbox.Address, "status", status, "err", pollErr)
		return pollErr
	}

	signals := Detect(snapshot, mailbox.Address, now)
	events, err := UpsertSignals(r.gdb, conn.ID, *mailbox, conn.Provider, signals, now)
	if err != nil {
		state.Status = db.ATOPollDegraded
		state.LastError = truncate("persist ATO events: "+err.Error(), 1024)
		r.saveState(state)
		r.log.Warn("ato event persist failed", "mailbox", mailbox.Address, "err", err)
		return err
	}
	state.LastSuccessAt = &now
	if len(snapshot.Warnings) > 0 {
		state.Status = db.ATOPollDegraded
		state.LastError = truncate(strings.Join(snapshot.Warnings, "; "), 1024)
	} else {
		state.Status = db.ATOPollHealthy
		state.LastError = ""
	}
	r.saveState(state)

	if len(events) == 0 {
		return nil
	}
	escalated, err := CorrelateMailbox(ctx, r.gdb, mailbox.ID, r.cfg.CorrelationWindow, r.cfg.Alert)
	if err != nil {
		r.log.Warn("ato correlation failed", "mailbox", mailbox.Address, "err", err)
		return err
	}
	if escalated > 0 {
		r.log.Info("ato events escalated to critical", "mailbox", mailbox.Address, "count", escalated)
	}
	return nil
}

func (r *Runner) saveHealth(mailbox *db.ManagedMailbox, connectorID uint, status, message string, now time.Time, success bool) {
	state := &db.ATOPollState{
		OrganizationID: mailbox.OrganizationID,
		ConnectorID:    connectorID,
		MailboxID:      mailbox.ID,
		MailboxAddress: mailbox.Address,
		LastPolledAt:   &now,
		Status:         status,
		LastError:      truncate(message, 1024),
	}
	if success {
		state.LastSuccessAt = &now
	}
	r.saveState(state)
}

func (r *Runner) saveState(state *db.ATOPollState) {
	if err := SavePollState(r.gdb, state); err != nil {
		r.log.Warn("ato poll state save failed", "connector_id", state.ConnectorID, "mailbox_id", state.MailboxID, "err", err)
	}
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

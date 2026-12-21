package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/izm1chael/mailhook/auth"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/storage"
)

// Audit action vocabulary for scan lifecycle events. Writers have always
// stored the resulting scan status, so these values alias db.Status* to keep
// historical rows filterable. The audit page dropdown and badges are built from
// the same constants.
const (
	AuditActionQuarantine = db.StatusQuarantined
	AuditActionRelease    = db.StatusReleased
	AuditActionDelete     = db.StatusDeleted
	AuditActionLearnHam   = db.StatusLearnedHam
	AuditActionLearnSpam  = db.StatusLearnedSpam
	AuditActionRescan     = db.ActionRescan

	// Actions written by the pipeline, sandbox and raw-EML handlers. They have
	// no shared constant of their own outside their packages.
	AuditActionSandboxReplay    = "SANDBOX_REPLAY"     // mirrors sandbox.AuditActionReplay
	AuditActionSandboxQuarant   = "SANDBOX_QUARANTINE" // mirrors sandbox.AuditActionQuarantine
	AuditActionProviderFail     = "PROVIDER_FAIL"
	AuditActionQuarantineDesync = "QUAR_DESYNC"
	AuditActionPass             = "PASS"
)

// auditActionOptions lists every action the audit page can filter on. The
// vocabulary spans the scan lifecycle status aliases, pipeline decisions,
// sandbox escalation, allowlist changes and raw-content access.
func auditActionOptions() []string {
	return []string{
		AuditActionQuarantine, AuditActionRelease, AuditActionDelete,
		AuditActionLearnHam, AuditActionLearnSpam, AuditActionRescan,
		AuditActionEMLDownload, AuditActionEMLPreview,
		AuditActionSandboxReplay, AuditActionSandboxQuarant, AuditActionProviderFail,
		AuditActionQuarantineDesync, AuditActionPass,
		db.ActionQuarantine, db.ActionBackfill, db.ActionRelease,
		db.ActionDelete, db.ActionLearnHam, db.ActionLearnSpam,
		db.ActionWhitelist, db.ActionBlocklist, db.ActionRetroQuarantine,
		db.ActionSandboxMalicious,
	}
}

// auditActionForStatus maps a scan lifecycle status to the shared audit
// vocabulary. Unknown values pass through so provider/pipeline events remain
// searchable.
func auditActionForStatus(status string) string {
	switch status {
	case db.StatusQuarantined:
		return AuditActionQuarantine
	case db.StatusReleased:
		return AuditActionRelease
	case db.StatusDeleted:
		return AuditActionDelete
	case db.StatusLearnedHam:
		return AuditActionLearnHam
	case db.StatusLearnedSpam:
		return AuditActionLearnSpam
	default:
		return status
	}
}

// RspamdLearner can submit EML bytes to Rspamd's Bayes classifier.
type RspamdLearner interface {
	LearnSpam(ctx context.Context, raw []byte) error
	LearnHam(ctx context.Context, raw []byte) error
}

// EmailProcessor re-runs the full pipeline on an existing EML.
type EmailProcessor interface {
	ProcessMessage(context.Context, connectors.InboundMessage)
}

// ActionsHandler handles all state-changing operations on scan records.
type ActionsHandler struct {
	gdb      *db.DB
	store    storage.EMLStore
	registry *AccountRegistry
	rspamd   RspamdLearner
	log      *slog.Logger
}

// NewActionsHandler creates an ActionsHandler.
func NewActionsHandler(
	gdb *db.DB,
	store storage.EMLStore,
	registry *AccountRegistry,
	rspamd RspamdLearner,
	log *slog.Logger,
) *ActionsHandler {
	return &ActionsHandler{
		gdb:      gdb,
		store:    store,
		registry: registry,
		rspamd:   rspamd,
		log:      log,
	}
}

// Release moves a quarantined message back to the inbox.
// POST /api/release/{id}
func (h *ActionsHandler) Release(w http.ResponseWriter, r *http.Request) {
	h.withScan(w, r, func(scan *db.Scan) {
		if err := h.releaseScan(r.Context(), scan, actorFromRequest(r)); err != nil {
			h.log.Error("release failed", "scan_id", scan.ID, "err", err)
			status := http.StatusInternalServerError
			message := "release failed"
			if errors.Is(err, errReleaseUnavailable) {
				status, message = http.StatusBadRequest, "unknown connector"
			}
			respondJSON(w, status, map[string]string{"error": message})
			return
		}
		respondJSON(w, http.StatusOK, map[string]string{"status": "released"})
	})
}

// Errors classifying a shared release failure so callers can choose a status
// code and decide whether a release request may be retried.
var (
	// errReleaseUnavailable means the provider ref or action handler could not
	// be resolved: nothing was attempted.
	errReleaseUnavailable = errors.New("release is unavailable for this message")
	// errReleaseProvider means the provider action failed: nothing was persisted.
	errReleaseProvider = errors.New("release provider action failed")
	// errReleasePersist means the provider moved the message but the resulting
	// identity/status could not be stored. Retrying is not safe.
	errReleasePersist = errors.New("release status persist failed")
)

// releaseScan performs one provider release and persists the resulting
// identity and status. It is shared by the analyst action endpoint, the
// release-request approval, and auto-approval so all three follow exactly the
// same rules. The caller owns auditing and the HTTP response.
func (h *ActionsHandler) releaseScan(ctx context.Context, scan *db.Scan, actor string) error {
	ref, err := h.refForScan(scan)
	if err != nil {
		return fmt.Errorf("%w: %v", errReleaseUnavailable, err)
	}
	act, ok := h.registry.GetActions(ref.RegistryKey())
	if !ok {
		return fmt.Errorf("%w: no action handler for %q", errReleaseUnavailable, ref.RegistryKey())
	}
	updatedRef, err := act.ReleaseToInbox(ctx, ref)
	if err != nil {
		return fmt.Errorf("%w: %v", errReleaseProvider, err)
	}
	if err := h.updateStatusWithRef(scan, db.StatusReleased, actor, &updatedRef); err != nil {
		return fmt.Errorf("%w: %v", errReleasePersist, err)
	}
	return nil
}

// ReleaseAndLearn releases to inbox and teaches Rspamd this is ham.
// POST /api/release-learn/{id}
func (h *ActionsHandler) ReleaseAndLearn(w http.ResponseWriter, r *http.Request) {
	h.withScan(w, r, func(scan *db.Scan) {
		ref, err := h.refForScan(scan)
		if err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		act, ok := h.registry.GetActions(ref.RegistryKey())
		if !ok {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown connector"})
			return
		}
		updatedRef, err := act.ReleaseToInbox(r.Context(), ref)
		if err != nil {
			h.log.Error("release failed", "scan_id", scan.ID, "err", err)
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "release failed"})
			return
		}
		// Best-effort learn — don't fail the release if Rspamd is down
		if raw, err := h.store.Read(r.Context(), scan.EMLPath); err == nil {
			if lerr := h.rspamd.LearnHam(r.Context(), raw); lerr != nil {
				h.log.Warn("learn ham failed", "scan_id", scan.ID, "err", lerr)
			}
		}
		if err := h.updateStatusWithRef(scan, db.StatusLearnedHam, actorFromRequest(r), &updatedRef); err != nil {
			h.log.Error("updateStatus failed after release-learn", "scan_id", scan.ID, "err", err)
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "status update failed"})
			return
		}
		respondJSON(w, http.StatusOK, map[string]string{"status": "released_learned_ham"})
	})
}

// Delete permanently removes a message from IMAP and marks the record deleted.
// POST /api/delete/{id}
func (h *ActionsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	h.withScan(w, r, func(scan *db.Scan) {
		ref, err := h.refForScan(scan)
		if err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		act, ok := h.registry.GetActions(ref.RegistryKey())
		if !ok {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown connector"})
			return
		}
		if err := act.DeleteMessage(r.Context(), ref); err != nil {
			h.log.Error("delete failed", "scan_id", scan.ID, "err", err)
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "delete failed"})
			return
		}
		if err := h.updateStatus(scan, db.StatusDeleted, actorFromRequest(r)); err != nil {
			h.log.Error("updateStatus failed after delete", "scan_id", scan.ID, "err", err)
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "status update failed"})
			return
		}
		respondJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	})
}

// Quarantine moves a message from its current mailbox to the quarantine folder.
// Used to manually quarantine backfill findings or any inbox message.
// POST /api/quarantine/{id}
func (h *ActionsHandler) Quarantine(w http.ResponseWriter, r *http.Request) {
	h.withScan(w, r, func(scan *db.Scan) {
		ref, err := h.refForScan(scan)
		if err != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		act, ok := h.registry.GetActions(ref.RegistryKey())
		if !ok {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown connector"})
			return
		}
		updatedRef, err := act.MoveToQuarantine(r.Context(), ref)
		if err != nil {
			h.log.Error("quarantine failed", "scan_id", scan.ID, "err", err)
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "quarantine failed"})
			return
		}
		actor := actorFromRequest(r)
		if writeErr := h.updateStatusWithRef(scan, db.StatusQuarantined, actor, &updatedRef); writeErr != nil {
			h.log.Error("updateStatus failed after quarantine", "scan_id", scan.ID, "err", writeErr)
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "status update failed"})
			return
		}
		respondJSON(w, http.StatusOK, map[string]string{"status": "quarantined"})
	})
}

// LearnSpam teaches Rspamd this message is spam without moving it.
// POST /api/learn-spam/{id}
func (h *ActionsHandler) LearnSpam(w http.ResponseWriter, r *http.Request) {
	h.withScan(w, r, func(scan *db.Scan) {
		if scan.EMLPath == "" {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "no EML stored"})
			return
		}
		raw, err := h.store.Read(r.Context(), scan.EMLPath)
		if err != nil {
			h.respondEMLError(w, err, "read EML failed")
			return
		}
		if err := h.rspamd.LearnSpam(r.Context(), raw); err != nil {
			h.log.Error("learn spam failed", "scan_id", scan.ID, "err", err)
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "learn spam failed"})
			return
		}
		if err := h.updateStatus(scan, db.StatusLearnedSpam, actorFromRequest(r)); err != nil {
			h.log.Error("updateStatus failed after learn-spam", "scan_id", scan.ID, "err", err)
			respondJSON(w, http.StatusInternalServerError, map[string]string{"error": "status update failed"})
			return
		}
		respondJSON(w, http.StatusOK, map[string]string{"status": "learned_spam"})
	})
}

// Rescan re-runs the full pipeline on the stored EML and records a RESCAN audit entry.
// POST /api/rescan/{id}
func (h *ActionsHandler) Rescan(w http.ResponseWriter, r *http.Request) {
	h.withScan(w, r, func(scan *db.Scan) {
		if scan.EMLPath == "" {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "no EML stored for this scan"})
			return
		}
		ref, refErr := h.refForScan(scan)
		if refErr != nil {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": refErr.Error()})
			return
		}
		proc, ok := h.registry.GetProcessor(ref.RegistryKey())
		if !ok {
			respondJSON(w, http.StatusBadRequest, map[string]string{"error": "no pipeline for account"})
			return
		}
		raw, err := h.store.Read(r.Context(), scan.EMLPath)
		if err != nil {
			h.respondEMLError(w, err, "read EML failed")
			return
		}
		if err := h.gdb.AppendAudit(&db.AuditLog{
			OrganizationID: scan.OrganizationID,
			ScanID:         scan.ID,
			Action:         AuditActionRescan,
			Actor:          actorFromRequest(r),
			CreatedAt:      time.Now(),
		}); err != nil {
			h.log.Error("rescan audit write failed", "scan_id", scan.ID, "err", err)
		}
		// Run pipeline in background using the account-specific pipeline; caller gets immediate 202.
		// context.WithoutCancel inherits values (trace IDs) from the request but is not cancelled
		// when the HTTP response is written — without this, r.Context() would cancel immediately
		// and abort the scan before it does any work.
		go proc.ProcessMessage(context.WithoutCancel(r.Context()), connectors.InboundMessage{Ref: ref, Raw: raw})
		respondJSON(w, http.StatusAccepted, map[string]string{"status": "rescan_queued"})
	})
}

func (h *ActionsHandler) refForScan(scan *db.Scan) (connectors.MessageRef, error) {
	provider := scan.Provider
	if provider == "" {
		provider = connectors.ProviderIMAP
	}
	externalID := scan.ProviderMessageID
	folderID := scan.ProviderFolderID
	if provider == connectors.ProviderIMAP {
		if externalID == "" {
			externalID = fmt.Sprintf("%d", scan.IMAPUID)
		}
		if folderID == "" {
			folderID = scan.IMAPMailbox
		}
		return connectors.MessageRef{OrganizationID: scan.OrganizationID, ConnectorID: scan.ConnectorID, MailboxID: scan.MailboxID, Provider: provider, AccountName: scan.AccountName, FolderID: folderID, ExternalID: externalID, LegacyUID: scan.IMAPUID}, nil
	}
	var mailbox db.ManagedMailbox
	if scan.MailboxID == 0 || h.gdb.First(&mailbox, scan.MailboxID).Error != nil {
		return connectors.MessageRef{}, fmt.Errorf("managed mailbox not found")
	}
	if externalID == "" {
		return connectors.MessageRef{}, fmt.Errorf("provider message id is missing")
	}
	return connectors.MessageRef{OrganizationID: scan.OrganizationID, ConnectorID: scan.ConnectorID, MailboxID: scan.MailboxID, Provider: provider, AccountName: scan.AccountName, MailboxAddress: mailbox.ExternalID, FolderID: folderID, InboxFolderID: mailbox.InboxFolderID, QuarantineFolderID: mailbox.QuarantineFolderID, ExternalID: externalID}, nil
}

func (h *ActionsHandler) updateStatusWithRef(scan *db.Scan, status, actor string, ref *connectors.MessageRef) error {
	now := time.Now()
	return h.gdb.Write(func(tx *gorm.DB) error {
		updates := map[string]interface{}{"status": status, "actioned_by": actor, "actioned_at": now}
		if ref != nil {
			// Current location only. The immutable origin_* columns must never
			// be written here: they record where the message was first seen.
			updates["provider_message_id"] = ref.ExternalID
			updates["provider_folder_id"] = ref.FolderID
			updates["account_uid"] = ref.DedupKey()
			if ref.Provider == connectors.ProviderIMAP {
				updates["imap_mailbox"] = ref.FolderID
				if ref.LegacyUID > 0 {
					updates["imap_uid"] = ref.LegacyUID
				}
			}
		}
		if err := tx.Model(scan).Updates(updates).Error; err != nil {
			return err
		}
		// Graph requests use immutable IDs, but a provider move may still surface as
		// a created delta event. Mark the returned identity complete before returning
		// so an analyst release is not immediately ingested and re-quarantined.
		if ref != nil && ref.Provider != connectors.ProviderIMAP &&
			(status == db.StatusReleased || status == db.StatusLearnedHam) &&
			ref.ConnectorID != 0 && ref.MailboxID != 0 && ref.ExternalID != "" {
			receipt := db.MessageReceipt{
				ConnectorID:       ref.ConnectorID,
				MailboxID:         ref.MailboxID,
				ProviderMessageID: ref.ExternalID,
				ScanID:            scan.ID,
				Status:            "completed",
				Attempts:          1,
				FirstSeenAt:       now,
				LastSeenAt:        now,
				CompletedAt:       &now,
			}
			if err := tx.Clauses(clause.OnConflict{
				Columns: []clause.Column{{Name: "connector_id"}, {Name: "mailbox_id"}, {Name: "provider_message_id"}},
				DoUpdates: clause.Assignments(map[string]any{
					"scan_id": scan.ID, "status": "completed", "last_error": "",
					"last_seen_at": now, "completed_at": now,
				}),
			}).Create(&receipt).Error; err != nil {
				return err
			}
		}
		return db.AppendAuditTx(tx, &db.AuditLog{OrganizationID: scan.OrganizationID, ScanID: scan.ID, Action: auditActionForStatus(status), Actor: actor, CreatedAt: now})
	})
}

// withScan loads a scan by ID from the URL path and calls fn.
func (h *ActionsHandler) withScan(w http.ResponseWriter, r *http.Request, fn func(*db.Scan)) {
	id, ok := scanIDFromPath(w, r)
	if !ok {
		return
	}
	var scan db.Scan
	if err := h.gdb.Where("organization_id = ?", requestOrgID(r)).First(&scan, id).Error; err != nil {
		respondJSON(w, http.StatusNotFound, map[string]string{"error": "scan not found"})
		return
	}
	fn(&scan)
}

// updateStatus persists the new lifecycle status and records an audit log entry.
// Returns any DB error so callers can detect DB inconsistency after a successful IMAP action.
func (h *ActionsHandler) updateStatus(scan *db.Scan, status, actor string) error {
	return h.updateStatusWithRef(scan, status, actor, nil)
}

// updateStatus is a tx-scoped helper used by BulkAction to mutate status inside an existing write lock.
func updateStatus(tx *gorm.DB, scan *db.Scan, status, actor, note string) error {
	now := time.Now()
	if err := tx.Model(scan).Updates(map[string]interface{}{
		"status":      status,
		"actioned_by": actor,
		"actioned_at": now,
	}).Error; err != nil {
		return err
	}
	return db.AppendAuditTx(tx, &db.AuditLog{
		OrganizationID: scan.OrganizationID,
		ScanID:         scan.ID,
		Action:         auditActionForStatus(status),
		Actor:          actor,
		Note:           note,
		CreatedAt:      now,
	})
}

// imapOutcome carries the result of a single bulk IMAP operation back to the
// response goroutine so that succeeded/failed counts are accurate.
type imapOutcome struct {
	id     uint
	action string
	err    error
}

// BulkAction handles POST /api/bulk-action — applies an action to multiple scan IDs.
// For release and delete, messages are grouped by account so all messages for a given
// account share a single authenticated IMAP session rather than one session per message.
// Each account-group runs concurrently (bounded by imapSem).
func (h *ActionsHandler) BulkAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		IDs    []uint `json:"ids"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > 200 {
		http.Error(w, "ids must be 1–200", http.StatusBadRequest)
		return
	}
	if req.Action != "release" && req.Action != "delete" && req.Action != "learn-spam" {
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	actor := actorFromRequest(r)
	type result struct {
		id  uint
		err error
	}
	jobs := make(chan uint)
	results := make(chan result, len(req.IDs))
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				var scan db.Scan
				if err := h.gdb.Where("organization_id = ?", requestOrgID(r)).First(&scan, id).Error; err != nil {
					results <- result{id, fmt.Errorf("not found")}
					continue
				}
				if req.Action == "learn-spam" {
					if scan.EMLPath == "" {
						results <- result{id, fmt.Errorf("no EML stored")}
						continue
					}
					raw, err := h.store.Read(r.Context(), scan.EMLPath)
					if err != nil {
						results <- result{id, err}
						continue
					}
					if err := h.rspamd.LearnSpam(context.Background(), raw); err != nil {
						h.log.Warn("bulk learn-spam failed", "scan_id", id, "err", err)
					}
					results <- result{id, h.updateStatus(&scan, db.StatusLearnedSpam, actor)}
					continue
				}
				ref, err := h.refForScan(&scan)
				if err != nil {
					results <- result{id, err}
					continue
				}
				act, ok := h.registry.GetActions(ref.RegistryKey())
				if !ok {
					results <- result{id, fmt.Errorf("unknown connector")}
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				if req.Action == "release" {
					var updated connectors.MessageRef
					updated, err = act.ReleaseToInbox(ctx, ref)
					if err == nil {
						err = h.updateStatusWithRef(&scan, db.StatusReleased, actor, &updated)
					}
				} else {
					err = act.DeleteMessage(ctx, ref)
					if err == nil {
						err = h.updateStatus(&scan, db.StatusDeleted, actor)
					}
				}
				cancel()
				results <- result{id, err}
			}
		}()
	}
	go func() {
		for _, id := range req.IDs {
			jobs <- id
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	succeeded, failed := 0, 0
	var errs []string
	for out := range results {
		if out.err != nil {
			failed++
			errs = append(errs, fmt.Sprintf("id %d: %v", out.id, out.err))
		} else {
			succeeded++
		}
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"succeeded": succeeded, "failed": failed, "errors": errs})
}

// respondEMLError returns 503 with Retry-After when the EML backend is down so
// callers retry instead of assuming the message is missing.
func (h *ActionsHandler) respondEMLError(w http.ResponseWriter, err error, fallback string) {
	if errors.Is(err, storage.ErrUnavailable) {
		w.Header().Set("Retry-After", "30")
		respondJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "EML storage temporarily unavailable"})
		return
	}
	respondJSON(w, http.StatusInternalServerError, map[string]string{"error": fallback})
}

// actorFromRequest extracts the authenticated username from the request context.
func actorFromRequest(r *http.Request) string {
	if sess := auth.SessionFromContext(r); sess != nil {
		return "user:" + sess.Username
	}
	return "user:unknown"
}

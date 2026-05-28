package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
)

// BackfillTriggerFn runs a one-shot backfill for the given account and lookback window.
// days=-1 scans all time; days>0 scans the last N days.
type BackfillTriggerFn func(ctx context.Context, acfg config.AccountConfig, days int)

// BackfillTriggerHandler exposes POST /api/backfill/trigger.
type BackfillTriggerHandler struct {
	gdb     *db.DB
	appCtx  context.Context
	trigger BackfillTriggerFn
	log     *slog.Logger
	active  sync.Map // account name → struct{}
}

// NewBackfillTriggerHandler creates a BackfillTriggerHandler.
// appCtx is the application-lifetime context; the spawned goroutine is bound to it
// so an in-progress backfill is cancelled on graceful shutdown.
func NewBackfillTriggerHandler(gdb *db.DB, appCtx context.Context, trigger BackfillTriggerFn, log *slog.Logger) *BackfillTriggerHandler {
	return &BackfillTriggerHandler{gdb: gdb, appCtx: appCtx, trigger: trigger, log: log}
}

// Trigger handles POST /api/backfill/trigger.
// Body: {"account":"name","days":N}  (N=-1 = all time, N>0 = last N days)
// Returns 202 immediately; the scan runs in a background goroutine.
func (h *BackfillTriggerHandler) Trigger(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Account string `json:"account"`
		Days    int    `json:"days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if req.Account == "" {
		http.Error(w, "account is required", http.StatusBadRequest)
		return
	}
	if req.Days < -1 || req.Days > 3650 {
		http.Error(w, "days must be -1 (all time) or 1–3650", http.StatusBadRequest)
		return
	}

	if _, loaded := h.active.LoadOrStore(req.Account, struct{}{}); loaded {
		http.Error(w, "backfill already running for this account", http.StatusConflict)
		return
	}

	var acc db.Account
	if err := h.gdb.Where("name = ?", req.Account).First(&acc).Error; err != nil {
		h.active.Delete(req.Account)
		http.Error(w, "account not found", http.StatusNotFound)
		return
	}

	acfg := config.AccountConfig{
		Name: acc.Name, Host: acc.Host, Port: acc.Port,
		User: acc.User, Pass: string(acc.Pass),
		Mailbox: acc.Mailbox, Quarantine: acc.Quarantine,
		TLSSkipVerify: acc.TLSSkipVerify,
		BackfillDays:  acc.BackfillDays,
	}

	days := req.Days
	if days == 0 {
		days = acfg.BackfillDays
		if days == 0 {
			days = 30
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"status": "started", "account": req.Account}) //nolint:errcheck

	go func() {
		defer h.active.Delete(req.Account)
		h.log.Info("manual backfill triggered", "account", req.Account, "days", days)
		h.trigger(h.appCtx, acfg, days)
		h.log.Info("manual backfill complete", "account", req.Account)
	}()
}

// Status handles GET /api/backfill/status — returns which accounts have a running backfill.
func (h *BackfillTriggerHandler) Status(w http.ResponseWriter, r *http.Request) {
	running := []string{}
	h.active.Range(func(k, _ any) bool {
		if name, ok := k.(string); ok {
			running = append(running, name)
		}
		return true
	})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"running": running}) //nolint:errcheck
}

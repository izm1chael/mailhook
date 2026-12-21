package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/db"
)

// Pinger is satisfied by any scanner that exposes a Ping method.
type Pinger interface {
	Ping(ctx context.Context) error
}

// DBChecker can run a SQLite integrity check.
type DBChecker interface {
	IntegrityCheck() error
}

// FeedStatsProvider exposes per-feed entry counts.
type FeedStatsProvider interface {
	FeedStats() (counts map[string]int, lastLoaded time.Time)
}

// YARARuleProvider exposes the current rule count and last load time.
type YARARuleProvider interface {
	RuleCount() int
	LastLoaded() time.Time
}

// EMLHealthProvider probes the raw-message object store (S3 HeadBucket, cached)
// and names the backend for the health payload.
type EMLHealthProvider interface {
	HealthCheck(ctx context.Context) error
	Backend() string
}

// SSEBusHealthProvider reports the cross-replica dashboard event bus state:
// whether the LISTEN connection is up and the last delivered event id.
type SSEBusHealthProvider interface {
	Health() db.SSEBusHealth
}

// HeadlessHealthProvider reports the headless-browser supervisor state. It
// is advisory: a missing browser degrades enrichment, not mail processing.
type HeadlessHealthProvider interface {
	Health() (string, error)
}

// HealthHandler returns full component health as JSON (spec §17).
type HealthHandler struct {
	gdb      *db.DB
	rspamd   Pinger
	clamav   Pinger
	feeds    FeedStatsProvider
	yara     YARARuleProvider
	eml      EMLHealthProvider
	sseBus   SSEBusHealthProvider
	headless HeadlessHealthProvider
	version  string
	startAt  time.Time
	log      *slog.Logger

	mu           sync.Mutex
	cachedResp   []byte
	cachedStatus int
	cachedAt     time.Time
	cacheMaxAge  time.Duration
}

// NewHealthHandler creates a HealthHandler with a 10-second response cache.
func NewHealthHandler(
	gdb *db.DB,
	rspamd, clamav Pinger,
	feeds FeedStatsProvider,
	yara YARARuleProvider,
	version string,
	log *slog.Logger,
) *HealthHandler {
	return &HealthHandler{
		gdb:         gdb,
		rspamd:      rspamd,
		clamav:      clamav,
		feeds:       feeds,
		yara:        yara,
		version:     version,
		startAt:     time.Now(),
		cacheMaxAge: 10 * time.Second,
		log:         log,
	}
}

// SetEMLStore adds the optional EML object-storage component to /health.
func (h *HealthHandler) SetEMLStore(eml EMLHealthProvider) { h.eml = eml }

// SetSSEBus adds the cross-replica dashboard bus state to /health.
func (h *HealthHandler) SetSSEBus(bus SSEBusHealthProvider) { h.sseBus = bus }

// SetHeadless adds the advisory headless-browser component to /health.
func (h *HealthHandler) SetHeadless(provider HeadlessHealthProvider) { h.headless = provider }

type healthComponent struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

type emlStorageHealthComponent struct {
	Status  string `json:"status"`
	Backend string `json:"backend,omitempty"`
	Error   string `json:"error,omitempty"`
}

type yaraHealthComponent struct {
	Status     string    `json:"status"`
	RuleCount  int       `json:"rule_count"`
	LastLoaded time.Time `json:"last_loaded,omitempty"`
}

type feedsHealthComponent struct {
	Status string         `json:"status"`
	Counts map[string]int `json:"counts"`
}

type sseBusHealthComponent struct {
	Status            string `json:"status"`
	ListenerConnected bool   `json:"listener_connected"`
	LastEventID       uint64 `json:"last_event_id"`
}

type healthComponents struct {
	Database   healthComponent            `json:"database"`
	Rspamd     healthComponent            `json:"rspamd"`
	ClamAV     healthComponent            `json:"clamav"`
	YARA       yaraHealthComponent        `json:"yara"`
	Feeds      feedsHealthComponent       `json:"feeds"`
	EMLStorage *emlStorageHealthComponent `json:"eml_storage,omitempty"`
	SSEBus     *sseBusHealthComponent     `json:"sse_bus,omitempty"`
	Headless   *healthComponent           `json:"headless,omitempty"`
}

type statsToday struct {
	Total      int `json:"total"`
	Clean      int `json:"clean"`
	Spam       int `json:"spam"`
	Phish      int `json:"phish"`
	Malware    int `json:"malware"`
	Suspicious int `json:"suspicious"`
}

type healthResponse struct {
	Status        string           `json:"status"`
	Version       string           `json:"version"`
	UptimeSeconds int64            `json:"uptime_seconds"`
	Components    healthComponents `json:"components"`
	StatsToday    statsToday       `json:"stats_today"`
}

// GetLiveness handles GET /healthz.
// Always returns 200 — used as the container HEALTHCHECK endpoint.
// No auth required; no dependency checks so it never causes restart loops.
func (h *HealthHandler) GetLiveness(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"alive"}`)) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
}

// GetHealth handles GET /health (auth-gated).
// Returns HTTP 503 when any critical component (db, rspamd, clamav) is unhealthy.
func (h *HealthHandler) GetHealth(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	if time.Since(h.cachedAt) < h.cacheMaxAge && h.cachedResp != nil {
		cached := h.cachedResp
		cachedStatus := h.cachedStatus
		h.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(cachedStatus)
		w.Write(cached) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
		return
	}
	h.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	var components healthComponents
	allHealthy := true
	var mu sync.Mutex

	check := func(name string, fn func() error) healthComponent {
		if err := fn(); err != nil {
			h.log.Error("health check failed", "component", name, "err", err)
			mu.Lock()
			allHealthy = false
			mu.Unlock()
			return healthComponent{Status: "unhealthy", Error: "component unreachable"}
		}
		return healthComponent{Status: "healthy"}
	}

	// Database check uses a cheap SELECT 1 probe so /health polling doesn't
	// trigger an O(DB-size) integrity_check on every call.
	components.Database = check("database", h.gdb.QuickCheck)

	// Rspamd and ClamAV are network calls — run concurrently.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		result := check("rspamd", func() error { return h.rspamd.Ping(ctx) })
		mu.Lock()
		components.Rspamd = result
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		result := check("clamav", func() error { return h.clamav.Ping(ctx) })
		mu.Lock()
		components.ClamAV = result
		mu.Unlock()
	}()
	wg.Wait()

	components.YARA = yaraHealthComponent{
		Status:     "healthy",
		RuleCount:  h.yara.RuleCount(),
		LastLoaded: h.yara.LastLoaded(),
	}

	feedCounts, _ := h.feeds.FeedStats()
	if feedCounts == nil {
		feedCounts = map[string]int{}
	}
	components.Feeds = feedsHealthComponent{Status: "healthy", Counts: feedCounts}

	// EML object storage (S3) is probed with a cached HeadBucket. A failure is
	// reported as degraded: mail keeps flowing into the spool, but downloads
	// and rescans may answer 503 until the backend recovers.
	if h.eml != nil {
		comp := &emlStorageHealthComponent{Status: "healthy", Backend: h.eml.Backend()}
		if err := h.eml.HealthCheck(ctx); err != nil {
			h.log.Error("health check failed", "component", "eml_storage", "err", err)
			comp.Status = "unhealthy"
			comp.Error = "component unreachable"
			mu.Lock()
			allHealthy = false
			mu.Unlock()
		}
		components.EMLStorage = comp
	}

	// Dashboard bus state is informational: without LISTEN the bus falls back
	// to polling, so a dropped listener degrades latency but not delivery.
	if h.sseBus != nil {
		info := h.sseBus.Health()
		comp := &sseBusHealthComponent{
			Status:            "healthy",
			ListenerConnected: info.ListenerConnected,
			LastEventID:       info.LastEventID,
		}
		if !info.ListenerConnected {
			comp.Status = "degraded"
		}
		components.SSEBus = comp
	}

	// Headless browser state is advisory only: it never flips the overall
	// health to 503, because mail processing does not depend on it.
	if h.headless != nil {
		status, err := h.headless.Health()
		comp := &healthComponent{Status: status}
		if err != nil {
			comp.Error = err.Error()
		}
		components.Headless = comp
	}

	today := time.Now().Format("2006-01-02")
	// Daily stats are per organization; the public health endpoint has no
	// session, so aggregate every organization's counters for today.
	var stat db.DailyStat
	h.gdb.Model(&db.DailyStat{}).
		Select("COALESCE(SUM(total),0) AS total, COALESCE(SUM(clean),0) AS clean, COALESCE(SUM(spam),0) AS spam, COALESCE(SUM(phish),0) AS phish, COALESCE(SUM(malware),0) AS malware, COALESCE(SUM(suspicious),0) AS suspicious").
		Where("date = ?", today).
		Scan(&stat)
	st := statsToday{
		Total:      stat.Total,
		Clean:      stat.Clean,
		Spam:       stat.Spam,
		Phish:      stat.Phish,
		Malware:    stat.Malware,
		Suspicious: stat.Suspicious,
	}

	status := "healthy"
	httpStatus := http.StatusOK
	if !allHealthy {
		status = "degraded"
		httpStatus = http.StatusServiceUnavailable
	}

	resp := healthResponse{
		Status:        status,
		Version:       h.version,
		UptimeSeconds: int64(time.Since(h.startAt).Seconds()),
		Components:    components,
		StatsToday:    st,
	}
	b, _ := json.Marshal(resp)

	h.mu.Lock()
	h.cachedResp = b
	h.cachedStatus = httpStatus
	h.cachedAt = time.Now()
	h.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	w.Write(b) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
}

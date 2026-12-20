package feeds

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/db"
	"gorm.io/gorm"
)

// DefaultFeedMaxStaleness is how old a feed's last successful refresh may be
// before Refresh logs a warning.
const DefaultFeedMaxStaleness = 24 * time.Hour

// feed is the interface each individual feed source implements.
type feed interface {
	Name() string
	Fetch(ctx context.Context, cacheDir string) ([]string, error)
}

// FeedHealth is a snapshot of one feed's refresh health.
type FeedHealth struct {
	LastSuccess time.Time // last successful fetch/sync
	LastError   string    // error from the most recent failed refresh (empty after success)
	LastErrorAt time.Time // when LastError was recorded
	EntryCount  int       // entries returned by the last successful fetch
}

// Manager holds the in-memory URL/domain index and refreshes it periodically.
type Manager struct {
	mu             sync.RWMutex
	index          map[string]struct{}            // exact normalized URL+query → present
	prefixIndex    map[string]struct{}            // normalized host+path → present (query-insensitive)
	feedURLs       map[string]map[string]struct{} // per-feed exact URL sets for amnesia protection
	feedPrefixes   map[string]map[string]struct{} // per-feed host+path sets for prefix matching
	feedCounts     map[string]int                 // per-feed entry counts for health/metrics
	health         map[string]FeedHealth          // per-feed refresh health
	lastLoaded     time.Time
	maxStaleness   time.Duration
	cacheDir       string
	feeds          []feed
	extraFeeds     []feed // generic MISP/CSV feeds added with SetExtraFeeds
	hashFeeds      []hashFeed
	gdb            *db.DB
	log            *slog.Logger
	phishTankKey   string
	abuseCHAuthKey string
	mispPublisher  *MISPPublisher
}

// New creates a Manager that loads URLhaus, OpenPhish, PhishTank, and ThreatFox feeds.
// The abuse.ch Auth-Key and max feed staleness default to the
// MAILHOOK_ABUSECH_AUTH_KEY / MAILHOOK_FEED_MAX_STALENESS environment variables
// (the latter falling back to DefaultFeedMaxStaleness) and can be overridden
// with SetAbuseCHAuthKey / SetMaxStaleness.
func New(cacheDir string, gdb *db.DB, log *slog.Logger) *Manager {
	m := &Manager{
		index:          make(map[string]struct{}),
		prefixIndex:    make(map[string]struct{}),
		feedURLs:       make(map[string]map[string]struct{}),
		feedPrefixes:   make(map[string]map[string]struct{}),
		feedCounts:     make(map[string]int),
		health:         make(map[string]FeedHealth),
		cacheDir:       cacheDir,
		gdb:            gdb,
		log:            log,
		maxStaleness:   envDuration("MAILHOOK_FEED_MAX_STALENESS", DefaultFeedMaxStaleness),
		abuseCHAuthKey: os.Getenv("MAILHOOK_ABUSECH_AUTH_KEY"),
	}
	m.feeds = []feed{
		urlhausFeed{keyFn: m.currentAbuseCHAuthKey},
		openphishFeed{},
		phishtankFeed{keyFn: func() string {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.phishTankKey
		}},
		threatfoxFeed{keyFn: m.currentAbuseCHAuthKey},
	}
	m.hashFeeds = []hashFeed{
		malwareBazaarFeed{keyFn: m.currentAbuseCHAuthKey},
	}
	return m
}

// envDuration reads a duration from the environment, falling back to def when
// unset, invalid or non-positive. Config.Load performs strict validation; this
// only keeps feeds sane when the Manager is constructed without a Config.
func envDuration(name string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

// SetPhishTankKey updates the PhishTank API key used on the next feed refresh.
func (m *Manager) SetPhishTankKey(key string) {
	m.mu.Lock()
	m.phishTankKey = key
	m.mu.Unlock()
}

// SetAbuseCHAuthKey updates the abuse.ch Auth-Key used by URLhaus, ThreatFox and
// MalwareBazaar on the next feed refresh. Without a key those feeds are skipped.
func (m *Manager) SetAbuseCHAuthKey(key string) {
	m.mu.Lock()
	m.abuseCHAuthKey = key
	m.mu.Unlock()
}

// SetMISPPublisher installs the asynchronous MISP publisher used to share
// MailHook indicators. A nil publisher disables publishing. The caller keeps
// ownership: the Manager never starts or enqueues to it.
func (m *Manager) SetMISPPublisher(p *MISPPublisher) {
	m.mu.Lock()
	m.mispPublisher = p
	m.mu.Unlock()
}

// SetExtraFeeds replaces the additional generic (MISP/CSV) feeds fetched on
// each refresh. Definitions with an empty name or URL, a duplicate name, or a
// name that collides with an existing feed are ignored. It is safe to call
// while a refresh is running.
func (m *Manager) SetExtraFeeds(defs []FeedDefinition) {
	m.mu.Lock()
	defer m.mu.Unlock()

	taken := make(map[string]struct{}, len(m.feeds)+len(defs))
	for _, f := range m.feeds {
		taken[f.Name()] = struct{}{}
	}
	extra := make([]feed, 0, len(defs))
	for _, def := range defs {
		def.Name = strings.TrimSpace(def.Name)
		if def.Name == "" || strings.TrimSpace(def.URL) == "" {
			continue
		}
		if _, ok := taken[def.Name]; ok {
			continue
		}
		taken[def.Name] = struct{}{}
		extra = append(extra, mispFeed{def: def})
	}
	m.extraFeeds = extra
}

// SetMaxStaleness configures how old a feed's last successful refresh may be
// before Refresh logs a staleness warning. Non-positive values restore the default.
func (m *Manager) SetMaxStaleness(d time.Duration) {
	if d <= 0 {
		d = DefaultFeedMaxStaleness
	}
	m.mu.Lock()
	m.maxStaleness = d
	m.mu.Unlock()
}

// currentAbuseCHAuthKey returns the currently configured abuse.ch Auth-Key.
func (m *Manager) currentAbuseCHAuthKey() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.abuseCHAuthKey
}

// Refresh fetches all feeds and atomically rebuilds the in-memory index.
// If a feed fetch fails, the previous URLs for that feed are retained so the
// index never silently loses entries due to a transient outage ("feed amnesia").
// Per-feed health is recorded so callers can detect feeds that keep serving
// retained data long after their last successful refresh.
func (m *Manager) Refresh(ctx context.Context) {
	newIndex := make(map[string]struct{})
	newPrefixIndex := make(map[string]struct{})
	newFeedURLs := make(map[string]map[string]struct{})
	newFeedPrefixes := make(map[string]map[string]struct{})
	counts := make(map[string]int)

	// Snapshot previous feed URL sets under read lock so we can fall back to them
	// if a fetch fails this round.
	m.mu.RLock()
	prevFeedURLs := m.feedURLs
	prevFeedPrefixes := m.feedPrefixes
	feeds := make([]feed, 0, len(m.feeds)+len(m.extraFeeds))
	feeds = append(feeds, m.feeds...)
	feeds = append(feeds, m.extraFeeds...)
	m.mu.RUnlock()

	for _, f := range feeds {
		urls, err := f.Fetch(ctx, m.cacheDir)
		if err != nil {
			m.recordFeedError(f.Name(), err)
			if errors.Is(err, errAbuseCHAuthKeyMissing) {
				m.log.Warn("feed skipped: abuse.ch Auth-Key not configured",
					"feed", f.Name(), "hint", "set MAILHOOK_ABUSECH_AUTH_KEY")
			} else {
				m.log.Warn("feed fetch failed, retaining previous entries", "feed", f.Name(), "err", err)
			}
			// Retain the previous URL set for this feed to prevent index amnesia.
			if prev, ok := prevFeedURLs[f.Name()]; ok {
				for u := range prev {
					newIndex[u] = struct{}{}
				}
				newFeedURLs[f.Name()] = prev
			}
			if prev, ok := prevFeedPrefixes[f.Name()]; ok {
				for u := range prev {
					newPrefixIndex[u] = struct{}{}
				}
				newFeedPrefixes[f.Name()] = prev
			}
			continue
		}

		// URLhaus and ThreatFox list specific malicious paths on often-compromised
		// legitimate sites. Host-level indexing for these feeds causes false positives
		// (any URL on a once-compromised domain flags as malicious). Only index the
		// exact URL for these feeds; phishing feeds (OpenPhish, PhishTank) use
		// dedicated phishing domains so host matching is appropriate there.
		hostIndex := f.Name() != "urlhaus" && f.Name() != "threatfox"

		thisFeedURLs := make(map[string]struct{}, len(urls)*2)
		thisFeedPrefixes := make(map[string]struct{}, len(urls))
		for _, rawURL := range urls {
			key := normalizeURL(rawURL)
			if key == "" {
				continue
			}
			newIndex[key] = struct{}{}
			thisFeedURLs[key] = struct{}{}
			// Keep a query-insensitive host+path key for prefix matching. It lives
			// in a separate map so LookupURLExact never matches it.
			if prefix := normalizeHostPath(rawURL); prefix != "" {
				newPrefixIndex[prefix] = struct{}{}
				thisFeedPrefixes[prefix] = struct{}{}
			}
			if hostIndex {
				// Also index the host alone so a domain match works without a path
				if u, err2 := url.Parse(rawURL); err2 == nil {
					host := strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
					if host != "" {
						newIndex[host] = struct{}{}
						thisFeedURLs[host] = struct{}{}
					}
				}
			}
		}
		newFeedURLs[f.Name()] = thisFeedURLs
		newFeedPrefixes[f.Name()] = thisFeedPrefixes
		counts[f.Name()] = len(urls)
		m.recordFeedSuccess(f.Name(), len(urls))

		// Persist metadata
		if m.gdb != nil {
			if err := m.gdb.Write(func(tx *gorm.DB) error {
				return tx.Save(&db.FeedMeta{
					Name:          f.Name(),
					LastRefreshed: time.Now(),
					EntryCount:    len(urls),
					LoadedAt:      time.Now(),
				}).Error
			}); err != nil {
				m.log.Warn("feeds: failed to persist feed metadata", "feed", f.Name(), "err", err)
			}
		}
	}

	m.mu.Lock()
	m.index = newIndex
	m.prefixIndex = newPrefixIndex
	m.feedURLs = newFeedURLs
	m.feedPrefixes = newFeedPrefixes
	m.feedCounts = counts
	m.lastLoaded = time.Now()
	m.mu.Unlock()

	m.log.Info("feeds loaded",
		"total_entries", len(newIndex),
		"urlhaus", counts["urlhaus"],
		"openphish", counts["openphish"],
		"phishtank", counts["phishtank"],
		"threatfox", counts["threatfox"],
	)

	// Sync hash-based feeds (write to SQLite, not the in-memory index).
	for _, hf := range m.hashFeeds {
		n, err := hf.Sync(ctx, m.cacheDir, m.gdb, m.log)
		if err != nil {
			m.recordFeedError(hf.Name(), err)
			if errors.Is(err, errAbuseCHAuthKeyMissing) {
				m.log.Warn("hash feed skipped: abuse.ch Auth-Key not configured",
					"feed", hf.Name(), "hint", "set MAILHOOK_ABUSECH_AUTH_KEY")
			} else {
				m.log.Warn("hash feed sync failed", "feed", hf.Name(), "err", err)
			}
			continue
		}
		m.recordFeedSuccess(hf.Name(), n)
		m.log.Info("hash feed synced", "feed", hf.Name(), "rows", n)
		if m.gdb != nil {
			if err := m.gdb.Write(func(tx *gorm.DB) error {
				return tx.Save(&db.FeedMeta{
					Name:          hf.Name(),
					LastRefreshed: time.Now(),
					EntryCount:    n,
					LoadedAt:      time.Now(),
				}).Error
			}); err != nil {
				m.log.Warn("feeds: failed to persist hash feed metadata", "feed", hf.Name(), "err", err)
			}
		}
	}

	m.logStaleFeeds()
}

// recordFeedSuccess marks a feed as successfully refreshed.
func (m *Manager) recordFeedSuccess(name string, entries int) {
	m.mu.Lock()
	h := m.health[name]
	h.LastSuccess = time.Now()
	h.LastError = ""
	h.LastErrorAt = time.Time{}
	h.EntryCount = entries
	m.health[name] = h
	m.mu.Unlock()
}

// recordFeedError records a failed refresh without discarding the last success.
func (m *Manager) recordFeedError(name string, err error) {
	m.mu.Lock()
	h := m.health[name]
	h.LastError = err.Error()
	h.LastErrorAt = time.Now()
	m.health[name] = h
	m.mu.Unlock()
}

// logStaleFeeds emits a WARN for every feed whose last successful refresh is
// older than the configured max staleness (or that never succeeded).
func (m *Manager) logStaleFeeds() {
	m.mu.RLock()
	health := make(map[string]FeedHealth, len(m.health))
	for name, h := range m.health {
		health[name] = h
	}
	maxStaleness := m.maxStaleness
	m.mu.RUnlock()

	now := time.Now()
	for name, h := range health {
		switch {
		case h.LastSuccess.IsZero():
			m.log.Warn("feed is stale: no successful refresh yet",
				"feed", name, "last_error", h.LastError, "max_staleness", maxStaleness.String())
		case now.Sub(h.LastSuccess) > maxStaleness:
			m.log.Warn("feed is stale",
				"feed", name,
				"last_success", h.LastSuccess,
				"age", now.Sub(h.LastSuccess).Round(time.Minute).String(),
				"max_staleness", maxStaleness.String(),
				"last_error", h.LastError)
		}
	}
}

// Run starts the background refresh scheduler. Blocks until ctx is cancelled.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.Refresh(ctx)
		case <-ctx.Done():
			return
		}
	}
}

// ContainsURL reports whether rawURL (or its host+path prefix, or its host)
// appears in any loaded feed or custom DB entries.
func (m *Manager) ContainsURL(rawURL string) bool {
	m.mu.RLock()
	key := normalizeURL(rawURL)
	prefix := normalizeHostPath(rawURL)
	_, inIndex := m.index[key]
	_, prefixInIndex := m.prefixIndex[prefix]
	var hostInIndex bool
	var host string
	if u, err := url.Parse(rawURL); err == nil {
		host = strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
		_, hostInIndex = m.index[host]
	}
	m.mu.RUnlock()

	if inIndex || prefixInIndex || hostInIndex {
		return true
	}

	if m.gdb != nil && host != "" {
		var count int64
		m.gdb.Model(&db.CustomFeedEntry{}).
			Where("(entry_type = 'domain' AND (? = entry OR ? LIKE '%.' || entry)) OR (entry_type = 'url' AND entry = ?)", host, host, rawURL).
			Count(&count)
		if count > 0 {
			return true
		}
	}
	return false
}

// LookupURLExact returns the first feed that contains an exact (full-URL, query
// included) match for rawURL. Unlike LookupURL it does NOT fall back to
// host+path or host-only matching, so it will not fire on a shared hosting
// domain (e.g. github.com) just because a specific path on that host appeared
// in a feed. Use this for URLs whose domain is a known CDN or large hosting
// platform where a domain-level match would be a false positive.
func (m *Manager) LookupURLExact(rawURL string) (feed, threatType string, ok bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key := normalizeURL(rawURL)
	feedTypes := map[string]string{
		"urlhaus":   "malware",
		"phishtank": "phishing",
		"openphish": "phishing",
		"threatfox": "malware",
	}
	for feedName, urls := range m.feedURLs {
		if _, matched := urls[key]; matched {
			threatType := feedTypes[feedName]
			if threatType == "" {
				threatType = "malware" // generic feeds (MISP/CSV) have no built-in type
			}
			return feedName, threatType, true
		}
	}
	return "", "", false
}

// LookupURL returns the first feed that contains rawURL (or its host+path
// prefix, or its host), along with its threat type ("malware" or "phishing").
// Returns ok=false if not found in any feed.
func (m *Manager) LookupURL(rawURL string) (feed, threatType string, ok bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key := normalizeURL(rawURL)
	prefix := normalizeHostPath(rawURL)
	var host string
	if u, err := url.Parse(rawURL); err == nil {
		host = strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
	}

	feedTypes := map[string]string{
		"urlhaus":   "malware",
		"phishtank": "phishing",
		"openphish": "phishing",
		"threatfox": "malware",
	}
	for feedName, urls := range m.feedURLs {
		threatType := feedTypes[feedName]
		if threatType == "" {
			threatType = "malware" // generic feeds (MISP/CSV) have no built-in type
		}
		if _, matched := urls[key]; matched {
			return feedName, threatType, true
		}
		if prefix != "" {
			if _, matched := m.feedPrefixes[feedName][prefix]; matched {
				return feedName, threatType, true
			}
		}
		if host != "" {
			if _, matched := urls[host]; matched {
				return feedName, threatType, true
			}
		}
	}
	return "", "", false
}

// LookupHash checks whether sha256 appears in the MalwareBazaarHash table.
// Returns (true, signature) if found, (false, "") otherwise.
func (m *Manager) LookupHash(sha256 string) (found bool, signature string) {
	if m.gdb == nil {
		return false, ""
	}
	var row db.MalwareBazaarHash
	if err := m.gdb.Where("sha256 = ?", sha256).First(&row).Error; err != nil {
		return false, ""
	}
	return true, row.Signature
}

// EntryCount returns the total number of entries in the index.
func (m *Manager) EntryCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.index)
}

// writeFileSafe atomically writes data to path by writing to a temp file and
// renaming, so a crash mid-write never leaves a truncated cache file on disk.
func writeFileSafe(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// FeedStats returns per-feed entry counts and the time feeds were last loaded.
func (m *Manager) FeedStats() (counts map[string]int, lastLoaded time.Time) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]int, len(m.feedCounts))
	for k, v := range m.feedCounts {
		out[k] = v
	}
	return out, m.lastLoaded
}

// FeedHealth returns a snapshot of per-feed health keyed by feed name. Callers
// can use it to expose feed freshness via metrics or the health endpoint.
func (m *Manager) FeedHealth() map[string]FeedHealth {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]FeedHealth, len(m.health))
	for k, v := range m.health {
		out[k] = v
	}
	return out
}

// FeedHealthFor returns the health snapshot for a single feed.
func (m *Manager) FeedHealthFor(name string) (FeedHealth, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h, ok := m.health[name]
	return h, ok
}

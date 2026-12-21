package scanners

// Google threat-intelligence lookups for URLs found in a message.
//
// Safe Browsing (v4 Lookup API) is free for NON-COMMERCIAL use only; Google
// Web Risk is the commercial equivalent. Both are optional and stay disabled
// until their API key is configured (MAILHOOK_SAFEBROWSING_KEY /
// MAILHOOK_WEBRISK_KEY).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

const (
	defaultSafeBrowsingURL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
	defaultWebRiskURL      = "https://webrisk.googleapis.com/v1/uris:search"

	safeBrowsingBatchSize = 50
	threatCacheMax        = 4096
	threatPositiveTTL     = time.Hour
	threatNegativeTTL     = 10 * time.Minute
)

var webRiskThreatTypes = []string{"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"}

// ThreatHit is one URL flagged by a Google threat service.
type ThreatHit struct {
	URL         string   `json:"url"`
	Source      string   `json:"source"` // safebrowsing | webrisk
	ThreatTypes []string `json:"threat_types,omitempty"`
}

type threatCacheEntry struct {
	threat  bool
	expires time.Time
}

// threatCache is a bounded in-memory TTL cache of URL verdicts so the same
// link is not queried again for every message.
type threatCache struct {
	mu      sync.Mutex
	entries map[string]threatCacheEntry
	max     int
}

func newThreatCache() *threatCache {
	return &threatCache{entries: make(map[string]threatCacheEntry), max: threatCacheMax}
}

func (c *threatCache) get(key string) (threat bool, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return false, false
	}
	if time.Now().After(entry.expires) {
		delete(c.entries, key)
		return false, false
	}
	return entry.threat, true
}

func (c *threatCache) set(key string, threat bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.entries) >= c.max {
		for k, entry := range c.entries {
			if now.After(entry.expires) {
				delete(c.entries, k)
			}
		}
		for k := range c.entries {
			if len(c.entries) < c.max {
				break
			}
			delete(c.entries, k)
		}
	}
	ttl := threatNegativeTTL
	if threat {
		ttl = threatPositiveTTL
	}
	c.entries[key] = threatCacheEntry{threat: threat, expires: now.Add(ttl)}
}

// SafeBrowsing checks message URLs against Google Safe Browsing and/or Web
// Risk.
type SafeBrowsing struct {
	mu              sync.RWMutex
	enabled         bool
	safeBrowsingKey string
	webRiskKey      string
	client          *http.Client
	safeBrowsingURL string
	webRiskURL      string
	cache           *threatCache
	maxURLs         int
	maxWebRiskURLs  int
	log             *slog.Logger
}

// NewSafeBrowsing creates the scanner. Each service is only queried when its
// key is configured.
func NewSafeBrowsing(cfg *config.Config, log *slog.Logger) *SafeBrowsing {
	s := &SafeBrowsing{
		enabled:         true,
		safeBrowsingKey: cfg.SafeBrowsingKey,
		webRiskKey:      cfg.WebRiskKey,
		client:          &http.Client{Timeout: cfg.SafeBrowsingTimeout},
		safeBrowsingURL: defaultSafeBrowsingURL,
		webRiskURL:      defaultWebRiskURL,
		cache:           newThreatCache(),
		maxURLs:         50,
		maxWebRiskURLs:  10,
		log:             log,
	}
	return s
}

func (s *SafeBrowsing) Name() string { return "safebrowsing" }

func (s *SafeBrowsing) SetEnabled(v bool) {
	s.mu.Lock()
	s.enabled = v
	s.mu.Unlock()
}

func (s *SafeBrowsing) IsEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.enabled
}

// SetHTTPClient injects an HTTP client (tests point it at httptest servers).
func (s *SafeBrowsing) SetHTTPClient(client *http.Client) {
	s.mu.Lock()
	s.client = client
	s.mu.Unlock()
}

// SetEndpoints overrides the API base URLs (tests).
func (s *SafeBrowsing) SetEndpoints(safeBrowsing, webRisk string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if safeBrowsing != "" {
		s.safeBrowsingURL = safeBrowsing
	}
	if webRisk != "" {
		s.webRiskURL = webRisk
	}
}

// SetMaxURLs caps how many URLs are checked per message (tests and tuning).
func (s *SafeBrowsing) SetMaxURLs(max, maxWebRisk int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if max > 0 {
		s.maxURLs = max
	}
	if maxWebRisk > 0 {
		s.maxWebRiskURLs = maxWebRisk
	}
}

func (s *SafeBrowsing) debug(msg string, args ...any) {
	if s.log != nil {
		s.log.Debug(msg, args...)
	}
}

func (s *SafeBrowsing) Scan(ctx context.Context, email *pipeline.Email) pipeline.ScanResult {
	s.mu.RLock()
	enabled, safeBrowsingKey, webRiskKey := s.enabled, s.safeBrowsingKey, s.webRiskKey
	maxURLs, maxWebRisk := s.maxURLs, s.maxWebRiskURLs
	s.mu.RUnlock()
	if !enabled {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if safeBrowsingKey == "" && webRiskKey == "" {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "no API key"}
	}

	const maxURLLength = 2048
	urls := make([]string, 0, maxURLs)
	for _, u := range email.URLs {
		if len(u) == 0 || len(u) > maxURLLength {
			continue
		}
		urls = append(urls, u)
		if len(urls) >= maxURLs {
			break
		}
	}
	if len(urls) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean"}
	}

	var hits []ThreatHit
	var lastErr error
	if safeBrowsingKey != "" {
		found, err := s.checkSafeBrowsing(ctx, urls, safeBrowsingKey)
		hits = append(hits, found...)
		lastErr = err
	}
	if webRiskKey != "" {
		found, err := s.checkWebRisk(ctx, urls, webRiskKey, maxWebRisk)
		hits = append(hits, found...)
		if err != nil {
			lastErr = err
		}
	}

	if len(hits) == 0 {
		if lastErr != nil {
			return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "unavailable"}
		}
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean"}
	}
	matchData, _ := json.Marshal(hits)
	descriptions := make([]string, 0, len(hits))
	for _, hit := range hits {
		descriptions = append(descriptions, fmt.Sprintf("%s flagged by %s", hit.URL, hit.Source))
	}
	detail := strings.Join(descriptions, ", ")
	if len(detail) > 500 {
		detail = detail[:500] + "…"
	}
	return pipeline.ScanResult{Scanner: s.Name(), Verdict: "malicious", Score: 100, Detail: detail, Matches: matchData}
}

// ── Safe Browsing v4 ─────────────────────────────────────────────────────────

type safeBrowsingRequest struct {
	Client     safeBrowsingClient     `json:"client"`
	ThreatInfo safeBrowsingThreatInfo `json:"threatInfo"`
}

type safeBrowsingClient struct {
	ClientID      string `json:"clientId"`
	ClientVersion string `json:"clientVersion"`
}

type safeBrowsingThreatInfo struct {
	ThreatTypes      []string            `json:"threatTypes"`
	PlatformTypes    []string            `json:"platformTypes"`
	ThreatEntryTypes []string            `json:"threatEntryTypes"`
	ThreatEntries    []safeBrowsingEntry `json:"threatEntries"`
}

type safeBrowsingEntry struct {
	URL string `json:"url"`
}

type safeBrowsingResponse struct {
	Matches []struct {
		ThreatType string `json:"threatType"`
		Threat     struct {
			URL string `json:"url"`
		} `json:"threat"`
	} `json:"matches"`
}

func (s *SafeBrowsing) checkSafeBrowsing(ctx context.Context, urls []string, key string) ([]ThreatHit, error) {
	var pending []string
	var hits []ThreatHit
	for _, u := range urls {
		if threat, ok := s.cache.get("sb:" + u); ok {
			if threat {
				hits = append(hits, ThreatHit{URL: u, Source: "safebrowsing"})
			}
			continue
		}
		pending = append(pending, u)
	}
	var lastErr error
	for start := 0; start < len(pending); start += safeBrowsingBatchSize {
		end := start + safeBrowsingBatchSize
		if end > len(pending) {
			end = len(pending)
		}
		batch := pending[start:end]
		entries := make([]safeBrowsingEntry, len(batch))
		for i, u := range batch {
			entries[i] = safeBrowsingEntry{URL: u}
		}
		body, err := json.Marshal(safeBrowsingRequest{
			Client: safeBrowsingClient{ClientID: "mailhook", ClientVersion: "1.0"},
			ThreatInfo: safeBrowsingThreatInfo{
				ThreatTypes:      []string{"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"},
				PlatformTypes:    []string{"ANY_PLATFORM"},
				ThreatEntryTypes: []string{"URL"},
				ThreatEntries:    entries,
			},
		})
		if err != nil {
			return hits, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.safeBrowsingURL+"?key="+url.QueryEscape(key), bytes.NewReader(body))
		if err != nil {
			return hits, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		responseBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("safe browsing returned HTTP %d", resp.StatusCode)
			continue
		}
		var parsed safeBrowsingResponse
		if err := json.Unmarshal(responseBody, &parsed); err != nil {
			lastErr = err
			continue
		}
		flagged := make(map[string][]string)
		for _, match := range parsed.Matches {
			u := match.Threat.URL
			flagged[u] = append(flagged[u], match.ThreatType)
		}
		for _, u := range batch {
			types, ok := flagged[u]
			s.cache.set("sb:"+u, ok)
			if ok {
				hits = append(hits, ThreatHit{URL: u, Source: "safebrowsing", ThreatTypes: types})
			}
		}
	}
	return hits, lastErr
}

// ── Web Risk ────────────────────────────────────────────────────────────────

type webRiskResponse struct {
	Threat struct {
		ThreatTypes []string `json:"threatTypes"`
		ExpireTime  string   `json:"expireTime"`
	} `json:"threat"`
}

func (s *SafeBrowsing) checkWebRisk(ctx context.Context, urls []string, key string, maxURLs int) ([]ThreatHit, error) {
	if len(urls) > maxURLs {
		urls = urls[:maxURLs]
	}
	var hits []ThreatHit
	var lastErr error
	for _, u := range urls {
		for _, threatType := range webRiskThreatTypes {
			cacheKey := "wr:" + threatType + ":" + u
			if threat, ok := s.cache.get(cacheKey); ok {
				if threat {
					hits = append(hits, ThreatHit{URL: u, Source: "webrisk", ThreatTypes: []string{threatType}})
				}
				continue
			}
			endpoint := fmt.Sprintf("%s?key=%s&threatType=%s&uri=%s",
				s.webRiskURL, url.QueryEscape(key), url.QueryEscape(threatType), url.QueryEscape(u))
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
			if err != nil {
				return hits, err
			}
			resp, err := s.client.Do(req)
			if err != nil {
				lastErr = err
				continue
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if readErr != nil || resp.StatusCode != http.StatusOK {
				lastErr = fmt.Errorf("web risk returned HTTP %d", resp.StatusCode)
				continue
			}
			var parsed webRiskResponse
			if err := json.Unmarshal(body, &parsed); err != nil {
				lastErr = err
				continue
			}
			threat := len(parsed.Threat.ThreatTypes) > 0
			s.cache.set(cacheKey, threat)
			if threat {
				hits = append(hits, ThreatHit{URL: u, Source: "webrisk", ThreatTypes: parsed.Threat.ThreatTypes})
			}
		}
	}
	return hits, lastErr
}

package feeds

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

// stubFeed is a test double for the feed interface.
type stubFeed struct {
	name  string
	urls  []string
	fails bool
	err   error
}

func (s *stubFeed) Name() string { return s.name }
func (s *stubFeed) Fetch(_ context.Context, _ string) ([]string, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.fails {
		return nil, os.ErrDeadlineExceeded
	}
	return s.urls, nil
}

func newTestManager(feeds []feed) *Manager {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	m := &Manager{
		index:        make(map[string]struct{}),
		prefixIndex:  make(map[string]struct{}),
		feedURLs:     make(map[string]map[string]struct{}),
		feedPrefixes: make(map[string]map[string]struct{}),
		feedCounts:   make(map[string]int),
		health:       make(map[string]FeedHealth),
		maxStaleness: DefaultFeedMaxStaleness,
		cacheDir:     t_tempDir(),
		feeds:        feeds,
		log:          log,
	}
	return m
}

// t_tempDir is a package-level temp dir helper (os.MkdirTemp without *testing.T).
func t_tempDir() string {
	d, _ := os.MkdirTemp("", "feeds-test-*")
	return d
}

func TestRefresh_AllFeedsSucceed(t *testing.T) {
	m := newTestManager([]feed{
		&stubFeed{name: "feed_a", urls: []string{"http://evil.com/bad", "http://phish.org/hook"}},
		&stubFeed{name: "feed_b", urls: []string{"http://malware.net/payload"}},
	})
	defer os.RemoveAll(m.cacheDir)

	m.Refresh(context.Background())

	if !m.ContainsURL("http://evil.com/bad") {
		t.Error("expected ContainsURL=true for feed_a URL")
	}
	if !m.ContainsURL("http://malware.net/payload") {
		t.Error("expected ContainsURL=true for feed_b URL")
	}
}

// TestRefresh_FeedAmnesiaPrevention verifies that when a feed fetch fails on the
// second refresh, entries from that feed are retained from the first successful load.
func TestRefresh_FeedAmnesiaPrevention(t *testing.T) {
	feedA := &stubFeed{name: "feed_a", urls: []string{"http://evil.com/bad"}}
	feedB := &stubFeed{name: "feed_b", urls: []string{"http://good-threat.com/x"}}

	m := newTestManager([]feed{feedA, feedB})
	defer os.RemoveAll(m.cacheDir)

	// First refresh — both feeds succeed.
	m.Refresh(context.Background())
	if !m.ContainsURL("http://evil.com/bad") {
		t.Fatal("first refresh: feed_a URL should be present")
	}
	if !m.ContainsURL("http://good-threat.com/x") {
		t.Fatal("first refresh: feed_b URL should be present")
	}

	// Second refresh — feed_a fails; feed_b succeeds.
	feedA.fails = true
	m.Refresh(context.Background())

	// feed_a entries must be retained (amnesia prevention).
	if !m.ContainsURL("http://evil.com/bad") {
		t.Error("second refresh: feed_a URL should be retained after fetch failure")
	}
	// feed_b entries should still be present.
	if !m.ContainsURL("http://good-threat.com/x") {
		t.Error("second refresh: feed_b URL should still be present")
	}
}

// TestRefresh_ExpiredEntriesDroppedWhenFeedRecovers verifies that stale entries
// from a feed are replaced when it successfully returns new data.
func TestRefresh_ExpiredEntriesDroppedWhenFeedRecovers(t *testing.T) {
	feedA := &stubFeed{name: "feed_a", urls: []string{"http://old-threat.com/x"}}

	m := newTestManager([]feed{feedA})
	defer os.RemoveAll(m.cacheDir)

	// First refresh populates old URL.
	m.Refresh(context.Background())
	if !m.ContainsURL("http://old-threat.com/x") {
		t.Fatal("setup: old URL should be present")
	}

	// Second refresh — feed returns new URLs, old one removed.
	feedA.urls = []string{"http://new-threat.com/y"}
	m.Refresh(context.Background())

	if m.ContainsURL("http://old-threat.com/x") {
		t.Error("old URL should be removed when feed returns new data")
	}
	if !m.ContainsURL("http://new-threat.com/y") {
		t.Error("new URL should be present after successful refresh")
	}
}

func TestContainsURL_HostMatchWithoutPath(t *testing.T) {
	m := newTestManager([]feed{
		&stubFeed{name: "f", urls: []string{"http://evil.com/path/to/payload"}},
	})
	defer os.RemoveAll(m.cacheDir)

	m.Refresh(context.Background())

	// Host-only match should work (the manager also indexes the bare hostname).
	if !m.ContainsURL("http://evil.com/other") {
		t.Error("expected host-level match for evil.com")
	}
}

func TestLookupURL_ReturnsFeedAndThreatType(t *testing.T) {
	m := newTestManager([]feed{
		&stubFeed{name: "urlhaus", urls: []string{"http://malware.example/payload"}},
		&stubFeed{name: "phishtank", urls: []string{"http://phish.example/login"}},
		&stubFeed{name: "openphish", urls: []string{"http://openphish.example/hook"}},
	})
	defer os.RemoveAll(m.cacheDir)
	m.Refresh(context.Background())

	cases := []struct {
		url        string
		wantFeed   string
		wantThreat string
		wantOK     bool
	}{
		{"http://malware.example/payload", "urlhaus", "malware", true},
		{"http://phish.example/login", "phishtank", "phishing", true},
		{"http://openphish.example/hook", "openphish", "phishing", true},
		{"http://clean.example/", "", "", false},
	}

	for _, tc := range cases {
		feed, threatType, ok := m.LookupURL(tc.url)
		if ok != tc.wantOK {
			t.Errorf("LookupURL(%q) ok=%v, want %v", tc.url, ok, tc.wantOK)
		}
		if ok && feed != tc.wantFeed {
			t.Errorf("LookupURL(%q) feed=%q, want %q", tc.url, feed, tc.wantFeed)
		}
		if ok && threatType != tc.wantThreat {
			t.Errorf("LookupURL(%q) threatType=%q, want %q", tc.url, threatType, tc.wantThreat)
		}
	}
}

func TestLookupURL_HostOnlyMatch(t *testing.T) {
	// URLhaus and ThreatFox do NOT host-index to avoid false positives on
	// compromised-but-not-fully-malicious domains. Only an exact URL match
	// should return ok=true for these feeds.
	m := newTestManager([]feed{
		&stubFeed{name: "urlhaus", urls: []string{"http://evil.example/specific/path"}},
	})
	defer os.RemoveAll(m.cacheDir)
	m.Refresh(context.Background())

	// Exact URL matches.
	_, _, ok := m.LookupURL("http://evil.example/specific/path")
	if !ok {
		t.Fatal("expected LookupURL to return ok=true for exact URL match")
	}

	// A different path on the same host must NOT match (no host-index for urlhaus).
	_, _, ok = m.LookupURL("http://evil.example/different/path")
	if ok {
		t.Fatal("expected LookupURL to return ok=false for urlhaus host-only match (host-indexing disabled)")
	}
}

// TestNormalizeURL_PreservesQuery verifies that exact keys keep the query string
// while the prefix key ignores it.
func TestNormalizeURL_PreservesQuery(t *testing.T) {
	got := normalizeURL("HTTPS://WWW.Evil.Example/path/To/File?x=1&y=2#fragment")
	if want := "evil.example/path/To/File?x=1&y=2"; got != want {
		t.Errorf("normalizeURL = %q, want %q", got, want)
	}
	if normalizeURL("http://evil.example/p?x=1") == normalizeURL("http://evil.example/p?x=2") {
		t.Error("normalizeURL must distinguish URLs that differ only by query")
	}
	if got := normalizeHostPath("http://evil.example/p?x=1"); got != "evil.example/p" {
		t.Errorf("normalizeHostPath = %q, want evil.example/p", got)
	}
}

// TestLookupURLExact_QuerySensitive verifies that an exact lookup never matches a
// URL that differs only in its query string, while LookupURL still prefix-matches.
func TestLookupURLExact_QuerySensitive(t *testing.T) {
	m := newTestManager([]feed{
		&stubFeed{name: "urlhaus", urls: []string{"http://evil.example/download?id=malware"}},
	})
	defer os.RemoveAll(m.cacheDir)
	m.Refresh(context.Background())

	if _, _, ok := m.LookupURLExact("http://evil.example/download?id=malware"); !ok {
		t.Error("exact lookup should match the feed URL")
	}
	if _, _, ok := m.LookupURLExact("http://evil.example/download?id=clean"); ok {
		t.Error("exact lookup must not match a query-differentiated URL")
	}
	if _, _, ok := m.LookupURL("http://evil.example/download?id=clean"); !ok {
		t.Error("LookupURL should still match the host+path prefix")
	}
	if !m.ContainsURL("http://evil.example/download?id=clean") {
		t.Error("ContainsURL should match the host+path prefix")
	}
}

// TestFeedHealth_TracksSuccessAndFailure verifies per-feed health bookkeeping
// (last success, last error, entry count) survives a failed refresh.
func TestFeedHealth_TracksSuccessAndFailure(t *testing.T) {
	feedA := &stubFeed{name: "feed_a", urls: []string{"http://a.example/x", "http://a.example/y"}}
	m := newTestManager([]feed{feedA})
	defer os.RemoveAll(m.cacheDir)

	m.Refresh(context.Background())
	h, ok := m.FeedHealthFor("feed_a")
	if !ok {
		t.Fatal("expected health for feed_a")
	}
	if h.LastSuccess.IsZero() || h.EntryCount != 2 || h.LastError != "" {
		t.Fatalf("unexpected health after success: %+v", h)
	}
	firstSuccess := h.LastSuccess

	feedA.fails = true
	m.Refresh(context.Background())
	h2, _ := m.FeedHealthFor("feed_a")
	if h2.LastError == "" {
		t.Error("expected LastError to be recorded after failure")
	}
	if !h2.LastSuccess.Equal(firstSuccess) {
		t.Errorf("LastSuccess changed on failure: got %v, want %v", h2.LastSuccess, firstSuccess)
	}
	if h2.EntryCount != 2 {
		t.Errorf("EntryCount = %d, want retained value 2", h2.EntryCount)
	}

	// Getter returns a copy, not the internal map.
	all := m.FeedHealth()
	all["feed_a"] = FeedHealth{EntryCount: 99}
	if h3, _ := m.FeedHealthFor("feed_a"); h3.EntryCount != 2 {
		t.Error("FeedHealth getter must return a copy")
	}
}

// TestRefresh_MissingAuthKeyLogsWarning verifies a missing abuse.ch key is
// surfaced clearly instead of looking like a generic fetch failure.
func TestRefresh_MissingAuthKeyLogsWarning(t *testing.T) {
	var buf bytes.Buffer
	m := newTestManager([]feed{
		&stubFeed{name: "urlhaus", err: errAbuseCHAuthKeyMissing},
	})
	defer os.RemoveAll(m.cacheDir)
	m.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	m.Refresh(context.Background())

	out := buf.String()
	if !strings.Contains(out, "Auth-Key") || !strings.Contains(out, "urlhaus") {
		t.Errorf("expected Auth-Key warning for urlhaus, got: %s", out)
	}
	h, _ := m.FeedHealthFor("urlhaus")
	if !strings.Contains(h.LastError, "Auth-Key") {
		t.Errorf("health LastError = %q, want Auth-Key message", h.LastError)
	}
}

// TestRefresh_WarnsWhenFeedExceedsMaxStaleness verifies stale retained feeds are
// logged at WARN, and fresh feeds are not.
func TestRefresh_WarnsWhenFeedExceedsMaxStaleness(t *testing.T) {
	var buf bytes.Buffer
	feedA := &stubFeed{name: "feed_a", urls: []string{"http://a.example/x"}}
	m := newTestManager([]feed{feedA})
	defer os.RemoveAll(m.cacheDir)
	m.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	m.SetMaxStaleness(24 * time.Hour)

	m.Refresh(context.Background())
	if strings.Contains(buf.String(), "feed is stale") {
		t.Fatalf("fresh feed should not be reported stale: %s", buf.String())
	}

	// Simulate a feed whose last success is older than the threshold, then fail
	// the next refresh so the old success time is retained.
	m.mu.Lock()
	h := m.health["feed_a"]
	h.LastSuccess = time.Now().Add(-25 * time.Hour)
	m.health["feed_a"] = h
	m.mu.Unlock()
	feedA.fails = true
	buf.Reset()

	m.Refresh(context.Background())
	if !strings.Contains(buf.String(), "feed is stale") || !strings.Contains(buf.String(), "feed_a") {
		t.Errorf("expected stale warning for feed_a, got: %s", buf.String())
	}
}

// TestNew_ReadsFeedOptionsFromEnv verifies the environment defaults for the
// abuse.ch Auth-Key and max staleness, plus explicit overrides.
func TestNew_ReadsFeedOptionsFromEnv(t *testing.T) {
	t.Setenv("MAILHOOK_ABUSECH_AUTH_KEY", "env-key")
	t.Setenv("MAILHOOK_FEED_MAX_STALENESS", "2h")

	m := New(t.TempDir(), nil, slog.Default())

	if got := m.currentAbuseCHAuthKey(); got != "env-key" {
		t.Errorf("AbuseCH Auth-Key = %q, want env-key", got)
	}
	m.mu.RLock()
	gotStaleness := m.maxStaleness
	m.mu.RUnlock()
	if gotStaleness != 2*time.Hour {
		t.Errorf("maxStaleness = %v, want 2h", gotStaleness)
	}

	m.SetAbuseCHAuthKey("explicit-key")
	m.SetMaxStaleness(3 * time.Hour)
	if got := m.currentAbuseCHAuthKey(); got != "explicit-key" {
		t.Errorf("AbuseCH Auth-Key after setter = %q, want explicit-key", got)
	}
	m.mu.RLock()
	gotStaleness = m.maxStaleness
	m.mu.RUnlock()
	if gotStaleness != 3*time.Hour {
		t.Errorf("maxStaleness after setter = %v, want 3h", gotStaleness)
	}
}

package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/pipeline"
)

func TestSafeBrowsing_DisabledWithoutKeys(t *testing.T) {
	scanner := NewSafeBrowsing(&config.Config{}, newTestLogger())
	result := scanner.Scan(context.Background(), &pipeline.Email{URLs: []string{"https://example.com"}})
	if result.Verdict != "skip" {
		t.Fatalf("verdict = %q, want skip", result.Verdict)
	}
}

// fakeSafeBrowsing serves the Safe Browsing Lookup API and records the URLs
// it was asked about.
type fakeSafeBrowsing struct {
	mu       sync.Mutex
	requests int
	urls     []string
	flag     string // URL to report as a threat
}

func (f *fakeSafeBrowsing) handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if !strings.Contains(r.URL.RawQuery, "key=test-key") {
		http.Error(w, "missing key", http.StatusBadRequest)
		return
	}
	var req safeBrowsingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "body", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.requests++
	for _, entry := range req.ThreatInfo.ThreatEntries {
		f.urls = append(f.urls, entry.URL)
	}
	pending := false
	for _, entry := range req.ThreatInfo.ThreatEntries {
		if entry.URL == f.flag {
			pending = true
		}
	}
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if !pending {
		fmt.Fprint(w, `{}`)
		return
	}
	fmt.Fprintf(w, `{"matches":[{"threatType":"MALWARE","platformType":"ANY_PLATFORM","threat":{"url":%q},"cacheDuration":"3600s"}]}`, f.flag)
}

func (f *fakeSafeBrowsing) counts() (requests int, urls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests, len(f.urls)
}

func TestSafeBrowsing_FlagsBatchesAndCaches(t *testing.T) {
	fake := &fakeSafeBrowsing{flag: "https://evil.example/payload"}
	server := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer server.Close()

	scanner := NewSafeBrowsing(&config.Config{SafeBrowsingKey: "test-key"}, newTestLogger())
	scanner.SetHTTPClient(server.Client())
	scanner.SetEndpoints(server.URL, "")
	scanner.SetMaxURLs(120, 10)

	urls := make([]string, 120)
	for i := range urls {
		urls[i] = fmt.Sprintf("https://example.com/%d", i)
	}
	urls[10] = "https://evil.example/payload"
	email := &pipeline.Email{URLs: urls}

	result := scanner.Scan(context.Background(), email)
	if result.Verdict != "malicious" {
		t.Fatalf("verdict = %q (%s), want malicious", result.Verdict, result.Detail)
	}
	requests, checked := fake.counts()
	if requests != 3 {
		t.Errorf("requests = %d, want 3 batches for 120 URLs", requests)
	}
	if checked != 120 {
		t.Errorf("checked URLs = %d, want 120", checked)
	}

	// Same URLs again: everything is served from the cache.
	result = scanner.Scan(context.Background(), email)
	if result.Verdict != "malicious" {
		t.Errorf("cached verdict = %q, want malicious", result.Verdict)
	}
	if requests, _ := fake.counts(); requests != 3 {
		t.Errorf("requests after second scan = %d, want 3 (cache)", requests)
	}
}

func TestSafeBrowsing_CapsURLsPerMessage(t *testing.T) {
	fake := &fakeSafeBrowsing{}
	server := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer server.Close()

	scanner := NewSafeBrowsing(&config.Config{SafeBrowsingKey: "test-key"}, newTestLogger())
	scanner.SetHTTPClient(server.Client())
	scanner.SetEndpoints(server.URL, "")
	scanner.SetMaxURLs(2, 1)

	email := &pipeline.Email{URLs: []string{"https://a.example", "https://b.example", "https://c.example", "https://d.example"}}
	scanner.Scan(context.Background(), email)
	if _, checked := fake.counts(); checked != 2 {
		t.Errorf("checked URLs = %d, want 2 (cap)", checked)
	}
}

func TestSafeBrowsing_WebRisk(t *testing.T) {
	var mu sync.Mutex
	var queried []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != "wr-key" {
			http.Error(w, "missing key", http.StatusBadRequest)
			return
		}
		uri := r.URL.Query().Get("uri")
		threatType := r.URL.Query().Get("threatType")
		mu.Lock()
		queried = append(queried, threatType+":"+uri)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if uri == "https://phish.example" && threatType == "SOCIAL_ENGINEERING" {
			fmt.Fprint(w, `{"threat":{"threatTypes":["SOCIAL_ENGINEERING"],"expireTime":"2030-01-01T00:00:00Z"}}`)
			return
		}
		fmt.Fprint(w, `{}`)
	}))
	defer server.Close()

	scanner := NewSafeBrowsing(&config.Config{WebRiskKey: "wr-key"}, newTestLogger())
	scanner.SetHTTPClient(server.Client())
	scanner.SetEndpoints("", server.URL)

	result := scanner.Scan(context.Background(), &pipeline.Email{URLs: []string{"https://clean.example", "https://phish.example"}})
	if result.Verdict != "malicious" {
		t.Fatalf("verdict = %q (%s), want malicious", result.Verdict, result.Detail)
	}
	mu.Lock()
	count := len(queried)
	mu.Unlock()
	// 2 URLs × 3 threat types, each queried once.
	if count != 6 {
		t.Errorf("web risk queries = %d, want 6 (%v)", count, queried)
	}

	// Second scan is fully cached.
	scanner.Scan(context.Background(), &pipeline.Email{URLs: []string{"https://clean.example", "https://phish.example"}})
	mu.Lock()
	after := len(queried)
	mu.Unlock()
	if after != count {
		t.Errorf("web risk queries after second scan = %d, want %d (cache)", after, count)
	}
}

func TestSafeBrowsing_HTTPErrorReportsUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()

	scanner := NewSafeBrowsing(&config.Config{SafeBrowsingKey: "test-key"}, newTestLogger())
	scanner.SetHTTPClient(server.Client())
	scanner.SetEndpoints(server.URL, "")

	result := scanner.Scan(context.Background(), &pipeline.Email{URLs: []string{"https://example.com"}})
	if result.Verdict != "skip" || result.Detail != "unavailable" {
		t.Fatalf("result = %+v, want skip/unavailable", result)
	}
}

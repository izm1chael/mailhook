package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// assertIndicatorSet compares got against want ignoring order and duplicates.
func assertIndicatorSet(t *testing.T, got, want []string) {
	t.Helper()
	gotSet := make(map[string]struct{}, len(got))
	for _, g := range got {
		gotSet[g] = struct{}{}
	}
	wantSet := make(map[string]struct{}, len(want))
	for _, w := range want {
		wantSet[w] = struct{}{}
		if _, ok := gotSet[w]; !ok {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	for g := range gotSet {
		if _, ok := wantSet[g]; !ok {
			t.Errorf("unexpected %q in %v", g, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d indicators %v, want %d %v", len(got), got, len(want), want)
	}
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func newGenericFeed(def FeedDefinition) mispFeed {
	if def.Name == "" {
		def.Name = "test-generic"
	}
	if def.Format == "" {
		def.Format = FeedFormatAuto
	}
	return mispFeed{def: def}
}

func TestNormalizeIndicator(t *testing.T) {
	cases := []struct{ in, want string }{
		{"evil.example", "http://evil.example/"},
		{"Evil.Example.", "http://evil.example/"},
		{"*.evil.example", "http://evil.example/"},
		{"evil.example/path", "http://evil.example/path"},
		{"http://evil.example/path?q=1", "http://evil.example/path?q=1"},
		{"https://evil.example", "https://evil.example"},
		{"203.0.113.9", "http://203.0.113.9/"},
		{"203.0.113.9:8080", "http://203.0.113.9:8080/"},
		{"2001:db8::1", "http://[2001:db8::1]/"},
		{"[2001:db8::1]:443", "http://[2001:db8::1]:443/"},
		{"10.0.0.0/8", ""},
		{"not a domain", ""},
		{"d41d8cd98f00b204e9800998ecf8427e", ""},
		{"ftp://evil.example/x", ""},
		{"# comment", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := normalizeIndicator(tc.in); got != tc.want {
			t.Errorf("normalizeIndicator(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseMISPJSON_Attributes(t *testing.T) {
	raw := []byte(`{
	  "Event": {
	    "Attribute": [
	      {"type": "domain", "value": "evil.example", "to_ids": true},
	      {"type": "hostname", "value": "phish.example", "to_ids": true},
	      {"type": "url", "value": "http://bad.example/payload", "to_ids": true},
	      {"type": "ip-dst", "value": "203.0.113.9", "to_ids": true},
	      {"type": "ip-src", "value": "2001:db8::5", "to_ids": true},
	      {"type": "domain", "value": "skipped.example", "to_ids": false},
	      {"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e", "to_ids": true},
	      {"type": "domain", "value": ""},
	      {"type": "domain", "value": "evil.example", "to_ids": true}
	    ]
	  }
	}`)
	got, err := parseMISPJSON(context.Background(), raw, false)
	if err != nil {
		t.Fatalf("parseMISPJSON: %v", err)
	}
	assertIndicatorSet(t, got, []string{
		"http://evil.example/",
		"http://phish.example/",
		"http://bad.example/payload",
		"http://203.0.113.9/",
		"http://[2001:db8::5]/",
	})
}

func TestParseMISPJSON_NestedShapes(t *testing.T) {
	docs := []string{
		`{"response": {"Attribute": [{"type": "domain", "value": "response.example", "to_ids": true}]}}`,
		`[{"Event": {"Attribute": [{"type": "domain", "value": "array.example", "to_ids": "1"}]}}]`,
		`{"Event": {"Object": [{"Attribute": [{"type": "domain", "value": "object.example", "to_ids": 1}]}]}}`,
	}
	for _, doc := range docs {
		got, err := parseMISPJSON(context.Background(), []byte(doc), false)
		if err != nil {
			t.Fatalf("parseMISPJSON(%s): %v", doc, err)
		}
		if len(got) != 1 {
			t.Errorf("parseMISPJSON(%s) = %v, want 1 indicator", doc, got)
		}
	}
}

func TestParseMISPJSON_IncludeNonIDs(t *testing.T) {
	raw := []byte(`{"Attribute": [{"type": "domain", "value": "informational.example", "to_ids": false}]}`)
	got, err := parseMISPJSON(context.Background(), raw, true)
	if err != nil {
		t.Fatalf("parseMISPJSON: %v", err)
	}
	assertIndicatorSet(t, got, []string{"http://informational.example/"})
}

func TestMISPFeedFetch_AuthHeader(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		io.WriteString(w, `{"Event": {"Attribute": [{"type": "domain", "value": "evil.example", "to_ids": true}]}}`)
	}))
	defer srv.Close()

	// Format auto must detect JSON as MISP.
	f := newGenericFeed(FeedDefinition{URL: srv.URL, Auth: FeedAuth{Key: "secret-token"}})
	got, err := f.Fetch(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if gotAuth != "secret-token" {
		t.Errorf("Authorization header = %q, want secret-token", gotAuth)
	}
	assertIndicatorSet(t, got, []string{"http://evil.example/"})
}

func TestMISPFeedFetch_QueryAuth(t *testing.T) {
	var gotKey, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.URL.Query().Get("api_key")
		gotAuth = r.Header.Get("Authorization")
		io.WriteString(w, "evil.example\n")
	}))
	defer srv.Close()

	f := newGenericFeed(FeedDefinition{
		URL:    srv.URL,
		Format: FeedFormatLines,
		Auth:   FeedAuth{Key: "query-key", Query: "api_key"},
	})
	got, err := f.Fetch(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if gotKey != "query-key" {
		t.Errorf("api_key query = %q, want query-key", gotKey)
	}
	if gotAuth != "" {
		t.Errorf("Authorization header = %q, want empty when query auth is used", gotAuth)
	}
	assertIndicatorSet(t, got, []string{"http://evil.example/"})
}

func TestMISPFeedFetch_GzippedCSV(t *testing.T) {
	payload := "\xef\xbb\xbf# comment\r\n" +
		"evil.example,phishing\r\n" +
		"http://bad.example/x,malware\r\n" +
		",empty\r\n" +
		"not a domain,comment\r\n" +
		"\"unterminated,quote\r\n" +
		"after.example,ok\r\n" +
		"bad\"line,comment\r\n" +
		"evil.example,dup\r\n"
	gz := gzipBytes(t, []byte(payload))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(gz) //nolint:errcheck
	}))
	defer srv.Close()

	f := newGenericFeed(FeedDefinition{
		URL:           srv.URL,
		Format:        FeedFormatCSV,
		ValueColumn:   0,
		CommentColumn: 1,
	})
	got, err := f.Fetch(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	assertIndicatorSet(t, got, []string{"http://evil.example/", "http://bad.example/x", "http://after.example/"})
}

func TestParseGenericCSV_Columns(t *testing.T) {
	raw := []byte("header,comment\n" +
		"evil.example,keep\n" +
		"phish.example,# skip this row\n" +
		"short\n" +
		"second.example,keep\n")
	def := FeedDefinition{ValueColumn: 0, CommentColumn: 1, SkipHeader: true}
	got, err := parseGenericCSV(context.Background(), raw, def)
	if err != nil {
		t.Fatalf("parseGenericCSV: %v", err)
	}
	assertIndicatorSet(t, got, []string{"http://evil.example/", "http://second.example/"})
}

func TestMISPFeedFetch_LineList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "# comment\n\nhttp://url.example/x\nevil.example\n203.0.113.7\nnot a domain\ndup.example\ndup.example\n")
	}))
	defer srv.Close()

	f := newGenericFeed(FeedDefinition{URL: srv.URL, Format: FeedFormatLines})
	got, err := f.Fetch(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	assertIndicatorSet(t, got, []string{
		"http://url.example/x",
		"http://evil.example/",
		"http://203.0.113.7/",
		"http://dup.example/",
	})
}

func TestMISPFeedFetch_SizeCap(t *testing.T) {
	t.Run("plain", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, strings.Repeat("a", 128))
		}))
		defer srv.Close()

		f := newGenericFeed(FeedDefinition{URL: srv.URL, Format: FeedFormatLines, MaxBytes: 32})
		_, err := f.Fetch(context.Background(), t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "maximum size") {
			t.Fatalf("err = %v, want maximum size error", err)
		}
	})

	t.Run("gzip-bomb", func(t *testing.T) {
		gz := gzipBytes(t, []byte(strings.Repeat("a", 4096)))
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(gz) //nolint:errcheck
		}))
		defer srv.Close()

		f := newGenericFeed(FeedDefinition{URL: srv.URL, Format: FeedFormatCSV, MaxBytes: 64})
		_, err := f.Fetch(context.Background(), t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "maximum size") {
			t.Fatalf("err = %v, want maximum size error after decompression", err)
		}
	})
}

func TestMISPFeed_isDirectory(t *testing.T) {
	cases := []struct {
		def  FeedDefinition
		want bool
	}{
		{FeedDefinition{URL: "https://x.example/manifest.json"}, true},
		{FeedDefinition{URL: "https://x.example/feed.json"}, false},
		{FeedDefinition{URL: "https://x.example", Format: FeedFormatMISPDirectory}, true},
		{FeedDefinition{URL: "https://x.example/manifest.json", Format: FeedFormatCSV}, false},
	}
	for _, tc := range cases {
		if got := newGenericFeed(tc.def).isDirectory(); got != tc.want {
			t.Errorf("isDirectory(%+v) = %v, want %v", tc.def, got, tc.want)
		}
	}
}

func TestMISPFeedFetch_Directory(t *testing.T) {
	one := []byte(`{"Event": {"Attribute": [{"type": "domain", "value": "one.example", "to_ids": true}]}}`)
	two := []byte(`{"Event": {"Attribute": [{"type": "url", "value": "http://two.example/x", "to_ids": true}]}}`)
	tampered := []byte(`{"Event": {"Attribute": [{"type": "domain", "value": "tampered.example", "to_ids": true}]}}`)
	oneHash := sha256.Sum256(one)

	var escaped atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/feed/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"files": ["one.json", "two.json", "tampered.json", "bad.json", "../escape.json"]}`)
	})
	mux.HandleFunc("/feed/hashes.csv", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%x,one.json\n%s,tampered.json\n", oneHash, strings.Repeat("0", 64))
	})
	mux.HandleFunc("/feed/one.json", func(w http.ResponseWriter, r *http.Request) { w.Write(one) })           //nolint:errcheck
	mux.HandleFunc("/feed/two.json", func(w http.ResponseWriter, r *http.Request) { w.Write(two) })           //nolint:errcheck
	mux.HandleFunc("/feed/tampered.json", func(w http.ResponseWriter, r *http.Request) { w.Write(tampered) }) //nolint:errcheck
	mux.HandleFunc("/feed/bad.json", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "{not json") })
	mux.HandleFunc("/escape.json", func(w http.ResponseWriter, r *http.Request) {
		escaped.Store(true)
		w.Write(tampered) //nolint:errcheck
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	f := newGenericFeed(FeedDefinition{URL: srv.URL + "/feed", Format: FeedFormatMISPDirectory})
	got, err := f.Fetch(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	assertIndicatorSet(t, got, []string{"http://one.example/", "http://two.example/x"})
	if escaped.Load() {
		t.Error("manifest path traversal entry was fetched")
	}
}

func TestMISPFeedFetch_MalformedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"Event": `)
	}))
	defer srv.Close()

	f := newGenericFeed(FeedDefinition{URL: srv.URL, Format: FeedFormatMISP})
	if _, err := f.Fetch(context.Background(), t.TempDir()); err == nil {
		t.Fatal("expected error for malformed MISP JSON")
	}
}

func TestMISPFeedFetch_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	f := newGenericFeed(FeedDefinition{URL: srv.URL})
	if _, err := f.Fetch(context.Background(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("err = %v, want HTTP 500 error", err)
	}
}

func TestMISPFeedFetch_ContextCancelled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "evil.example\n")
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := newGenericFeed(FeedDefinition{URL: srv.URL, Format: FeedFormatLines})
	if _, err := f.Fetch(ctx, t.TempDir()); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestManager_SetExtraFeeds_RefreshHealthAndLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"Event": {"Attribute": [{"type": "domain", "value": "extra.example", "to_ids": true}]}}`)
	}))
	defer srv.Close()

	m := newTestManager([]feed{&stubFeed{name: "builtin", urls: []string{"http://builtin.example/x"}}})
	defer os.RemoveAll(m.cacheDir)
	m.SetExtraFeeds([]FeedDefinition{{Name: "misp_extra", URL: srv.URL, Format: FeedFormatMISP}})

	m.Refresh(context.Background())

	// Existing feeds are untouched.
	if !m.ContainsURL("http://builtin.example/x") {
		t.Error("built-in feed entry missing after SetExtraFeeds")
	}
	// Domain entries match any path on the host.
	if !m.ContainsURL("http://extra.example/anything") {
		t.Error("extra feed domain should match host")
	}
	feedName, threatType, ok := m.LookupURL("http://extra.example/anything")
	if !ok || feedName != "misp_extra" || threatType != "malware" {
		t.Errorf("LookupURL = (%q, %q, %v), want (misp_extra, malware, true)", feedName, threatType, ok)
	}
	h, ok := m.FeedHealthFor("misp_extra")
	if !ok || h.LastSuccess.IsZero() || h.EntryCount == 0 || h.LastError != "" {
		t.Fatalf("unexpected health for extra feed: %+v (ok=%v)", h, ok)
	}
	if counts, _ := m.FeedStats(); counts["misp_extra"] == 0 {
		t.Error("FeedStats missing extra feed count")
	}
}

func TestManager_ExtraFeedStaleness(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		io.WriteString(w, `{"Event": {"Attribute": [{"type": "domain", "value": "stale.example", "to_ids": true}]}}`)
	}))
	defer srv.Close()

	var buf bytes.Buffer
	m := newTestManager(nil)
	defer os.RemoveAll(m.cacheDir)
	m.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	m.SetMaxStaleness(time.Hour)
	m.SetExtraFeeds([]FeedDefinition{{Name: "misp_stale", URL: srv.URL, Format: FeedFormatMISP}})

	m.Refresh(context.Background())
	h, ok := m.FeedHealthFor("misp_stale")
	if !ok || h.LastSuccess.IsZero() {
		t.Fatalf("expected successful health after first refresh: %+v", h)
	}

	// Age the feed and make the source fail: health must keep the old success
	// time, record the error, and the next refresh must log it as stale.
	m.mu.Lock()
	h.LastSuccess = time.Now().Add(-2 * time.Hour)
	m.health["misp_stale"] = h
	m.mu.Unlock()
	fail.Store(true)
	buf.Reset()

	m.Refresh(context.Background())

	h2, _ := m.FeedHealthFor("misp_stale")
	if h2.LastError == "" {
		t.Error("expected LastError after failed refresh")
	}
	if !strings.Contains(buf.String(), "feed is stale") || !strings.Contains(buf.String(), "misp_stale") {
		t.Errorf("expected stale warning for misp_stale, got: %s", buf.String())
	}
	// Amnesia protection keeps the previous entries.
	if !m.ContainsURL("http://stale.example/anything") {
		t.Error("previous extra feed entries should be retained after failure")
	}
}

func TestManager_SetExtraFeeds_IgnoresInvalidAndDuplicate(t *testing.T) {
	m := newTestManager([]feed{&stubFeed{name: "builtin"}})
	m.SetExtraFeeds([]FeedDefinition{
		{Name: "", URL: "http://empty-name.example"},
		{Name: "no-url"},
		{Name: "builtin", URL: "http://collides.example"},
		{Name: "dup", URL: "http://a.example"},
		{Name: "dup", URL: "http://b.example"},
		{Name: "ok", URL: "http://c.example"},
	})
	if len(m.extraFeeds) != 2 {
		t.Fatalf("extraFeeds = %d, want 2", len(m.extraFeeds))
	}
	if m.extraFeeds[0].Name() != "dup" || m.extraFeeds[1].Name() != "ok" {
		t.Errorf("extraFeeds names = %q, %q; want dup, ok", m.extraFeeds[0].Name(), m.extraFeeds[1].Name())
	}
}

func TestParseFeedDefinitions(t *testing.T) {
	spec := "misp-one|https://a.example/export.json|misp\n" +
		"csv-one|https://b.example/list.csv|csv|1|2;" +
		"lines|https://c.example/lines"
	defs, err := ParseFeedDefinitions(spec)
	if err != nil {
		t.Fatalf("ParseFeedDefinitions: %v", err)
	}
	if len(defs) != 3 {
		t.Fatalf("got %d definitions, want 3", len(defs))
	}
	if defs[0].Name != "misp-one" || defs[0].Format != FeedFormatMISP {
		t.Errorf("defs[0] = %+v", defs[0])
	}
	if defs[1].ValueColumn != 1 || defs[1].CommentColumn != 2 {
		t.Errorf("defs[1] columns = %d/%d, want 1/2", defs[1].ValueColumn, defs[1].CommentColumn)
	}
	if defs[2].Format != FeedFormatAuto || defs[2].CommentColumn != -1 {
		t.Errorf("defs[2] = %+v, want auto format and disabled comment column", defs[2])
	}

	for _, bad := range []string{"broken", "x|http://x|nope", "x|http://x|csv|-1", "|http://x"} {
		if _, err := ParseFeedDefinitions(bad); err == nil {
			t.Errorf("ParseFeedDefinitions(%q) expected error", bad)
		}
	}
}

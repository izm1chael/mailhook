package feeds

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParsePhishTankJSON_Pretty(t *testing.T) {
	input := `[
  {
    "url": "http://phish1.example/login",
    "verified": true
  },
  {
    "url": "http://phish2.example/steal",
    "verified": false
  },
  {
    "url": "http://phish3.example/hook",
    "verified": true
  }
]`
	urls, err := parsePhishTankJSON([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(urls) != 2 {
		t.Fatalf("got %d urls, want 2", len(urls))
	}
	if urls[0] != "http://phish1.example/login" {
		t.Errorf("urls[0] = %q, want http://phish1.example/login", urls[0])
	}
	if urls[1] != "http://phish3.example/hook" {
		t.Errorf("urls[1] = %q, want http://phish3.example/hook", urls[1])
	}
}

func TestParsePhishTankJSON_Compact(t *testing.T) {
	// Compact JSON on a single line — the old line-scanner approach would miss this.
	input := `[{"url":"http://compact1.example/","verified":true},{"url":"http://compact2.example/","verified":false},{"url":"http://compact3.example/","verified":true}]`
	urls, err := parsePhishTankJSON([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(urls) != 2 {
		t.Fatalf("got %d urls, want 2", len(urls))
	}
}

func TestParsePhishTankJSON_Empty(t *testing.T) {
	urls, err := parsePhishTankJSON([]byte(`[]`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(urls) != 0 {
		t.Errorf("got %d urls, want 0", len(urls))
	}
}

func TestParsePhishTankJSON_NotAnArray(t *testing.T) {
	_, err := parsePhishTankJSON([]byte(`{"url":"not-an-array"}`))
	if err == nil {
		t.Error("expected error for non-array JSON, got nil")
	}
}

func TestParsePhishTankJSON_MalformedJSON(t *testing.T) {
	_, err := parsePhishTankJSON([]byte(`[{bad json`))
	if err == nil {
		t.Error("expected error for malformed JSON, got nil")
	}
}

func TestParsePhishTankJSON_SkipsUnverified(t *testing.T) {
	// None of these are verified — result should be empty.
	input := `[
    {"url":"http://a.example/","verified":false},
    {"url":"http://b.example/","verified":false}
  ]`
	urls, err := parsePhishTankJSON([]byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(urls) != 0 {
		t.Errorf("expected 0 urls (all unverified), got %d", len(urls))
	}
}

func TestURLHausFetch_SendsAuthKey(t *testing.T) {
	var gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("Auth-Key")
		io.WriteString(w, "# comment\n1,2024-01-01 00:00:00,http://evil.example/x,online,malware_download\n")
	}))
	defer srv.Close()

	old := urlhausURL
	urlhausURL = srv.URL
	t.Cleanup(func() { urlhausURL = old })

	urls, err := urlhausFeed{keyFn: func() string { return "secret-key" }}.Fetch(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if gotKey != "secret-key" {
		t.Errorf("Auth-Key header = %q, want secret-key", gotKey)
	}
	if len(urls) != 1 || urls[0] != "http://evil.example/x" {
		t.Errorf("urls = %v, want [http://evil.example/x]", urls)
	}
}

func TestURLHausFetch_SkipsWithoutAuthKey(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	defer srv.Close()

	old := urlhausURL
	urlhausURL = srv.URL
	t.Cleanup(func() { urlhausURL = old })

	_, err := urlhausFeed{}.Fetch(context.Background(), t.TempDir())
	if !errors.Is(err, errAbuseCHAuthKeyMissing) {
		t.Fatalf("err = %v, want errAbuseCHAuthKeyMissing", err)
	}
	if hits != 0 {
		t.Errorf("made %d HTTP requests without an Auth-Key, want 0", hits)
	}
}

package feeds

import (
	"strings"
	"testing"
)

// Real ThreatFox format: quoted fields with leading spaces, date prefix column.
// e.g. "2026-01-01 00:00:00", "1", "http://evil.com/payload", "url", "botnet_cc", ...
func TestParseThreatFox_URLIOCs(t *testing.T) {
	csv := `################################################################
"2026-01-01 00:00:00", "1", "http://evil.com/payload", "url", "botnet_cc", "Emotet"
"2026-01-01 00:00:00", "2", "malware.example.org", "domain", "botnet_cc", "Emotet"
`
	got, err := parseThreatFox([]byte(csv))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 IOCs, got %d: %v", len(got), got)
	}
	if got[0] != "http://evil.com/payload" {
		t.Errorf("url IOC: got %q", got[0])
	}
	if got[1] != "http://malware.example.org" {
		t.Errorf("domain IOC wrapped: got %q", got[1])
	}
}

func TestParseThreatFox_SkipsIPPort(t *testing.T) {
	csv := `################################################################
"2026-01-01 00:00:00", "1", "192.168.1.1:4444", "ip:port", "botnet_cc", "Cobalt"
`
	got, _ := parseThreatFox([]byte(csv))
	if len(got) != 0 {
		t.Errorf("expected no IOCs for ip:port, got %v", got)
	}
}

func TestParseThreatFox_SkipsHashIOCs(t *testing.T) {
	csv := `################################################################
"2026-01-01 00:00:00", "1", "d41d8cd98f00b204e9800998ecf8427e", "md5_hash", "malware", "Generic"
"2026-01-01 00:00:00", "2", "e3b0c44298fc1c149afbf4c8996fb924", "sha256_hash", "malware", "Generic"
`
	got, _ := parseThreatFox([]byte(csv))
	if len(got) != 0 {
		t.Errorf("expected no IOCs for hash types, got %v", got)
	}
}

func TestParseThreatFox_SkipsShortRows(t *testing.T) {
	csv := `################################################################
"2026-01-01 00:00:00", "1", "http://evil.com"
"2026-01-01 00:00:00", "2"
`
	got, _ := parseThreatFox([]byte(csv))
	if len(got) != 0 {
		t.Errorf("expected no IOCs from short rows, got %v", got)
	}
}

func TestParseThreatFox_EmptyInput(t *testing.T) {
	got, err := parseThreatFox([]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected empty result, got %v", got)
	}
}

func TestParseThreatFox_MixedTypes(t *testing.T) {
	csv := `################################################################
"2026-01-01 00:00:00", "1", "http://a.com/path", "url", "botnet_cc", "X"
"2026-01-01 00:00:00", "2", "10.0.0.1:80", "ip:port", "botnet_cc", "X"
"2026-01-01 00:00:00", "3", "abc.org", "domain", "botnet_cc", "X"
"2026-01-01 00:00:00", "4", "deadbeef", "md5_hash", "malware", "X"
`
	got, _ := parseThreatFox([]byte(csv))
	if len(got) != 2 {
		t.Fatalf("want 2 (url+domain), got %d: %v", len(got), got)
	}
	if !strings.HasPrefix(got[1], "http://") {
		t.Errorf("domain should be wrapped with http://, got %q", got[1])
	}
}

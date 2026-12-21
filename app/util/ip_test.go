package util

import (
	"net"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	cases := []struct {
		ip     string
		public bool
	}{
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"45.33.32.156", true},
		{"2606:4700:4700::1111", true},
		{"2001:4860:4860::8888", true},
		{"10.0.0.1", false},
		{"172.31.255.255", false},
		{"192.168.0.1", false},
		{"127.0.0.1", false},
		{"169.254.0.1", false},
		{"100.64.0.1", false},
		{"0.0.0.0", false},
		{"192.0.2.1", false},
		{"198.18.0.1", false},
		{"198.51.100.99", false},
		{"203.0.113.1", false},
		{"224.0.0.1", false},
		{"240.0.0.1", false},
		{"::1", false},
		{"fe80::1", false},
		{"fc00::1", false},
		{"2001:db8::1", false},
		{"ff02::1", false},
		// IPv4-embedded / transition ranges that can reach private IPv4 space.
		{"64:ff9b::1.2.3.4", false},  // NAT64
		{"2002:0808:0808::1", false}, // 6to4
		{"2001::1", false},           // Teredo
		{"::1.2.3.4", false},         // IPv4-compatible
		{"::192.168.1.1", false},     // IPv4-compatible private
	}

	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			got := IsPublicIP(net.ParseIP(tc.ip))
			if got != tc.public {
				t.Errorf("IsPublicIP(%s) = %v, want %v", tc.ip, got, tc.public)
			}
		})
	}
}

func TestIsPublicIP_Nil(t *testing.T) {
	if IsPublicIP(nil) {
		t.Error("IsPublicIP(nil) should return false")
	}
}

func TestExtractSendingIP_SingleHop(t *testing.T) {
	headers := []string{"from mail.example.com ([8.8.8.8]) by mx.mailhook.test with ESMTP"}
	ip := ExtractSendingIP(headers)
	if ip == nil || !ip.Equal(net.ParseIP("8.8.8.8")) {
		t.Fatalf("got %v, want 8.8.8.8", ip)
	}
}

func TestExtractSendingIP_IPv6(t *testing.T) {
	headers := []string{"from mail.example.com ([IPv6:2606:4700:4700::1111]) by mx.mailhook.test"}
	ip := ExtractSendingIP(headers)
	if ip == nil || !ip.Equal(net.ParseIP("2606:4700:4700::1111")) {
		t.Fatalf("got %v, want 2606:4700:4700::1111", ip)
	}
}

func TestExtractSendingIP_IgnoresForgedOlderPublicHeader(t *testing.T) {
	headers := []string{
		"from mx.mailhook.test ([127.0.0.1]) by internal.mailhook.test",
		"from relay.example.com ([1.1.1.1]) by mx.mailhook.test",
		"from smtp.attacker.example ([45.33.32.156]) by relay.example.com",
	}
	ip := ExtractSendingIP(headers)
	if ip == nil || !ip.Equal(net.ParseIP("1.1.1.1")) {
		t.Fatalf("got %v, want trusted ingress hop 1.1.1.1", ip)
	}
}

func TestExtractSendingIP_SkipsPrivateAndDocumentation(t *testing.T) {
	headers := []string{
		"from localhost ([127.0.0.1]) by internal.test",
		"from internal ([192.168.1.1]) by internal.test",
		"from docs ([203.0.113.8]) by internal.test",
	}
	if ip := ExtractSendingIP(headers); ip != nil {
		t.Errorf("expected nil, got %v", ip)
	}
}

func TestExtractSendingIP_EmptyOrMissing(t *testing.T) {
	if ip := ExtractSendingIP(nil); ip != nil {
		t.Errorf("expected nil for empty headers, got %v", ip)
	}
	if ip := ExtractSendingIP([]string{"from mail.example.com by mx.mailhook.test"}); ip != nil {
		t.Errorf("expected nil when no bracketed IP exists, got %v", ip)
	}
}

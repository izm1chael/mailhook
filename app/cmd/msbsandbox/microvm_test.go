package main

import (
	"slices"
	"testing"

	m "github.com/superradcompany/microsandbox/sdk/go"
)

func TestNetworkConfig(t *testing.T) {
	none := &microvmExecutor{cfg: microvmConfig{Network: "none"}}
	cfg, err := none.networkConfig()
	if err != nil {
		t.Fatalf("none: %v", err)
	}
	if cfg.DefaultEgress != m.PolicyActionDeny || cfg.DefaultIngress != m.PolicyActionDeny {
		t.Fatalf("none policy = %+v, want deny/deny", cfg)
	}

	allow := &microvmExecutor{cfg: microvmConfig{Network: "allowlist", AllowHosts: []string{"example.com"}}}
	cfg, err = allow.networkConfig()
	if err != nil {
		t.Fatalf("allowlist: %v", err)
	}
	if cfg.DefaultEgress != m.PolicyActionDeny {
		t.Fatalf("allowlist default egress = %q, want deny", cfg.DefaultEgress)
	}
	var allowed []string
	for _, rule := range cfg.Rules {
		if rule.Action == m.PolicyActionAllow {
			allowed = append(allowed, rule.Destination)
		}
	}
	if !slices.Contains(allowed, "example.com") || !slices.Contains(allowed, "host") {
		t.Fatalf("allowlist rules = %v, want example.com and gateway DNS", allowed)
	}

	empty := &microvmExecutor{cfg: microvmConfig{Network: "allowlist"}}
	if _, err := empty.networkConfig(); err == nil {
		t.Fatal("allowlist without hosts did not fail")
	}

	bogus := &microvmExecutor{cfg: microvmConfig{Network: "everything"}}
	if _, err := bogus.networkConfig(); err == nil {
		t.Fatal("unknown network policy did not fail")
	}
}

func TestValidateConfig(t *testing.T) {
	valid := microvmConfig{Image: "alpine:3.20", MemoryMB: 512, CPUs: 1, Timeout: 1, Network: "none"}
	if err := validateConfig(valid, 1); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := []microvmConfig{
		{Image: "", MemoryMB: 512, CPUs: 1, Timeout: 1},
		{Image: "x", MemoryMB: 0, CPUs: 1, Timeout: 1},
		{Image: "x", MemoryMB: 1, CPUs: 0, Timeout: 1},
		{Image: "x", MemoryMB: 1, CPUs: 256, Timeout: 1},
		{Image: "x", MemoryMB: 1, CPUs: 1, Timeout: 0},
		{Image: "x", MemoryMB: 1, CPUs: 1, Timeout: 1, Network: "allowlist"},
		{Image: "x", MemoryMB: 1, CPUs: 1, Timeout: 1, Network: "bogus"},
	}
	for i, cfg := range cases {
		if err := validateConfig(cfg, 1); err == nil {
			t.Errorf("case %d (%+v) was accepted", i, cfg)
		}
	}
}

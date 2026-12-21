package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	m "github.com/superradcompany/microsandbox/sdk/go"
)

// microsandboxAvailable reports whether this host can actually boot a
// microVM: /dev/kvm must be accessible and the msb + libkrunfw runtime must be
// installed. Integration tests skip cleanly otherwise.
func microsandboxAvailable() bool {
	if _, err := os.Stat("/dev/kvm"); err != nil {
		return false
	}
	return m.IsRuntimeInstalled(m.RuntimeConfig{})
}

func testImage() string {
	if image := os.Getenv("MSB_TEST_IMAGE"); image != "" {
		return image
	}
	return "alpine:3.20"
}

func testExecutor(t *testing.T, timeout time.Duration) *microvmExecutor {
	t.Helper()
	return newMicrovmExecutor(microvmConfig{
		Image:    testImage(),
		MemoryMB: 256,
		CPUs:     1,
		Timeout:  timeout,
		Network:  "none",
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// TestMicroVMExecutesArtifact boots a real microVM, runs a harmless shell
// script, checks the captured output and created files, and verifies the
// sandbox was destroyed.
func TestMicroVMExecutesArtifact(t *testing.T) {
	if testing.Short() {
		t.Skip("microVM integration test skipped in -short mode")
	}
	if !microsandboxAvailable() {
		t.Skip("microsandbox runtime or /dev/kvm unavailable")
	}
	ex := testExecutor(t, 30*time.Second)
	script := []byte("#!/bin/sh\necho hello-microvm\nid -u > /work/uid.txt\n")
	res, err := ex.Run(context.Background(), execRequest{
		Filename: "hello.sh",
		Data:     script,
		Kind:     kindShell,
		Plan:     buildPlan(kindShell, ""),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.Executed || res.ExitCode != 0 {
		t.Fatalf("executed=%v exit=%d err=%q stderr=%q", res.Executed, res.ExitCode, res.Error, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "hello-microvm") {
		t.Fatalf("stdout = %q, want hello-microvm", res.Stdout)
	}
	if res.Sandbox == "" || res.Image == "" || res.Network != "none" {
		t.Fatalf("metadata = %+v", res)
	}
	var uid *guestFile
	for i := range res.Files {
		if strings.HasSuffix(res.Files[i].Path, "/uid.txt") {
			uid = &res.Files[i]
		}
	}
	if uid == nil {
		t.Fatalf("created file not listed: %+v", res.Files)
	}
	if uid.Size == 0 || uid.SHA256 == "" {
		t.Fatalf("created file metadata = %+v", uid)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := m.GetSandbox(ctx, res.Sandbox); err == nil {
		t.Fatalf("sandbox %s still exists after Run", res.Sandbox)
	}
}

// TestMicroVMTimeout proves the hard timeout kills the guest process instead
// of hanging the worker.
func TestMicroVMTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("microVM integration test skipped in -short mode")
	}
	if !microsandboxAvailable() {
		t.Skip("microsandbox runtime or /dev/kvm unavailable")
	}
	ex := testExecutor(t, 2*time.Second)
	res, err := ex.Run(context.Background(), execRequest{
		Filename: "loop.sh",
		Data:     []byte("#!/bin/sh\nsleep 30\n"),
		Kind:     kindShell,
		Plan:     buildPlan(kindShell, ""),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("expected timeout, got executed=%v exit=%d", res.Executed, res.ExitCode)
	}
}

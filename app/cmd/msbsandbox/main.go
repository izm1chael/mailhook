// Command msbsandbox is a CAPE-like sandbox API backed by microsandbox
// microVMs. It accepts the same multipart submission as cmd/mocksandbox, but
// detonates the artifact inside an ephemeral microVM (its own Linux kernel,
// libkrun) instead of guessing from content cues.
//
// The service never executes a submitted artifact on the host: the artifact is
// written into the guest and run there, under a hard timeout, with the
// microVM destroyed afterwards.
//
// See docs/SANDBOX.md and docker-compose.sandbox.yml.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	m "github.com/superradcompany/microsandbox/sdk/go"
)

const defaultAddr = ":8091"

// stringList is a repeatable, comma-separated flag value.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			*l = append(*l, item)
		}
	}
	return nil
}

func main() {
	var (
		addr           string
		apiKey         string
		maxFileBytes   int64
		maxConcurrent  int
		installRuntime bool
		allowHosts     stringList
		microvm        = microvmConfig{MemoryMB: 512, CPUs: 1}
	)
	flag.StringVar(&addr, "addr", defaultAddr, "listen address")
	flag.StringVar(&apiKey, "api-key", "", `require Authorization: Bearer <key> on API requests (empty disables auth)`)
	flag.StringVar(&microvm.Image, "image", "alpine:3.20", "OCI image to boot for each detonation (needs sh + coreutils)")
	flag.DurationVar(&microvm.Timeout, "timeout", 60*time.Second, "hard execution timeout inside the microVM")
	flag.Var((*uintFlag)(&microvm.MemoryMB), "memory-mb", "guest memory limit in MiB")
	flag.Var((*uintFlag)(&microvm.CPUs), "cpus", "guest vCPUs")
	flag.StringVar(&microvm.Network, "network", "none", "guest network policy: none or allowlist")
	flag.Var(&allowHosts, "allow-host", "host allowed under -network allowlist (repeatable, comma-separated)")
	flag.StringVar(&microvm.AnalysisCommand, "analysis-command", "", "command run for PE/Office/PDF/unknown artifacts; {sample} is replaced with the guest path")
	flag.Int64Var(&maxFileBytes, "max-file-bytes", 25<<20, "largest accepted artifact")
	flag.IntVar(&maxConcurrent, "max-concurrent", 2, "detonations running at once (each is a microVM)")
	flag.BoolVar(&installRuntime, "install-runtime", false, "download the microsandbox runtime (msb + libkrunfw) if it is missing, then start")
	flag.Parse()

	microvm.AllowHosts = allowHosts
	cfg := microvm
	if err := validateConfig(cfg, maxFileBytes); err != nil {
		fatalf("%v", err)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	runtimeOK := setupRuntime(ctx, installRuntime, logger)

	exec := newMicrovmExecutor(cfg, logger)
	srvCfg := serverConfig{
		APIKey:          apiKey,
		MaxFileBytes:    maxFileBytes,
		MaxConcurrent:   maxConcurrent,
		Image:           cfg.Image,
		Network:         cfg.Network,
		AnalysisCommand: cfg.AnalysisCommand,
		RedactRoots:     hostRoots(),
	}
	budget := sandboxBootTimeout + cfg.Timeout + sandboxDestroyTimeout + 30*time.Second
	s := newServer(ctx, srvCfg, exec, budget, logger)

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	logger.Info("msbsandbox listening",
		"addr", addr,
		"image", cfg.Image,
		"network", cfg.Network,
		"timeout", cfg.Timeout.String(),
		"runtime_installed", runtimeOK,
		"auth", apiKey != "")
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatalf("listen: %v", err)
	}

	// Let in-flight microVMs finish teardown after HTTP shutdown.
	waitCtx, cancel := context.WithTimeout(context.Background(), sandboxDestroyTimeout)
	defer cancel()
	if err := s.Wait(waitCtx); err != nil {
		logger.Warn("in-flight detonations did not finish before shutdown", "err", err)
	}
}

func validateConfig(cfg microvmConfig, maxFileBytes int64) error {
	if strings.TrimSpace(cfg.Image) == "" {
		return errors.New("msbsandbox: -image is required")
	}
	if cfg.MemoryMB == 0 {
		return errors.New("msbsandbox: -memory-mb must be > 0")
	}
	if cfg.CPUs == 0 || cfg.CPUs > 255 {
		return errors.New("msbsandbox: -cpus must be between 1 and 255")
	}
	if cfg.Timeout <= 0 {
		return errors.New("msbsandbox: -timeout must be > 0")
	}
	if maxFileBytes <= 0 {
		return errors.New("msbsandbox: -max-file-bytes must be > 0")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Network)) {
	case "", "none":
	case "allowlist":
		if len(cfg.AllowHosts) == 0 {
			return errors.New("msbsandbox: -network allowlist requires -allow-host")
		}
	default:
		return fmt.Errorf("msbsandbox: -network %q is not none or allowlist", cfg.Network)
	}
	return nil
}

// setupRuntime resolves (and optionally installs) the host runtime. A missing
// runtime is not fatal: MailHook can still submit, and the first detonation
// reports the SDK error. -install-runtime makes a dev host self-sufficient.
func setupRuntime(ctx context.Context, install bool, logger *slog.Logger) bool {
	rc := runtimeConfig()
	if install {
		rt, err := m.EnsureRuntime(ctx, rc, m.InstallOptions{})
		if err != nil {
			logger.Error("microsandbox runtime install failed", "err", err)
			return false
		}
		logger.Info("microsandbox runtime ready", "msb", rt.MSBPath, "libkrunfw", rt.LibkrunfwPath, "origin", string(rt.Origin))
		return true
	}
	rt, err := m.ResolveRuntime(rc)
	if err != nil {
		logger.Warn("microsandbox runtime not found; detonations will fail until msb + libkrunfw are installed (use -install-runtime)", "err", err)
		return false
	}
	logger.Info("microsandbox runtime ready", "msb", rt.MSBPath, "libkrunfw", rt.LibkrunfwPath, "origin", string(rt.Origin))
	return true
}

// runtimeConfig maps the runtime path overrides used by the SDK (and by the
// compose overlay) into one resolution request.
func runtimeConfig() m.RuntimeConfig {
	return m.RuntimeConfig{
		Home:          os.Getenv("MSB_HOME"),
		MSBPath:       os.Getenv("MSB_PATH"),
		LibkrunfwPath: os.Getenv("MSB_LIBKRUNFW_PATH"),
	}
}

// hostRoots are paths scrubbed from stored reports.
func hostRoots() []string {
	roots := []string{}
	if home, err := os.UserHomeDir(); err == nil {
		roots = append(roots, home, filepath.Join(home, ".microsandbox"))
	}
	if wd, err := os.Getwd(); err == nil {
		roots = append(roots, wd)
	}
	if msbHome := os.Getenv("MSB_HOME"); msbHome != "" {
		roots = append(roots, msbHome)
	}
	return roots
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "msbsandbox: "+format+"\n", args...)
	os.Exit(1)
}

// uintFlag adapts flag.UintVar to narrower SDK integer types.
type uintFlag uint32

func (u *uintFlag) String() string { return fmt.Sprintf("%d", uint32(*u)) }

func (u *uintFlag) Set(value string) error {
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return err
	}
	*u = uintFlag(n)
	return nil
}

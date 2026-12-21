package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	m "github.com/superradcompany/microsandbox/sdk/go"
)

const (
	// sandboxBootTimeout bounds image pull + VM boot + guest agent start.
	sandboxBootTimeout = 3 * time.Minute
	// sandboxDestroyTimeout bounds teardown; it uses a fresh context so a
	// timed-out analysis still gets its microVM removed.
	sandboxDestroyTimeout = 30 * time.Second
	// maxListedFiles and maxHashedFileBytes bound the post-run collection.
	maxListedFiles     = 64
	maxHashedFileBytes = 4 << 20
	maxListDepth       = 4
)

// executor runs one artifact in an isolated microVM and reports what was
// observed. Implementations must never execute the artifact on the host.
type executor interface {
	Run(ctx context.Context, req execRequest) (execResult, error)
}

// execRequest is one artifact plus the plan chosen for it.
type execRequest struct {
	Filename string
	Data     []byte
	Kind     artifactKind
	Plan     execPlan
}

// guestFile describes a file the artifact created under the guest work dir.
type guestFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

// execResult is everything the report needs from one microVM run.
type execResult struct {
	Executed bool
	Command  []string
	ExitCode int
	TimedOut bool
	Stdout   string
	Stderr   string
	Files    []guestFile
	Duration time.Duration
	Sandbox  string
	Image    string
	Network  string
	Error    string
}

// microvmConfig is the sandbox-side configuration of a run.
type microvmConfig struct {
	Image           string
	MemoryMB        uint32
	CPUs            uint32
	Timeout         time.Duration
	Network         string // none | allowlist
	AllowHosts      []string
	AnalysisCommand string
}

// microvmExecutor boots an ephemeral microsandbox microVM per artifact,
// executes the plan inside it, collects the result, and destroys it.
type microvmExecutor struct {
	cfg microvmConfig
	log *slog.Logger
}

func newMicrovmExecutor(cfg microvmConfig, log *slog.Logger) *microvmExecutor {
	if log == nil {
		log = slog.Default()
	}
	return &microvmExecutor{cfg: cfg, log: log}
}

// networkConfig translates -network into the SDK's policy. "none" is a
// deny-all policy; "allowlist" denies by default and allows only the named
// hosts (plus DNS to the gateway).
func (e *microvmExecutor) networkConfig() (*m.NetworkConfig, error) {
	switch strings.ToLower(strings.TrimSpace(e.cfg.Network)) {
	case "", "none":
		return m.NetworkPolicy.None(), nil
	case "allowlist":
		if len(e.cfg.AllowHosts) == 0 {
			return nil, errors.New("network allowlist requires at least one -allow-host")
		}
		cfg := &m.NetworkConfig{
			DefaultEgress:  m.PolicyActionDeny,
			DefaultIngress: m.PolicyActionDeny,
			Rules:          []m.PolicyRule{m.Rule.AllowDNS()},
		}
		for _, host := range e.cfg.AllowHosts {
			host = strings.TrimSpace(host)
			if host == "" {
				continue
			}
			cfg.Rules = append(cfg.Rules, m.PolicyRule{
				Action:      m.PolicyActionAllow,
				Direction:   m.PolicyDirectionEgress,
				Destination: host,
			})
		}
		return cfg, nil
	default:
		return nil, fmt.Errorf("unknown network policy %q (want none or allowlist)", e.cfg.Network)
	}
}

// Run executes one artifact. Errors are infrastructure failures (boot, guest
// filesystem); an artifact that fails to execute is a successful Run with
// Executed=false and Error set, so the caller can still report a verdict.
func (e *microvmExecutor) Run(ctx context.Context, req execRequest) (execResult, error) {
	res := execResult{
		Image:   e.cfg.Image,
		Network: strings.ToLower(strings.TrimSpace(e.cfg.Network)),
		Command: req.Plan.Command(),
	}
	if res.Network == "" {
		res.Network = "none"
	}

	network, err := e.networkConfig()
	if err != nil {
		return res, err
	}

	name, err := sandboxName()
	if err != nil {
		return res, err
	}
	res.Sandbox = name

	bootCtx, cancelBoot := context.WithTimeout(ctx, sandboxBootTimeout)
	defer cancelBoot()

	started := time.Now()
	sb, err := m.CreateSandbox(bootCtx, name,
		m.WithImage(e.cfg.Image),
		m.WithMemory(e.cfg.MemoryMB),
		m.WithCPUs(uint8(e.cfg.CPUs)),
		m.WithNetwork(network),
		m.WithEphemeral(true),
		m.WithQuietLogs(),
		// Backstop: even if this process dies, the runtime drains the VM.
		m.WithMaxDuration(e.cfg.Timeout+sandboxBootTimeout+sandboxDestroyTimeout),
	)
	if err != nil {
		return res, fmt.Errorf("create microVM: %w", err)
	}
	defer func() {
		destroyCtx, cancel := context.WithTimeout(context.Background(), sandboxDestroyTimeout)
		defer cancel()
		if err := sb.Destroy(destroyCtx); err != nil {
			e.log.Warn("microVM destroy failed", "sandbox", name, "err", err)
		}
		if err := sb.Close(); err != nil {
			e.log.Warn("microVM close failed", "sandbox", name, "err", err)
		}
	}()

	if err := sb.FS().Mkdir(bootCtx, guestWorkDir); err != nil {
		return res, fmt.Errorf("create guest workdir: %w", err)
	}
	// The boot deadline may be nearly spent; file staging gets its own budget.
	workCtx, cancelWork := context.WithTimeout(ctx, e.cfg.Timeout+time.Minute)
	defer cancelWork()
	if err := sb.FS().Write(workCtx, guestSample, req.Data); err != nil {
		return res, fmt.Errorf("write artifact into guest: %w", err)
	}
	if req.Plan.Chmod {
		if _, err := sb.Exec(workCtx, "chmod", []string{"0755", guestSample}, m.WithExecTimeout(10*time.Second)); err != nil {
			return res, fmt.Errorf("chmod artifact in guest: %w", err)
		}
	}

	// The SDK timeout kills the guest process; the outer deadline is a hard
	// bound in case the agent itself stops answering.
	execCtx, cancelExec := context.WithTimeout(ctx, e.cfg.Timeout+10*time.Second)
	defer cancelExec()

	out, err := sb.Exec(execCtx, req.Plan.Cmd, req.Plan.Args,
		m.WithExecCwd(guestWorkDir),
		m.WithExecTimeout(e.cfg.Timeout),
	)
	res.Duration = time.Since(started)
	switch {
	case err == nil:
		res.Executed = true
		res.ExitCode = out.ExitCode()
		res.Stdout = out.Stdout()
		res.Stderr = out.Stderr()
	case m.IsKind(err, m.ErrExecTimeout), errors.Is(err, context.DeadlineExceeded):
		res.Executed = true
		res.TimedOut = true
		res.ExitCode = -1
		res.Error = "execution timed out"
	default:
		res.Executed = false
		res.ExitCode = -1
		res.Error = err.Error()
	}

	files, listErr := listGuestFiles(ctx, sb, e.log)
	if listErr != nil {
		e.log.Warn("guest file listing failed", "sandbox", name, "err", listErr)
	} else {
		res.Files = files
	}
	return res, nil
}

// sandboxName is unique per run so concurrent submissions never collide.
func sandboxName() (string, error) {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate sandbox name: %w", err)
	}
	return "msbsandbox-" + hex.EncodeToString(buf[:]), nil
}

// listGuestFiles walks the guest work dir (bounded) and hashes small files.
// The submitted sample itself is never listed.
func listGuestFiles(ctx context.Context, sb *m.Sandbox, log *slog.Logger) ([]guestFile, error) {
	var files []guestFile
	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		if depth > maxListDepth || len(files) >= maxListedFiles {
			return nil
		}
		entries, err := sb.FS().List(ctx, dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if len(files) >= maxListedFiles {
				return nil
			}
			if entry.Kind == m.FsEntryKindDirectory {
				if err := walk(entry.Path, depth+1); err != nil {
					return err
				}
				continue
			}
			if entry.Kind != m.FsEntryKindFile || entry.Path == guestSample {
				continue
			}
			f := guestFile{Path: entry.Path, Size: entry.Size}
			if entry.Size <= maxHashedFileBytes {
				if data, err := sb.FS().Read(ctx, entry.Path); err == nil {
					f.SHA256 = sha256Hex(data)
				} else {
					log.Debug("guest file read failed", "path", entry.Path, "err", err)
				}
			}
			files = append(files, f)
		}
		return nil
	}
	if err := walk(guestWorkDir, 0); err != nil {
		return nil, err
	}
	return files, nil
}

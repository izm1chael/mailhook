package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Guest paths. The artifact always lands on the same name so a crafted
// attachment filename can never influence a path inside the microVM.
const (
	guestWorkDir = "/work"
	guestSample  = guestWorkDir + "/sample"
)

// artifactKind is the sniffed type of a submitted artifact. It selects the
// execution plan, not the verdict.
type artifactKind string

const (
	kindShell   artifactKind = "shell"
	kindELF     artifactKind = "elf"
	kindPE      artifactKind = "pe"
	kindPDF     artifactKind = "pdf"
	kindOffice  artifactKind = "office"
	kindText    artifactKind = "text"
	kindUnknown artifactKind = "unknown"
)

// label is the human-readable type stored in target.file.type.
func (k artifactKind) label() string {
	switch k {
	case kindShell:
		return "shell script"
	case kindELF:
		return "ELF executable"
	case kindPE:
		return "PE executable"
	case kindPDF:
		return "PDF document"
	case kindOffice:
		return "Office document"
	case kindText:
		return "text"
	default:
		return "data"
	}
}

// sniffKind identifies the artifact from magic bytes first and the filename
// extension only as a shell-script hint. Content always wins over a name.
func sniffKind(filename string, data []byte) artifactKind {
	switch {
	case bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}):
		return kindELF
	case isPE(data):
		return kindPE
	case bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("%PDF-")):
		return kindPDF
	case isOLE(data), isOfficeZip(data):
		return kindOffice
	case bytes.HasPrefix(data, []byte("#!")):
		return kindShell
	}
	if isText(data) {
		switch strings.ToLower(filepath.Ext(filename)) {
		case ".sh", ".bash", ".zsh", ".ksh", ".command":
			return kindShell
		}
		return kindText
	}
	return kindUnknown
}

func isPE(data []byte) bool {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return false
	}
	off := uint64(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if off+4 > uint64(len(data)) {
		return false
	}
	return bytes.Equal(data[off:off+4], []byte{'P', 'E', 0, 0})
}

func isOLE(data []byte) bool {
	return bytes.HasPrefix(data, []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1})
}

// isOfficeZip recognizes an OOXML/ODF container (docx, xlsx, pptx, odt...).
func isOfficeZip(data []byte) bool {
	if !bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return false
	}
	for _, marker := range [][]byte{
		[]byte("[Content_Types].xml"),
		[]byte("word/"),
		[]byte("xl/"),
		[]byte("ppt/"),
		[]byte("mimetypeapplication/vnd.oasis"),
	} {
		if bytes.Contains(data, marker) {
			return true
		}
	}
	return false
}

func isText(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	return !bytes.ContainsRune(data, 0)
}

// Execution plans. The microVM is only booted for planExecute.
const (
	planExecute    = "execute"
	planStaticOnly = "static_only"
)

// execPlan is what msbsandbox will do with one artifact inside the guest.
type execPlan struct {
	Action string
	Cmd    string
	Args   []string
	// Chmod makes the sample executable before it runs (ELF).
	Chmod bool
	// Reason explains a static-only plan.
	Reason string
}

func (p execPlan) Command() []string {
	if p.Cmd == "" {
		return nil
	}
	return append([]string{p.Cmd}, p.Args...)
}

// buildPlan chooses an execution strategy from the sniffed type:
//
//	shell script  -> sh <sample>
//	ELF           -> chmod +x <sample>; <sample>
//	PE/PDF/Office -> the configured analysis command, if any
//	text          -> never executed
//
// Without an analysis command, PE/PDF/Office/unknown artifacts return a
// static-only verdict instead of being executed blindly.
func buildPlan(kind artifactKind, analysisCommand string) execPlan {
	switch kind {
	case kindShell:
		return execPlan{Action: planExecute, Cmd: "sh", Args: []string{guestSample}}
	case kindELF:
		return execPlan{Action: planExecute, Cmd: guestSample, Chmod: true}
	case kindPE, kindPDF, kindOffice, kindUnknown:
		if strings.TrimSpace(analysisCommand) != "" {
			return execPlan{
				Action: planExecute,
				Cmd:    "sh",
				Args:   []string{"-c", expandAnalysisCommand(analysisCommand)},
			}
		}
		return execPlan{
			Action: planStaticOnly,
			Reason: fmt.Sprintf("static only: no -analysis-command configured for %s artifacts", kind),
		}
	default:
		return execPlan{Action: planStaticOnly, Reason: "static only: text artifacts are not executed"}
	}
}

// expandAnalysisCommand substitutes {sample} with the guest path. Without the
// placeholder the path is appended as the final argument.
func expandAnalysisCommand(command string) string {
	command = strings.TrimSpace(command)
	if strings.Contains(command, "{sample}") {
		return strings.ReplaceAll(command, "{sample}", guestSample)
	}
	return command + " " + guestSample
}

// behaviorFacts is the observable behaviour condensed from one execution.
type behaviorFacts struct {
	Executed      bool
	ShellSpawned  bool
	TimedOut      bool
	ExecFailed    bool
	ExitCode      int
	CreatedFiles  int
	NetworkDenied bool
	Suspicious    []string
}

// scoreBehavior maps observed behaviour to a CAPE-style 0-10 score and
// signatures. The scale is deliberately coarse:
//
//	clean execution                        0-2
//	suspicious strings / a dropped file    3-6
//	process spawned + network + file drop  7-9
//	timeout or crash                       at least 3
func scoreBehavior(f behaviorFacts) (float64, []string) {
	score := 0.0
	var signatures []string
	add := func(name string, points float64) {
		for _, existing := range signatures {
			if existing == name {
				return
			}
		}
		signatures = append(signatures, name)
		score += points
	}

	if f.Executed {
		add("executed", 0)
	}
	if f.ShellSpawned {
		add("shell_spawned", 2)
	}
	switch {
	case f.CreatedFiles >= 5:
		add("created_files", 3)
	case f.CreatedFiles >= 2:
		add("created_files", 2)
	case f.CreatedFiles == 1:
		add("created_files", 1)
	}
	if f.NetworkDenied {
		add("network_denied", 3)
	}
	for i, token := range f.Suspicious {
		if i >= 3 {
			break
		}
		add("suspicious_strings:"+token, 1)
	}
	if f.TimedOut {
		add("timeout", 0)
		if score < 3 {
			score = 3
		}
	}
	if f.ExecFailed {
		add("exec_failed", 0)
		if score < 3 {
			score = 3
		}
	}
	if f.Executed && !f.TimedOut && f.ExitCode != 0 {
		add("process_crashed", 0)
		if score < 3 {
			score = 3
		}
	}
	if score > 10 {
		score = 10
	}
	return score, signatures
}

// classifyScore mirrors scanners.HTTPSandbox's mapping so a report's own
// verdict agrees with what the MailHook client derives from the score.
func classifyScore(score float64) string {
	switch {
	case score >= 8:
		return "malicious"
	case score >= 4:
		return "suspicious"
	default:
		return "clean"
	}
}

// networkDeniedTokens are the errors a blocked egress attempt typically leaves
// in stdout/stderr. Detection is heuristic: with the default "none" policy the
// guest has no NIC route, so tools fail while resolving or connecting.
var networkDeniedTokens = []string{
	"network is unreachable",
	"connection refused",
	"could not resolve",
	"name or service not known",
	"temporary failure in name resolution",
	"no route to host",
	"connect: permission denied",
	"failed to connect",
	"dial tcp",
	"wget: can't connect",
	"wget: bad address",
	"curl: (6)",
	"curl: (7)",
	"curl: (28)",
}

func detectNetworkAttempt(output string) bool {
	lower := strings.ToLower(output)
	for _, token := range networkDeniedTokens {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// suspiciousTokens flag common post-exploitation or downloader strings. They
// only raise the score; they never change the execution plan.
var suspiciousTokens = []string{
	"wget ",
	"curl ",
	"chmod +x",
	"base64 -d",
	"/etc/passwd",
	"/etc/shadow",
	"rm -rf",
	"crontab",
	"history -c",
	"unset histfile",
	"mkfifo",
	"nc -",
	"ncat ",
	"socat ",
	"powershell",
	"mshta",
	"xmrig",
	"miner",
	"eval(",
	"python -c",
	"perl -e",
}

func detectSuspicious(output string) []string {
	lower := strings.ToLower(output)
	var found []string
	for _, token := range suspiciousTokens {
		if strings.Contains(lower, token) {
			found = append(found, strings.TrimSpace(token))
		}
	}
	sort.Strings(found)
	return found
}

// maxCapturedBytes bounds each captured stream in a stored report.
const maxCapturedBytes = 128 << 10

// boundOutput truncates a captured stream without splitting a UTF-8 rune.
func boundOutput(s string) (string, bool) {
	if len(s) <= maxCapturedBytes {
		return s, false
	}
	cut := maxCapturedBytes
	for cut > 0 && cut > maxCapturedBytes-4 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n[truncated by msbsandbox]", true
}

// newRedactor returns a function that replaces host paths with <host>. Only
// known roots are replaced; guest paths (/work/...) stay readable.
func newRedactor(roots ...string) func(string) string {
	clean := make([]string, 0, len(roots))
	seen := make(map[string]struct{}, len(roots))
	for _, root := range roots {
		root = strings.TrimRight(strings.TrimSpace(root), "/")
		if len(root) < 4 || root == "/" {
			continue
		}
		if _, dup := seen[root]; dup {
			continue
		}
		seen[root] = struct{}{}
		clean = append(clean, root)
	}
	// Longest first so /home/mike/.microsandbox wins over /home/mike.
	sort.Slice(clean, func(i, j int) bool { return len(clean[i]) > len(clean[j]) })
	return func(s string) string {
		for _, root := range clean {
			s = strings.ReplaceAll(s, root, "<host>")
		}
		return s
	}
}

func hexSum(h hash.Hash, data []byte) string {
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func md5Hex(data []byte) string    { return hexSum(md5.New(), data) }
func sha1Hex(data []byte) string   { return hexSum(sha1.New(), data) }
func sha256Hex(data []byte) string { return hexSum(sha256.New(), data) }

func cleanFilename(name string) string {
	name = strings.TrimSpace(filepath.Base(strings.ReplaceAll(name, "\\", "/")))
	if name == "" || name == "." || name == "/" {
		return "sample.bin"
	}
	if len(name) > 120 {
		name = name[:120]
	}
	return name
}

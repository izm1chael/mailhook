package scanners

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/izm1chael/mailhook/pipeline"
)

// Canonical archive tokens. Type keeps the legacy token vocabulary consumed by
// pipeline/sandbox.go and the policy engine, Token is the extended vocabulary.
const (
	archiveTokenMemberExecutable = "archive_member_executable"
	archiveTokenMemberOversized  = "archive_member_oversized"
	archiveTokenEncrypted        = "archive_encrypted" // #nosec G101 -- finding token identifier, not a credential
	archiveTokenPasswordCracked  = "archive_password_cracked"
	archiveTokenBomb             = "archive_bomb"
	archiveTokenNested           = "archive_nested"
	archiveTokenTraversal        = "archive_traversal_name"
	archiveTokenMalformed        = "archive_malformed"
	archiveTokenDiskImage        = "disk_image"
	archiveTokenISOAutorun       = "iso_autorun"
	archiveTokenOneNoteScript    = "onenote_script_stream"
	archiveTokenOneNoteObject    = "onenote_embedded_object"
	archiveTokenOneNoteExe       = "onenote_embedded_executable"
)

// ArchiveInspect statically inspects archive, disk-image and OneNote
// attachments. Nothing is ever written to disk: members are decompressed in
// memory under strict byte, member and depth budgets.
type ArchiveInspect struct {
	enabled atomic.Bool
	// passwords are tried against encrypted members; passwordLimit bounds how
	// many of them are attempted per archive.
	passwords     []string
	passwordLimit int
}

// ArchiveSignal is one archive indicator. Token is the canonical token, Type
// keeps the legacy token for downstream consumers, and Member/Size describe
// the offending member (Size is the declared uncompressed size).
type ArchiveSignal struct {
	Filename string `json:"filename"`
	Type     string `json:"type"`
	Token    string `json:"token,omitempty"`
	Member   string `json:"member,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Detail   string `json:"detail"`
}

// ArchiveOption configures optional archive inspection behaviour.
type ArchiveOption func(*ArchiveInspect)

// WithArchivePasswords replaces the password list tried against encrypted
// members. Empty entries are ignored.
func WithArchivePasswords(passwords []string) ArchiveOption {
	return func(s *ArchiveInspect) {
		s.passwords = append([]string(nil), passwords...)
	}
}

// WithArchivePasswordLimit bounds how many passwords are tried per archive.
// Values below zero disable password attempts.
func WithArchivePasswordLimit(n int) ArchiveOption {
	return func(s *ArchiveInspect) { s.passwordLimit = n }
}

// NewArchiveInspect creates an enabled ArchiveInspect scanner.
func NewArchiveInspect(opts ...ArchiveOption) *ArchiveInspect {
	s := &ArchiveInspect{
		passwords:     append([]string(nil), archiveDefaultPasswords...),
		passwordLimit: archiveDefaultPasswordLimit,
	}
	s.enabled.Store(true)
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *ArchiveInspect) Name() string      { return "archiveinspect" }
func (s *ArchiveInspect) IsEnabled() bool   { return s.enabled.Load() }
func (s *ArchiveInspect) SetEnabled(v bool) { s.enabled.Store(v) }

// passwordCandidates returns the bounded, de-duplicated password list to try.
func (s *ArchiveInspect) passwordCandidates() []string {
	if s.passwordLimit <= 0 {
		return nil
	}
	out := make([]string, 0, s.passwordLimit)
	seen := make(map[string]struct{}, s.passwordLimit)
	for _, pw := range s.passwords {
		if pw == "" {
			continue
		}
		if _, ok := seen[pw]; ok {
			continue
		}
		seen[pw] = struct{}{}
		out = append(out, pw)
		if len(out) >= s.passwordLimit {
			break
		}
	}
	return out
}

// Scan inspects every archive, ISO, VHD/VHDX and OneNote attachment.
func (s *ArchiveInspect) Scan(ctx context.Context, e *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	if e == nil {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no attachments"}
	}
	var signals []ArchiveSignal
	seen := make(map[string]struct{})
	for _, att := range e.Attachments {
		if ctx.Err() != nil || len(signals) >= archiveMaxSignals {
			break
		}
		if len(att.Raw) == 0 {
			continue
		}
		switch {
		case oneNoteAttachment(att):
			inspectOneNote(ctx, att.Filename, att.Raw, &signals, seen)
		case isoAttachment(att):
			inspectISO(ctx, att.Filename, att.Raw, &signals, seen)
		case vhdAttachment(att):
			inspectDiskImage(att.Filename, att.Raw, &signals, seen)
		case archiveAttachment(att):
			s.inspectArchive(ctx, att.Filename, att.Raw, 0, &signals, seen)
		}
	}
	return archiveResult(s.Name(), signals)
}

// archiveResult converts signals into a ScanResult. Any signal is suspicious;
// the score is driven by the most serious one.
func archiveResult(scanner string, signals []ArchiveSignal) pipeline.ScanResult {
	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: scanner, Verdict: "clean", Detail: "no risky archive indicators"}
	}
	score := 0.0
	for _, sig := range signals {
		if sc := archiveSignalScore(sig.Token); sc > score {
			score = sc
		}
	}
	detail := signals[0].Detail
	if len(detail) > 400 {
		detail = detail[:400] + "…"
	}
	matches, _ := json.Marshal(signals)
	return pipeline.ScanResult{
		Scanner: scanner,
		Verdict: "suspicious",
		Score:   score,
		Detail:  detail,
		Matches: matches,
	}
}

func archiveSignalScore(token string) float64 {
	switch token {
	case archiveTokenPasswordCracked:
		return 75
	case archiveTokenMemberExecutable, archiveTokenBomb, archiveTokenTraversal, archiveTokenOneNoteExe:
		return 65
	case archiveTokenEncrypted, archiveTokenOneNoteScript:
		return 55
	case archiveTokenNested, archiveTokenOneNoteObject:
		return 40
	default:
		return 35
	}
}

// archiveLegacyType maps a canonical token to the legacy vocabulary consumed
// by pipeline/sandbox.go and the policy engine.
func archiveLegacyType(token string) string {
	switch token {
	case archiveTokenMemberExecutable, archiveTokenMemberOversized:
		return "dangerous_archive_member"
	case archiveTokenEncrypted, archiveTokenPasswordCracked:
		return "encrypted_archive"
	case archiveTokenBomb:
		return "archive_bomb"
	case archiveTokenMalformed:
		return "malformed_archive"
	}
	return ""
}

// archiveAddSignal appends a signal once per filename/token/member and keeps
// the total bounded.
func archiveAddSignal(findings *[]ArchiveSignal, seen map[string]struct{}, sig ArchiveSignal) {
	if findings == nil || seen == nil || len(*findings) >= archiveMaxSignals {
		return
	}
	if sig.Token == "" {
		return
	}
	key := sig.Filename + "\x00" + sig.Token + "\x00" + sig.Member
	if _, ok := seen[key]; ok {
		return
	}
	seen[key] = struct{}{}
	if sig.Type == "" {
		sig.Type = archiveLegacyType(sig.Token)
	}
	*findings = append(*findings, sig)
}

// archiveDetail formats the member part of a signal detail.
func archiveDetail(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}

// truncateArchiveName keeps attacker-controlled names short in matches.
func truncateArchiveName(name string) string {
	const max = 160
	if len(name) <= max {
		return name
	}
	return name[:max] + "…"
}

// archiveAttachment reports whether an attachment may be an archive. The
// extension and claimed/sniffed types are hints only; the archive inspect
// itself identifies the format from magic bytes first.
func archiveAttachment(att pipeline.Attachment) bool {
	switch strings.ToLower(strings.TrimSpace(att.Extension)) {
	case ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz", ".tbz2",
		".xz", ".txz", ".zst", ".tzst", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst":
		return true
	}
	for _, mt := range []string{att.DetectedType, att.ContentType} {
		mt = strings.ToLower(strings.TrimSpace(mt))
		if idx := strings.IndexByte(mt, ';'); idx >= 0 {
			mt = strings.TrimSpace(mt[:idx])
		}
		switch mt {
		case "application/zip", "application/x-zip-compressed", "application/x-rar-compressed",
			"application/vnd.rar", "application/x-7z-compressed", "application/x-tar",
			"application/gzip", "application/x-gzip", "application/x-bzip2",
			"application/x-xz", "application/zstd", "application/x-zstd":
			return true
		}
	}
	return archiveMagic(att.Raw)
}

// archiveMagic recognizes the leading bytes of the formats archives supports.
func archiveMagic(raw []byte) bool {
	switch {
	case len(raw) >= 4 && (string(raw[:4]) == "PK\x03\x04" || string(raw[:4]) == "PK\x05\x06" || string(raw[:4]) == "PK\x07\x08"):
		return true
	case len(raw) >= 6 && (string(raw[:6]) == "7z\xBC\xAF\x27\x1C" || string(raw[:6]) == "Rar!\x1a\x07"):
		return true
	case len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b: // gzip
		return true
	case len(raw) >= 3 && string(raw[:3]) == "BZh": // bzip2
		return true
	case len(raw) >= 6 && string(raw[:6]) == "\xfd7zXZ\x00": // xz
		return true
	case len(raw) >= 4 && string(raw[:4]) == "\x28\xb5\x2f\xfd": // zstd
		return true
	case len(raw) >= 262 && string(raw[257:262]) == "ustar": // tar
		return true
	}
	return false
}

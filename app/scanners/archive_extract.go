package scanners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/gabriel-vasile/mimetype"
	"github.com/mholt/archives"

	"github.com/izm1chael/mailhook/util"
)

// Limits for multi-format archive inspection. Attachments are already capped
// by the pipeline, but an archive is attacker-controlled and may expand far
// beyond its compressed size, so every dimension is bounded independently.
const (
	archiveMaxMembers     = 2000      // max members walked per archive
	archiveMaxTotalBytes  = 200 << 20 // max actual uncompressed bytes per attachment
	archiveMaxMemberBytes = 32 << 20  // max actual bytes read from one member
	archiveMaxDepth       = 2         // max nested-archive depth (0 = top level)
	archiveMaxRatio       = 100       // max uncompressed/compressed ratio
	archiveRatioMinBytes  = 1 << 20   // ratio only applies above this many bytes
	archiveScanByteLimit  = 64 << 20  // max input bytes considered per archive
	archiveSniffBytes     = 512       // magic-byte prefix used for content sniffing
	archiveMaxNestedBytes = 16 << 20  // max bytes retained to recurse into a nested archive
	archiveMaxSignals     = 100       // max signals reported per email

	archiveDefaultPasswordLimit = 5        // passwords tried per archive by default
	archivePasswordByteBudget   = 32 << 20 // max bytes decompressed across password attempts
	archivePasswordMemberBytes  = 8 << 20  // max bytes read from one member during a password attempt
)

// archiveDefaultPasswords is the short common-password list tried against
// encrypted members. It is deliberately small: each attempt costs bounded but
// real decompression work.
var archiveDefaultPasswords = []string{"infected", "password", "123456", "malware", "virus", "1234"}

// errArchivePasswordAttempt aborts an extraction when a candidate password
// could not open a member.
var errArchivePasswordAttempt = errors.New("archive password attempt failed")

// archiveBudget bounds the bytes decompressed for one attachment across all
// nesting levels and password attempts.
type archiveBudget struct{ remaining int64 }

func (b *archiveBudget) exhausted() bool { return b == nil || b.remaining <= 0 }

// take consumes up to n bytes and returns how many were available.
func (b *archiveBudget) take(n int64) int64 {
	if b == nil {
		return n
	}
	if n > b.remaining {
		n = b.remaining
	}
	if n < 0 {
		n = 0
	}
	b.remaining -= n
	return n
}

// archiveWalk is the state of one archive at one nesting level.
type archiveWalk struct {
	scanner  *ArchiveInspect
	filename string
	depth    int
	findings *[]ArchiveSignal
	seen     map[string]struct{}
	budget   *archiveBudget
	format   archives.Format
	data     []byte

	members    int
	actual     int64 // actual uncompressed bytes seen in this archive
	compressed int64 // compressed input size of this archive
	encrypted  map[string]string
	stop       bool
}

// inspectArchive identifies and walks one archive attachment in memory.
func (s *ArchiveInspect) inspectArchive(ctx context.Context, filename string, data []byte, depth int, findings *[]ArchiveSignal, seen map[string]struct{}) {
	if s == nil || findings == nil || seen == nil || ctx.Err() != nil || depth > archiveMaxDepth || len(*findings) >= archiveMaxSignals {
		return
	}
	if len(data) > archiveScanByteLimit {
		data = data[:archiveScanByteLimit]
	}
	if len(data) == 0 {
		return
	}
	s.walkArchive(ctx, filename, data, depth, findings, seen, &archiveBudget{remaining: archiveMaxTotalBytes})
}

// walkArchive identifies data and dispatches on its capabilities.
func (s *ArchiveInspect) walkArchive(ctx context.Context, filename string, data []byte, depth int, findings *[]ArchiveSignal, seen map[string]struct{}, budget *archiveBudget) {
	if ctx.Err() != nil || depth > archiveMaxDepth || len(*findings) >= archiveMaxSignals || budget.exhausted() {
		return
	}
	// Prefer magic-byte identification so a lying filename cannot steer the
	// parser; fall back to the name only when the stream is not recognized.
	format, stream, err := archives.Identify(ctx, "", bytes.NewReader(data))
	if errors.Is(err, archives.NoMatch) {
		format, stream, err = archives.Identify(ctx, filename, bytes.NewReader(data))
	}
	if err != nil {
		if archiveMagic(data) || archiveAttachmentName(filename) {
			archiveAddSignal(findings, seen, ArchiveSignal{
				Filename: filename, Token: archiveTokenMalformed,
				Detail: "archive cannot be identified or parsed",
			})
		}
		return
	}

	st := &archiveWalk{
		scanner: s, filename: filename, depth: depth, findings: findings,
		seen: seen, budget: budget, format: format, data: data, compressed: int64(len(data)),
	}
	switch f := format.(type) {
	case archives.Extraction:
		err = f.Extract(ctx, stream, st.handle)
		st.finish(ctx, err)
	case archives.Compression:
		rc, openErr := f.OpenReader(stream)
		if openErr != nil {
			archiveAddSignal(findings, seen, ArchiveSignal{
				Filename: filename, Token: archiveTokenMalformed,
				Detail: "compressed stream cannot be opened",
			})
			return
		}
		defer rc.Close() //nolint:errcheck
		st.members = 1
		_ = st.readMember(ctx, archiveCompressedMemberName(filename), -1, rc)
		st.finish(ctx, nil)
	}
}

// archiveAttachmentName reports whether the filename claims to be an archive.
func archiveAttachmentName(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz", ".tbz2",
		".xz", ".txz", ".zst", ".tzst":
		return true
	}
	return false
}

// archiveCompressedMemberName derives a member name for a single-file
// compression stream (foo.txt.gz -> foo.txt).
func archiveCompressedMemberName(filename string) string {
	base := filepath.Base(filename)
	if ext := filepath.Ext(base); ext != "" && ext != "." {
		return strings.TrimSuffix(base, ext)
	}
	return base + ".out"
}

// handle is the archives.FileHandler for one archive. It never lets a member
// escape the configured limits.
func (st *archiveWalk) handle(ctx context.Context, fi archives.FileInfo) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if st.stop {
		return fs.SkipAll
	}
	st.members++
	if st.members > archiveMaxMembers {
		st.addSignal(archiveTokenBomb, "", 0,
			fmt.Sprintf("archive contains more than %d members", archiveMaxMembers))
		st.stop = true
		return fs.SkipAll
	}
	name := fi.NameInArchive
	if name == "" {
		name = fi.Name()
	}
	if archiveTraversalName(name) {
		st.addSignal(archiveTokenTraversal, name, fi.Size(),
			"member name escapes the archive root: "+truncateArchiveName(name))
	}
	if fi.IsDir() {
		return nil
	}
	if archiveHeaderEncrypted(fi.Header) {
		st.addEncrypted(name, "member header is encrypted")
		return nil
	}
	f, err := fi.Open()
	if err != nil {
		if archiveEncryptionError(err) {
			st.addEncrypted(name, "member cannot be opened: "+err.Error())
		}
		return nil
	}
	defer f.Close() //nolint:errcheck
	return st.readMember(ctx, name, fi.Size(), f)
}

// readMember reads a member under the per-member and shared budgets, sniffs
// its content and recurses into nested archives when the depth limit allows.
func (st *archiveWalk) readMember(ctx context.Context, name string, declared int64, r io.Reader) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if st.budget.exhausted() {
		st.stop = true
		return fs.SkipAll
	}
	limit := int64(archiveMaxMemberBytes)
	if st.budget.remaining < limit {
		limit = st.budget.remaining
	}
	if declared > archiveMaxMemberBytes {
		st.addSignal(archiveTokenMemberOversized, name, declared,
			fmt.Sprintf("member declares %d bytes (per-member cap %d)", declared, archiveMaxMemberBytes))
	}

	prefix := make([]byte, archiveSniffBytes)
	prefixLimit := int64(len(prefix))
	if limit < prefixLimit {
		prefixLimit = limit
	}
	n, _ := io.ReadFull(io.LimitReader(r, prefixLimit), prefix)
	prefix = prefix[:n]
	st.actual += int64(n)
	st.budget.take(int64(n))

	if kind, ok := archiveSniffExecutable(prefix); ok {
		st.addSignal(archiveTokenMemberExecutable, name, declared,
			"member content is "+kind+": "+truncateArchiveName(name))
	} else if util.DangerousExtension(name) {
		st.addSignal(archiveTokenMemberExecutable, name, declared,
			"dangerous member extension: "+truncateArchiveName(name))
	}

	rest := limit - int64(n)
	if rest < 0 {
		rest = 0
	}

	if st.depth < archiveMaxDepth && rest > 0 && archiveNestedCandidate(name, prefix) {
		var buf bytes.Buffer
		buf.Write(prefix)
		want := int64(archiveMaxNestedBytes) - int64(buf.Len())
		if want > rest {
			want = rest
		}
		if want > st.budget.remaining {
			want = st.budget.remaining
		}
		if want > 0 {
			copied, _ := io.Copy(&buf, io.LimitReader(r, want))
			st.actual += copied
			st.budget.take(copied)
			st.addSignal(archiveTokenNested, name, declared,
				fmt.Sprintf("nested archive member inspected (%d bytes)", buf.Len()))
			st.scanner.walkArchive(ctx, filepath.Base(name), buf.Bytes(), st.depth+1, st.findings, st.seen, st.budget)
			rest -= copied
			if rest < 0 {
				rest = 0
			}
		}
	}

	// Never read past what the shared budget still allows.
	if rest > st.budget.remaining {
		rest = st.budget.remaining
	}
	drained, err := io.Copy(io.Discard, io.LimitReader(r, rest))
	st.actual += drained
	st.budget.take(drained)
	if err != nil && archiveEncryptionError(err) {
		st.addEncrypted(name, "member content is encrypted: "+err.Error())
	}
	if st.budget.exhausted() {
		st.addSignal(archiveTokenBomb, "", 0,
			fmt.Sprintf("archive expands beyond the %d byte budget", int64(archiveMaxTotalBytes)))
		st.stop = true
	}
	return nil
}

// finish performs archive-level checks after extraction and, at the top
// level, tries the bounded password list when encrypted members were seen.
func (st *archiveWalk) finish(ctx context.Context, err error) {
	if err != nil && !errors.Is(err, fs.SkipAll) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		switch {
		case archiveEncryptionError(err):
			st.addEncrypted("", "archive is encrypted: "+err.Error())
		case st.members == 0:
			st.addSignal(archiveTokenMalformed, "", 0, "archive cannot be parsed")
		}
	}
	if st.actual > archiveRatioMinBytes && st.compressed > 0 &&
		st.actual > int64(archiveMaxRatio)*st.compressed {
		st.addSignal(archiveTokenBomb, "", 0,
			fmt.Sprintf("archive expands %dx (%d bytes from %d)", st.actual/st.compressed, st.actual, st.compressed))
	}
	if st.depth == 0 && len(st.encrypted) > 0 {
		st.crackPasswords(ctx)
	}
}

func (st *archiveWalk) addSignal(token, member string, size int64, detail string) {
	if size < 0 {
		size = 0
	}
	archiveAddSignal(st.findings, st.seen, ArchiveSignal{
		Filename: st.filename, Token: token, Member: member, Size: size, Detail: detail,
	})
}

func (st *archiveWalk) addEncrypted(member, why string) {
	if st.encrypted == nil {
		st.encrypted = make(map[string]string)
	}
	if _, ok := st.encrypted[member]; ok {
		return
	}
	st.encrypted[member] = why
	name := member
	if name == "" {
		name = st.filename
	}
	st.addSignal(archiveTokenEncrypted, member, 0,
		fmt.Sprintf("encrypted member %q: %s", truncateArchiveName(name), why))
}

// archiveEncryptionError reports whether err looks like an encryption or
// password failure. Archive libraries expose heterogeneous error types, so the
// message is classified rather than the concrete type.
func archiveEncryptionError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"password", "encrypt", "decrypt", "cipher", "bad key", "wrong key"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// archiveHeaderEncrypted inspects a format-specific member header for
// encryption flags without depending on the concrete header packages:
// ZIP exposes Flags&0x1, 7z and RAR expose Encrypted/HeaderEncrypted.
func archiveHeaderEncrypted(header any) bool {
	if header == nil {
		return false
	}
	v := reflect.ValueOf(header)
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return false
	}
	for _, name := range []string{"Encrypted", "HeaderEncrypted"} {
		if f := v.FieldByName(name); f.IsValid() && f.Kind() == reflect.Bool && f.Bool() {
			return true
		}
	}
	if f := v.FieldByName("Flags"); f.IsValid() && f.Kind() == reflect.Uint16 && f.Uint()&0x1 != 0 {
		return true
	}
	return false
}

// archiveTraversalName reports whether a member name is absolute, uses a
// drive letter, or contains a parent-directory component.
func archiveTraversalName(name string) bool {
	if name == "" {
		return false
	}
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(n, "/") {
		return true
	}
	if len(n) >= 2 && n[1] == ':' {
		return true
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// archiveNestedCandidate reports whether a member looks like another archive
// by name or magic bytes.
func archiveNestedCandidate(name string, prefix []byte) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst":
		return true
	}
	switch {
	case bytes.HasPrefix(prefix, []byte("PK\x03\x04")),
		bytes.HasPrefix(prefix, []byte("7z\xBC\xAF\x27\x1C")),
		bytes.HasPrefix(prefix, []byte("Rar!\x1a\x07")),
		bytes.HasPrefix(prefix, []byte{0x1f, 0x8b}),
		bytes.HasPrefix(prefix, []byte("BZh")),
		bytes.HasPrefix(prefix, []byte("\xfd7zXZ\x00")),
		bytes.HasPrefix(prefix, []byte("\x28\xb5\x2f\xfd")):
		return true
	case len(prefix) >= 262 && string(prefix[257:262]) == "ustar":
		return true
	}
	return false
}

// archiveSniffExecutable classifies a member's magic bytes. It catches
// executables whose extension lies, including PE, ELF, Mach-O and scripts.
func archiveSniffExecutable(prefix []byte) (string, bool) {
	if len(prefix) == 0 {
		return "", false
	}
	switch {
	case bytes.HasPrefix(prefix, []byte("MZ")):
		return "PE/Windows executable", true
	case bytes.HasPrefix(prefix, []byte("\x7fELF")):
		return "ELF executable", true
	case bytes.HasPrefix(prefix, []byte{0xfe, 0xed, 0xfa, 0xce}), bytes.HasPrefix(prefix, []byte{0xce, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(prefix, []byte{0xfe, 0xed, 0xfa, 0xcf}), bytes.HasPrefix(prefix, []byte{0xcf, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(prefix, []byte{0xca, 0xfe, 0xba, 0xbe}):
		return "Mach-O executable", true
	case bytes.HasPrefix(prefix, []byte("#!")):
		return "script with shebang", true
	}
	mt := mimetype.Detect(prefix)
	if mt == nil {
		return "", false
	}
	mime := mt.String()
	if util.IsExecutable(mime) {
		return mime, true
	}
	switch mime {
	case "application/x-elf", "application/x-executable", "application/x-sharedlib",
		"application/x-mach-binary", "application/vnd.microsoft.portable-executable",
		"application/x-msdownload", "application/x-ms-installer":
		return mime, true
	}
	return "", false
}

// archiveSupportsPassword reports whether the archives package can decrypt
// this format with a password. ZIP encryption is not supported by the
// underlying ZIP reader, so it is detected but not cracked.
func archiveSupportsPassword(format archives.Format) bool {
	switch format.(type) {
	case archives.SevenZip, archives.Rar:
		return true
	}
	return false
}

// archiveFormatWithPassword returns format with its password set, if the
// concrete format supports one.
func archiveFormatWithPassword(format archives.Format, password string) archives.Format {
	switch f := format.(type) {
	case archives.SevenZip:
		f.Password = password
		return f
	case archives.Rar:
		f.Password = password
		return f
	}
	return format
}

// crackPasswords tries the bounded password list against encrypted members.
// Attempts draw on a dedicated byte budget so a large archive cannot starve
// (or be starved by) them.
func (st *archiveWalk) crackPasswords(ctx context.Context) {
	if st.format == nil || !archiveSupportsPassword(st.format) || st.scanner == nil {
		return
	}
	budget := &archiveBudget{remaining: archivePasswordByteBudget}
	for _, pw := range st.scanner.passwordCandidates() {
		if ctx.Err() != nil || budget.exhausted() {
			return
		}
		if member, ok := st.tryPassword(ctx, pw, budget); ok {
			st.addSignal(archiveTokenPasswordCracked, member, 0,
				fmt.Sprintf("encrypted member %q opened with password %q", truncateArchiveName(member), pw))
			return
		}
	}
}

// tryPassword extracts with one candidate password and stops at the first
// member that decrypts and reads cleanly.
func (st *archiveWalk) tryPassword(ctx context.Context, password string, budget *archiveBudget) (string, bool) {
	ex, ok := archiveFormatWithPassword(st.format, password).(archives.Extraction)
	if !ok {
		return "", false
	}
	var (
		opened string
		got    []byte
	)
	_ = ex.Extract(ctx, bytes.NewReader(st.data), func(ctx context.Context, fi archives.FileInfo) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if fi.IsDir() || budget.exhausted() {
			return nil
		}
		name := fi.NameInArchive
		// When only some members are encrypted, waste no budget on the rest.
		// A whole-archive encryption ("") leaves every member worth trying.
		if len(st.encrypted) > 0 {
			if _, whole := st.encrypted[""]; !whole {
				if _, encrypted := st.encrypted[name]; !encrypted {
					return nil
				}
			}
		}
		f, openErr := fi.Open()
		if openErr != nil {
			return errArchivePasswordAttempt
		}
		defer f.Close() //nolint:errcheck
		limit := int64(archivePasswordMemberBytes)
		if budget.remaining < limit {
			limit = budget.remaining
		}
		var buf bytes.Buffer
		n, readErr := io.Copy(&buf, io.LimitReader(f, limit))
		budget.take(n)
		if readErr != nil {
			return errArchivePasswordAttempt
		}
		opened = name
		got = buf.Bytes()
		return fs.SkipAll
	})
	if opened == "" {
		return "", false
	}
	st.inspectRecovered(ctx, opened, got)
	return opened, true
}

// inspectRecovered applies the content checks to a member decrypted with a
// password.
func (st *archiveWalk) inspectRecovered(ctx context.Context, name string, content []byte) {
	if kind, ok := archiveSniffExecutable(content); ok {
		st.addSignal(archiveTokenMemberExecutable, name, int64(len(content)),
			"password-protected member content is "+kind)
	} else if util.DangerousExtension(name) {
		st.addSignal(archiveTokenMemberExecutable, name, int64(len(content)),
			"password-protected member has a dangerous extension")
	}
	if st.depth < archiveMaxDepth && archiveNestedCandidate(name, content) {
		st.addSignal(archiveTokenNested, name, int64(len(content)),
			"nested archive inside password-protected member")
		st.scanner.walkArchive(ctx, filepath.Base(name), content, st.depth+1, st.findings, st.seen, st.budget)
	}
}

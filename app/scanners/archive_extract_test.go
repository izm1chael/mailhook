package scanners

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/mholt/archives"

	"github.com/izm1chael/mailhook/pipeline"
)

// archiveTestScan runs the scanner and decodes its structured signals.
func archiveTestScan(t *testing.T, s *ArchiveInspect, atts ...pipeline.Attachment) (pipeline.ScanResult, []ArchiveSignal) {
	t.Helper()
	r := s.Scan(context.Background(), &pipeline.Email{Attachments: atts})
	var signals []ArchiveSignal
	if len(r.Matches) > 0 {
		if err := json.Unmarshal(r.Matches, &signals); err != nil {
			t.Fatalf("matches are not []ArchiveSignal: %v (%s)", err, r.Matches)
		}
	}
	return r, signals
}

func archiveTestAttachment(filename string, raw []byte) pipeline.Attachment {
	return pipeline.Attachment{
		Filename:    filename,
		Extension:   filepath.Ext(filename),
		ContentType: "application/octet-stream",
		Raw:         raw,
	}
}

func archiveTestHasToken(signals []ArchiveSignal, token string) bool {
	for _, sig := range signals {
		if sig.Token == token {
			return true
		}
	}
	return false
}

func archiveTestTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func archiveTestGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// archiveTestEncryptedZip writes a ZIP whose local and central headers carry
// the traditional-encryption flag. archive/zip cannot encrypt, but the header
// flag is what the scanner detects.
func archiveTestEncryptedZip(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	hdr := &zip.FileHeader{Name: "secret.txt", Method: zip.Store}
	hdr.Flags |= 0x1
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("not really encrypted")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	// archive/zip is free to normalize Flags; force the encryption bit in the
	// local header (offset 6) and central directory header (offset 8) if needed.
	patch := func(off int) {
		if off+2 <= len(raw) {
			raw[off] |= 0x1
		}
	}
	patch(6)
	if idx := bytes.LastIndex(raw, []byte("PK\x01\x02")); idx >= 0 {
		patch(idx + 8)
	}
	return raw
}

func TestArchiveInspectTarExecutableAndTraversal(t *testing.T) {
	raw := archiveTestTar(t, map[string][]byte{
		"../evil.exe": []byte("MZ payload"),
		"notes.txt":   []byte("hello"),
	})
	r, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment("bundle.tar", raw))
	if r.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious (%+v)", r.Verdict, signals)
	}
	for _, token := range []string{archiveTokenMemberExecutable, archiveTokenTraversal} {
		if !archiveTestHasToken(signals, token) {
			t.Errorf("missing %q in %+v", token, signals)
		}
	}
}

func TestArchiveInspectTarGzNestedExtraction(t *testing.T) {
	raw := archiveTestGzip(t, archiveTestTar(t, map[string][]byte{"payload.ps1": []byte("Write-Host hi")}))
	_, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment("bundle.tar.gz", raw))
	if !archiveTestHasToken(signals, archiveTokenMemberExecutable) {
		t.Fatalf("tar.gz member not inspected: %+v", signals)
	}
}

func TestArchiveInspectNestedZip(t *testing.T) {
	inner := archiveTestZip(t, map[string]string{"tool.exe": "MZ fake"})
	outer := archiveTestZip(t, map[string]string{"inner.zip": string(inner)})
	_, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment("outer.zip", outer))
	for _, token := range []string{archiveTokenNested, archiveTokenMemberExecutable} {
		if !archiveTestHasToken(signals, token) {
			t.Errorf("missing %q in %+v", token, signals)
		}
	}
}

func TestArchiveInspectSniffsLyingMemberName(t *testing.T) {
	pe := make([]byte, 0x100)
	copy(pe, "MZ")
	pe[0x3c] = 0x80
	copy(pe[0x80:], "PE\x00\x00")
	raw := archiveTestZip(t, map[string]string{"invoice.txt": string(pe)})
	_, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment("bundle.zip", raw))
	if !archiveTestHasToken(signals, archiveTokenMemberExecutable) {
		t.Fatalf("lying member name not caught by magic sniffing: %+v", signals)
	}
}

func TestArchiveInspectExpansionBombUsesActualBytes(t *testing.T) {
	// 8 MiB of zeros compress to a few KiB: the declared and actual sizes are
	// large while the input is tiny, so the ratio check must fire on actual
	// decompressed bytes.
	raw := archiveTestZip(t, map[string]string{"zeros.bin": string(make([]byte, 8<<20))})
	_, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment("bomb.zip", raw))
	if !archiveTestHasToken(signals, archiveTokenBomb) {
		t.Fatalf("expansion bomb not detected: %+v", signals)
	}
}

func TestArchiveInspectMemberLimit(t *testing.T) {
	files := make(map[string]string, archiveMaxMembers+1)
	for i := 0; i <= archiveMaxMembers; i++ {
		files["f"+strconv.Itoa(i)+".txt"] = "x"
	}
	raw := archiveTestZip(t, files)
	_, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment("many.zip", raw))
	if !archiveTestHasToken(signals, archiveTokenBomb) {
		t.Fatalf("member-count bomb not detected: %+v", signals)
	}
}

func TestArchiveInspectEncryptedZipHeader(t *testing.T) {
	_, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment("secret.zip", archiveTestEncryptedZip(t)))
	if !archiveTestHasToken(signals, archiveTokenEncrypted) {
		t.Fatalf("encrypted ZIP member not detected: %+v", signals)
	}
}

func TestArchiveInspectCompressionFormats(t *testing.T) {
	cases := []struct {
		name string
		ext  string
		open func(io.Writer) (io.WriteCloser, error)
	}{
		{"gzip", ".gz", func(w io.Writer) (io.WriteCloser, error) { return gzip.NewWriter(w), nil }},
		{"xz", ".xz", func(w io.Writer) (io.WriteCloser, error) { return archives.Xz{}.OpenWriter(w) }},
		{"zstd", ".zst", func(w io.Writer) (io.WriteCloser, error) { return archives.Zstd{}.OpenWriter(w) }},
		{"bzip2", ".bz2", func(w io.Writer) (io.WriteCloser, error) { return archives.Bz2{}.OpenWriter(w) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			wc, err := tc.open(&b)
			if err != nil {
				t.Fatalf("creating fixture: %v", err)
			}
			if _, err := wc.Write([]byte("#!/bin/sh\necho hi\n")); err != nil {
				t.Fatal(err)
			}
			if err := wc.Close(); err != nil {
				t.Fatal(err)
			}
			_, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment("payload"+tc.ext, b.Bytes()))
			if !archiveTestHasToken(signals, archiveTokenMemberExecutable) {
				t.Fatalf("%s member not inspected: %+v", tc.name, signals)
			}
		})
	}
}

func TestArchiveInspectMalformed(t *testing.T) {
	cases := map[string][]byte{
		"broken.zip": []byte("PK\x03\x04this is not a zip"),
		"broken.7z":  []byte("plain text pretending to be 7z"),
	}
	for name, raw := range cases {
		r, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment(name, raw))
		if r.Verdict != "suspicious" || !archiveTestHasToken(signals, archiveTokenMalformed) {
			t.Errorf("%s: verdict = %q signals = %+v, want malformed", name, r.Verdict, signals)
		}
	}
}

func TestArchiveInspectPasswordCandidates(t *testing.T) {
	s := NewArchiveInspect()
	got := s.passwordCandidates()
	want := []string{"infected", "password", "123456", "malware", "virus"}
	if len(got) != len(want) {
		t.Fatalf("default candidates = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("default candidates = %v, want %v", got, want)
		}
	}

	s = NewArchiveInspect(
		WithArchivePasswords([]string{"alpha", "alpha", "", "beta", "gamma"}),
		WithArchivePasswordLimit(2),
	)
	if got := s.passwordCandidates(); len(got) != 2 || got[0] != "alpha" || got[1] != "beta" {
		t.Fatalf("custom candidates = %v, want [alpha beta]", got)
	}
	if got := NewArchiveInspect(WithArchivePasswordLimit(0)).passwordCandidates(); got != nil {
		t.Fatalf("zero limit candidates = %v, want nil", got)
	}
}

// TestArchivePasswordSupport documents which formats can actually be cracked:
// the archives package decrypts 7z and RAR but not ZIP.
func TestArchivePasswordSupport(t *testing.T) {
	if archiveSupportsPassword(archives.Zip{}) {
		t.Error("ZIP password support unexpectedly reported")
	}
	for _, format := range []archives.Format{archives.SevenZip{}, archives.Rar{}} {
		if !archiveSupportsPassword(format) {
			t.Errorf("%T should support passwords", format)
		}
		if _, ok := archiveFormatWithPassword(format, "secret").(archives.Extraction); !ok {
			t.Errorf("%T with password is not extractable", format)
		}
	}
}

// TestArchiveSignalsKeepLegacyTypes pins the compatibility vocabulary consumed
// by pipeline/sandbox.go and the policy engine.
func TestArchiveSignalsKeepLegacyTypes(t *testing.T) {
	_, signals := archiveTestScan(t, NewArchiveInspect(),
		archiveTestAttachment("bundle.zip", archiveTestZip(t, map[string]string{"tool.exe": "MZ fake"})))
	for _, sig := range signals {
		if sig.Token == archiveTokenMemberExecutable && sig.Type != "dangerous_archive_member" {
			t.Errorf("executable member type = %q, want dangerous_archive_member", sig.Type)
		}
	}
	if !archiveTestHasToken(signals, archiveTokenMemberExecutable) {
		t.Fatalf("missing executable signal: %+v", signals)
	}
}

func TestArchiveTraversalName(t *testing.T) {
	cases := map[string]bool{
		"../evil.exe":        true,
		"a/../../b":          true,
		"..\\evil.exe":       true,
		"/etc/passwd":        true,
		"C:\\Windows\\a.exe": true,
		"docs/readme.txt":    false,
		"a..b/c.txt":         false,
	}
	for name, want := range cases {
		if got := archiveTraversalName(name); got != want {
			t.Errorf("archiveTraversalName(%q) = %v, want %v", name, got, want)
		}
	}
}

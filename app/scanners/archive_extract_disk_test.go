package scanners

import (
	"os"
	"path/filepath"
	"testing"

	diskfs "github.com/diskfs/go-diskfs"
	"github.com/diskfs/go-diskfs/disk"
	"github.com/diskfs/go-diskfs/filesystem"
	"github.com/diskfs/go-diskfs/filesystem/iso9660"
)

// isoTestImage builds a small ISO9660 image on a temporary file (tests may use
// disk; the scanner itself only reads in memory) and returns its bytes.
func isoTestImage(t *testing.T) []byte {
	t.Helper()
	imgPath := filepath.Join(t.TempDir(), "test.iso")
	d, err := diskfs.Create(imgPath, 8<<20, diskfs.SectorSizeDefault)
	if err != nil {
		t.Fatal(err)
	}
	d.LogicalBlocksize = 2048
	fs, err := d.CreateFilesystem(disk.FilesystemSpec{
		Partition:   0,
		FSType:      filesystem.TypeISO9660,
		VolumeLabel: "TEST",
		WorkDir:     t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"SETUP.EXE":   []byte("MZ fake executable"),
		"AUTORUN.INF": []byte("[autorun]\nopen=setup.exe\n"),
		"payload.txt": append([]byte("MZ"), make([]byte, 0x100)...),
		"notes.txt":   []byte("ordinary notes"),
	}
	for name, body := range files {
		f, err := fs.OpenFile(name, os.O_CREATE|os.O_RDWR)
		if err != nil {
			t.Fatalf("creating %s: %v", name, err)
		}
		if _, err := f.Write(body); err != nil {
			t.Fatalf("writing %s: %v", name, err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	iso, ok := fs.(*iso9660.FileSystem)
	if !ok {
		t.Fatal("not an iso9660 filesystem")
	}
	if err := iso.Finalize(iso9660.FinalizeOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := fs.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestArchiveInspectISOExecutableAutorunAndSniffing(t *testing.T) {
	raw := isoTestImage(t)
	r, signals := archiveTestScan(t, NewArchiveInspect(),
		archiveTestAttachment("boot.iso", raw))
	if r.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious (%+v)", r.Verdict, signals)
	}
	for _, token := range []string{archiveTokenMemberExecutable, archiveTokenISOAutorun} {
		if !archiveTestHasToken(signals, token) {
			t.Errorf("missing %q in %+v", token, signals)
		}
	}
}

func TestArchiveInspectISOMalformed(t *testing.T) {
	raw := make([]byte, 40*2048)
	copy(raw[16*2048+1:], "CD001")
	// A path table size far beyond the image must be rejected before
	// go-diskfs allocates it.
	raw[16*2048+132] = 0xff
	raw[16*2048+133] = 0xff
	raw[16*2048+134] = 0xff
	raw[16*2048+135] = 0x7f
	_, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment("bad.iso", raw))
	if !archiveTestHasToken(signals, archiveTokenMalformed) {
		t.Fatalf("malformed ISO not flagged: %+v", signals)
	}
}

func TestArchiveInspectVHDAndVHDX(t *testing.T) {
	footer := make([]byte, 512)
	copy(footer, "conectix")
	cases := map[string][]byte{
		"disk.vhd":  append(make([]byte, 512), footer...),
		"disk.vhdx": append([]byte("vhdxfile"), make([]byte, 512)...),
	}
	for name, raw := range cases {
		_, signals := archiveTestScan(t, NewArchiveInspect(), archiveTestAttachment(name, raw))
		if !archiveTestHasToken(signals, archiveTokenDiskImage) {
			t.Errorf("%s: disk image not flagged: %+v", name, signals)
		}
	}
}

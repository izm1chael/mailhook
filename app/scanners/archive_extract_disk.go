package scanners

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	iofs "io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/filesystem/iso9660"

	"github.com/izm1chael/mailhook/pipeline"
	"github.com/izm1chael/mailhook/util"
)

// Bounds for ISO9660 and virtual disk images.
const (
	isoScanByteLimit = 64 << 20 // max ISO bytes inspected
	isoMaxEntries    = 2000     // max directory entries walked
	isoMaxDepth      = 8        // max directory nesting
	isoMaxReadFiles  = 256      // max members whose content is sniffed
	isoMaxReadBytes  = 16 << 20 // max bytes read across ISO members
	isoSniffBytes    = 512      // magic-byte prefix for content sniffing
	isoSectorSize    = 2048
	isoSystemArea    = 16 * isoSectorSize // volume descriptors start here
)

var (
	vhdFooterMagic  = []byte("conectix")
	vhdxHeaderMagic = []byte("vhdxfile")
)

// isoAttachment reports whether an attachment is an ISO9660 image.
func isoAttachment(att pipeline.Attachment) bool {
	if strings.EqualFold(strings.TrimSpace(att.Extension), ".iso") {
		return true
	}
	for _, mt := range []string{att.DetectedType, att.ContentType} {
		mt = strings.ToLower(mt)
		if strings.Contains(mt, "iso9660") || strings.Contains(mt, "x-iso") {
			return true
		}
	}
	return len(att.Raw) > isoSystemArea+6 && string(att.Raw[isoSystemArea+1:isoSystemArea+6]) == "CD001"
}

// vhdAttachment reports whether an attachment is a VHD or VHDX disk image.
func vhdAttachment(att pipeline.Attachment) bool {
	switch strings.ToLower(strings.TrimSpace(att.Extension)) {
	case ".vhd", ".vhdx":
		return true
	}
	for _, mt := range []string{att.DetectedType, att.ContentType} {
		if strings.Contains(strings.ToLower(mt), "vhd") {
			return true
		}
	}
	return vhdKind(att.Raw) != ""
}

// vhdKind identifies the disk-image format from its fixed magic locations.
func vhdKind(raw []byte) string {
	if bytes.HasPrefix(raw, vhdxHeaderMagic) {
		return "VHDX"
	}
	if len(raw) >= 512 && bytes.HasPrefix(raw[len(raw)-512:], vhdFooterMagic) {
		return "VHD"
	}
	return ""
}

// inspectDiskImage flags a VHD/VHDX attachment without extracting it.
func inspectDiskImage(filename string, raw []byte, findings *[]ArchiveSignal, seen map[string]struct{}) {
	kind := vhdKind(raw)
	if kind == "" {
		return
	}
	archiveAddSignal(findings, seen, ArchiveSignal{
		Filename: filename, Token: archiveTokenDiskImage, Size: int64(len(raw)),
		Detail: kind + " virtual disk image (not extracted)",
	})
}

// inspectISO lists an ISO9660 image in memory and flags executable, link and
// autorun members. It never writes to disk.
func inspectISO(ctx context.Context, filename string, raw []byte, findings *[]ArchiveSignal, seen map[string]struct{}) {
	defer func() { _ = recover() }() // go-diskfs must never crash the scanner on hostile input
	inspectISOImage(ctx, filename, raw, findings, seen)
}

func inspectISOImage(ctx context.Context, filename string, raw []byte, findings *[]ArchiveSignal, seen map[string]struct{}) {
	if ctx.Err() != nil {
		return
	}
	data := raw
	if len(data) > isoScanByteLimit {
		data = data[:isoScanByteLimit]
	}
	blockSize, err := isoValidateDescriptors(data)
	if err != nil {
		archiveAddSignal(findings, seen, ArchiveSignal{
			Filename: filename, Token: archiveTokenMalformed,
			Detail: "ISO9660 image cannot be parsed: " + err.Error(),
		})
		return
	}
	fsys, err := iso9660.Read(memStorage{Reader: bytes.NewReader(data)}, int64(len(data)), 0, int64(blockSize))
	if err != nil {
		archiveAddSignal(findings, seen, ArchiveSignal{
			Filename: filename, Token: archiveTokenMalformed,
			Detail: "ISO9660 image cannot be parsed",
		})
		return
	}

	entries, readFiles := 0, 0
	var readBytes int64
	type dir struct {
		path  string
		depth int
	}
	queue := []dir{{path: ".", depth: 0}}
	for len(queue) > 0 {
		if ctx.Err() != nil || entries >= isoMaxEntries || len(*findings) >= archiveMaxSignals {
			return
		}
		d := queue[0]
		queue = queue[1:]
		des, err := fsys.ReadDir(d.path)
		if err != nil {
			continue
		}
		for _, de := range des {
			entries++
			if entries > isoMaxEntries {
				archiveAddSignal(findings, seen, ArchiveSignal{
					Filename: filename, Token: archiveTokenBomb, Size: int64(len(data)),
					Detail: "ISO contains more than the inspected entry budget",
				})
				return
			}
			full := path.Join(d.path, de.Name())
			if de.IsDir() {
				if d.depth < isoMaxDepth {
					queue = append(queue, dir{path: full, depth: d.depth + 1})
				}
				continue
			}
			name := isoCleanName(de.Name())
			if strings.EqualFold(name, "autorun.inf") {
				archiveAddSignal(findings, seen, ArchiveSignal{
					Filename: filename, Token: archiveTokenISOAutorun, Member: full,
					Detail: "ISO contains autorun.inf: " + truncateArchiveName(full),
				})
			}
			if util.DangerousExtension(name) {
				archiveAddSignal(findings, seen, ArchiveSignal{
					Filename: filename, Token: archiveTokenMemberExecutable, Member: full,
					Detail: "dangerous ISO member extension: " + truncateArchiveName(full),
				})
			}
			if readFiles >= isoMaxReadFiles || readBytes >= isoMaxReadBytes {
				continue
			}
			f, err := fsys.OpenFile(full, os.O_RDONLY)
			if err != nil {
				continue
			}
			readFiles++
			buf := make([]byte, isoSniffBytes)
			n, _ := io.ReadFull(io.LimitReader(f, isoSniffBytes), buf)
			_ = f.Close()
			readBytes += int64(n)
			if kind, ok := archiveSniffExecutable(buf[:n]); ok {
				archiveAddSignal(findings, seen, ArchiveSignal{
					Filename: filename, Token: archiveTokenMemberExecutable, Member: full,
					Detail: "ISO member content is " + kind + ": " + truncateArchiveName(full),
				})
			}
		}
	}
}

// isoValidateDescriptors sanity-checks the primary volume descriptor before
// handing the image to go-diskfs. pathTableSize is attacker-controlled and
// drives an allocation inside the parser, so it must not exceed the input.
func isoValidateDescriptors(data []byte) (uint32, error) {
	if len(data) < isoSystemArea+2*isoSectorSize {
		return 0, errors.New("too short for a volume descriptor")
	}
	pvd := data[isoSystemArea:]
	if string(pvd[1:6]) != "CD001" {
		return 0, errors.New("missing CD001 descriptor")
	}
	// go-diskfs (and some real images) encode the logical block size as a
	// 16-bit both-endian field at offset 128.
	blockSize := uint32(binary.LittleEndian.Uint16(pvd[128:130]))
	if blockSize < 512 || blockSize > 8192 || blockSize&(blockSize-1) != 0 {
		return 0, errors.New("invalid logical block size")
	}
	pathTableSize := binary.LittleEndian.Uint32(pvd[132:136])
	if uint64(pathTableSize) > uint64(len(data)) {
		return 0, errors.New("path table larger than the image")
	}
	return blockSize, nil
}

// isoCleanName strips the ISO9660 version suffix ("SETUP.EXE;1").
func isoCleanName(name string) string {
	if i := strings.LastIndex(name, ";"); i >= 0 {
		name = name[:i]
	}
	return strings.TrimSpace(name)
}

// memStorage adapts a byte slice to backend.Storage for read-only use.
type memStorage struct{ *bytes.Reader }

func (m memStorage) Close() error { return nil }
func (m memStorage) Stat() (iofs.FileInfo, error) {
	return memFileInfo{size: int64(m.Len())}, nil
}
func (m memStorage) Sys() (*os.File, error) {
	return nil, errors.New("in-memory ISO has no OS file")
}
func (m memStorage) Writable() (backend.WritableFile, error) {
	return nil, errors.New("in-memory ISO is read-only")
}
func (m memStorage) Path() string { return "" }

type memFileInfo struct{ size int64 }

func (m memFileInfo) Name() string        { return "attachment.iso" }
func (m memFileInfo) Size() int64         { return m.size }
func (m memFileInfo) Mode() iofs.FileMode { return 0444 }
func (m memFileInfo) ModTime() time.Time  { return time.Time{} }
func (m memFileInfo) IsDir() bool         { return false }
func (m memFileInfo) Sys() any            { return nil }

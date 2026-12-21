package scanners

import (
	"encoding/binary"
	"sort"
	"testing"
)

// cfbTestFile builds a minimal but valid OLE2 compound file with the given
// streams. Stream contents are padded to at least 4096 bytes so they live in
// the regular FAT (the mini-stream path is not exercised).
func cfbTestFile(t *testing.T, streams map[string][]byte) []byte {
	t.Helper()
	const sector = 512
	names := make([]string, 0, len(streams))
	for name := range streams {
		names = append(names, name)
	}
	sort.Strings(names)

	dirSectors := (128*(1+len(names)) + sector - 1) / sector
	nextSector := 1 + dirSectors // sector 0 is the FAT

	type chain struct {
		start   int
		sectors int
		size    int
	}
	chains := make(map[string]chain, len(names))
	var content []byte
	for _, name := range names {
		body := append([]byte(nil), streams[name]...)
		if len(body) < 4096 {
			body = append(body, make([]byte, 4096-len(body))...)
		}
		if rem := len(body) % sector; rem != 0 {
			body = append(body, make([]byte, sector-rem)...)
		}
		chains[name] = chain{start: nextSector, sectors: len(body) / sector, size: len(body)}
		nextSector += len(body) / sector
		content = append(content, body...)
	}

	fat := make([]uint32, sector/4)
	for i := range fat {
		fat[i] = 0xFFFFFFFF // free
	}
	fat[0] = 0xFFFFFFFD // FAT sector
	for i := 0; i < dirSectors; i++ {
		if i == dirSectors-1 {
			fat[1+i] = 0xFFFFFFFE
		} else {
			fat[1+i] = uint32(2 + i)
		}
	}
	for _, name := range names {
		c := chains[name]
		for i := 0; i < c.sectors; i++ {
			if i == c.sectors-1 {
				fat[c.start+i] = 0xFFFFFFFE
			} else {
				fat[c.start+i] = uint32(c.start + i + 1)
			}
		}
	}
	fatBytes := make([]byte, len(fat)*4)
	for i, v := range fat {
		binary.LittleEndian.PutUint32(fatBytes[i*4:], v)
	}

	dir := make([]byte, dirSectors*sector)
	writeEntry := func(idx int, name string, typ byte, child, start uint32, size uint64) {
		e := dir[idx*128 : (idx+1)*128]
		for i := 0; i < len(name) && i < 31; i++ {
			binary.LittleEndian.PutUint16(e[2*i:], uint16(name[i]))
		}
		binary.LittleEndian.PutUint16(e[64:], uint16(len(name)+1)*2)
		e[66] = typ
		e[67] = 1 // black
		binary.LittleEndian.PutUint32(e[68:], 0xFFFFFFFF)
		binary.LittleEndian.PutUint32(e[72:], 0xFFFFFFFF)
		binary.LittleEndian.PutUint32(e[76:], child)
		binary.LittleEndian.PutUint32(e[116:], start)
		binary.LittleEndian.PutUint64(e[120:], size)
	}
	writeEntry(0, "Root Entry", 5, 1, 0xFFFFFFFE, 0)
	for i, name := range names {
		c := chains[name]
		writeEntry(i+1, name, 2, 0xFFFFFFFF, uint32(c.start), uint64(c.size))
		if i > 0 {
			// Chain entries as right siblings so the whole tree is walked.
			binary.LittleEndian.PutUint32(dir[(i)*128+72:], uint32(i+1))
		}
	}

	hdr := make([]byte, sector)
	copy(hdr, oleCompoundMagic)
	binary.LittleEndian.PutUint16(hdr[24:], 0x003E) // minor version
	binary.LittleEndian.PutUint16(hdr[26:], 0x0003) // major version
	binary.LittleEndian.PutUint16(hdr[28:], 0xFFFE) // byte order
	binary.LittleEndian.PutUint16(hdr[30:], 9)      // sector shift (512)
	binary.LittleEndian.PutUint16(hdr[32:], 6)      // mini sector shift (64)
	binary.LittleEndian.PutUint32(hdr[44:], 1)      // FAT sector count
	binary.LittleEndian.PutUint32(hdr[48:], 1)      // first directory sector
	binary.LittleEndian.PutUint32(hdr[56:], 4096)   // mini stream cutoff
	binary.LittleEndian.PutUint32(hdr[60:], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(hdr[64:], 0)
	binary.LittleEndian.PutUint32(hdr[68:], 0xFFFFFFFE)
	binary.LittleEndian.PutUint32(hdr[72:], 0)
	for i := 76; i < sector; i += 4 {
		binary.LittleEndian.PutUint32(hdr[i:], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(hdr[76:], 0) // DIFAT[0] = FAT sector 0

	out := append(hdr, fatBytes...)
	out = append(out, dir...)
	out = append(out, content...)
	return out
}

func cfbTestPE() []byte {
	pe := make([]byte, 0x100)
	copy(pe, "MZ")
	pe[0x3c] = 0x80
	copy(pe[0x80:], "PE\x00\x00")
	return pe
}

func TestArchiveInspectOneNoteEmbeddedExecutableAndScript(t *testing.T) {
	raw := cfbTestFile(t, map[string][]byte{
		"EmbeddedFile": cfbTestPE(),
		"MyScripts":    []byte("CreateObject(\"WScript.Shell\").Run \"cmd.exe\""),
	})
	r, signals := archiveTestScan(t, NewArchiveInspect(),
		archiveTestAttachment("section.one", raw))
	if r.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious (%+v)", r.Verdict, signals)
	}
	for _, token := range []string{archiveTokenOneNoteExe, archiveTokenOneNoteScript, archiveTokenOneNoteObject} {
		if !archiveTestHasToken(signals, token) {
			t.Errorf("missing %q in %+v", token, signals)
		}
	}
}

func TestArchiveInspectOneNoteMalformed(t *testing.T) {
	_, signals := archiveTestScan(t, NewArchiveInspect(),
		archiveTestAttachment("broken.one", []byte("not a compound file")))
	if !archiveTestHasToken(signals, archiveTokenMalformed) {
		t.Fatalf("malformed OneNote not flagged: %+v", signals)
	}
}

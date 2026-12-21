package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"strings"
	"testing"
)

const sampleXML = `<?xml version="1.0"?><feedback><report_metadata><org_name>o</org_name>
<report_id>r</report_id><date_range><begin>1</begin><end>2</end></date_range>
</report_metadata><policy_published><domain>example.com</domain></policy_published></feedback>`

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

type zipEntry struct {
	name string
	data []byte
	mode os.FileMode
}

func zipBytes(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		if entry.mode != 0 {
			header.SetMode(entry.mode)
		}
		w, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatalf("zip create %q: %v", entry.name, err)
		}
		if _, err := w.Write(entry.data); err != nil {
			t.Fatalf("zip write %q: %v", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestDecodeRawXML(t *testing.T) {
	docs, err := Decode([]byte(sampleXML), 0)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(docs) != 1 || string(docs[0]) != sampleXML {
		t.Fatalf("docs = %q", docs)
	}
}

func TestDecodeGzip(t *testing.T) {
	docs, err := Decode(gzipBytes(t, []byte(sampleXML)), 0)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(docs) != 1 || string(docs[0]) != sampleXML {
		t.Fatalf("docs = %q", docs)
	}
}

func TestDecodeZip(t *testing.T) {
	data := zipBytes(t,
		zipEntry{name: "readme.txt", data: []byte("not a report")},
		zipEntry{name: "reports/one.xml", data: []byte(sampleXML)},
		zipEntry{name: "reports/two.xml", data: []byte(sampleXML)})
	docs, err := Decode(data, 0)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(docs) != 2 {
		t.Fatalf("len(docs) = %d, want 2", len(docs))
	}
	for _, doc := range docs {
		if string(doc) != sampleXML {
			t.Errorf("doc = %q", doc)
		}
	}
}

func TestDecodeZipRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../evil.xml", "/abs/evil.xml", `..\\evil.xml`, "a/../../evil.xml"} {
		data := zipBytes(t, zipEntry{name: name, data: []byte(sampleXML)})
		if _, err := Decode(data, 0); err == nil || !strings.Contains(err.Error(), "unsafe path") {
			t.Errorf("Decode(zip entry %q) err = %v, want unsafe path", name, err)
		}
	}
}

func TestDecodeZipSkipsSymlink(t *testing.T) {
	data := zipBytes(t,
		zipEntry{name: "link.xml", data: []byte("/etc/passwd"), mode: os.ModeSymlink | 0o777},
		zipEntry{name: "report.xml", data: []byte(sampleXML)})
	docs, err := Decode(data, 0)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(docs) != 1 || string(docs[0]) != sampleXML {
		t.Fatalf("docs = %q", docs)
	}
}

func TestDecodeZipWithoutXML(t *testing.T) {
	data := zipBytes(t, zipEntry{name: "notes.txt", data: []byte("hello")})
	if _, err := Decode(data, 0); err == nil || !strings.Contains(err.Error(), "no XML") {
		t.Fatalf("err = %v, want no XML", err)
	}
}

func TestDecodeOversized(t *testing.T) {
	const limit = 1024
	big := bytes.Repeat([]byte("a"), limit*4)

	if _, err := Decode(big, limit); !errors.Is(err, ErrTooLarge) {
		t.Errorf("raw oversized err = %v, want ErrTooLarge", err)
	}
	if _, err := Decode(gzipBytes(t, big), limit); !errors.Is(err, ErrTooLarge) {
		t.Errorf("gzip oversized err = %v, want ErrTooLarge", err)
	}
	zipData := zipBytes(t, zipEntry{name: "report.xml", data: big})
	if _, err := Decode(zipData, limit); !errors.Is(err, ErrTooLarge) {
		t.Errorf("zip oversized err = %v, want ErrTooLarge", err)
	}
}

func TestDecodeZipTotalSizeBounded(t *testing.T) {
	const limit = 1024
	half := bytes.Repeat([]byte("a"), limit)
	data := zipBytes(t,
		zipEntry{name: "one.xml", data: half},
		zipEntry{name: "two.xml", data: half})
	if _, err := Decode(data, limit); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge for cumulative zip output", err)
	}
}

func TestDecodeMalformed(t *testing.T) {
	for name, data := range map[string][]byte{
		"gzip": {0x1f, 0x8b, 0x08, 0x00, 0x00},
		"zip":  []byte("PK\x03\x04garbage"),
		"text": []byte("definitely not xml"),
	} {
		if _, err := Decode(data, 0); err == nil {
			t.Errorf("Decode(%s) succeeded, want error", name)
		}
	}
}

func TestDecodeGzipOfNonXML(t *testing.T) {
	if _, err := Decode(gzipBytes(t, []byte("plain text")), 0); err == nil || !strings.Contains(err.Error(), "not an XML") {
		t.Fatalf("err = %v, want not an XML document", err)
	}
}

func TestReadZipEntryRejectsNegativeLimit(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("report.xml")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := w.Write([]byte(sampleXML)); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("zip reader: %v", err)
	}
	if _, err := readZipEntry(zr.File[0], -1); err == nil {
		t.Fatal("negative limit was accepted")
	}
}

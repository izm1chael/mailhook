package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// ErrTooLarge reports that a report exceeded the configured decompressed cap.
var ErrTooLarge = errors.New("dmarc: report exceeds maximum size")

const (
	// maxZipEntries bounds the central directory work a hostile archive can
	// cause. Real reports contain a handful of files.
	maxZipEntries = 64
	// maxZipXMLDocs bounds how many XML documents one attachment may expand to.
	maxZipXMLDocs = 8
)

// Decode normalizes an attachment payload to its XML document(s). It accepts
// raw XML, gzip-compressed XML and zip archives containing XML. Decompressed
// output is capped at maxBytes (DefaultMaxReportBytes when <= 0).
func Decode(data []byte, maxBytes int64) ([][]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxReportBytes
	}
	switch {
	case isGzip(data):
		doc, err := decodeGzip(data, maxBytes)
		if err != nil {
			return nil, err
		}
		if !looksLikeXML(doc) {
			return nil, fmt.Errorf("dmarc: gzip payload is not an XML document")
		}
		return [][]byte{doc}, nil
	case isZip(data):
		return decodeZip(data, maxBytes)
	default:
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("%w: %d > %d bytes", ErrTooLarge, len(data), maxBytes)
		}
		if !looksLikeXML(data) {
			return nil, fmt.Errorf("dmarc: payload is not an XML document")
		}
		return [][]byte{data}, nil
	}
}

func isGzip(data []byte) bool {
	return len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

func isZip(data []byte) bool {
	if len(data) < 4 || data[0] != 'P' || data[1] != 'K' {
		return false
	}
	switch {
	case data[2] == 0x03 && data[3] == 0x04, // local file header
		data[2] == 0x05 && data[3] == 0x06, // empty archive
		data[2] == 0x07 && data[3] == 0x08: // spanned archive
		return true
	}
	return false
}

// looksLikeXML reports whether data starts (after an optional UTF-8 BOM and
// whitespace) with an XML element. It never inspects more than the prefix.
func looksLikeXML(data []byte) bool {
	data = bytes.TrimPrefix(data, utf8BOM)
	data = bytes.TrimLeft(data, " \t\r\n")
	return len(data) > 0 && data[0] == '<'
}

func decodeGzip(data []byte, maxBytes int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("dmarc: gzip: %w", err)
	}
	defer zr.Close()
	doc, err := io.ReadAll(io.LimitReader(zr, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("dmarc: gzip: %w", err)
	}
	if int64(len(doc)) > maxBytes {
		return nil, fmt.Errorf("%w: gzip output > %d bytes", ErrTooLarge, maxBytes)
	}
	return doc, nil
}

// decodeZip returns every XML entry of the archive, rejecting entries whose
// names would escape an extraction directory even though this code never writes
// them to disk.
func decodeZip(data []byte, maxBytes int64) ([][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("dmarc: zip: %w", err)
	}
	if len(zr.File) > maxZipEntries {
		return nil, fmt.Errorf("dmarc: zip has %d entries (max %d)", len(zr.File), maxZipEntries)
	}

	var (
		docs  [][]byte
		total int64
	)
	for _, file := range zr.File {
		if file.FileInfo().IsDir() {
			continue
		}
		if !safeZipName(file.Name) {
			return nil, fmt.Errorf("dmarc: zip entry %q has an unsafe path", file.Name)
		}
		if file.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(file.Name), ".xml") {
			continue
		}
		if len(docs) == maxZipXMLDocs {
			return nil, fmt.Errorf("dmarc: zip has more than %d XML entries", maxZipXMLDocs)
		}
		remaining := maxBytes - total
		if remaining <= 0 {
			return nil, fmt.Errorf("%w: zip output > %d bytes", ErrTooLarge, maxBytes)
		}
		doc, err := readZipEntry(file, remaining)
		if err != nil {
			return nil, err
		}
		total += int64(len(doc))
		docs = append(docs, doc)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("dmarc: zip contains no XML report")
	}
	return docs, nil
}

func readZipEntry(file *zip.File, limit int64) ([]byte, error) {
	rc, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("dmarc: zip entry %q: %w", file.Name, err)
	}
	defer rc.Close()
	// The declared uncompressed size is attacker-controlled, so it is only
	// used to fail fast; the LimitReader enforces the real cap.
	if limit < 0 {
		return nil, fmt.Errorf("dmarc: zip entry %q: invalid size limit", file.Name)
	}
	if file.UncompressedSize64 > uint64(limit) {
		return nil, fmt.Errorf("%w: zip entry %q > %d bytes", ErrTooLarge, file.Name, limit)
	}
	doc, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, fmt.Errorf("dmarc: zip entry %q: %w", file.Name, err)
	}
	if int64(len(doc)) > limit {
		return nil, fmt.Errorf("%w: zip entry %q > %d bytes", ErrTooLarge, file.Name, limit)
	}
	return doc, nil
}

// safeZipName rejects absolute paths, parent traversal, backslash separators
// and NUL bytes.
func safeZipName(name string) bool {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, `\`) {
		return false
	}
	if strings.HasPrefix(name, "/") {
		return false
	}
	cleaned := path.Clean(name)
	return cleaned != ".." && !strings.HasPrefix(cleaned, "../")
}

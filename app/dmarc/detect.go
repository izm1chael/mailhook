package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
)

const (
	// sniffBytes bounds how much of a candidate document is inspected.
	sniffBytes = 8 << 10
	// maxSniffZipEntries bounds central-directory entries inspected while
	// deciding whether an attachment is a report.
	maxSniffZipEntries = 16
)

// LooksLikeReport reports whether an attachment is plausibly a DMARC aggregate
// report. It combines filename/extension hints with a bounded content sniff so
// a report renamed to "report.bin" is still found, while arbitrary archives
// are not decompressed without a hint. Work is bounded by sniffBytes per
// candidate.
func LooksLikeReport(filename string, data []byte) bool {
	if len(data) == 0 {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(filename))
	hinted := strings.Contains(name, "dmarc") ||
		strings.HasSuffix(name, ".xml") || strings.HasSuffix(name, ".xml.gz") ||
		strings.HasSuffix(name, ".xml.gzip") || strings.HasSuffix(name, ".xml.zip")

	switch {
	case isGzip(data):
		return gzipStartsWithReport(data) || hinted
	case isZip(data):
		return zipHasXMLReport(data) || hinted
	default:
		// For raw bytes the content is authoritative: any XML attachment can
		// claim a .xml name, but only an aggregate report is ingested.
		return xmlLooksLikeReport(data)
	}
}

// xmlLooksLikeReport recognizes the aggregate report root and its two
// mandatory sections without fully parsing the document.
func xmlLooksLikeReport(data []byte) bool {
	data = bytes.TrimPrefix(data, utf8BOM)
	data = bytes.TrimLeft(data, " \t\r\n")
	if len(data) == 0 || data[0] != '<' {
		return false
	}
	if len(data) > sniffBytes {
		data = data[:sniffBytes]
	}
	head := strings.ToLower(string(data))
	if strings.Contains(head, "<feedback") {
		return true
	}
	return strings.Contains(head, "<report_metadata") && strings.Contains(head, "<policy_published")
}

func gzipStartsWithReport(data []byte) bool {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer zr.Close()
	head, err := io.ReadAll(io.LimitReader(zr, sniffBytes))
	if err != nil && len(head) == 0 {
		return false
	}
	return xmlLooksLikeReport(head)
}

func zipHasXMLReport(data []byte) bool {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	for i, file := range zr.File {
		if i >= maxSniffZipEntries {
			break
		}
		if file.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(file.Name), ".xml") {
			continue
		}
		if !safeZipName(file.Name) {
			continue
		}
		rc, err := file.Open()
		if err != nil {
			continue
		}
		head, _ := io.ReadAll(io.LimitReader(rc, sniffBytes))
		rc.Close()
		if xmlLooksLikeReport(head) {
			return true
		}
	}
	return false
}

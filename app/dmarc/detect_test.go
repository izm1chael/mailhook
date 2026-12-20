package dmarc

import (
	"testing"
)

func TestLooksLikeReportByFilename(t *testing.T) {
	// Compression hides the XML from a cheap sniff; a report-ish filename is
	// the hint that lets ingestion attempt the bounded decode.
	archives := map[string][]byte{
		"report.xml.gz":   gzipBytes(t, []byte("not xml")),
		"report.xml.zip":  zipBytes(t, zipEntry{name: "notes.txt", data: []byte("hello")}),
		"dmarc-report.gz": gzipBytes(t, []byte("not xml")),
	}
	for name, data := range archives {
		if !LooksLikeReport(name, data) {
			t.Errorf("LooksLikeReport(%q) = false, want true from the filename hint", name)
		}
	}
	// For raw bytes the content decides, not the extension.
	if LooksLikeReport("report.xml", []byte("<rss><channel/></rss>")) {
		t.Error("non-report XML accepted just because of its .xml name")
	}
}

func TestLooksLikeReportByContent(t *testing.T) {
	raw := []byte(" \n" + sampleXML)
	if !LooksLikeReport("renamed.bin", raw) {
		t.Error("raw XML report not detected without an extension")
	}
	if !LooksLikeReport("report.bin", gzipBytes(t, []byte(sampleXML))) {
		t.Error("gzip XML report not detected")
	}
	if !LooksLikeReport("report.bin", zipBytes(t, zipEntry{name: "report.xml", data: []byte(sampleXML)})) {
		t.Error("zip XML report not detected")
	}
}

func TestLooksLikeReportNegative(t *testing.T) {
	cases := map[string][]byte{
		"empty":      nil,
		"plain text": []byte("hello world"),
		"html":       []byte("<html><body>hi</body></html>"),
		"other xml":  []byte(`<?xml version="1.0"?><rss><channel/></rss>`),
		"gzip text":  gzipBytes(t, []byte("hello world")),
		"zip text":   zipBytes(t, zipEntry{name: "notes.txt", data: []byte("hello")}),
	}
	for name, data := range cases {
		if LooksLikeReport(name+".bin", data) {
			t.Errorf("LooksLikeReport(%s) = true, want false", name)
		}
	}
}

func TestLooksLikeReportZipTraversalEntryIgnored(t *testing.T) {
	data := zipBytes(t,
		zipEntry{name: "../evil.xml", data: []byte(sampleXML)},
		zipEntry{name: "ok.xml", data: []byte(sampleXML)})
	if !LooksLikeReport("archive.zip", data) {
		t.Error("valid XML entry in archive not detected")
	}
}

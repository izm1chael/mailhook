package scanners

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/pipeline"
)

func pdfTestScan(t *testing.T, s *PDFInspect, raw []byte) (pipeline.ScanResult, []PDFFinding) {
	t.Helper()
	r := s.Scan(context.Background(), &pipeline.Email{
		Attachments: []pipeline.Attachment{{
			Filename:    "sample.pdf",
			Extension:   ".pdf",
			ContentType: "application/pdf",
			Raw:         raw,
		}},
	})
	var findings []PDFFinding
	if len(r.Matches) > 0 {
		if err := json.Unmarshal(r.Matches, &findings); err != nil {
			t.Fatalf("matches are not []PDFFinding: %v (%s)", err, r.Matches)
		}
	}
	return r, findings
}

func pdfTestHasToken(findings []PDFFinding, token string) bool {
	for _, f := range findings {
		if f.Token == token {
			return true
		}
	}
	return false
}

func pdfTestDoc(body string) []byte {
	return []byte("%PDF-1.7\n" + body + "\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
}

func TestPDFInspectCleanURIOnly(t *testing.T) {
	r, findings := pdfTestScan(t, NewPDFInspect(), pdfTestDoc(
		`1 0 obj << /Type /Annot /A << /S /URI /URI (https://example.com/page) >> >> endobj`))
	if r.Verdict != "clean" {
		t.Fatalf("verdict = %q, want clean (%+v)", r.Verdict, findings)
	}
	if !pdfTestHasToken(findings, "pdf_uri") {
		t.Fatalf("missing pdf_uri in %+v", findings)
	}
}

func TestPDFInspectJavaScriptAndOpenAction(t *testing.T) {
	r, findings := pdfTestScan(t, NewPDFInspect(), pdfTestDoc(
		`1 0 obj << /OpenAction 2 0 R /Names << /JavaScript 3 0 R >> >> endobj
2 0 obj << /S /JavaScript /JS (app.alert('hi')) >> endobj`))
	if r.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious (%+v)", r.Verdict, findings)
	}
	if !pdfTestHasToken(findings, "pdf_javascript") || !pdfTestHasToken(findings, "pdf_openaction") {
		t.Fatalf("missing javascript/openaction in %+v", findings)
	}
}

func TestPDFInspectLaunchIsMaliciousWithJavaScript(t *testing.T) {
	r, findings := pdfTestScan(t, NewPDFInspect(), pdfTestDoc(
		`1 0 obj << /OpenAction << /S /JavaScript /JS (x) >> /A << /S /Launch /F (cmd.exe) >> >> endobj`))
	if r.Verdict != "malicious" || r.Score < 70 {
		t.Fatalf("verdict = %q score = %v, want malicious >=70 (%+v)", r.Verdict, r.Score, findings)
	}
	if !pdfTestHasToken(findings, "pdf_launch") {
		t.Fatalf("missing pdf_launch in %+v", findings)
	}
}

func TestPDFInspectObfuscatedName(t *testing.T) {
	r, findings := pdfTestScan(t, NewPDFInspect(), pdfTestDoc(
		`1 0 obj << /OpenAction 2 0 R >> endobj
2 0 obj << /S /J#61vaScript /JS (app.alert(1)) >> endobj`))
	if !pdfTestHasToken(findings, "pdf_javascript") {
		t.Fatalf("escaped /J#61vaScript not classified as javascript: %+v", findings)
	}
	if !pdfTestHasToken(findings, "pdf_obfuscated_name") {
		t.Fatalf("missing pdf_obfuscated_name in %+v", findings)
	}
	if r.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious", r.Verdict)
	}
}

func TestPDFInspectIncrementalUpdate(t *testing.T) {
	raw := []byte("%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n" +
		"xref\n0 2\ntrailer << /Prev 9 /Root 1 0 R >>\nstartxref\n99\n%%EOF\n")
	_, findings := pdfTestScan(t, NewPDFInspect(), raw)
	if !pdfTestHasToken(findings, "pdf_incremental_update") {
		t.Fatalf("missing pdf_incremental_update in %+v", findings)
	}
}

func TestPDFInspectRichMediaAndEmbeddedFile(t *testing.T) {
	r, findings := pdfTestScan(t, NewPDFInspect(), pdfTestDoc(
		`1 0 obj << /RichMedia 2 0 R >> endobj
2 0 obj << /Type /Filespec /EF << /F 3 0 R >> >> endobj
3 0 obj << /Type /EmbeddedFile /Subtype /application#2Fpdf >> stream
dummy
endstream endobj`))
	if r.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious (%+v)", r.Verdict, findings)
	}
	if !pdfTestHasToken(findings, "pdf_richmedia") || !pdfTestHasToken(findings, "pdf_embeddedfile") {
		t.Fatalf("missing richmedia/embeddedfile in %+v", findings)
	}
}

// TestPDFAttachmentUsesSniffedType verifies an attachment whose extension and
// Content-Type lie is still dispatched to the PDF scanner from its sniffed type.
func TestPDFAttachmentUsesSniffedType(t *testing.T) {
	att := pipeline.Attachment{
		Filename:     "invoice.txt",
		Extension:    ".txt",
		ContentType:  "text/plain",
		DetectedType: "application/pdf",
		Raw:          pdfTestDoc("/OpenAction 2 0 R"),
	}
	if !pdfAttachment(att) {
		t.Fatal("pdfAttachment = false for sniffed application/pdf")
	}
	if pdfAttachment(pipeline.Attachment{Extension: ".txt", ContentType: "text/plain", Raw: []byte("hello")}) {
		t.Fatal("pdfAttachment = true for non-PDF content")
	}
}

func TestPDFInspectMalformedInputsDoNotPanic(t *testing.T) {
	cases := [][]byte{
		nil,
		[]byte("%PDF-1.7"),
		[]byte("%PDF-1.7\n/ /J# /J#zz /#4"),
		[]byte("%PDF-1.7\nstream\n\x00\x01\x02"),
		[]byte("not a pdf at all /JavaScript"),
	}
	s := NewPDFInspect()
	for i, raw := range cases {
		r, _ := pdfTestScan(t, s, raw)
		if r.Scanner != "pdfinspect" {
			t.Fatalf("case %d: scanner = %q", i, r.Scanner)
		}
	}
}

func TestPDFInspectDisabled(t *testing.T) {
	s := NewPDFInspect()
	s.SetEnabled(false)
	r, _ := pdfTestScan(t, s, pdfTestDoc(`<< /S /JavaScript >>`))
	if r.Verdict != "skip" || !strings.Contains(r.Detail, "disabled") {
		t.Fatalf("verdict = %q detail = %q", r.Verdict, r.Detail)
	}
}

package scanners

import (
	"bytes"
	"compress/zlib"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/izm1chael/mailhook/scanners/pdfjs"
)

func pdfJSBlobContains(blobs []string, want string) bool {
	for _, b := range blobs {
		if strings.Contains(b, want) {
			return true
		}
	}
	return false
}

func TestPDFRawJSBlobsLiteral(t *testing.T) {
	data := []byte("%PDF-1.7\n1 0 obj << /S /JavaScript /JS (app.launchURL(\"http://evil.example/x\");) >> endobj\n%%EOF\n")
	blobs := pdfRawJSBlobs(data)
	if !pdfJSBlobContains(blobs, "app.launchURL") {
		t.Fatalf("literal /JS not extracted: %q", blobs)
	}
}

func TestPDFRawJSBlobsBalancedParensAndEscapes(t *testing.T) {
	data := []byte("%PDF-1.7\n/JS (a (b) c \\(d\\) \\x90) endobj")
	blobs := pdfRawJSBlobs(data)
	if len(blobs) != 1 {
		t.Fatalf("blobs = %q", blobs)
	}
	if !strings.Contains(blobs[0], "(b)") || !strings.Contains(blobs[0], "(d)") {
		t.Fatalf("balanced literal = %q", blobs[0])
	}
	if !strings.Contains(blobs[0], `\x90`) {
		t.Fatalf("unknown escape lost: %q", blobs[0])
	}
}

func TestPDFRawJSBlobsHex(t *testing.T) {
	// "app.alert(1)"
	data := []byte("%PDF-1.7\n/JS <6170702E616C657274283129> endobj")
	blobs := pdfRawJSBlobs(data)
	if !pdfJSBlobContains(blobs, "app.alert(1)") {
		t.Fatalf("hex /JS = %q", blobs)
	}
}

func TestPDFRawJSBlobsIndirectRef(t *testing.T) {
	data := []byte("%PDF-1.7\n1 0 obj << /S /JavaScript /JS 2 0 R >> endobj\n2 0 obj (app.alert(7)) endobj\n%%EOF")
	blobs := pdfRawJSBlobs(data)
	if !pdfJSBlobContains(blobs, "app.alert(7)") {
		t.Fatalf("indirect /JS = %q", blobs)
	}
}

func TestPDFRawJSBlobsIndirectStream(t *testing.T) {
	data := []byte("%PDF-1.7\n1 0 obj << /JS 2 0 R >> endobj\n2 0 obj << /Length 12 >> stream\napp.alert(9)\nendstream endobj")
	blobs := pdfRawJSBlobs(data)
	if !pdfJSBlobContains(blobs, "app.alert(9)") {
		t.Fatalf("stream /JS = %q", blobs)
	}
}

func TestPDFRawJSBlobsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("%PDF-1.7\n")
	for i := 0; i < 200; i++ {
		b.WriteString("/JS (x)\n")
	}
	blobs := pdfRawJSBlobs([]byte(b.String()))
	if len(blobs) > pdfJSMaxBlobs {
		t.Fatalf("blobs = %d exceeds cap", len(blobs))
	}
	total := 0
	for _, blob := range blobs {
		if len(blob) > pdfJSMaxBlobBytes {
			t.Fatalf("blob too large: %d", len(blob))
		}
		total += len(blob)
	}
	if total > pdfJSMaxTotal {
		t.Fatalf("total = %d exceeds cap", total)
	}
}

func TestPDFInspectJSCommandURL(t *testing.T) {
	raw := pdfTestDoc(`1 0 obj << /S /JavaScript /JS (var x = unescape("%70%6F%77%65%72%73%68%65%6C%6C"); app.launchURL("http://evil.example/x");) >> endobj`)
	r, findings := pdfTestScan(t, NewPDFInspect(), raw)
	for _, token := range []string{pdfjs.TokenURL, pdfjs.TokenLaunch, pdfjs.TokenCommand} {
		if !pdfTestHasToken(findings, token) {
			t.Errorf("missing %s in %+v", token, findings)
		}
	}
	if r.Verdict != "malicious" {
		t.Fatalf("verdict = %q, want malicious (%+v)", r.Verdict, findings)
	}
}

func TestPDFInspectJSEvalAtob(t *testing.T) {
	raw := pdfTestDoc(`1 0 obj << /S /JavaScript /JS (eval(atob("YXBwLmFsZXJ0KDEp"))) >> endobj`)
	_, findings := pdfTestScan(t, NewPDFInspect(), raw)
	for _, token := range []string{pdfjs.TokenEval} {
		if !pdfTestHasToken(findings, token) {
			t.Errorf("missing %s in %+v", token, findings)
		}
	}
}

func TestPDFInspectJSShellcode(t *testing.T) {
	payload := strings.Repeat(`\x90`, 8) + strings.Repeat(`\xcc`, 4) + strings.Repeat(`\x41`, 20)
	raw := pdfTestDoc(`1 0 obj << /S /JavaScript /JS (var s = "` + payload + `";) >> endobj`)
	r, findings := pdfTestScan(t, NewPDFInspect(), raw)
	if !pdfTestHasToken(findings, pdfjs.TokenShellcode) {
		t.Fatalf("missing shellcode token in %+v", findings)
	}
	if r.Verdict != "malicious" {
		t.Fatalf("verdict = %q, want malicious", r.Verdict)
	}
}

func TestPDFInspectMalformedJS(t *testing.T) {
	cases := [][]byte{
		[]byte("%PDF-1.7\n/JS ("),
		[]byte("%PDF-1.7\n/JS <"),
		[]byte("%PDF-1.7\n/JS 999 0 R"),
		[]byte("%PDF-1.7\n/JS << /JS ("),
		[]byte("%PDF-1.7\n/JS (eval(eval(eval(eval(eval(eval(1)))))))"),
		[]byte("%PDF-1.7\n/JS (unescape(unescape(unescape(unescape(unescape("),
	}
	s := NewPDFInspect()
	for i, raw := range cases {
		r, _ := pdfTestScan(t, s, raw)
		if r.Scanner != "pdfinspect" {
			t.Fatalf("case %d: scanner = %q", i, r.Scanner)
		}
	}
}

func TestPDFJSFindingsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := pdfJSFindings(ctx, "x.pdf", []byte("%PDF-1.7\n/JS (a) ")); got != nil {
		t.Fatalf("cancelled context findings = %+v", got)
	}
}

func FuzzPDFRawJSBlobs(f *testing.F) {
	f.Add([]byte("%PDF-1.7\n/JS (a)"))
	f.Add([]byte("/JS <4142"))
	f.Add([]byte("/JS 1 0 R"))
	f.Add([]byte("/JS << /JS ("))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		blobs := pdfRawJSBlobs(data)
		if len(blobs) > pdfJSMaxBlobs {
			t.Fatalf("blobs = %d", len(blobs))
		}
	})
}

func TestPDFRawJSBlobsEscapedName(t *testing.T) {
	// /J#53 decodes to /JS.
	data := []byte("%PDF-1.7\n/J#53 (app.alert(3)) endobj")
	blobs := pdfRawJSBlobs(data)
	if !pdfJSBlobContains(blobs, "app.alert(3)") {
		t.Fatalf("escaped /JS name = %q", blobs)
	}
}

func TestPDFObjectGraphJSStream(t *testing.T) {
	js := "app.alert('from stream')"
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	if _, err := zw.Write([]byte(js)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	b.WriteString("1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n")
	b.WriteString("2 0 obj << /S /JavaScript /JS 3 0 R >> endobj\n")
	fmt.Fprintf(&b, "3 0 obj << /Length %d /Filter /FlateDecode >>\nstream\n", compressed.Len())
	b.Write(compressed.Bytes())
	b.WriteString("\nendstream endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n")

	scan := pdfObjectScanAll(context.Background(), b.Bytes())
	if scan == nil {
		t.Fatal("object scan returned nil")
	}
	found := false
	for _, blob := range scan.js {
		if strings.Contains(blob, "app.alert") {
			found = true
		}
	}
	if !found {
		t.Fatalf("JS stream not collected: %q", scan.js)
	}
}

func TestPDFReadHexStringOddNibble(t *testing.T) {
	out, _, ok := pdfReadHexString([]byte("<414>"), 0)
	if !ok {
		t.Fatal("hex string was rejected")
	}
	if !bytes.Equal(out, []byte{0x41, 0x40}) {
		t.Fatalf("out = % x, want 41 40", out)
	}
	out, _, ok = pdfReadHexString([]byte("<4a4B>"), 0)
	if !ok {
		t.Fatal("hex string was rejected")
	}
	if !bytes.Equal(out, []byte{0x4a, 0x4b}) {
		t.Fatalf("out = % x, want 4a 4b", out)
	}
}

package scanners

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// pdfTestObjectStreamPDF builds a PDF whose only /JavaScript action lives
// inside a Flate-compressed object stream (object 4 inside object stream 3).
// The raw token prefilter cannot see it; only object-graph parsing can.
func pdfTestObjectStreamPDF(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n")
	offsets := make(map[int]int)

	writeObj := func(n int, body string) {
		offsets[n] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", n, body)
	}
	writeObj(1, "<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>")
	writeObj(2, "<< /Type /Pages /Kids [] /Count 0 >>")

	// Object 4 is stored compressed inside object stream 3. Repetitive
	// padding makes the stream genuinely compressible, so zlib cannot fall
	// back to a stored (plaintext) block.
	prolog := "4 0 "
	content := prolog + "<< /S /JavaScript /JS (app.alert(1);" + strings.Repeat(" padding", 200) + ") >>"
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	if _, err := zw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	offsets[3] = b.Len()
	fmt.Fprintf(&b, "3 0 obj\n<< /Type /ObjStm /N 1 /First %d /Length %d /Filter /FlateDecode >>\nstream\n",
		len(prolog), compressed.Len())
	b.Write(compressed.Bytes())
	b.WriteString("\nendstream\nendobj\n")

	// The xref stream is object 5; its own offset is needed in its entries.
	offsets[5] = b.Len()
	entries := make([][]byte, 6)
	add := func(n, typ int, f1, f2 uint32) {
		e := make([]byte, 7) // W [1 4 2]
		e[0] = byte(typ)
		binary.BigEndian.PutUint32(e[1:], f1)
		binary.BigEndian.PutUint16(e[5:], uint16(f2))
		entries[n] = e
	}
	add(0, 0, 0, 65535)
	for n := 1; n <= 3; n++ {
		add(n, 1, uint32(offsets[n]), 0)
	}
	add(4, 2, 3, 0) // compressed: object stream 3, index 0
	add(5, 1, uint32(offsets[5]), 0)

	var xref bytes.Buffer
	for _, e := range entries {
		xref.Write(e)
	}
	fmt.Fprintf(&b, "5 0 obj\n<< /Type /XRef /Size 6 /W [1 4 2] /Root 1 0 R /Length %d >>\nstream\n", xref.Len())
	b.Write(xref.Bytes())
	b.WriteString("\nendstream\nendobj\n")
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", offsets[5])
	return b.Bytes()
}

func TestPDFObjectNamesFindsCompressedJavaScript(t *testing.T) {
	raw := pdfTestObjectStreamPDF(t)

	// The raw prefilter alone must not see the name: the fixture only proves
	// the object-graph layer when the name is really compressed.
	if st := pdfInspectData(context.Background(), raw); st.names["pdf_javascript"] != 0 {
		t.Fatalf("fixture is not compressed: raw scan found pdf_javascript (%+v)", st.names)
	}
	names := pdfObjectNames(context.Background(), raw)
	if names["pdf_javascript"] == 0 || names["pdf_openaction"] == 0 {
		t.Fatalf("object graph names = %v, want pdf_javascript and pdf_openaction", names)
	}

	r, findings := pdfTestScan(t, NewPDFInspect(), raw)
	if !pdfTestHasToken(findings, "pdf_javascript") {
		t.Fatalf("merged scan missed compressed javascript: %+v", findings)
	}
	if r.Verdict == "clean" {
		t.Fatalf("verdict = %q, want non-clean", r.Verdict)
	}
}

func TestPDFObjectNamesBounded(t *testing.T) {
	// Oversized input is skipped by the size cap.
	if names := pdfObjectNames(context.Background(), make([]byte, pdfObjectByteLimit+1)); names != nil {
		t.Fatalf("oversized input returned names: %v", names)
	}
	// A cancelled context is honoured.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if names := pdfObjectNames(ctx, pdfTestObjectStreamPDF(t)); names != nil {
		t.Fatalf("cancelled context returned names: %v", names)
	}
	// Malformed input never panics.
	for _, raw := range [][]byte{nil, []byte("%PDF-1.7"), []byte("%PDF-1.7\n1 0 obj << /JavaScript 2 0 R >> endobj")} {
		_ = pdfObjectNames(context.Background(), raw)
	}
}

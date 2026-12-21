package scanners

import (
	"archive/zip"
	"bytes"
	"context"
	"testing"

	"github.com/izm1chael/mailhook/pipeline"
)

func archiveTestZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestArchiveInspectUsesSniffedType verifies a ZIP whose extension and claimed
// Content-Type lie is still inspected as an archive.
func TestArchiveInspectUsesSniffedType(t *testing.T) {
	raw := archiveTestZip(t, map[string]string{"payload.exe": "MZ fake"})
	res := NewArchiveInspect().Scan(context.Background(), &pipeline.Email{Attachments: []pipeline.Attachment{{
		Filename:     "notes.txt",
		Extension:    ".txt",
		ContentType:  "text/plain",
		DetectedType: "application/zip",
		Raw:          raw,
	}}})
	if res.Verdict != "suspicious" {
		t.Fatalf("verdict = %q, want suspicious (%s)", res.Verdict, res.Detail)
	}
}

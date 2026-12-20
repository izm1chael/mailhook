package scanners

import (
	"archive/zip"
	"bytes"
	"context"
	"testing"

	"github.com/izm1chael/mailhook/pipeline"
)

func TestIdentityRiskDetectsVIPAndLookalike(t *testing.T) {
	s := NewIdentityRisk([]string{"example.com"}, []string{"Chief Executive <ceo@example.com>"})
	r := s.Scan(context.Background(), &pipeline.Email{From: "Chief Executive <ceo@examp1e.com>", FromAddress: "ceo@examp1e.com", FromDisplayName: "Chief Executive"})
	if r.Verdict != "suspicious" || r.Score < 55 {
		t.Fatalf("unexpected result: %+v", r)
	}
}
func TestIdentityRiskCleanAuthorisedVIP(t *testing.T) {
	s := NewIdentityRisk([]string{"example.com"}, []string{"Chief Executive <ceo@example.com>"})
	r := s.Scan(context.Background(), &pipeline.Email{FromAddress: "ceo@example.com", FromDisplayName: "Chief Executive"})
	if r.Verdict != "clean" {
		t.Fatalf("unexpected result: %+v", r)
	}
}
func TestAuthAnalysisFlagsTripleFailure(t *testing.T) {
	r := NewAuthAnalysis().Scan(context.Background(), &pipeline.Email{SPFResult: "fail", DKIMResult: "fail", DMARCResult: "fail"})
	if r.Verdict != "suspicious" || r.Score < 40 {
		t.Fatalf("unexpected result: %+v", r)
	}
}
func TestArchiveInspectFindsExecutableMember(t *testing.T) {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, err := zw.Create("invoice.exe")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("MZ"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	r := NewArchiveInspect().Scan(context.Background(), &pipeline.Email{Attachments: []pipeline.Attachment{{Filename: "invoice.zip", Extension: ".zip", ContentType: "application/zip", Raw: b.Bytes()}}})
	if r.Verdict != "suspicious" || r.Score < 60 {
		t.Fatalf("unexpected result: %+v", r)
	}
}

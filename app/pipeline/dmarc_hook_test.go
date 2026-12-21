package pipeline

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/textproto"
	"path/filepath"
	"testing"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/storage"
	"github.com/izm1chael/mailhook/testdb"
)

const dmarcHookXML = `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>Example Reporter</org_name>
    <email>reports@example.net</email>
    <report_id>hook-report-1</report_id>
    <date_range><begin>1704067200</begin><end>1704153599</end></date_range>
  </report_metadata>
  <policy_published><domain>example.com</domain><p>reject</p><sp>quarantine</sp></policy_published>
  <record>
    <row><source_ip>192.0.2.1</source_ip><count>4</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>example.com</header_from></identifiers>
  </record>
  <record>
    <row><source_ip>192.0.2.2</source_ip><count>1</count>
      <policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>example.com</header_from></identifiers>
  </record>
</feedback>`

// dmarcHookMessage builds a multipart message with one XML attachment.
func dmarcHookMessage(t *testing.T, filename string, attachment []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	fmt.Fprint(&buf, "From: reporter@example.net\r\n")
	fmt.Fprint(&buf, "To: dmarc@corp.example\r\n")
	fmt.Fprint(&buf, "Subject: DMARC aggregate report\r\n")
	fmt.Fprint(&buf, "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n")
	fmt.Fprint(&buf, "Message-ID: <dmarc-hook@example.net>\r\n")
	fmt.Fprint(&buf, "MIME-Version: 1.0\r\n")

	mw := multipart.NewWriter(&buf)
	fmt.Fprintf(&buf, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", mw.Boundary())

	textHeader := make(textproto.MIMEHeader)
	textHeader.Set("Content-Type", "text/plain; charset=utf-8")
	if part, err := mw.CreatePart(textHeader); err == nil {
		fmt.Fprint(part, "Aggregate report attached.\r\n")
	}

	attachmentHeader := make(textproto.MIMEHeader)
	attachmentHeader.Set("Content-Type", "application/xml")
	attachmentHeader.Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
	if part, err := mw.CreatePart(attachmentHeader); err == nil {
		part.Write(attachment) //nolint:errcheck
	}
	mw.Close() //nolint:errcheck
	return buf.Bytes()
}

func newDMARCHookPipeline(t *testing.T, cfg *config.Config) (*Pipeline, *db.DB) {
	t.Helper()
	dir := t.TempDir()
	gdb, err := testdb.OpenPath(t, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, err := storage.New(dir, log)
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	cfg.DataDir = dir
	if cfg.Hot().SpamScore == 0 {
		setHot(cfg, func(h *config.Hot) { h.SpamScore = 5 })
	}
	if cfg.Hot().RejectScore == 0 {
		setHot(cfg, func(h *config.Hot) { h.RejectScore = 15 })
	}
	return New(nil, store, gdb, nil, nil, nil, cfg, log, nil), gdb
}

func dmarcHookRef() connectors.MessageRef {
	return connectors.MessageRef{
		Provider:       connectors.ProviderIMAP,
		OrganizationID: 7,
		AccountName:    "dmarc-account",
		FolderID:       "INBOX",
		ExternalID:     "42",
		LegacyUID:      42,
	}
}

func TestPipelineIngestsDMARCReport(t *testing.T) {
	cfg := &config.Config{DMARCIngestEnabled: true, DMARCMaxReportBytes: 1 << 20}
	p, gdb := newDMARCHookPipeline(t, cfg)
	raw := dmarcHookMessage(t, "google.com!example.com!1704067200!1704153599.xml", []byte(dmarcHookXML))

	p.ProcessMessage(context.Background(), connectors.InboundMessage{Ref: dmarcHookRef(), Raw: raw})

	var scan db.Scan
	if err := gdb.First(&scan).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	if scan.DMARCReportCount != 1 {
		t.Errorf("DMARCReportCount = %d, want 1", scan.DMARCReportCount)
	}
	var report db.DMARCAggregateReport
	if err := gdb.Where("organization_id = ? AND report_id = ?", 7, "hook-report-1").First(&report).Error; err != nil {
		t.Fatalf("load aggregate report: %v", err)
	}
	if report.Domain != "example.com" || report.Policy != "reject" || report.SubdomainPolicy != "quarantine" {
		t.Errorf("report = %+v", report)
	}
	var records []db.DMARCRecord
	if err := gdb.Where("report_id = ?", report.ID).Order("source_ip").Find(&records).Error; err != nil {
		t.Fatalf("load records: %v", err)
	}
	if len(records) != 2 || records[0].SourceIP != "192.0.2.1" || records[0].Count != 4 ||
		records[1].Disposition != "quarantine" {
		t.Fatalf("records = %+v", records)
	}
}

func TestPipelineDMARCReportRescanKeepsMarkAndDedups(t *testing.T) {
	cfg := &config.Config{DMARCIngestEnabled: true, DMARCMaxReportBytes: 1 << 20}
	p, gdb := newDMARCHookPipeline(t, cfg)
	raw := dmarcHookMessage(t, "report.xml", []byte(dmarcHookXML))

	for i := 0; i < 2; i++ {
		p.ProcessMessage(context.Background(), connectors.InboundMessage{Ref: dmarcHookRef(), Raw: raw})
	}
	var scan db.Scan
	if err := gdb.First(&scan).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	if scan.DMARCReportCount != 1 {
		t.Errorf("DMARCReportCount after rescan = %d, want 1", scan.DMARCReportCount)
	}
	var reports int64
	gdb.Model(&db.DMARCAggregateReport{}).Count(&reports)
	if reports != 1 {
		t.Errorf("aggregate reports = %d, want 1 (dedup)", reports)
	}
}

func TestPipelineDMARCBadReportDoesNotFailMessage(t *testing.T) {
	cfg := &config.Config{DMARCIngestEnabled: true, DMARCMaxReportBytes: 1 << 20}
	p, gdb := newDMARCHookPipeline(t, cfg)
	raw := dmarcHookMessage(t, "report.xml", []byte("<feedback><report_metadata>"))

	p.ProcessMessage(context.Background(), connectors.InboundMessage{Ref: dmarcHookRef(), Raw: raw})

	var scan db.Scan
	if err := gdb.First(&scan).Error; err != nil {
		t.Fatalf("message must still produce a scan: %v", err)
	}
	if scan.DMARCReportCount != 0 {
		t.Errorf("DMARCReportCount = %d, want 0", scan.DMARCReportCount)
	}
	var reports int64
	gdb.Model(&db.DMARCAggregateReport{}).Count(&reports)
	if reports != 0 {
		t.Errorf("aggregate reports = %d, want 0", reports)
	}
}

func TestPipelineDMARCDisabled(t *testing.T) {
	cfg := &config.Config{DMARCIngestEnabled: false, DMARCMaxReportBytes: 1 << 20}
	p, gdb := newDMARCHookPipeline(t, cfg)
	raw := dmarcHookMessage(t, "report.xml", []byte(dmarcHookXML))

	p.ProcessMessage(context.Background(), connectors.InboundMessage{Ref: dmarcHookRef(), Raw: raw})

	var scan db.Scan
	if err := gdb.First(&scan).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	if scan.DMARCReportCount != 0 {
		t.Errorf("DMARCReportCount = %d, want 0 when disabled", scan.DMARCReportCount)
	}
	var reports int64
	gdb.Model(&db.DMARCAggregateReport{}).Count(&reports)
	if reports != 0 {
		t.Errorf("aggregate reports = %d, want 0 when disabled", reports)
	}
}

func TestPipelineDMARCOversizedSkipped(t *testing.T) {
	cfg := &config.Config{DMARCIngestEnabled: true, DMARCMaxReportBytes: 64}
	p, gdb := newDMARCHookPipeline(t, cfg)
	raw := dmarcHookMessage(t, "report.xml", []byte(dmarcHookXML))

	p.ProcessMessage(context.Background(), connectors.InboundMessage{Ref: dmarcHookRef(), Raw: raw})

	var scan db.Scan
	if err := gdb.First(&scan).Error; err != nil {
		t.Fatalf("load scan: %v", err)
	}
	if scan.DMARCReportCount != 0 {
		t.Errorf("DMARCReportCount = %d, want 0 for an oversized report", scan.DMARCReportCount)
	}
}

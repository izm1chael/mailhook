package dmarc

import (
	"strings"
	"testing"
	"time"
)

const validRecord = `<record>
  <row>
    <source_ip>192.0.2.10</source_ip>
    <count>3</count>
    <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated>
  </row>
  <identifiers><header_from>example.com</header_from><envelope_from>bounce@example.com</envelope_from></identifiers>
</record>`

// reportXML wraps records in a valid report whose metadata can be overridden.
func reportXML(metadata, policy, records string) string {
	if metadata == "" {
		metadata = `<org_name>Example Reporter</org_name>
  <email>noreply-dmarc@example.net</email>
  <report_id>report-123</report_id>
  <date_range><begin>1704067200</begin><end>1704153599</end></date_range>`
	}
	if policy == "" {
		policy = `<domain>example.com</domain><p>reject</p>`
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc">
  <report_metadata>` + metadata + `</report_metadata>
  <policy_published>` + policy + `</policy_published>` + records + `
</feedback>`
}

func TestParseXMLFullReport(t *testing.T) {
	doc := reportXML("", `<domain>Example.COM.</domain>
  <adkim>r</adkim><aspf>s</aspf><p>Reject</p><sp>quarantine</sp><np>none</np><fo>1</fo><pct>75</pct>`,
		`<record>
  <row>
    <source_ip>2001:0DB8:0000::1</source_ip>
    <count>5</count>
    <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf>
      <reason><type>forwarded</type><comment>mailbox provider</comment></reason>
    </policy_evaluated>
  </row>
  <identifiers><header_from>Example.COM.</header_from><envelope_from>Bounce@Example.COM.</envelope_from></identifiers>
</record>
<record>
  <row><source_ip>192.0.2.1</source_ip><count>2</count>
    <policy_evaluated><disposition>Reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
  <identifiers><header_from>example.com</header_from></identifiers>
</record>`)

	report, err := ParseXML([]byte(doc))
	if err != nil {
		t.Fatalf("ParseXML: %v", err)
	}
	if report.ReportID != "report-123" || report.OrgName != "Example Reporter" {
		t.Errorf("metadata = %q/%q", report.ReportID, report.OrgName)
	}
	if report.ReporterEmail != "noreply-dmarc@example.net" {
		t.Errorf("ReporterEmail = %q", report.ReporterEmail)
	}
	wantBegin := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	if !report.DateBegin.Equal(wantBegin) {
		t.Errorf("DateBegin = %v, want %v", report.DateBegin, wantBegin)
	}
	if got := report.Policy; got.Domain != "example.com" || got.P != "reject" || got.SP != "quarantine" ||
		got.NP != "none" || got.ASPF != "s" || got.Pct != 75 {
		t.Errorf("Policy = %+v", got)
	}
	if len(report.RecordErrors) != 0 {
		t.Fatalf("RecordErrors = %v", report.RecordErrors)
	}
	if len(report.Records) != 2 {
		t.Fatalf("len(Records) = %d, want 2", len(report.Records))
	}
	first := report.Records[0]
	if first.SourceIP != "2001:db8::1" {
		t.Errorf("SourceIP = %q, want canonical 2001:db8::1", first.SourceIP)
	}
	if first.HeaderFrom != "example.com" || first.EnvelopeFrom != "bounce@example.com" {
		t.Errorf("identifiers = %q/%q", first.HeaderFrom, first.EnvelopeFrom)
	}
	if first.Count != 5 || first.DKIMResult != "pass" || first.SPFResult != "fail" {
		t.Errorf("first record = %+v", first)
	}
	if first.ReasonType != "forwarded" || first.ReasonComment != "mailbox provider" {
		t.Errorf("reason = %q/%q", first.ReasonType, first.ReasonComment)
	}
	if second := report.Records[1]; second.Disposition != "reject" || second.SourceIP != "192.0.2.1" {
		t.Errorf("second record = %+v", second)
	}
}

func TestParseXMLKeepsGoodRecords(t *testing.T) {
	records := validRecord + `
<record><row><source_ip>not-an-ip</source_ip><count>1</count>
  <policy_evaluated><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
  <identifiers><header_from>example.com</header_from></identifiers></record>
<record><row><source_ip>192.0.2.11</source_ip>
  <policy_evaluated><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
  <identifiers><header_from>example.com</header_from></identifiers></record>
<record><row><source_ip>192.0.2.12</source_ip><count>1</count>
  <policy_evaluated><spf>pass</spf></policy_evaluated></row>
  <identifiers><header_from>example.com</header_from></identifiers></record>
<record><row><source_ip>192.0.2.13</source_ip><count>1</count>
  <policy_evaluated><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
  <identifiers><header_from>example.com</header_from></identifiers></record>`

	report, err := ParseXML([]byte(reportXML("", "", records)))
	if err != nil {
		t.Fatalf("ParseXML: %v", err)
	}
	if len(report.Records) != 2 {
		t.Fatalf("len(Records) = %d, want the 2 valid records", len(report.Records))
	}
	if len(report.RecordErrors) != 3 {
		t.Fatalf("len(RecordErrors) = %d, want 3: %v", len(report.RecordErrors), report.RecordErrors)
	}
	for _, recordErr := range report.RecordErrors {
		if recordErr.Error() == "" {
			t.Error("RecordError has empty message")
		}
	}
}

func TestParseXMLRequiredFields(t *testing.T) {
	tests := []struct {
		name     string
		metadata string
		policy   string
		want     string
	}{
		{"org name", `<report_id>r</report_id><date_range><begin>1</begin><end>2</end></date_range>`, "", "org_name"},
		{"report id", `<org_name>o</org_name><date_range><begin>1</begin><end>2</end></date_range>`, "", "report_id"},
		{"begin", `<org_name>o</org_name><report_id>r</report_id><date_range><end>2</end></date_range>`, "", "date_range/begin"},
		{"end", `<org_name>o</org_name><report_id>r</report_id><date_range><begin>1</begin></date_range>`, "", "date_range/end"},
		{"end before begin", `<org_name>o</org_name><report_id>r</report_id><date_range><begin>5</begin><end>2</end></date_range>`, "", "before begin"},
		{"policy domain", "", `<p>none</p>`, "policy_published/domain"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseXML([]byte(reportXML(tc.metadata, tc.policy, validRecord)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want mention of %q", err, tc.want)
			}
		})
	}
}

func TestParseXMLMalformed(t *testing.T) {
	for _, doc := range []string{
		`<feedback><report_metadata>`,
		`not xml at all`,
		`<feedback><report_metadata><org_name>o</org_name>`,
	} {
		if _, err := ParseXML([]byte(doc)); err == nil {
			t.Errorf("ParseXML(%q) succeeded, want error", doc)
		}
	}
}

func TestParseXMLStripsBOMAndHandlesNamespace(t *testing.T) {
	doc := append([]byte{0xEF, 0xBB, 0xBF}, []byte(reportXML("", "", validRecord))...)
	report, err := ParseXML(doc)
	if err != nil {
		t.Fatalf("ParseXML with BOM: %v", err)
	}
	if len(report.Records) != 1 {
		t.Fatalf("len(Records) = %d", len(report.Records))
	}
}

func TestNormalizeDomain(t *testing.T) {
	tests := map[string]string{
		"Example.COM.":     "example.com",
		" example.com ":    "example.com",
		"sub.example.com.": "sub.example.com",
	}
	for input, want := range tests {
		got, err := NormalizeDomain(input)
		if err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"", "   ", "bad domain", "a@b.example", "."} {
		if _, err := NormalizeDomain(input); err == nil {
			t.Errorf("NormalizeDomain(%q) succeeded, want error", input)
		}
	}
}

func TestNormalizeIP(t *testing.T) {
	tests := map[string]string{
		"192.0.2.1":        "192.0.2.1",
		" 2001:0DB8::1 ":   "2001:db8::1",
		"::ffff:192.0.2.1": "192.0.2.1",
	}
	for input, want := range tests {
		got, err := NormalizeIP(input)
		if err != nil || got != want {
			t.Errorf("NormalizeIP(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"", "999.1.1.1", "example.com"} {
		if _, err := NormalizeIP(input); err == nil {
			t.Errorf("NormalizeIP(%q) succeeded, want error", input)
		}
	}
}

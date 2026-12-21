package pipeline

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/db"
	"github.com/izm1chael/mailhook/testdb"
	"gorm.io/datatypes"
)

var campaignTestUID atomic.Uint32

func campaignTestLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newCampaignTestDB(t *testing.T) *db.DB {
	t.Helper()
	gdb, err := testdb.OpenPath(t, filepath.Join(t.TempDir(), "campaign.db"))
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
	return gdb
}

func persistCampaignScan(t *testing.T, gdb *db.DB, scan *db.Scan) *db.Scan {
	t.Helper()
	if scan.OrganizationID == 0 {
		scan.OrganizationID = 1
	}
	if scan.AccountName == "" {
		scan.AccountName = "acct"
	}
	if scan.Provider == "" {
		scan.Provider = "imap"
	}
	if scan.IMAPUID == 0 {
		scan.IMAPUID = campaignTestUID.Add(1)
	}
	if scan.AccountUID == "" {
		scan.AccountUID = fmt.Sprintf("acct:INBOX:%d", scan.IMAPUID)
	}
	if scan.Status == "" {
		scan.Status = db.StatusInbox
	}
	if scan.Verdict == "" {
		scan.Verdict = db.VerdictPhish
	}
	scan.CreatedAt = time.Now()
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func campaignEmail(subject, fromAddress, displayName string, urls ...string) *Email {
	email := &Email{
		Subject:         subject,
		From:            fromAddress,
		FromAddress:     fromAddress,
		FromDisplayName: displayName,
		URLs:            urls,
	}
	if at := strings.LastIndex(fromAddress, "@"); at >= 0 {
		email.FromDomain = fromAddress[at+1:]
	}
	return email
}

func clusterScan(t *testing.T, p *Pipeline, scan *db.Scan, email *Email) {
	t.Helper()
	p.clusterCampaign(context.Background(), scan, email, p.log)
}

func campaignTotals(t *testing.T, gdb *db.DB) (campaigns, members int64) {
	t.Helper()
	if err := gdb.Model(&db.Campaign{}).Count(&campaigns).Error; err != nil {
		t.Fatalf("count campaigns: %v", err)
	}
	if err := gdb.Model(&db.CampaignMember{}).Count(&members).Error; err != nil {
		t.Fatalf("count members: %v", err)
	}
	return campaigns, members
}

func newCampaignUnitPipeline(t *testing.T) (*Pipeline, *db.DB) {
	t.Helper()
	gdb := newCampaignTestDB(t)
	return &Pipeline{gdb: gdb, log: campaignTestLog()}, gdb
}

func TestCampaignClustersSameExactURL(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)
	url := "https://evil.example.com/login?next=mail"
	urls := datatypes.JSON([]byte(`["` + url + `"]`))

	first := persistCampaignScan(t, gdb, &db.Scan{ScannedURLs: urls})
	second := persistCampaignScan(t, gdb, &db.Scan{ScannedURLs: urls})
	clusterScan(t, p, first, campaignEmail("First wave", "one@sender-a.example", "A", url))
	clusterScan(t, p, second, campaignEmail("Second wave", "two@sender-b.example", "B", url))

	campaigns, members := campaignTotals(t, gdb)
	if campaigns != 1 || members != 2 {
		t.Fatalf("campaigns/members = %d/%d, want 1/2", campaigns, members)
	}
	var campaign db.Campaign
	if err := gdb.First(&campaign).Error; err != nil {
		t.Fatalf("load campaign: %v", err)
	}
	if campaign.MessageCount != 2 || campaign.Kind != db.CampaignKindURL {
		t.Fatalf("campaign = %+v, want url kind with 2 messages", campaign)
	}
	if campaign.Verdict != db.VerdictPhish {
		t.Fatalf("verdict = %q, want PHISH", campaign.Verdict)
	}
}

func TestCampaignClustersSameAttachmentAcrossSenders(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)
	sha := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	attachments := datatypes.JSON([]byte(`[{"sha256":"` + sha + `","filename":"invoice.exe"}]`))

	first := persistCampaignScan(t, gdb, &db.Scan{Attachments: attachments})
	second := persistCampaignScan(t, gdb, &db.Scan{Attachments: attachments})
	clusterScan(t, p, first, campaignEmail("Invoice", "one@a.example", "A"))
	clusterScan(t, p, second, campaignEmail("Payment", "two@b.example", "B"))

	campaigns, members := campaignTotals(t, gdb)
	if campaigns != 1 || members != 2 {
		t.Fatalf("campaigns/members = %d/%d, want 1/2", campaigns, members)
	}
	var campaign db.Campaign
	if err := gdb.First(&campaign).Error; err != nil {
		t.Fatalf("load campaign: %v", err)
	}
	if campaign.Kind != db.CampaignKindAttachment {
		t.Fatalf("kind = %q, want attachment", campaign.Kind)
	}
}

func TestCampaignClustersSameSenderAndSubjectSkeleton(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)

	first := persistCampaignScan(t, gdb, &db.Scan{})
	second := persistCampaignScan(t, gdb, &db.Scan{})
	clusterScan(t, p, first, campaignEmail("Invoice 1234 overdue!", "billing@evil.example", "Billing"))
	clusterScan(t, p, second, campaignEmail("Re: Invoice 9876 overdue", "billing@evil.example", "Billing Team"))

	campaigns, members := campaignTotals(t, gdb)
	if campaigns != 1 || members != 2 {
		t.Fatalf("campaigns/members = %d/%d, want 1/2", campaigns, members)
	}
	var campaign db.Campaign
	if err := gdb.First(&campaign).Error; err != nil {
		t.Fatalf("load campaign: %v", err)
	}
	if campaign.Kind != db.CampaignKindSenderSubject {
		t.Fatalf("kind = %q, want sender_subject", campaign.Kind)
	}
}

func TestCampaignDoesNotMergeDifferentSenders(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)

	first := persistCampaignScan(t, gdb, &db.Scan{})
	second := persistCampaignScan(t, gdb, &db.Scan{})
	clusterScan(t, p, first, campaignEmail("Invoice 1234 overdue!", "billing@evil-a.example", "Billing"))
	clusterScan(t, p, second, campaignEmail("Invoice 9876 overdue", "billing@evil-b.example", "Billing"))

	campaigns, members := campaignTotals(t, gdb)
	if campaigns != 2 || members != 2 {
		t.Fatalf("campaigns/members = %d/%d, want 2/2", campaigns, members)
	}
}

func TestCampaignWindowExpiryStartsNewIncident(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)
	url := "https://evil.example.com/login"
	urls := datatypes.JSON([]byte(`["` + url + `"]`))

	first := persistCampaignScan(t, gdb, &db.Scan{ScannedURLs: urls})
	clusterScan(t, p, first, campaignEmail("First", "one@a.example", "A", url))

	// Age the campaign past the rolling window.
	old := time.Now().Add(-db.CampaignMatchWindow - time.Hour)
	if err := gdb.Model(&db.Campaign{}).Where("1 = 1").Update("last_seen", old).Error; err != nil {
		t.Fatalf("age campaign: %v", err)
	}

	second := persistCampaignScan(t, gdb, &db.Scan{ScannedURLs: urls})
	clusterScan(t, p, second, campaignEmail("Second", "two@a.example", "A", url))

	campaigns, members := campaignTotals(t, gdb)
	if campaigns != 2 || members != 2 {
		t.Fatalf("campaigns/members = %d/%d, want 2/2 after window expiry", campaigns, members)
	}
}

func TestCampaignIsOrganizationScoped(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)
	url := "https://evil.example.com/login"
	urls := datatypes.JSON([]byte(`["` + url + `"]`))

	first := persistCampaignScan(t, gdb, &db.Scan{OrganizationID: 1, ScannedURLs: urls})
	second := persistCampaignScan(t, gdb, &db.Scan{OrganizationID: 2, ScannedURLs: urls})
	clusterScan(t, p, first, campaignEmail("One", "one@a.example", "A", url))
	clusterScan(t, p, second, campaignEmail("Two", "two@a.example", "A", url))

	campaigns, _ := campaignTotals(t, gdb)
	if campaigns != 2 {
		t.Fatalf("campaigns = %d, want 2 (one per organization)", campaigns)
	}
	var orgCounts []struct {
		OrganizationID uint
		N              int64
	}
	gdb.Model(&db.Campaign{}).Select("organization_id, count(*) AS n").Group("organization_id").Scan(&orgCounts)
	if len(orgCounts) != 2 {
		t.Fatalf("organization groups = %+v, want 2", orgCounts)
	}
	for _, row := range orgCounts {
		if row.N != 1 {
			t.Fatalf("org %d campaigns = %d, want 1", row.OrganizationID, row.N)
		}
	}
}

func TestCampaignRescanIsIdempotent(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)
	url := "https://evil.example.com/login"
	scan := persistCampaignScan(t, gdb, &db.Scan{ScannedURLs: datatypes.JSON([]byte(`["` + url + `"]`))})
	email := campaignEmail("Same", "one@a.example", "A", url)

	clusterScan(t, p, scan, email)
	clusterScan(t, p, scan, email) // re-scan of the same persisted row

	campaigns, members := campaignTotals(t, gdb)
	if campaigns != 1 || members != 1 {
		t.Fatalf("campaigns/members = %d/%d, want 1/1", campaigns, members)
	}
	var campaign db.Campaign
	if err := gdb.First(&campaign).Error; err != nil {
		t.Fatalf("load campaign: %v", err)
	}
	if campaign.MessageCount != 1 {
		t.Fatalf("message_count = %d, want 1", campaign.MessageCount)
	}
}

func TestCampaignWeakMatchHonoursRiskThreshold(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)
	// No URL, attachment or subject: only the weak sender indicator remains.
	email := campaignEmail("", "one@evil.example", "")

	phish := persistCampaignScan(t, gdb, &db.Scan{Verdict: db.VerdictPhish})
	clusterScan(t, p, phish, email)

	// A SPAM verdict floors at risk 50, below the weak threshold: new campaign.
	spam := persistCampaignScan(t, gdb, &db.Scan{Verdict: db.VerdictSpam})
	clusterScan(t, p, spam, email)

	campaigns, _ := campaignTotals(t, gdb)
	if campaigns != 2 {
		t.Fatalf("campaigns = %d, want 2 (spam must not bridge on a weak indicator)", campaigns)
	}

	// A PHISH verdict clears the threshold and joins the most recent campaign.
	phishAgain := persistCampaignScan(t, gdb, &db.Scan{Verdict: db.VerdictPhish})
	clusterScan(t, p, phishAgain, email)

	campaigns, members := campaignTotals(t, gdb)
	if campaigns != 2 || members != 3 {
		t.Fatalf("campaigns/members = %d/%d, want 2/3", campaigns, members)
	}
}

func TestCampaignSkipsCleanMail(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)
	scan := persistCampaignScan(t, gdb, &db.Scan{Verdict: db.VerdictClean})
	clusterScan(t, p, scan, campaignEmail("Hello", "friend@good.example", "Friend", "https://good.example/"))

	if campaigns, members := campaignTotals(t, gdb); campaigns != 0 || members != 0 {
		t.Fatalf("campaigns/members = %d/%d, want 0/0 for clean mail", campaigns, members)
	}
}

func TestCampaignClusteringSurvivesDatabaseError(t *testing.T) {
	gdb := newCampaignTestDB(t)
	scan := persistCampaignScan(t, gdb, &db.Scan{})
	sqlDB, err := gdb.DB.DB()
	if err != nil {
		t.Fatalf("sql db: %v", err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	// Every statement now fails; clustering must log and return instead of
	// propagating the error or panicking into the pipeline.
	p := &Pipeline{gdb: gdb, log: campaignTestLog()}
	clusterScan(t, p, scan, campaignEmail("x", "a@b.example", "A", "https://evil.example/x"))
}

func TestCampaignURLIndicatorsNormalize(t *testing.T) {
	host, registrable, hash := campaignURLIndicators("HTTPS://Evil.Example.COM/Path#fragment")
	if host != "evil.example.com" {
		t.Fatalf("host = %q, want evil.example.com", host)
	}
	if registrable != "example.com" {
		t.Fatalf("registrable = %q, want example.com", registrable)
	}
	if hash == "" {
		t.Fatal("hash is empty")
	}
	_, _, sameHash := campaignURLIndicators("https://evil.example.com/Path")
	if sameHash != hash {
		t.Fatal("fragment and case differences must not change the URL hash")
	}
	if _, publicSuffix, _ := campaignURLIndicators("https://a.b.example.co.uk/x"); publicSuffix != "example.co.uk" {
		t.Fatalf("registrable = %q, want example.co.uk", publicSuffix)
	}
}

func TestCampaignSubjectSkeleton(t *testing.T) {
	cases := map[string]string{
		"Re: Invoice #1234 overdue!":    "invoice overdue",
		"Fwd: Re: Invoice 9876 overdue": "invoice overdue",
		"Report ready":                  "report ready",
		"!!!":                           "",
	}
	for input, want := range cases {
		if got := campaignSubjectSkeleton(input); got != want {
			t.Errorf("campaignSubjectSkeleton(%q) = %q, want %q", input, got, want)
		}
	}
}

// campaignHookScanner is a single fake scanner for the pipeline hook test.
type campaignHookScanner struct{}

func (campaignHookScanner) Name() string { return "rspamd" }
func (campaignHookScanner) Scan(context.Context, *Email) ScanResult {
	return ScanResult{Scanner: "rspamd", Verdict: "malicious", Score: 20, Detail: "hook test"}
}

func TestProcessClustersPersistedScan(t *testing.T) {
	cfg := hotConfig(config.Hot{SpamScore: 5.0, RejectScore: 15.0}, func(c *config.Config) { c.MaxEmailSizeMB = 1 })
	p, gdb, _ := newOriginTestPipeline(t, cfg, nil)
	p.scanners = []Scanner{campaignHookScanner{}}

	raw := []byte("From: Evil <evil@phish.example>\r\n" +
		"To: victim@corp.example\r\n" +
		"Subject: Campaign hook test\r\n" +
		"Message-ID: <campaign-hook@example.com>\r\n" +
		"Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"hello\r\n")

	p.Process(context.Background(), "acct", raw, 7, "INBOX")

	var campaigns []db.Campaign
	if err := gdb.Find(&campaigns).Error; err != nil {
		t.Fatalf("load campaigns: %v", err)
	}
	if len(campaigns) != 1 {
		t.Fatalf("campaigns = %d, want 1", len(campaigns))
	}
	var members []db.CampaignMember
	if err := gdb.Find(&members).Error; err != nil {
		t.Fatalf("load members: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("members = %d, want 1", len(members))
	}
	if campaigns[0].MessageCount != 1 {
		t.Fatalf("message_count = %d, want 1", campaigns[0].MessageCount)
	}
}

func TestCampaignAutoOpensOneCase(t *testing.T) {
	p, gdb := newCampaignUnitPipeline(t)
	url := "https://evil.example.com/case-hook"
	urls := datatypes.JSON([]byte(`["` + url + `"]`))

	first := persistCampaignScan(t, gdb, &db.Scan{ScannedURLs: urls, RiskScore: 95})
	clusterScan(t, p, first, campaignEmail("First wave", "one@sender-a.example", "A", url))

	var campaigns []db.Campaign
	if err := gdb.Find(&campaigns).Error; err != nil {
		t.Fatalf("load campaigns: %v", err)
	}
	if len(campaigns) != 1 {
		t.Fatalf("campaigns = %d, want 1", len(campaigns))
	}
	var links []db.CaseLink
	if err := gdb.Where("link_type = ? AND link_id = ?", db.CaseLinkCampaign, campaigns[0].ID).Find(&links).Error; err != nil {
		t.Fatalf("load case links: %v", err)
	}
	if len(links) != 1 {
		t.Fatalf("case links = %d, want 1", len(links))
	}
	var c db.Case
	if err := gdb.First(&c, links[0].CaseID).Error; err != nil {
		t.Fatalf("load case: %v", err)
	}
	if c.Severity != db.CaseSeverityCritical {
		t.Fatalf("case severity = %q, want critical for risk 95", c.Severity)
	}
	if c.Title != "PHISH campaign: "+campaigns[0].Key {
		t.Fatalf("case title = %q", c.Title)
	}

	// A second message joining the same campaign must not open another case.
	second := persistCampaignScan(t, gdb, &db.Scan{ScannedURLs: urls, RiskScore: 95})
	clusterScan(t, p, second, campaignEmail("Second wave", "two@sender-b.example", "B", url))
	var cases int64
	gdb.Model(&db.Case{}).Count(&cases)
	if cases != 1 {
		t.Fatalf("cases = %d, want 1 (auto-open once per campaign)", cases)
	}
}

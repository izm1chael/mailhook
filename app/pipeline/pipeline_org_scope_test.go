package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/config"
	"github.com/izm1chael/mailhook/connectors"
	"github.com/izm1chael/mailhook/db"
)

func emailFromOrg(orgID uint, from string) *Email {
	return &Email{From: from, Ref: connectors.MessageRef{OrganizationID: orgID}}
}

// TestAllowlistMatchingIsOrganizationScoped verifies the same sender can be
// whitelisted in one organization and blocklisted in another, and that the
// legacy organization 0 keeps the pre-scoping global behaviour.
func TestAllowlistMatchingIsOrganizationScoped(t *testing.T) {
	p, gdb, _ := newOriginTestPipeline(t, &config.Config{}, nil)
	if err := gdb.Create(&db.Whitelist{
		OrganizationID: 1, Entry: "shared@example.com", EntryType: "address",
	}).Error; err != nil {
		t.Fatalf("seed whitelist: %v", err)
	}
	if err := gdb.Create(&db.Blocklist{
		OrganizationID: 2, Entry: "shared@example.com", EntryType: "address",
	}).Error; err != nil {
		t.Fatalf("seed blocklist: %v", err)
	}

	if got := p.matchWhitelist(emailFromOrg(1, "shared@example.com")); got == nil {
		t.Error("org 1 should match its whitelist entry")
	}
	if got := p.matchBlocklist(emailFromOrg(1, "shared@example.com")); got != nil {
		t.Errorf("org 1 must not see org 2's blocklist entry: %+v", got)
	}
	if got := p.matchBlocklist(emailFromOrg(2, "shared@example.com")); got == nil {
		t.Error("org 2 should match its blocklist entry")
	}
	if got := p.matchWhitelist(emailFromOrg(2, "shared@example.com")); got != nil {
		t.Errorf("org 2 must not see org 1's whitelist entry: %+v", got)
	}

	// Organization 0 is the legacy single-tenant identity: the lists were
	// global before organizations existed, so both rows still match.
	if got := p.matchWhitelist(emailFromOrg(0, "shared@example.com")); got == nil {
		t.Error("legacy org 0 should keep matching the whitelist")
	}
	if got := p.matchBlocklist(emailFromOrg(0, "shared@example.com")); got == nil {
		t.Error("legacy org 0 should keep matching the blocklist")
	}
}

// TestPipelineDailyStatIsOrganizationScoped processes the same sender in two
// organizations: the blocklisted one is quarantined, the other is not, and each
// organization gets its own daily stat row.
func TestPipelineDailyStatIsOrganizationScoped(t *testing.T) {
	cfg := hotConfig(config.Hot{SpamScore: 5.0, RejectScore: 15.0})
	actions := &originTestActions{quarantineUID: 101}
	p, gdb, _ := newOriginTestPipeline(t, cfg, actions)
	if err := gdb.Create(&db.Blocklist{
		OrganizationID: 7, Entry: "bad@evil.example", EntryType: "address",
	}).Error; err != nil {
		t.Fatalf("seed blocklist: %v", err)
	}

	raw := []byte("From: bad@evil.example\r\n" +
		"To: victim@corp.example\r\n" +
		"Subject: org scope\r\n" +
		"Message-ID: <org-scope@example.com>\r\n" +
		"\r\nbody\r\n")
	process := func(orgID uint, uid uint32) {
		t.Helper()
		p.ProcessMessage(context.Background(), connectors.InboundMessage{
			Ref: connectors.MessageRef{
				OrganizationID: orgID, Provider: connectors.ProviderIMAP,
				AccountName: "acct", FolderID: "INBOX",
				ExternalID: "1", LegacyUID: uid,
			},
			Raw: raw,
		})
	}

	process(7, 1) // blocklisted in org 7 -> SPAM
	process(8, 2) // same sender is not blocklisted in org 8

	today := time.Now().Format("2006-01-02")
	var statA db.DailyStat
	if err := gdb.Where("organization_id = ? AND date = ?", 7, today).First(&statA).Error; err != nil {
		t.Fatalf("org 7 daily stat: %v", err)
	}
	if statA.Spam != 1 || statA.Total != 1 {
		t.Errorf("org 7 stat = %+v, want one SPAM", statA)
	}

	var statB db.DailyStat
	if err := gdb.Where("organization_id = ? AND date = ?", 8, today).First(&statB).Error; err != nil {
		t.Fatalf("org 8 daily stat: %v", err)
	}
	if statB.Spam != 0 {
		t.Errorf("org 8 inherited org 7's blocklist: %+v", statB)
	}
	if statB.Clean != 1 || statB.Total != 1 {
		t.Errorf("org 8 stat = %+v, want one CLEAN", statB)
	}

	var legacy int64
	if err := gdb.Model(&db.DailyStat{}).Where("organization_id = 0").Count(&legacy).Error; err != nil {
		t.Fatalf("count legacy stats: %v", err)
	}
	if legacy != 0 {
		t.Errorf("legacy org 0 has %d stat rows, want 0", legacy)
	}
}

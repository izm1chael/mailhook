package db

import (
	"fmt"
	"testing"
	"time"

	"gorm.io/gorm"
)

func campaignTestScan(t *testing.T, gdb *DB, orgID uint, uid uint32, verdict string) *Scan {
	t.Helper()
	scan := &Scan{
		OrganizationID: orgID,
		Provider:       "imap",
		AccountName:    "acct",
		AccountUID:     fmt.Sprintf("acct:INBOX:%d", uid),
		IMAPUID:        uid,
		Verdict:        verdict,
		Status:         StatusInbox,
		CreatedAt:      time.Now(),
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func TestCampaignSchemaAndIndexes(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	var version SchemaVersion
	if err := gdb.Where("version = ?", 19).First(&version).Error; err != nil {
		t.Fatalf("campaign migration version 19 not recorded: %v", err)
	}
	for _, tc := range []struct {
		model any
		index string
	}{
		{&Campaign{}, "idx_campaign_org_key_last_seen"},
		{&Campaign{}, "idx_campaign_org_status"},
		{&CampaignMember{}, "idx_campaign_members_scan_id"},
		{&CampaignMember{}, "idx_campaign_member_campaign"},
	} {
		if !gdb.Migrator().HasIndex(tc.model, tc.index) {
			t.Errorf("missing index %s", tc.index)
		}
	}
}

func TestCampaignVerdictRankOrdersSeverity(t *testing.T) {
	order := []string{VerdictClean, VerdictSpam, VerdictSuspicious, VerdictPhish, VerdictMalware}
	for i := 1; i < len(order); i++ {
		if CampaignVerdictRank(order[i]) <= CampaignVerdictRank(order[i-1]) {
			t.Fatalf("%s should rank above %s", order[i], order[i-1])
		}
	}
	if CampaignVerdictRank("unknown") != 0 {
		t.Fatal("unknown verdict should rank 0")
	}
}

func TestCampaignRiskFallsBackToVerdictFloor(t *testing.T) {
	if got := CampaignRiskForScan(&Scan{Verdict: VerdictMalware}); got < 90 {
		t.Fatalf("malware risk = %v, want >= 90", got)
	}
	if got := CampaignRiskForScan(&Scan{Verdict: VerdictSpam, RiskScore: 77}); got != 77 {
		t.Fatalf("policy risk = %v, want 77", got)
	}
	if got := CampaignRiskForScan(nil); got != 0 {
		t.Fatalf("nil scan risk = %v, want 0", got)
	}
}

func TestCreateCampaignWithMemberIsIdempotent(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	scan := campaignTestScan(t, gdb, 1, 1, VerdictPhish)
	now := time.Now()
	campaign := &Campaign{OrganizationID: 1, Key: "url:abc", Kind: CampaignKindURL, Verdict: VerdictPhish}
	if err := gdb.Write(func(tx *gorm.DB) error {
		created, err := CreateCampaignWithMember(tx, campaign, scan, campaign.Key, now)
		if !created {
			t.Fatal("first attach should create the campaign")
		}
		return err
	}); err != nil {
		t.Fatalf("create campaign: %v", err)
	}

	var stored Campaign
	if err := gdb.First(&stored, campaign.ID).Error; err != nil {
		t.Fatalf("reload campaign: %v", err)
	}
	if stored.MessageCount != 1 {
		t.Fatalf("message_count = %d, want 1", stored.MessageCount)
	}
	if stored.Status != CampaignStatusOpen {
		t.Fatalf("status = %q, want open", stored.Status)
	}

	// Re-attaching the same scan must not inflate the count or add a member.
	if err := gdb.Write(func(tx *gorm.DB) error {
		added, err := AttachCampaignMember(tx, &stored, scan, campaign.Key, now.Add(time.Minute))
		if added {
			t.Fatal("second attach should be a no-op")
		}
		return err
	}); err != nil {
		t.Fatalf("reattach: %v", err)
	}
	var members int64
	gdb.Model(&CampaignMember{}).Where("campaign_id = ?", campaign.ID).Count(&members)
	if members != 1 {
		t.Fatalf("members = %d, want 1", members)
	}
	if err := gdb.First(&stored, campaign.ID).Error; err != nil {
		t.Fatalf("reload campaign: %v", err)
	}
	if stored.MessageCount != 1 {
		t.Fatalf("message_count after reattach = %d, want 1", stored.MessageCount)
	}
}

func TestAttachCampaignMemberKeepsWorstVerdictAndMaxRisk(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	first := campaignTestScan(t, gdb, 1, 1, VerdictSpam)
	second := campaignTestScan(t, gdb, 1, 2, VerdictMalware)
	now := time.Now()
	campaign := &Campaign{OrganizationID: 1, Key: "sender:evil.example", Kind: CampaignKindSender, Verdict: VerdictSpam}
	if err := gdb.Write(func(tx *gorm.DB) error {
		if _, err := CreateCampaignWithMember(tx, campaign, first, campaign.Key, now); err != nil {
			return err
		}
		_, err := AttachCampaignMember(tx, campaign, second, campaign.Key, now.Add(time.Minute))
		return err
	}); err != nil {
		t.Fatalf("cluster: %v", err)
	}

	var stored Campaign
	if err := gdb.First(&stored, campaign.ID).Error; err != nil {
		t.Fatalf("reload campaign: %v", err)
	}
	if stored.Verdict != VerdictMalware {
		t.Fatalf("verdict = %q, want MALWARE", stored.Verdict)
	}
	if stored.MessageCount != 2 {
		t.Fatalf("message_count = %d, want 2", stored.MessageCount)
	}
	if stored.Risk < 90 {
		t.Fatalf("risk = %v, want >= 90", stored.Risk)
	}
	if !stored.LastSeen.After(stored.FirstSeen) {
		t.Fatal("last_seen should advance past first_seen")
	}
}

func TestFindCampaignByKeysScopesOrganizationAndWindow(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	now := time.Now()
	own := &Campaign{OrganizationID: 1, Key: "url:shared", Kind: CampaignKindURL, LastSeen: now, FirstSeen: now}
	foreign := &Campaign{OrganizationID: 2, Key: "url:shared", Kind: CampaignKindURL, LastSeen: now, FirstSeen: now}
	if err := gdb.Create(own).Error; err != nil {
		t.Fatalf("create own campaign: %v", err)
	}
	if err := gdb.Create(foreign).Error; err != nil {
		t.Fatalf("create foreign campaign: %v", err)
	}

	var found *Campaign
	if err := gdb.Write(func(tx *gorm.DB) error {
		var err error
		found, err = FindCampaignByKeys(tx, 1, []string{"url:shared"}, now.Add(-CampaignMatchWindow))
		return err
	}); err != nil {
		t.Fatalf("find campaign: %v", err)
	}
	if found == nil || found.ID != own.ID {
		t.Fatalf("found = %+v, want own campaign %d", found, own.ID)
	}

	// Outside the rolling window the campaign is no longer a match.
	if err := gdb.Write(func(tx *gorm.DB) error {
		var err error
		found, err = FindCampaignByKeys(tx, 1, []string{"url:shared"}, now.Add(time.Hour))
		return err
	}); err != nil {
		t.Fatalf("find expired campaign: %v", err)
	}
	if found != nil {
		t.Fatalf("expired campaign matched: %+v", found)
	}

	// A different key never matches.
	if err := gdb.Write(func(tx *gorm.DB) error {
		var err error
		found, err = FindCampaignByKeys(tx, 1, []string{"url:other"}, now.Add(-CampaignMatchWindow))
		return err
	}); err != nil {
		t.Fatalf("find other key: %v", err)
	}
	if found != nil {
		t.Fatalf("unrelated key matched: %+v", found)
	}
}

func TestFindCampaignIsOrganizationScoped(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	campaign := &Campaign{OrganizationID: 7, Key: "att:abc", Kind: CampaignKindAttachment}
	if err := gdb.Create(campaign).Error; err != nil {
		t.Fatalf("create campaign: %v", err)
	}
	found, err := FindCampaign(gdb.DB, 7, campaign.ID)
	if err != nil || found == nil {
		t.Fatalf("own campaign lookup = %+v, %v", found, err)
	}
	found, err = FindCampaign(gdb.DB, 8, campaign.ID)
	if err != nil {
		t.Fatalf("foreign lookup error: %v", err)
	}
	if found != nil {
		t.Fatalf("foreign campaign leaked: %+v", found)
	}
}

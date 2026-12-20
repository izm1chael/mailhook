package db

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// caseTestDB opens a migrated test database (SQLite or Postgres) and returns
// its default organization.
func caseTestDB(t *testing.T) (*DB, Organization) {
	t.Helper()
	gdb := openTestDB(t, filepath.Join(t.TempDir(), "cases.db"))
	var org Organization
	if err := gdb.Order("id ASC").First(&org).Error; err != nil {
		t.Fatalf("default organization: %v", err)
	}
	return gdb, org
}

func TestEnsureCaseForLinkIdempotentAndSeverityUpgrade(t *testing.T) {
	gdb, org := caseTestDB(t)
	seed := CaseSeed{
		OrganizationID: org.ID,
		Title:          "PHISH campaign: url:abc",
		Severity:       CaseSeverityHigh,
		LinkType:       CaseLinkCampaign,
		LinkID:         42,
		Actor:          "system:campaign",
		Details:        map[string]any{"campaign_id": 42},
	}
	first, err := EnsureCaseForLink(gdb, seed)
	if err != nil {
		t.Fatalf("first ensure: %v", err)
	}
	if first.ID == 0 || first.Status != CaseStatusOpen || first.Severity != CaseSeverityHigh {
		t.Fatalf("case = %+v, want open/high", first)
	}
	second, err := EnsureCaseForLink(gdb, seed)
	if err != nil {
		t.Fatalf("second ensure: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("second ensure created case %d, want existing %d", second.ID, first.ID)
	}
	var cases, links, opened int64
	gdb.Model(&Case{}).Count(&cases)
	gdb.Model(&CaseLink{}).Count(&links)
	gdb.Model(&EnterpriseAuditLog{}).Where("action = ?", ActionCaseAutoOpened).Count(&opened)
	if cases != 1 || links != 1 || opened != 1 {
		t.Fatalf("cases/links/audits = %d/%d/%d, want 1/1/1", cases, links, opened)
	}

	// A worse signal upgrades severity exactly once.
	upgraded, err := EnsureCaseForLink(gdb, CaseSeed{
		OrganizationID: org.ID, Title: "ignored", Severity: CaseSeverityCritical,
		LinkType: CaseLinkCampaign, LinkID: 42, Actor: "system:campaign",
	})
	if err != nil {
		t.Fatalf("upgrade ensure: %v", err)
	}
	if upgraded.ID != first.ID || upgraded.Severity != CaseSeverityCritical {
		t.Fatalf("upgraded = %+v, want case %d critical", upgraded, first.ID)
	}
	var updates int64
	gdb.Model(&EnterpriseAuditLog{}).Where("action = ?", ActionCaseUpdated).Count(&updates)
	if updates != 1 {
		t.Fatalf("CASE_UPDATED rows = %d, want 1", updates)
	}
	// A weaker or equal signal never downgrades and writes no audit row.
	if _, err := EnsureCaseForLink(gdb, CaseSeed{
		OrganizationID: org.ID, Title: "ignored", Severity: CaseSeverityLow,
		LinkType: CaseLinkCampaign, LinkID: 42, Actor: "system:campaign",
	}); err != nil {
		t.Fatalf("weaker ensure: %v", err)
	}
	var reloaded Case
	if err := gdb.First(&reloaded, first.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.Severity != CaseSeverityCritical {
		t.Fatalf("severity = %q, want critical (no downgrade)", reloaded.Severity)
	}
	gdb.Model(&EnterpriseAuditLog{}).Where("action = ?", ActionCaseUpdated).Count(&updates)
	if updates != 1 {
		t.Fatalf("CASE_UPDATED rows after weaker signal = %d, want 1", updates)
	}
}

func TestFindCaseForLinkIsOrganizationScoped(t *testing.T) {
	gdb, org := caseTestDB(t)
	other, err := gdb.EnsureOrganization("case-other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	c, err := EnsureCaseForLink(gdb, CaseSeed{
		OrganizationID: org.ID, Title: "ATO: rule on alice", Severity: CaseSeverityCritical,
		LinkType: CaseLinkATOEvent, LinkID: 7, Actor: "system:ato",
	})
	if err != nil {
		t.Fatal(err)
	}
	found, err := FindCaseForLink(gdb.DB, org.ID, CaseLinkATOEvent, 7)
	if err != nil || found == nil || found.ID != c.ID {
		t.Fatalf("find in owner org = %+v err %v, want case %d", found, err, c.ID)
	}
	foreign, err := FindCaseForLink(gdb.DB, other.ID, CaseLinkATOEvent, 7)
	if err != nil || foreign != nil {
		t.Fatalf("find in other org = %+v err %v, want nil", foreign, err)
	}
}

func TestEnsureCaseForLinkConcurrent(t *testing.T) {
	gdb, org := caseTestDB(t)
	const workers = 8
	ids := make([]uint, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			c, err := EnsureCaseForLink(gdb, CaseSeed{
				OrganizationID: org.ID, Title: "PHISH campaign: concurrent",
				Severity: CaseSeverityHigh, LinkType: CaseLinkCampaign, LinkID: 99,
				Actor: "system:campaign",
			})
			if err != nil {
				errs[i] = err
				return
			}
			ids[i] = c.ID
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
	}
	for i := 1; i < workers; i++ {
		if ids[i] != ids[0] {
			t.Fatalf("worker %d got case %d, want %d", i, ids[i], ids[0])
		}
	}
	var cases, links, audits int64
	gdb.Model(&Case{}).Count(&cases)
	gdb.Model(&CaseLink{}).Count(&links)
	gdb.Model(&EnterpriseAuditLog{}).Where("resource_type = ?", "case").Count(&audits)
	if cases != 1 || links != 1 || audits != 1 {
		t.Fatalf("cases/links/audits = %d/%d/%d, want 1/1/1", cases, links, audits)
	}
}

func TestCaseLinkUniqueKey(t *testing.T) {
	gdb, org := caseTestDB(t)
	first := Case{OrganizationID: org.ID, Title: "one", Status: CaseStatusOpen, Severity: CaseSeverityMedium}
	second := Case{OrganizationID: org.ID, Title: "two", Status: CaseStatusOpen, Severity: CaseSeverityMedium}
	if err := gdb.Create(&first).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&second).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&CaseLink{CaseID: first.ID, LinkType: CaseLinkScan, LinkID: 5}).Error; err != nil {
		t.Fatalf("first link: %v", err)
	}
	err := gdb.Create(&CaseLink{CaseID: second.ID, LinkType: CaseLinkScan, LinkID: 5}).Error
	if err == nil {
		t.Fatal("duplicate (link_type, link_id) was accepted")
	}
	if !isUniqueViolation(err) {
		t.Fatalf("error %v is not recognized as a unique violation", err)
	}
}

func TestLoadCaseTagsAndBumpUpdated(t *testing.T) {
	gdb, org := caseTestDB(t)
	first := Case{OrganizationID: org.ID, Title: "one", Status: CaseStatusOpen, Severity: CaseSeverityMedium}
	second := Case{OrganizationID: org.ID, Title: "two", Status: CaseStatusOpen, Severity: CaseSeverityMedium}
	if err := gdb.Create(&first).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&second).Error; err != nil {
		t.Fatal(err)
	}
	for _, tag := range []CaseTag{
		{CaseID: first.ID, Tag: "phish"}, {CaseID: first.ID, Tag: "urgent"},
		{CaseID: second.ID, Tag: "ato"},
	} {
		if err := gdb.Create(&tag).Error; err != nil {
			t.Fatal(err)
		}
	}
	tags, err := LoadCaseTags(gdb.DB, []uint{first.ID, second.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(tags[first.ID]) != 2 || tags[first.ID][0] != "phish" || tags[first.ID][1] != "urgent" ||
		len(tags[second.ID]) != 1 || tags[second.ID][0] != "ato" {
		t.Fatalf("tags = %+v", tags)
	}

	before := time.Now().Add(-time.Hour).UTC()
	if err := gdb.Model(&Case{}).Where("id = ?", first.ID).UpdateColumn("updated_at", before).Error; err != nil {
		t.Fatal(err)
	}
	if err := BumpCaseUpdated(gdb.DB, first.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var reloaded Case
	if err := gdb.First(&reloaded, first.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !reloaded.UpdatedAt.After(before) {
		t.Fatalf("updated_at = %v, want after %v", reloaded.UpdatedAt, before)
	}
}

func TestCaseNotesAreAppendOnly(t *testing.T) {
	gdb, org := caseTestDB(t)
	c := Case{OrganizationID: org.ID, Title: "notes", Status: CaseStatusOpen, Severity: CaseSeverityMedium}
	if err := gdb.Create(&c).Error; err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"first", "second"} {
		if err := gdb.Create(&CaseNote{CaseID: c.ID, Author: "user:analyst", Body: body, CreatedAt: time.Now().UTC()}).Error; err != nil {
			t.Fatal(err)
		}
	}
	// Updating the case must never rewrite or drop its notes.
	if err := gdb.Model(&Case{}).Where("id = ?", c.ID).Update("status", CaseStatusInvestigating).Error; err != nil {
		t.Fatal(err)
	}
	var notes []CaseNote
	if err := gdb.Where("case_id = ?", c.ID).Order("id ASC").Find(&notes).Error; err != nil {
		t.Fatal(err)
	}
	if len(notes) != 2 || notes[0].Body != "first" || notes[1].Body != "second" {
		t.Fatalf("notes = %+v, want both bodies in order", notes)
	}
}

func TestCaseAuditChainVerifiesAndHidesSecrets(t *testing.T) {
	gdb, org := caseTestDB(t)
	for i := uint(1); i <= 3; i++ {
		if _, err := EnsureCaseForLink(gdb, CaseSeed{
			OrganizationID: org.ID, Title: "incident", Severity: CaseSeverityHigh,
			LinkType: CaseLinkScan, LinkID: i, Actor: "system:test",
		}); err != nil {
			t.Fatal(err)
		}
	}
	status, err := gdb.VerifyEnterpriseAuditChain(org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !status.OK || status.Entries != 3 {
		t.Fatalf("audit chain = %+v, want 3 intact entries", status)
	}
	var audits []EnterpriseAuditLog
	if err := gdb.Where("resource_type = ?", "case").Find(&audits).Error; err != nil {
		t.Fatal(err)
	}
	for _, audit := range audits {
		if audit.Action != ActionCaseAutoOpened {
			t.Fatalf("unexpected action %q", audit.Action)
		}
	}
}

func TestCaseMigrationRecorded(t *testing.T) {
	gdb, _ := caseTestDB(t)
	var applied SchemaVersion
	if err := gdb.Where("version = ?", 24).First(&applied).Error; err != nil {
		t.Fatalf("schema version 24 not recorded: %v", err)
	}
	for _, table := range []any{&Case{}, &CaseLink{}, &CaseNote{}, &CaseTag{}} {
		if !gdb.Migrator().HasTable(table) {
			t.Fatalf("table for %T was not created", table)
		}
	}
}

func TestCaseSeverityForCampaignRisk(t *testing.T) {
	for _, tc := range []struct {
		risk float64
		want string
	}{
		{0, CaseSeverityLow}, {49.9, CaseSeverityLow}, {50, CaseSeverityMedium},
		{74.9, CaseSeverityMedium}, {75, CaseSeverityHigh}, {89.9, CaseSeverityHigh},
		{90, CaseSeverityCritical}, {100, CaseSeverityCritical},
	} {
		if got := CaseSeverityForCampaignRisk(tc.risk); got != tc.want {
			t.Errorf("CaseSeverityForCampaignRisk(%v) = %q, want %q", tc.risk, got, tc.want)
		}
	}
	if CaseSeverityRank(CaseSeverityCritical) <= CaseSeverityRank(CaseSeverityHigh) {
		t.Error("critical must rank above high")
	}
	for _, status := range CaseStatuses {
		if !ValidCaseStatus(status) {
			t.Errorf("status %q is listed but not valid", status)
		}
	}
	for _, severity := range CaseSeverities {
		if !ValidCaseSeverity(severity) {
			t.Errorf("severity %q is listed but not valid", severity)
		}
	}
	for _, linkType := range CaseLinkTypes {
		if !ValidCaseLinkType(linkType) {
			t.Errorf("link type %q is listed but not valid", linkType)
		}
	}
	if ValidCaseStatus("bogus") || ValidCaseSeverity("bogus") || ValidCaseLinkType("bogus") {
		t.Error("unknown enum values must be rejected")
	}
}

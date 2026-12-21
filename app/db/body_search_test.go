package db

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

// requireBodyIndex skips body-index tests on a SQLite build without FTS5; the
// Postgres schema always has the tsvector index after Migrate.
func requireBodyIndex(t *testing.T, gdb *gorm.DB) {
	t.Helper()
	if !BodySearchAvailable(gdb) {
		t.Skip("body search index unavailable (SQLite driver built without FTS5)")
	}
}

var bodySeedUID int

// seedScanWithBody creates one scan plus its extracted body row.
func seedScanWithBody(t *testing.T, gdb *gorm.DB, orgID uint, content string) (*Scan, *ScanBody) {
	t.Helper()
	bodySeedUID++
	scan := &Scan{
		OrganizationID: orgID,
		AccountName:    "alice@example.com",
		AccountUID:     fmt.Sprintf("alice:INBOX:%d", bodySeedUID),
		IMAPUID:        uint32(bodySeedUID),
		Subject:        "body seed",
		From:           "sender@evil.test",
		To:             "alice@example.com",
		MessageID:      fmt.Sprintf("<body%d@evil.test>", bodySeedUID),
		Verdict:        VerdictClean,
		Status:         StatusInbox,
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	body := &ScanBody{
		ScanID:         scan.ID,
		OrganizationID: orgID,
		Content:        content,
		ContentBytes:   len(content),
		Extractor:      BodyExtractorV1,
		IndexedAt:      time.Now().UTC(),
	}
	if err := gdb.Create(body).Error; err != nil {
		t.Fatalf("create scan body: %v", err)
	}
	return scan, body
}

// dropBodyIndex removes the dialect's body index so the LIKE fallback runs.
func dropBodyIndex(t *testing.T, gdb *gorm.DB) {
	t.Helper()
	if IsPostgresTest(t) {
		for _, stmt := range []string{
			"DROP TRIGGER IF EXISTS scan_bodies_search_tsv_biu ON scan_bodies",
			"ALTER TABLE scan_bodies DROP COLUMN IF EXISTS content_tsv",
		} {
			if err := gdb.Exec(stmt).Error; err != nil {
				t.Fatalf("drop postgres body index: %v", err)
			}
		}
		return
	}
	for _, trigger := range []string{"scan_bodies_fts_ai", "scan_bodies_fts_ad", "scan_bodies_fts_au"} {
		if err := gdb.Exec("DROP TRIGGER IF EXISTS " + trigger).Error; err != nil {
			t.Fatalf("drop body trigger: %v", err)
		}
	}
	if err := gdb.Exec("DROP TABLE IF EXISTS scan_bodies_fts").Error; err != nil {
		t.Fatalf("drop body fts: %v", err)
	}
}

func TestScanBodySearchIndexQuerySnippetAndRanking(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	requireBodyIndex(t, gdb.DB)

	best, _ := seedScanWithBody(t, gdb.DB, 1, "invoice invoice invoice payment due")
	ok, _ := seedScanWithBody(t, gdb.DB, 1, "monthly invoice attached")
	seedScanWithBody(t, gdb.DB, 1, "lunch plans")

	var ranked []uint
	q, indexed := ApplyScanBodySearch(gdb.Model(&Scan{}), "invoice")
	if !indexed {
		t.Fatal("ApplyScanBodySearch did not use the body index")
	}
	if err := q.Pluck("id", &ranked).Error; err != nil {
		t.Fatalf("ranked body query: %v", err)
	}
	if len(ranked) != 2 || ranked[0] != best.ID || ranked[1] != ok.ID {
		t.Errorf("body ranking = %v, want [%d %d]", ranked, best.ID, ok.ID)
	}

	var hits []ScanSearchHit
	snip, _ := ApplyScanBodySearch(gdb.Model(&Scan{}), "invoice")
	if err := WithScanBodySnippet(snip).Where("scans.id = ?", best.ID).Scan(&hits).Error; err != nil {
		t.Fatalf("body snippet query: %v", err)
	}
	if len(hits) != 1 || !strings.Contains(hits[0].SearchSnippet, "<mark>invoice</mark>") {
		t.Errorf("body snippet = %+v, want highlighted match", hits)
	}

	// FTS/tsquery syntax in user input stays literal text.
	for _, raw := range []string{`"`, `invoice" OR "lunch`, `-lunch`, `NEVER`, `NEAR(invoice lunch)`, `invoice*`, `subject:lunch`, `invoice)`, `(invoice`} {
		q, _ := ApplyScanBodySearch(gdb.Model(&Scan{}), raw)
		var n int64
		if err := q.Count(&n).Error; err != nil {
			t.Errorf("q=%q returned SQL error: %v", raw, err)
		}
	}
}

func TestScanBodySearchSyncUpdateDelete(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	requireBodyIndex(t, gdb.DB)

	scan, body := seedScanWithBody(t, gdb.DB, 1, "alpha needle")

	count := func(term string) int64 {
		t.Helper()
		q, _ := ApplyScanBodySearch(gdb.Model(&Scan{}), term)
		var n int64
		if err := q.Count(&n).Error; err != nil {
			t.Fatalf("count %q: %v", term, err)
		}
		return n
	}

	if got := count("alpha"); got != 1 {
		t.Fatalf("after insert alpha = %d, want 1", got)
	}
	if err := gdb.Model(body).Update("content", "bravo needle").Error; err != nil {
		t.Fatalf("update body: %v", err)
	}
	if got := count("alpha"); got != 0 {
		t.Errorf("after update alpha = %d, want 0", got)
	}
	if got := count("bravo"); got != 1 {
		t.Errorf("after update bravo = %d, want 1", got)
	}
	if err := gdb.Delete(body).Error; err != nil {
		t.Fatalf("delete body: %v", err)
	}
	if got := count("bravo"); got != 0 {
		t.Errorf("after delete bravo = %d, want 0", got)
	}
	// The scan itself remains; only the body row is gone.
	var scans int64
	gdb.Model(&Scan{}).Where("id = ?", scan.ID).Count(&scans)
	if scans != 1 {
		t.Errorf("scan rows = %d, want 1", scans)
	}
}

func TestScanBodySearchOrganizationIsolation(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	requireBodyIndex(t, gdb.DB)

	own, _ := seedScanWithBody(t, gdb.DB, 1, "shared invoice word")
	seedScanWithBody(t, gdb.DB, 2, "shared invoice word")

	q, _ := ApplyScanBodySearch(gdb.Model(&Scan{}).Where("scans.organization_id = ?", 1), "invoice")
	var ids []uint
	if err := q.Pluck("id", &ids).Error; err != nil {
		t.Fatalf("org scoped body query: %v", err)
	}
	if len(ids) != 1 || ids[0] != own.ID {
		t.Errorf("org scoped body matches = %v, want [%d]", ids, own.ID)
	}
}

func TestScanBodySearchFallbackLIKE(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	match, _ := seedScanWithBody(t, gdb.DB, 1, "Quarterly Invoice")
	seedScanWithBody(t, gdb.DB, 1, "Lunch")
	dropBodyIndex(t, gdb.DB)

	q, indexed := ApplyScanBodySearch(gdb.Model(&Scan{}), "invoice")
	if indexed {
		t.Fatal("ApplyScanBodySearch claimed the index after it was dropped")
	}
	var ids []uint
	if err := q.Pluck("id", &ids).Error; err != nil {
		t.Fatalf("LIKE body query: %v", err)
	}
	if len(ids) != 1 || ids[0] != match.ID {
		t.Errorf("LIKE body matches = %v, want [%d]", ids, match.ID)
	}

	// LIKE wildcards in input stay literal.
	q, _ = ApplyScanBodySearch(gdb.Model(&Scan{}), "%")
	var wildcardHits int64
	q.Count(&wildcardHits)
	if wildcardHits != 0 {
		t.Errorf("wildcard input matched %d rows, want 0", wildcardHits)
	}
}

func TestBodyIndexMigrationIdempotentAndReinstallsTriggers(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	var version int
	if err := gdb.Raw("SELECT max(version) FROM schema_versions").Scan(&version).Error; err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if want := migrations[len(migrations)-1].version; version != want {
		t.Fatalf("schema version = %d, want %d", version, want)
	}

	// Re-running Migrate is a no-op for the version but must keep the index in
	// place (EnsureBody is idempotent).
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	requireBodyIndex(t, gdb.DB)

	// AutoMigrate can rebuild scan_bodies and silently drop its triggers; the
	// post-migrate EnsureBody must reinstall them.
	if IsPostgresTest(t) {
		if err := gdb.Exec("DROP TRIGGER IF EXISTS scan_bodies_search_tsv_biu ON scan_bodies").Error; err != nil {
			t.Fatalf("drop tsvector trigger: %v", err)
		}
	} else {
		for _, trigger := range []string{"scan_bodies_fts_ai", "scan_bodies_fts_ad", "scan_bodies_fts_au"} {
			if err := gdb.Exec("DROP TRIGGER IF EXISTS " + trigger).Error; err != nil {
				t.Fatalf("drop fts trigger: %v", err)
			}
		}
	}
	if err := gdb.Migrate(); err != nil {
		t.Fatalf("third migrate: %v", err)
	}
	scan, _ := seedScanWithBody(t, gdb.DB, 1, "reinstalled needle")
	q, indexed := ApplyScanBodySearch(gdb.Model(&Scan{}), "needle")
	if !indexed {
		t.Fatal("body index unavailable after trigger reinstall")
	}
	var ids []uint
	if err := q.Pluck("id", &ids).Error; err != nil {
		t.Fatalf("query after reinstall: %v", err)
	}
	if len(ids) != 1 || ids[0] != scan.ID {
		t.Errorf("matches after reinstall = %v, want [%d]", ids, scan.ID)
	}
}

// TestCanonicalScanFilterQueryAcceptsBody covers saved-search compatibility:
// the body flag is part of the canonical vocabulary now.
func TestCanonicalScanFilterQueryAcceptsBody(t *testing.T) {
	cases := map[string]string{
		"q=invoice&body=1":     "body=1&q=invoice",
		"body=true&q=x":        "body=1&q=x",
		"q=invoice&body=0":     "q=invoice",
		"q=invoice&body=false": "q=invoice",
	}
	for raw, want := range cases {
		got, err := CanonicalScanFilterQuery(raw)
		if err != nil {
			t.Errorf("CanonicalScanFilterQuery(%q): %v", raw, err)
			continue
		}
		if got != want {
			t.Errorf("CanonicalScanFilterQuery(%q) = %q, want %q", raw, got, want)
		}
	}
	if _, err := CanonicalScanFilterQuery("body=maybe"); err == nil {
		t.Error("expected an error for an invalid body value")
	}
}

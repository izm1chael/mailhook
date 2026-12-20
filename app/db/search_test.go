package db

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"
)

// fts5Available probes the driver, not the schema: FTS5 is a compile-time
// SQLite option (mattn/go-sqlite3 enables it with the sqlite_fts5 build tag).
func fts5Available(t *testing.T, gdb *gorm.DB) bool {
	t.Helper()
	if err := gdb.Exec(`CREATE VIRTUAL TABLE IF NOT EXISTS temp.fts5_probe USING fts5(x)`).Error; err != nil {
		return false
	}
	if err := gdb.Exec(`DROP TABLE temp.fts5_probe`).Error; err != nil {
		t.Fatalf("drop fts5 probe: %v", err)
	}
	return true
}

func requireFTS5(t *testing.T, gdb *gorm.DB) {
	t.Helper()
	if !fts5Available(t, gdb) {
		t.Skip("SQLite driver built without FTS5 (build with -tags sqlite_fts5)")
	}
}

func seedScan(t *testing.T, gdb *gorm.DB, subject, from, to, messageID string) *Scan {
	t.Helper()
	scan := &Scan{
		AccountName: "alice@example.com",
		AccountUID:  fmt.Sprintf("alice:INBOX:%s", messageID),
		IMAPUID:     uint32(len(messageID) + 1),
		Subject:     subject,
		From:        from,
		To:          to,
		MessageID:   messageID,
		Verdict:     VerdictPhish,
		Status:      StatusQuarantined,
	}
	if err := gdb.Create(scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	return scan
}

func TestEscapeFTSQuery(t *testing.T) {
	cases := map[string]string{
		"":                        "",
		"   ":                     "",
		"invoice":                 `"invoice"`,
		"invoice payment":         `"invoice" "payment"`,
		"evil OR malware":         `"evil" "OR" "malware"`,
		`"unbalanced`:             `"""unbalanced"`,
		`subject:from NEAR(a b)`:  `"subject:from" "NEAR(a" "b)"`,
		`* ^ - +`:                 `"*" "^" "-" "+"`,
		`say "hello" world`:       `"say" """hello""" "world"`,
		"tab\tand\nnewline":       `"tab" "and" "newline"`,
		`a"b`:                     `"a""b"`,
		"AND":                     `"AND"`,
		"invoice*":                `"invoice*"`,
		"col:value AND (a OR b)":  `"col:value" "AND" "(a" "OR" "b)"`,
		"unicode ünïcode":         `"unicode" "ünïcode"`,
		"hyphen-ated phrase-like": `"hyphen-ated" "phrase-like"`,
	}
	for input, want := range cases {
		if got := EscapeFTSQuery(input); got != want {
			t.Errorf("EscapeFTSQuery(%q) = %q, want %q", input, got, want)
		}
	}
}

// openUnmigratedDB opens a database without running migrations so a test can
// insert scans first and prove that migration v22 backfills them.
func openUnmigratedDB(t *testing.T) *DB {
	t.Helper()
	gdb, err := Open(filepath.Join(t.TempDir(), "mailhook-fts.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := gdb.AutoMigrate(&Scan{}); err != nil {
		t.Fatalf("automigrate scans: %v", err)
	}
	return gdb
}

func TestScanFTSMigrationCreatesIndexAndBackfills(t *testing.T) {
	gdb := openUnmigratedDB(t)
	requireFTS5(t, gdb.DB)
	seedScan(t, gdb.DB, "backfilled needle", "sender@evil.test", "alice@example.com", "<pre1@evil.test>")

	if err := gdb.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	var version int
	if err := gdb.Raw("SELECT max(version) FROM schema_versions").Scan(&version).Error; err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if want := migrations[len(migrations)-1].version; version != want {
		t.Errorf("schema version = %d, want %d", version, want)
	}

	var objects []string
	if err := gdb.Raw(`SELECT name FROM sqlite_master WHERE name IN
		('scans_fts','scans_fts_ai','scans_fts_ad','scans_fts_au') ORDER BY name`).Scan(&objects).Error; err != nil {
		t.Fatalf("list fts objects: %v", err)
	}
	want := []string{"scans_fts", "scans_fts_ad", "scans_fts_ai", "scans_fts_au"}
	if strings.Join(objects, ",") != strings.Join(want, ",") {
		t.Errorf("fts objects = %v, want %v", objects, want)
	}

	var hits int64
	if err := gdb.Raw(`SELECT count(*) FROM scans_fts WHERE scans_fts MATCH ?`, `"needle"`).Scan(&hits).Error; err != nil {
		t.Fatalf("match backfilled row: %v", err)
	}
	if hits != 1 {
		t.Errorf("backfill matches = %d, want 1", hits)
	}
}

func TestScanFTSSyncInsertUpdateDelete(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	requireFTS5(t, gdb.DB)

	scan := seedScan(t, gdb.DB, "alpha subject", "sender@evil.test", "alice@example.com", "<sync1@evil.test>")

	count := func(term string) int64 {
		t.Helper()
		var n int64
		if err := gdb.Raw(`SELECT count(*) FROM scans_fts WHERE scans_fts MATCH ?`, term).Scan(&n).Error; err != nil {
			t.Fatalf("match %q: %v", term, err)
		}
		return n
	}

	if got := count(`"alpha"`); got != 1 {
		t.Fatalf("after insert alpha = %d, want 1", got)
	}

	if err := gdb.Model(scan).Update("subject", "bravo subject").Error; err != nil {
		t.Fatalf("update subject: %v", err)
	}
	if got := count(`"alpha"`); got != 0 {
		t.Errorf("after update alpha = %d, want 0", got)
	}
	if got := count(`"bravo"`); got != 1 {
		t.Errorf("after update bravo = %d, want 1", got)
	}

	if err := gdb.Delete(scan).Error; err != nil {
		t.Fatalf("delete scan: %v", err)
	}
	if got := count(`"bravo"`); got != 0 {
		t.Errorf("after delete bravo = %d, want 0", got)
	}
	if got := count(`"sender"`); got != 0 {
		t.Errorf("after delete sender = %d, want 0", got)
	}
}

func TestApplyScanSearchFTSRankingInjectionAndFilters(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	requireFTS5(t, gdb.DB)

	best := seedScan(t, gdb.DB, "invoice invoice invoice payment", "billing@evil.test", "alice@example.com", "<rank1@evil.test>")
	ok := seedScan(t, gdb.DB, "monthly invoice attached", "billing@good.test", "alice@example.com", "<rank2@evil.test>")
	other := seedScan(t, gdb.DB, "lunch plans", "boss@good.test", "bob@example.com", "<rank3@evil.test>")

	var ranked []uint
	q, fts := ApplyScanSearch(gdb.Model(&Scan{}), "invoice")
	if !fts {
		t.Fatal("ApplyScanSearch did not use FTS")
	}
	if err := q.Pluck("id", &ranked).Error; err != nil {
		t.Fatalf("ranked query: %v", err)
	}
	if len(ranked) != 2 || ranked[0] != best.ID || ranked[1] != ok.ID {
		t.Errorf("bm25 ranking = %v, want [%d %d]", ranked, best.ID, ok.ID)
	}

	// FTS syntax in user input is literal text, never an operator or a filter.
	for _, raw := range []string{
		`"`, `""`, `invoice" OR "x`, `invoice OR lunch`, `-lunch`, `NEVER`, `NEAR(invoice payment)`,
		`subject:lunch`, `invoice)`, `(invoice`, `invoice*`, `"unbalanced`,
	} {
		q, _ := ApplyScanSearch(gdb.Model(&Scan{}), raw)
		var got []uint
		if err := q.Pluck("id", &got).Error; err != nil {
			t.Errorf("q=%q returned SQL error: %v", raw, err)
			continue
		}
		for _, id := range got {
			if id == other.ID && !strings.Contains(strings.ToLower(raw), "lunch") {
				t.Errorf("q=%q leaked unrelated row %d", raw, id)
			}
		}
	}

	// Organization scoping and the other structured filters still apply.
	orgFiltered, _ := ApplyScanSearch(gdb.Model(&Scan{}).Where("organization_id = ?", 999), "invoice")
	var orgHits int64
	orgFiltered.Count(&orgHits)
	if orgHits != 0 {
		t.Errorf("foreign organization matches = %d, want 0", orgHits)
	}

	statusFiltered, _ := ApplyScanSearch(gdb.Model(&Scan{}).Where("status = ?", StatusInbox), "invoice")
	var statusHits int64
	statusFiltered.Count(&statusHits)
	if statusHits != 0 {
		t.Errorf("status filter matches = %d, want 0", statusHits)
	}

	// Pagination keeps ranking order.
	var page []uint
	paged, _ := ApplyScanSearch(gdb.Model(&Scan{}), "invoice")
	if err := paged.Order("created_at desc").Limit(1).Offset(1).Pluck("id", &page).Error; err != nil {
		t.Fatalf("paged query: %v", err)
	}
	if len(page) != 1 || page[0] != ok.ID {
		t.Errorf("page 2 = %v, want [%d]", page, ok.ID)
	}
}

func TestApplyScanSearchFallbackLIKE(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	// Force the fallback regardless of the backend's search index.
	if IsPostgresTest(t) {
		for _, stmt := range []string{
			"DROP TRIGGER IF EXISTS scans_search_tsv_biu ON scans",
			"ALTER TABLE scans DROP COLUMN IF EXISTS search_tsv",
		} {
			if err := gdb.Exec(stmt).Error; err != nil {
				t.Fatalf("drop postgres search index: %v", err)
			}
		}
	} else {
		for _, trigger := range []string{"scans_fts_ai", "scans_fts_ad", "scans_fts_au"} {
			if err := gdb.Exec("DROP TRIGGER IF EXISTS " + trigger).Error; err != nil {
				t.Fatalf("drop trigger: %v", err)
			}
		}
		if err := gdb.Exec("DROP TABLE IF EXISTS scans_fts").Error; err != nil {
			t.Fatalf("drop fts: %v", err)
		}
	}

	match := seedScan(t, gdb.DB, "Quarterly Invoice", "billing@evil.test", "alice@example.com", "<like1@evil.test>")
	seedScan(t, gdb.DB, "Lunch", "boss@good.test", "bob@example.com", "<like2@evil.test>")

	q, fts := ApplyScanSearch(gdb.Model(&Scan{}), "invoice")
	if fts {
		t.Fatal("ApplyScanSearch claimed FTS without the index")
	}
	var got []uint
	if err := q.Pluck("id", &got).Error; err != nil {
		t.Fatalf("fallback query: %v", err)
	}
	if len(got) != 1 || got[0] != match.ID {
		t.Errorf("fallback matches = %v, want [%d]", got, match.ID)
	}

	// LIKE wildcards in input stay literal.
	q, _ = ApplyScanSearch(gdb.Model(&Scan{}), "%")
	var wildcardHits int64
	q.Count(&wildcardHits)
	if wildcardHits != 0 {
		t.Errorf("wildcard input matched %d rows, want 0", wildcardHits)
	}
}

func TestMigrateWithoutFTS5StillRecordsVersion(t *testing.T) {
	if IsPostgresTest(t) {
		t.Skip("FTS5 internals are SQLite-only; Postgres always has the tsvector index")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	if fts5Available(t, gdb.DB) {
		t.Skip("driver provides FTS5; the degraded path is untested here")
	}
	if FTSAvailable(gdb.DB) {
		t.Error("scans_fts exists although FTS5 is unavailable")
	}
	var version int
	if err := gdb.Raw("SELECT max(version) FROM schema_versions").Scan(&version).Error; err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if want := migrations[len(migrations)-1].version; version != want {
		t.Errorf("schema version = %d, want %d even without FTS5", version, want)
	}
	// Search still works through the LIKE fallback.
	seedScan(t, gdb.DB, "fallback still works", "a@evil.test", "b@example.com", "<nofts@evil.test>")
	q, fts := ApplyScanSearch(gdb.Model(&Scan{}), "fallback")
	if fts {
		t.Error("ApplyScanSearch used FTS without an index")
	}
	var n int64
	q.Count(&n)
	if n != 1 {
		t.Errorf("fallback matches = %d, want 1", n)
	}
}

// TestApplyScanSearchPostgresRankingAndSnippet covers the tsvector path:
// weighted ranking, the ts_headline snippet, and operator injection safety.
func TestApplyScanSearchPostgresRankingAndSnippet(t *testing.T) {
	if !IsPostgresTest(t) {
		t.Skip("tsvector search is Postgres-only")
	}
	gdb, cleanup := newTestDB(t)
	defer cleanup()
	if !FTSAvailable(gdb.DB) {
		t.Fatal("Postgres search index missing after Migrate")
	}

	best := seedScan(t, gdb.DB, "invoice invoice invoice payment", "billing@evil.test", "alice@example.com", "<pgrank1@evil.test>")
	ok := seedScan(t, gdb.DB, "monthly invoice attached", "billing@good.test", "alice@example.com", "<pgrank2@evil.test>")
	seedScan(t, gdb.DB, "lunch plans", "boss@good.test", "bob@example.com", "<pgrank3@evil.test>")

	var ranked []uint
	q, used := ApplyScanSearch(gdb.Model(&Scan{}), "invoice")
	if !used {
		t.Fatal("ApplyScanSearch did not use the Postgres search index")
	}
	if err := q.Pluck("id", &ranked).Error; err != nil {
		t.Fatalf("ranked query: %v", err)
	}
	if len(ranked) != 2 || ranked[0] != best.ID || ranked[1] != ok.ID {
		t.Errorf("ts_rank_cd ranking = %v, want [%d %d]", ranked, best.ID, ok.ID)
	}

	// Updates re-index through the trigger: a changed subject stops matching.
	if err := gdb.Model(&Scan{}).Where("id = ?", ok.ID).Update("subject", "lunch only").Error; err != nil {
		t.Fatalf("update scan: %v", err)
	}
	var afterUpdate []uint
	updated, _ := ApplyScanSearch(gdb.Model(&Scan{}), "invoice")
	if err := updated.Pluck("id", &afterUpdate).Error; err != nil {
		t.Fatalf("query after update: %v", err)
	}
	if len(afterUpdate) != 1 || afterUpdate[0] != best.ID {
		t.Errorf("matches after update = %v, want [%d]", afterUpdate, best.ID)
	}

	var hits []ScanSearchHit
	snip, _ := ApplyScanSearch(gdb.Model(&Scan{}), "invoice")
	if err := WithSearchSnippet(snip).Where("scans.id = ?", best.ID).Scan(&hits).Error; err != nil {
		t.Fatalf("snippet query: %v", err)
	}
	if len(hits) != 1 || !strings.Contains(hits[0].SearchSnippet, "<mark>invoice</mark>") {
		t.Errorf("snippet = %+v, want highlighted match", hits)
	}

	// plainto_tsquery treats operators as text, never as SQL or tsquery syntax.
	for _, raw := range []string{`"`, `invoice' OR 1=1 --`, `invoice & lunch`, `!invoice`, `subject:lunch`} {
		q, _ := ApplyScanSearch(gdb.Model(&Scan{}), raw)
		var n int64
		if err := q.Count(&n).Error; err != nil {
			t.Errorf("q=%q returned SQL error: %v", raw, err)
		}
	}
}

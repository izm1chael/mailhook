package db

import (
	"path/filepath"
	"testing"
)

// legacyOrgScopingDB builds a database at schema version 16, before allow/block
// lists and daily stats carried an organization. When withOrg is set an
// organization exists, as it does on every deployment upgraded through v9.
func legacyOrgScopingDB(t *testing.T, withOrg bool) *DB {
	t.Helper()
	gdb, err := Open(filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := gdb.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	stmts := []string{
		`CREATE TABLE whitelists (
			id integer PRIMARY KEY AUTOINCREMENT, entry text NOT NULL,
			entry_type text NOT NULL, bypass_scan numeric, added_at datetime, added_reason text)`,
		`CREATE UNIQUE INDEX idx_whitelists_entry ON whitelists(entry)`,
		`CREATE TABLE blocklists (
			id integer PRIMARY KEY AUTOINCREMENT, entry text NOT NULL,
			entry_type text NOT NULL, added_at datetime, added_reason text)`,
		`CREATE UNIQUE INDEX idx_blocklists_entry ON blocklists(entry)`,
		`CREATE TABLE daily_stats (
			date text PRIMARY KEY, total integer, clean integer, spam integer,
			phish integer, malware integer, suspicious integer, released integer,
			deleted integer, learned_ham integer, learned_spam integer)`,
		`CREATE TABLE schema_versions (version integer PRIMARY KEY, applied_at datetime, note text)`,
		`INSERT INTO schema_versions (version, applied_at, note) VALUES (16, datetime('now'), 'legacy')`,
		`INSERT INTO whitelists (entry, entry_type, bypass_scan, added_at, added_reason)
			VALUES ('legacy@example.com', 'address', 1, datetime('now'), 'legacy')`,
		`INSERT INTO blocklists (entry, entry_type, added_at, added_reason)
			VALUES ('@evil.example', 'domain', datetime('now'), 'legacy')`,
		`INSERT INTO daily_stats
			(date, total, clean, spam, phish, malware, suspicious, released, deleted, learned_ham, learned_spam)
			VALUES ('2025-01-01', 4, 3, 1, 0, 0, 0, 0, 0, 0, 0)`,
	}
	if withOrg {
		stmts = append(stmts,
			`CREATE TABLE organizations (
				id integer PRIMARY KEY AUTOINCREMENT, slug text NOT NULL, name text NOT NULL,
				enabled numeric NOT NULL, created_at datetime, updated_at datetime)`,
			`CREATE UNIQUE INDEX idx_organizations_slug ON organizations(slug)`,
			`INSERT INTO organizations (slug, name, enabled) VALUES ('default', 'Default Organization', 1)`,
		)
	}
	for _, stmt := range stmts {
		if err := gdb.Exec(stmt).Error; err != nil {
			t.Fatalf("legacy schema %q: %v", stmt, err)
		}
	}
	return gdb
}

// TestOrganizationScopingMigration upgrades a pre-scoping database: legacy
// rows move to the first organization (or the legacy organization 0), the old
// global unique indexes are replaced, and daily stats can hold one row per
// organization per day.
func TestOrganizationScopingMigration(t *testing.T) {
	for _, tc := range []struct {
		name    string
		withOrg bool
		wantOrg uint
	}{
		{"existing organization", true, 1},
		{"no organization keeps legacy org 0", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gdb := legacyOrgScopingDB(t, tc.withOrg)
			if err := gdb.Migrate(); err != nil {
				t.Fatalf("migrate legacy db: %v", err)
			}

			var version SchemaVersion
			if err := gdb.Order("version desc").First(&version).Error; err != nil {
				t.Fatalf("read schema version: %v", err)
			}
			if version.Version < 17 {
				t.Fatalf("schema version = %d, want >= 17", version.Version)
			}

			var wl Whitelist
			if err := gdb.Where("entry = ?", "legacy@example.com").First(&wl).Error; err != nil {
				t.Fatalf("load whitelist: %v", err)
			}
			if wl.OrganizationID != tc.wantOrg {
				t.Errorf("whitelist organization = %d, want %d", wl.OrganizationID, tc.wantOrg)
			}
			var bl Blocklist
			if err := gdb.Where("entry = ?", "@evil.example").First(&bl).Error; err != nil {
				t.Fatalf("load blocklist: %v", err)
			}
			if bl.OrganizationID != tc.wantOrg {
				t.Errorf("blocklist organization = %d, want %d", bl.OrganizationID, tc.wantOrg)
			}
			var stat DailyStat
			if err := gdb.Where("date = ?", "2025-01-01").First(&stat).Error; err != nil {
				t.Fatalf("load daily stat: %v", err)
			}
			if stat.OrganizationID != tc.wantOrg || stat.Total != 4 || stat.Clean != 3 || stat.Spam != 1 {
				t.Errorf("daily stat = %+v, want org %d with the legacy counters", stat, tc.wantOrg)
			}

			// The same entry and the same day are now allowed in another org.
			if err := gdb.Create(&Whitelist{OrganizationID: 2, Entry: "legacy@example.com", EntryType: "address"}).Error; err != nil {
				t.Errorf("duplicate whitelist entry in another org: %v", err)
			}
			if err := gdb.Create(&DailyStat{OrganizationID: 2, Date: "2025-01-01"}).Error; err != nil {
				t.Errorf("same day for another org: %v", err)
			}

			if gdb.Migrator().HasIndex(&Whitelist{}, "idx_whitelists_entry") {
				t.Error("legacy global whitelist index still exists")
			}
			if !gdb.Migrator().HasIndex(&Whitelist{}, "idx_org_whitelist_entry") {
				t.Error("missing per-organization whitelist index")
			}
			if !gdb.Migrator().HasIndex(&Blocklist{}, "idx_org_blocklist_entry") {
				t.Error("missing per-organization blocklist index")
			}

			if err := gdb.Migrate(); err != nil {
				t.Fatalf("re-running Migrate: %v", err)
			}
		})
	}
}
